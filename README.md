![Laravel Rust Saml2](banners/laravel-rust-saml2.png)

# Laravel Rust Saml2

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-saml2?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-saml2/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-saml2/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-saml2/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-saml2?style=flat-square)](LICENSE.md)

Multi-tenant SAML 2.0 Service Provider for [Laravel for Rust](https://laravel.com/rust): one SP, many Identity Providers (Okta, Entra ID, Google Workspace, ADFS, Keycloak...), each reached by its key in the URL. It covers:

- SP-initiated login (HTTP-Redirect AuthnRequest, optionally signed) and the Assertion Consumer Service;
- Single Logout, both SP-initiated and IdP-initiated, over the Redirect and POST bindings;
- SP metadata for each tenant;
- request tracking, assertion replay protection and safe redirects.

Rust port of [jeffersongoncalves/laravel-saml2](https://github.com/jeffersongoncalves/laravel-saml2). XML signature verification, canonicalization, decryption and the assertion checks come from [samael](https://crates.io/crates/samael) with libxmlsec1. This crate never verifies an XML signature itself.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

The crate links libxmlsec1 through samael, so the build machine needs its headers, libclang and pkg-config (plus OpenSSL):

```bash
sudo apt-get install -y libxmlsec1-dev libclang-dev pkg-config   # Debian/Ubuntu
brew install libxmlsec1 llvm pkg-config                           # macOS
```

It does not build natively on Windows. Use WSL or Docker there.

```toml
[dependencies]
laravel-rust-saml2 = { git = "https://github.com/jeffersongoncalves/laravel-rust-saml2" }
```

```rust
use laravel_rust_saml2::{Saml2ServiceProvider, Saml2User, Saml2Users, Tenant};

#[derive(Clone)]
struct SyncUsers;

impl Saml2Users<User> for SyncUsers {
    async fn synchronize(&self, saml: &Saml2User) -> laravel::Result<User> {
        let email = saml.email().ok_or_else(|| laravel::abort(403))?;
        if let Some(user) = User::query().filter(User::email.eq(email.clone())).first().await? {
            return Ok(user);
        }
        create!(User { email, name: saml.first("displayName").unwrap_or_default() }).await
    }
}

Application::configure()
    .with_providers(|providers| {
        providers.add(Saml2ServiceProvider::<User, SyncUsers>::new(SyncUsers).configure(|cfg| {
            cfg.tenants.push(Tenant {
                key: "okta".into(),
                idp_entity_id: "http://www.okta.com/exk123".into(),
                idp_login_url: "https://acme.okta.com/app/acme/exk123/sso/saml".into(),
                idp_logout_url: Some("https://acme.okta.com/app/acme/exk123/slo/saml".into()),
                idp_certificate: std::env::var("OKTA_CERT").unwrap_or_default(), // PEM or base64 DER
                name_id_format: Some("emailAddress".into()),
                ..Tenant::default()
            });
        }));
    })
```

Instead of the four IdP fields, a tenant can carry the IdP metadata XML in `idp_metadata`.

`synchronize` runs on every login. It finds, creates or updates the local user, and the crate then logs that user in with the session guard. Returning an error refuses the login.

## Routes

| Method | Path | |
|---|---|---|
| GET | `/saml2/{tenant}/metadata` | SP metadata to give to the IdP |
| GET | `/saml2/{tenant}/login` | Sends the user to the IdP (`?returnTo=`, `?force=1`, `?login_hint=`, `?domain_hint=`) |
| POST | `/saml2/{tenant}/acs` | Assertion Consumer Service |
| GET | `/saml2/{tenant}/logout` | Logs out locally, then at the IdP when the session came from it (`?returnTo=`) |
| GET, POST | `/saml2/{tenant}/sls` | Single Logout Service |

The routes are in the web group. ACS and SLS skip CSRF verification, because the IdP posts them cross-site and the signatures protect them. `config.urls(&tenant)` returns the absolute URLs for the IdP administrator.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SAML2_BASE_URL` | `APP_URL` | Public URL used in the SP URLs (set it behind a proxy) |
| `SAML2_SP_ENTITY_ID` | tenant metadata URL | SP entity ID |
| `SAML2_SP_X509_CERT` / `SAML2_SP_PRIVATE_KEY` | | SP certificate and key (PEM or file path). They decrypt encrypted assertions and sign requests |
| `SAML2_SIGN_REQUESTS` | `false` | Sign AuthnRequests, LogoutRequests and LogoutResponses (RSA-SHA256) |
| `SAML2_ALLOW_IDP_INITIATED` | `false` | Accept unsolicited (IdP-initiated) responses |
| `SAML2_LOGIN_REDIRECT` / `SAML2_LOGOUT_REDIRECT` / `SAML2_ERROR_REDIRECT` | `/` | Fallback destinations |

The following `Saml2Config` fields are set in `.configure(...)`:

- `prefix` (`saml2`)
- `allowed_redirect_hosts`
- `login_query_parameters` (`login_hint`, `domain_hint`)
- `attribute_map` (email, name, first_name, last_name, groups)
- `tenants`

## The user

```rust
saml.tenant; saml.name_id; saml.name_id_format; saml.session_index; saml.assertion_id;
saml.attribute("groups");   // by Name, else FriendlyName
saml.first("mail");
saml.mapped("first_name");  // attribute_map candidates
saml.email();               // mapped email, else an email NameID, lower-cased
```

After a login, the session holds `saml2.tenant`, `saml2.name_id`, `saml2.name_id_format` and `saml2.session_index`.

## Events

The crate dispatches these with `laravel::event::dispatch`:

- `Saml2SignedIn { tenant, user }`
- `Saml2SignedOut { tenant, name_id, session_index }`
- `Saml2Failed { tenant, step, reason }`

A refused response or logout message redirects to the error URL and flashes `saml2.error`. The real reason is logged at warning level and carried in `Saml2Failed.reason`.

## Lower-level API

The handlers are built on public functions you can call yourself:

- `parse_response(&config, &tenant, saml_response, &request_ids)` returns a `Saml2User`.
- `login_url` and `logout_url` return the redirect URL and the request ID to track.
- `parse_logout` returns a `LogoutMessage`.
- `metadata` returns the SP metadata XML.

They return `Error::Config` for a misconfigured tenant or SP, and `Error::Rejected` for a message that fails validation.

## Security

- Responses must be signed by the tenant's IdP certificate, either on the Response or on the Assertion. Unsigned content around a signed element is dropped before it is read, so XML signature wrapping can't slip an assertion in. A tenant without a certificate is refused.
- Only RSA and ECDSA with SHA-256, SHA-384 or SHA-512 are accepted. SHA-1 and DSA signatures are refused.
- The Audience must be this SP, and an assertion without an AudienceRestriction is refused. Recipient, Destination, Issuer, NotBefore/NotOnOrAfter and `InResponseTo` are checked as well.
- Each AuthnRequest ID is kept in an encrypted cookie. It uses `SameSite=None; Secure` over HTTPS, so it survives the IdP's cross-site POST. A response must answer a request that this browser started for the same tenant, unless `SAML2_ALLOW_IDP_INITIATED` is on.
- Assertion IDs are recorded in the cache until the assertion expires, and a replayed assertion is refused. With several servers, use a shared cache store.
- `returnTo` and `RelayState` are followed only when they are relative or point at the app's host or `allowed_redirect_hosts`.
- Logout requests and responses from the IdP must be signed, for the Redirect binding over the raw query and for the POST binding in the XML. Their Issuer, Destination and IssueInstant are checked. A logout response must answer a request this browser sent.

## Differences from the PHP package

- Tenants are configured in Rust (`cfg.tenants`) instead of an Eloquent model. The `saml2:*` tenant and certificate commands aren't ported.
- Logging the user in is done through the `Saml2Users` trait instead of a `SignedIn` listener, because listeners don't receive the request. The events are still dispatched.
- Unsolicited responses are refused by default (`SAML2_ALLOW_IDP_INITIATED`). The PHP toolkit accepted them.
- SHA-1 signatures, unsigned logout messages and assertions without an AudienceRestriction are refused.
- SP-initiated logout ends the local session first, then redirects to the IdP. Logging out always invalidates the session, so there is no `invalidate_session` option.
- The organization and contact blocks of the SP metadata, and metadata signing, aren't ported.
- An encrypted NameID (`EncryptedID`) isn't supported. Encrypted assertions are decrypted with the SP key only when the enclosing Response is signed.

## Testing

```bash
cargo test
```

The tests sign real responses and logout messages with throwaway RSA keys. They cover the rejection paths: tampered, unsigned, wrong key, SHA-1, expired, wrong audience/recipient/destination/issuer, foreign `InResponseTo`, signature wrapping and replay.

On Windows, run them in Docker:

```bash
docker run --rm -v "$PWD:/src" -w /src rust:1 bash -c \
  "apt-get update -qq && apt-get install -y -qq libxmlsec1-dev libclang-dev pkg-config && cargo test"
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).

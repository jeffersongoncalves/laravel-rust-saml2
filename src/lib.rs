//! Multi-tenant SAML 2.0 Service Provider for Laravel for Rust.
//!
//! Every Identity Provider is a [`Tenant`] reached by its key in the URLs:
//!
//! | Method | Path | |
//! |---|---|---|
//! | GET | `/saml2/{tenant}/metadata` | SP metadata for the IdP |
//! | GET | `/saml2/{tenant}/login` | AuthnRequest (HTTP-Redirect) |
//! | POST | `/saml2/{tenant}/acs` | Assertion Consumer Service |
//! | GET | `/saml2/{tenant}/logout` | SP-initiated Single Logout |
//! | GET, POST | `/saml2/{tenant}/sls` | Single Logout Service |
//!
//! XML signature verification, canonicalization, decryption and the response checks (issuer,
//! audience, destination, recipient, time window, `InResponseTo`) are done by [samael] on top of
//! libxmlsec1. This crate adds the tenant setup, the request tracking, replay protection, the
//! logout messages and the routes.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use laravel::auth::{Auth, Authenticatable};
use laravel::axum::http::Method;
use laravel::config::{Config, Env};
use laravel::container::{Inject, Registrar};
use laravel::cookie::{Cookie, SameSite};
use laravel::foundation::ServiceProvider as LaravelServiceProvider;
use laravel::http::middleware::PreventRequestForgery;
use laravel::http::{Redirect, Request, Response};
use laravel::time::ToSpan;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::sign::Verifier;
use openssl::x509::X509;
use quick_xml::NsReader;
use quick_xml::events::Event as XmlEvent;
use quick_xml::name::ResolveResult;
use samael::crypto::{
    AllowedSignatureAlgorithm, CertificateDer, Crypto, CryptoProvider, ReduceMode,
};
use samael::metadata::{Endpoint, EntityDescriptor, HTTP_REDIRECT_BINDING};
use samael::schema::{Assertion, LogoutRequest, LogoutResponse};
use samael::service_provider::ServiceProvider;
use samael::traits::ToXml;
use serde_json::{Map, Value};
use url::Url;

pub use samael;

/// Session keys written after a successful login.
pub const SESSION_TENANT: &str = "saml2.tenant";
pub const SESSION_NAME_ID: &str = "saml2.name_id";
pub const SESSION_NAME_ID_FORMAT: &str = "saml2.name_id_format";
pub const SESSION_INDEX: &str = "saml2.session_index";
/// Flashed with the reason when a response or logout message is refused.
pub const SESSION_ERROR: &str = "saml2.error";

/// Binds a response to the request this browser started (encrypted by the `web` group).
const TRACK_COOKIE: &str = "saml2_request";
const PROTOCOL_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
/// Largest decoded SAML message accepted (also caps inflation of redirect messages).
const MAX_MESSAGE: usize = 512 * 1024;
/// Clock skew and message age allowed on logout messages, as samael does for responses.
const MAX_SKEW: i64 = 180;
const MAX_AGE: i64 = 90 + MAX_SKEW;

/// Signature algorithms accepted from the IdP: SHA-1 and DSA are refused.
const ALLOWED_ALGORITHMS: [AllowedSignatureAlgorithm; 6] = [
    AllowedSignatureAlgorithm::RsaSha256,
    AllowedSignatureAlgorithm::RsaSha384,
    AllowedSignatureAlgorithm::RsaSha512,
    AllowedSignatureAlgorithm::EcdsaSha256,
    AllowedSignatureAlgorithm::EcdsaSha384,
    AllowedSignatureAlgorithm::EcdsaSha512,
];

/// Short NameID format names and their URNs.
pub const NAME_ID_FORMATS: [(&str, &str); 8] = [
    (
        "persistent",
        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    ),
    (
        "transient",
        "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
    ),
    (
        "emailAddress",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    ),
    (
        "unspecified",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
    ),
    (
        "X509SubjectName",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:X509SubjectName",
    ),
    (
        "WindowsDomainQualifiedName",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:WindowsDomainQualifiedName",
    ),
    (
        "kerberos",
        "urn:oasis:names:tc:SAML:2.0:nameid-format:kerberos",
    ),
    ("entity", "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"),
];

/// A SAML failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The tenant or the SP keys are misconfigured (a server error).
    Config(String),
    /// A SAML message was refused: bad signature, wrong audience, expired, replayed...
    Rejected(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) | Self::Rejected(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn rejected(message: impl Into<String>) -> Error {
    Error::Rejected(message.into())
}

fn config_error(message: impl fmt::Display) -> Error {
    Error::Config(message.to_string())
}

/// One Identity Provider.
#[derive(Clone, Debug, Default)]
pub struct Tenant {
    /// URL slug, such as `okta` for `/saml2/okta/login`.
    pub key: String,
    /// IdP entity ID (the `Issuer` of its responses).
    pub idp_entity_id: String,
    /// IdP SingleSignOnService URL (HTTP-Redirect binding).
    pub idp_login_url: String,
    /// IdP SingleLogoutService URL (HTTP-Redirect binding); `None` logs out locally only.
    pub idp_logout_url: Option<String>,
    /// IdP signing certificate(s): PEM (several for a rollover) or base64 DER. Required.
    pub idp_certificate: String,
    /// IdP metadata XML. When set, it replaces the four IdP fields above.
    pub idp_metadata: Option<String>,
    /// Short name from [`NAME_ID_FORMATS`] or a URN, default `persistent`.
    pub name_id_format: Option<String>,
    /// Where users go after login when there's no `returnTo`.
    pub relay_state_url: Option<String>,
}

impl Tenant {
    /// The NameID format URN.
    #[must_use]
    pub fn name_id_format_urn(&self) -> String {
        let format = self
            .name_id_format
            .as_deref()
            .filter(|format| !format.is_empty())
            .unwrap_or("persistent");
        NAME_ID_FORMATS
            .iter()
            .find(|(name, _)| *name == format)
            .map_or(format, |(_, urn)| urn)
            .to_owned()
    }
}

/// Package config: `SAML2_*` env vars, then [`Saml2ServiceProvider::configure`].
#[derive(Clone)]
pub struct Saml2Config {
    /// Route prefix, default `saml2`.
    pub prefix: String,
    /// Public URL of the app used in the SP URLs (`SAML2_BASE_URL`, default `APP_URL`).
    pub base_url: String,
    /// SP entity ID (`SAML2_SP_ENTITY_ID`), default the tenant metadata URL.
    pub sp_entity_id: Option<String>,
    /// SP certificate and private key, PEM or file path (`SAML2_SP_X509_CERT`,
    /// `SAML2_SP_PRIVATE_KEY`): decrypt encrypted assertions and sign requests.
    pub sp_certificate: String,
    pub sp_private_key: String,
    /// Sign AuthnRequests, LogoutRequests and LogoutResponses (`SAML2_SIGN_REQUESTS`).
    pub sign_requests: bool,
    /// Accept unsolicited (IdP-initiated) responses (`SAML2_ALLOW_IDP_INITIATED`), default off.
    pub allow_idp_initiated: bool,
    pub login_redirect: String,
    pub logout_redirect: String,
    pub error_redirect: String,
    /// Extra hosts allowed in `returnTo` and `RelayState`.
    pub allowed_redirect_hosts: Vec<String>,
    /// Query parameters forwarded from `/login` to the IdP.
    pub login_query_parameters: Vec<String>,
    /// Attribute name candidates per key, for [`Saml2User::mapped`].
    pub attribute_map: BTreeMap<String, Vec<String>>,
    pub tenants: Vec<Tenant>,
}

impl fmt::Debug for Saml2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Saml2Config")
            .field("prefix", &self.prefix)
            .field("base_url", &self.base_url)
            .field("sp_entity_id", &self.sp_entity_id)
            .field("sign_requests", &self.sign_requests)
            .field("allow_idp_initiated", &self.allow_idp_initiated)
            .field("tenants", &self.tenants)
            .finish_non_exhaustive()
    }
}

impl Default for Saml2Config {
    fn default() -> Self {
        let map = |pairs: &[(&str, &[&str])]| {
            pairs
                .iter()
                .map(|(key, names)| {
                    (
                        (*key).to_owned(),
                        names.iter().map(|name| (*name).to_owned()).collect(),
                    )
                })
                .collect()
        };
        Self {
            prefix: "saml2".into(),
            base_url: "http://localhost".into(),
            sp_entity_id: None,
            sp_certificate: String::new(),
            sp_private_key: String::new(),
            sign_requests: false,
            allow_idp_initiated: false,
            login_redirect: "/".into(),
            logout_redirect: "/".into(),
            error_redirect: "/".into(),
            allowed_redirect_hosts: Vec::new(),
            login_query_parameters: vec!["login_hint".into(), "domain_hint".into()],
            attribute_map: map(&[
                (
                    "email",
                    &[
                        "email",
                        "mail",
                        "emailAddress",
                        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                        "urn:oid:0.9.2342.19200300.100.1.3",
                    ],
                ),
                (
                    "name",
                    &[
                        "name",
                        "displayName",
                        "http://schemas.microsoft.com/identity/claims/displayname",
                        "urn:oid:2.16.840.1.113730.3.1.241",
                    ],
                ),
                (
                    "first_name",
                    &[
                        "firstName",
                        "givenName",
                        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
                        "urn:oid:2.5.4.42",
                    ],
                ),
                (
                    "last_name",
                    &[
                        "lastName",
                        "surname",
                        "sn",
                        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
                        "urn:oid:2.5.4.4",
                    ],
                ),
                (
                    "groups",
                    &[
                        "groups",
                        "memberOf",
                        "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
                    ],
                ),
            ]),
            tenants: Vec::new(),
        }
    }
}

/// The SP endpoints of a tenant, to give to the IdP administrator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Urls {
    pub entity_id: String,
    pub acs: String,
    pub sls: String,
    pub metadata: String,
    pub login: String,
    pub logout: String,
}

impl Saml2Config {
    /// The tenant with this key.
    #[must_use]
    pub fn tenant(&self, key: &str) -> Option<&Tenant> {
        self.tenants.iter().find(|tenant| tenant.key == key)
    }

    /// The absolute SP URLs of a tenant.
    #[must_use]
    pub fn urls(&self, tenant: &Tenant) -> Urls {
        let base = format!(
            "{}/{}/{}/",
            self.base_url.trim_end_matches('/'),
            self.prefix.trim_matches('/'),
            tenant.key
        );
        Urls {
            entity_id: self
                .sp_entity_id
                .clone()
                .filter(|id| !id.is_empty())
                .unwrap_or_else(|| format!("{base}metadata")),
            acs: format!("{base}acs"),
            sls: format!("{base}sls"),
            metadata: format!("{base}metadata"),
            login: format!("{base}login"),
            logout: format!("{base}logout"),
        }
    }

    /// `target` when it is a plain relative path, or an http(s) URL on `host`, `base_url`'s host
    /// or [`allowed_redirect_hosts`](Self::allowed_redirect_hosts); otherwise `None` (no open
    /// redirects).
    #[must_use]
    pub fn safe_redirect(&self, target: Option<&str>, host: &str) -> Option<String> {
        let target = target.filter(|target| !target.is_empty())?;
        // Browsers drop tabs/newlines and read `\` as `/`: `/\evil.com` would leave the site.
        if target
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return None;
        }
        if target.starts_with('/') {
            return (!target.starts_with("//")).then(|| target.to_owned());
        }
        let url = Url::parse(target).ok()?;
        if !matches!(url.scheme(), "http" | "https") {
            return None;
        }
        let target_host = url.host_str()?;
        let base_host = Url::parse(&self.base_url)
            .ok()
            .and_then(|base| base.host_str().map(str::to_owned));
        std::iter::once(host.to_owned())
            .chain(base_host)
            .chain(self.allowed_redirect_hosts.iter().cloned())
            .any(|allowed| allowed.eq_ignore_ascii_case(target_host))
            .then(|| target.to_owned())
    }

    fn key_pair(&self) -> Result<Option<(PKey<Private>, CertificateDer)>> {
        if self.sp_private_key.trim().is_empty() && self.sp_certificate.trim().is_empty() {
            return Ok(None);
        }
        let key = PKey::private_key_from_pem(read_pem(&self.sp_private_key)?.as_bytes())
            .map_err(|e| config_error(format!("SAML2_SP_PRIVATE_KEY: {e}")))?;
        let certificate = X509::from_pem(read_pem(&self.sp_certificate)?.as_bytes())
            .and_then(|cert| cert.to_der())
            .map_err(|e| config_error(format!("SAML2_SP_X509_CERT: {e}")))?;
        Ok(Some((key, certificate.into())))
    }
}

/// A PEM value, or the PEM in the file at that path.
fn read_pem(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.contains("-----BEGIN") {
        return Ok(value.to_owned());
    }
    std::fs::read_to_string(value).map_err(|e| config_error(format!("{value}: {e}")))
}

/// DER certificates from PEM blocks or a bare base64 DER certificate.
fn certificates(value: &str) -> Result<Vec<Vec<u8>>> {
    let value = value.trim();
    if value.is_empty() {
        return Err(config_error(
            "the IdP signing certificate is required: responses must be signed",
        ));
    }
    let invalid = |e: &dyn fmt::Display| config_error(format!("invalid IdP certificate: {e}"));
    let certs = if value.contains("-----BEGIN") {
        X509::stack_from_pem(value.as_bytes()).map_err(|e| invalid(&e))?
    } else {
        let der = STANDARD
            .decode(value.split_whitespace().collect::<String>())
            .map_err(|e| invalid(&e))?;
        vec![X509::from_der(&der).map_err(|e| invalid(&e))?]
    };
    certs
        .iter()
        .map(|cert| cert.to_der().map_err(|e| invalid(&e)))
        .collect()
}

fn escape(value: &str) -> String {
    quick_xml::escape::escape(value).into_owned()
}

/// IdP metadata built from the tenant fields.
fn idp_metadata_xml(tenant: &Tenant) -> Result<String> {
    let mut keys = String::new();
    for der in certificates(&tenant.idp_certificate)? {
        keys.push_str(&format!(
            r#"<KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>"#,
            STANDARD.encode(der)
        ));
    }
    let logout = tenant
        .idp_logout_url
        .as_deref()
        .filter(|url| !url.is_empty())
        .map(|url| {
            format!(
                r#"<SingleLogoutService Binding="{HTTP_REDIRECT_BINDING}" Location="{}"/>"#,
                escape(url)
            )
        })
        .unwrap_or_default();
    Ok(format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}"><IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL_NS}">{keys}{logout}<SingleSignOnService Binding="{HTTP_REDIRECT_BINDING}" Location="{}"/></IDPSSODescriptor></EntityDescriptor>"#,
        escape(&tenant.idp_entity_id),
        escape(&tenant.idp_login_url)
    ))
}

/// The samael service provider of a tenant. A tenant without an IdP entity ID, signing
/// certificate or HTTP-Redirect SingleSignOnService is refused: responses must be signed.
///
/// # Errors
///
/// [`Error::Config`] when the tenant or the SP key pair is invalid.
pub fn service_provider(config: &Saml2Config, tenant: &Tenant) -> Result<ServiceProvider> {
    let urls = config.urls(tenant);
    let xml = match &tenant.idp_metadata {
        Some(xml) => xml.clone(),
        None => idp_metadata_xml(tenant)?,
    };
    let idp_metadata: EntityDescriptor = xml
        .parse()
        .map_err(|e| config_error(format!("tenant {}: invalid IdP metadata: {e}", tenant.key)))?;
    let (key, certificate) = config
        .key_pair()?
        .map_or((None, None), |(key, cert)| (Some(key), Some(cert)));
    let sp = ServiceProvider {
        entity_id: Some(urls.entity_id),
        key,
        certificate,
        metadata_url: Some(urls.metadata),
        acs_url: Some(urls.acs),
        slo_url: Some(urls.sls),
        idp_metadata,
        authn_name_id_format: Some(tenant.name_id_format_urn()),
        allow_idp_initiated: config.allow_idp_initiated,
        allowed_signature_algorithms: Some(ALLOWED_ALGORITHMS.to_vec()),
        ..ServiceProvider::default()
    };
    let missing = |what: &str| config_error(format!("tenant {}: {what}", tenant.key));
    if sp
        .idp_metadata
        .entity_id
        .as_deref()
        .is_none_or(str::is_empty)
    {
        return Err(missing("the IdP entity ID is required"));
    }
    // samael skips signature verification when the IdP has no certificate: never allow that.
    if !matches!(sp.idp_signing_certs(), Ok(Some(certs)) if !certs.is_empty()) {
        return Err(missing("the IdP signing certificate is required"));
    }
    if sp.sso_binding_location(HTTP_REDIRECT_BINDING).is_none() {
        return Err(missing("the IdP has no HTTP-Redirect SingleSignOnService"));
    }
    Ok(sp)
}

fn signing_certs(sp: &ServiceProvider) -> Vec<CertificateDer> {
    sp.idp_signing_certs().ok().flatten().unwrap_or_default()
}

/// A logged-in SAML subject.
#[derive(Clone, Debug)]
pub struct Saml2User {
    pub tenant: String,
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub session_index: Option<String>,
    pub assertion_id: String,
    /// Attribute values by `Name`.
    pub attributes: BTreeMap<String, Vec<String>>,
    /// Attribute values by `FriendlyName`.
    pub friendly_attributes: BTreeMap<String, Vec<String>>,
    /// When the assertion stops being valid.
    pub not_on_or_after: Option<DateTime<Utc>>,
    attribute_map: BTreeMap<String, Vec<String>>,
}

impl Saml2User {
    fn from_assertion(
        tenant: &Tenant,
        assertion: &Assertion,
        attribute_map: &BTreeMap<String, Vec<String>>,
    ) -> Result<Self> {
        let subject = assertion.subject.as_ref();
        let name_id = subject
            .and_then(|subject| subject.name_id.as_ref())
            .filter(|name_id| !name_id.value.trim().is_empty())
            .ok_or_else(|| rejected("The assertion has no NameID."))?;
        let confirmation_expiry = subject
            .and_then(|subject| subject.subject_confirmations.as_ref())
            .into_iter()
            .flatten()
            .filter_map(|c| c.subject_confirmation_data.as_ref()?.not_on_or_after)
            .min();
        let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut friendly_attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for attribute in assertion
            .attribute_statements
            .iter()
            .flatten()
            .flat_map(|statement| &statement.attributes)
        {
            let values: Vec<String> = attribute
                .values
                .iter()
                .filter_map(|value| value.value.clone())
                .collect();
            if let Some(name) = &attribute.name {
                attributes
                    .entry(name.clone())
                    .or_default()
                    .extend(values.iter().cloned());
            }
            if let Some(name) = &attribute.friendly_name {
                friendly_attributes
                    .entry(name.clone())
                    .or_default()
                    .extend(values);
            }
        }
        Ok(Self {
            tenant: tenant.key.clone(),
            name_id: name_id.value.trim().to_owned(),
            name_id_format: name_id.format.clone(),
            session_index: assertion
                .authn_statements
                .iter()
                .flatten()
                .find_map(|statement| statement.session_index.clone()),
            assertion_id: assertion.id.clone(),
            attributes,
            friendly_attributes,
            not_on_or_after: assertion
                .conditions
                .as_ref()
                .and_then(|conditions| conditions.not_on_or_after)
                .or(confirmation_expiry),
            attribute_map: attribute_map.clone(),
        })
    }

    /// Values of an attribute by `Name`, else by `FriendlyName`.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&[String]> {
        self.attributes
            .get(name)
            .or_else(|| self.friendly_attributes.get(name))
            .map(Vec::as_slice)
    }

    /// First value of an attribute.
    #[must_use]
    pub fn first(&self, name: &str) -> Option<&str> {
        self.attribute(name)?.first().map(String::as_str)
    }

    /// Values of the first attribute map candidate of `key` (`email`, `name`, `groups`...) that
    /// has any.
    #[must_use]
    pub fn mapped(&self, key: &str) -> Option<&[String]> {
        self.attribute_map
            .get(key)?
            .iter()
            .filter_map(|candidate| self.attribute(candidate))
            .find(|values| !values.is_empty())
    }

    /// The mapped email, else an email NameID; lower-cased.
    #[must_use]
    pub fn email(&self) -> Option<String> {
        self.mapped("email")
            .and_then(|values| values.first())
            .map(String::as_str)
            .or_else(|| {
                let id = self.name_id.as_str();
                (id.contains('@') && !id.contains(char::is_whitespace)).then_some(id)
            })
            .map(|email| email.trim().to_lowercase())
            .filter(|email| !email.is_empty())
    }
}

/// Base64 (POST binding) message to XML.
fn decode_post(value: &str) -> Result<String> {
    let bytes = STANDARD
        .decode(value.split_whitespace().collect::<String>())
        .map_err(|_| rejected("The SAML message is not valid base64."))?;
    if bytes.len() > MAX_MESSAGE {
        return Err(rejected("The SAML message is too large."));
    }
    String::from_utf8(bytes).map_err(|_| rejected("The SAML message is not UTF-8."))
}

/// Base64 + DEFLATE (redirect binding) message to XML, with a cap against inflation bombs.
fn inflate(value: &str) -> Result<String> {
    let bytes = STANDARD
        .decode(value.split_whitespace().collect::<String>())
        .map_err(|_| rejected("The SAML message is not valid base64."))?;
    let mut xml = String::new();
    DeflateDecoder::new(bytes.as_slice())
        .take(MAX_MESSAGE as u64 + 1)
        .read_to_string(&mut xml)
        .map_err(|_| rejected("The SAML message is not valid DEFLATE/UTF-8."))?;
    if xml.len() > MAX_MESSAGE {
        return Err(rejected("The SAML message is too large."));
    }
    Ok(xml)
}

fn deflate(xml: &str) -> Result<String> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes()).map_err(config_error)?;
    Ok(STANDARD.encode(encoder.finish().map_err(config_error)?))
}

/// Validate a posted `SAMLResponse` and return its user.
///
/// The response (or its assertion) must be signed by the tenant's IdP certificate with SHA-256
/// or stronger; only the signed content is read (XML signature wrapping). The issuer, audience
/// (required), destination, recipient, time conditions and `InResponseTo` (one of
/// `request_ids`, unless IdP-initiated responses are allowed) are checked. Replays are refused
/// by the ACS route, which records the assertion ID.
///
/// # Errors
///
/// [`Error::Rejected`] with the reason, or [`Error::Config`].
pub fn parse_response(
    config: &Saml2Config,
    tenant: &Tenant,
    saml_response: &str,
    request_ids: &[String],
) -> Result<Saml2User> {
    let sp = service_provider(config, tenant)?;
    let xml = decode_post(saml_response)?;
    let ids: Vec<&str> = request_ids.iter().map(String::as_str).collect();
    let assertion = sp
        .parse_xml_response(&xml, (!ids.is_empty()).then_some(ids.as_slice()))
        .map_err(|e| rejected(e.to_string()))?;
    // samael checks the audience only when the assertion has one: require it.
    let has_audience = assertion
        .conditions
        .as_ref()
        .and_then(|conditions| conditions.audience_restrictions.as_ref())
        .is_some_and(|restrictions| !restrictions.is_empty());
    if !has_audience {
        return Err(rejected("The assertion has no AudienceRestriction."));
    }
    Saml2User::from_assertion(tenant, &assertion, &config.attribute_map)
}

fn new_id() -> Result<String> {
    let mut bytes = [0u8; 20];
    openssl::rand::rand_bytes(&mut bytes).map_err(config_error)?;
    Ok(format!("_{}", hex::encode(bytes)))
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn signing_key(sp: &ServiceProvider) -> Result<PKey<Private>> {
    sp.key.clone().ok_or_else(|| {
        config_error("SAML2_SIGN_REQUESTS needs SAML2_SP_PRIVATE_KEY and SAML2_SP_X509_CERT")
    })
}

/// A redirect-binding URL carrying `xml` in `param`, signed when `sign`.
fn redirect_url(
    sp: &ServiceProvider,
    sign: bool,
    destination: &str,
    param: &str,
    xml: &str,
    relay_state: &str,
) -> Result<String> {
    let mut url = Url::parse(destination).map_err(config_error)?;
    url.query_pairs_mut().append_pair(param, &deflate(xml)?);
    if !relay_state.is_empty() {
        url.query_pairs_mut().append_pair("RelayState", relay_state);
    }
    if sign {
        url = samael::crypto::sign_url(url, &signing_key(sp)?).map_err(config_error)?;
    }
    Ok(url.into())
}

/// The IdP login URL with a new AuthnRequest, and the request ID to track. `extra` query
/// parameters (such as `login_hint`) go after the signed part.
///
/// # Errors
///
/// [`Error::Config`] when the tenant or the signing key is invalid.
pub fn login_url(
    config: &Saml2Config,
    tenant: &Tenant,
    relay_state: &str,
    force_authn: bool,
    extra: &[(String, String)],
) -> Result<(String, String)> {
    let sp = service_provider(config, tenant)?;
    let destination = sp
        .sso_binding_location(HTTP_REDIRECT_BINDING)
        .unwrap_or_default();
    let mut request = sp
        .make_authentication_request(&destination)
        .map_err(config_error)?;
    request.id = new_id()?;
    request.force_authn = Some(force_authn);
    let url = if config.sign_requests {
        request.signed_redirect(relay_state, &signing_key(&sp)?)
    } else {
        request.redirect(relay_state)
    }
    .map_err(config_error)?
    .ok_or_else(|| config_error("the AuthnRequest has no destination"))?;
    let mut url = url.to_string();
    if !extra.is_empty() {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(extra)
            .finish();
        url = format!("{url}&{query}");
    }
    Ok((url, request.id))
}

/// The IdP logout URL with a new LogoutRequest and the request ID to track, or `None` when the
/// IdP has no SingleLogoutService.
///
/// # Errors
///
/// [`Error::Config`] when the tenant or the signing key is invalid.
pub fn logout_url(
    config: &Saml2Config,
    tenant: &Tenant,
    name_id: &str,
    name_id_format: Option<&str>,
    session_index: Option<&str>,
    relay_state: &str,
) -> Result<Option<(String, String)>> {
    let sp = service_provider(config, tenant)?;
    let Some(destination) = sp.slo_binding_location(HTTP_REDIRECT_BINDING) else {
        return Ok(None);
    };
    let id = new_id()?;
    let format = name_id_format
        .map(|format| format!(r#" Format="{}""#, escape(format)))
        .unwrap_or_default();
    let index = session_index
        .map(|index| format!("<samlp:SessionIndex>{}</samlp:SessionIndex>", escape(index)))
        .unwrap_or_default();
    let xml = format!(
        r#"<samlp:LogoutRequest xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{id}" Version="2.0" IssueInstant="{}" Destination="{}"><saml:Issuer>{}</saml:Issuer><saml:NameID{format}>{}</saml:NameID>{index}</samlp:LogoutRequest>"#,
        now(),
        escape(&destination),
        escape(&config.urls(tenant).entity_id),
        escape(name_id),
    );
    let url = redirect_url(
        &sp,
        config.sign_requests,
        &destination,
        "SAMLRequest",
        &xml,
        relay_state,
    )?;
    Ok(Some((url, id)))
}

/// The IdP URL with a LogoutResponse to its LogoutRequest `in_response_to`, or `None` when the
/// IdP has no SingleLogoutService.
///
/// # Errors
///
/// [`Error::Config`] when the tenant or the signing key is invalid.
pub fn logout_response_url(
    config: &Saml2Config,
    tenant: &Tenant,
    in_response_to: &str,
    relay_state: &str,
) -> Result<Option<String>> {
    let sp = service_provider(config, tenant)?;
    let Some(destination) = sp.slo_binding_location(HTTP_REDIRECT_BINDING) else {
        return Ok(None);
    };
    let xml = format!(
        r#"<samlp:LogoutResponse xmlns:samlp="{PROTOCOL_NS}" xmlns:saml="{ASSERTION_NS}" ID="{}" InResponseTo="{}" Version="2.0" IssueInstant="{}" Destination="{}"><saml:Issuer>{}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{STATUS_SUCCESS}"/></samlp:Status></samlp:LogoutResponse>"#,
        new_id()?,
        escape(in_response_to),
        now(),
        escape(&destination),
        escape(&config.urls(tenant).entity_id),
    );
    redirect_url(
        &sp,
        config.sign_requests,
        &destination,
        "SAMLResponse",
        &xml,
        relay_state,
    )
    .map(Some)
}

/// The SP metadata XML of a tenant.
///
/// # Errors
///
/// [`Error::Config`] when the tenant or the SP key pair is invalid.
pub fn metadata(config: &Saml2Config, tenant: &Tenant) -> Result<String> {
    let sp = service_provider(config, tenant)?;
    let mut descriptor = sp.metadata().map_err(config_error)?;
    let sls = config.urls(tenant).sls;
    if let Some(sso) = descriptor
        .sp_sso_descriptors
        .as_mut()
        .and_then(|descriptors| descriptors.first_mut())
    {
        sso.authn_requests_signed = Some(config.sign_requests);
        sso.name_id_formats = Some(vec![tenant.name_id_format_urn()]);
        sso.single_logout_services
            .get_or_insert_default()
            .push(Endpoint {
                binding: HTTP_REDIRECT_BINDING.to_owned(),
                location: sls,
                response_location: None,
            });
    }
    descriptor.to_string().map_err(config_error)
}

/// A verified logout message from the IdP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogoutMessage {
    /// The IdP ends the session (IdP-initiated logout): answer with a LogoutResponse.
    Request { id: String, name_id: Option<String> },
    /// The IdP answered our LogoutRequest.
    Response { in_response_to: String },
}

/// The raw (still URL-encoded) value of a query parameter.
fn raw_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
}

fn url_decode(raw: &str) -> String {
    url::form_urlencoded::parse(format!("v={raw}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

fn verify_with(
    cert: &CertificateDer,
    digest: MessageDigest,
    data: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(key) = X509::from_der(cert.der_data()).and_then(|cert| cert.public_key()) else {
        return false;
    };
    Verifier::new(digest, &key)
        .and_then(|mut verifier| {
            verifier.update(data)?;
            verifier.verify(signature)
        })
        .unwrap_or(false)
}

/// Check the HTTP-Redirect binding signature, computed over the parameters exactly as they
/// were sent, and return the decoded message.
fn verify_redirect(query: &str, kind: &str, certs: &[CertificateDer]) -> Result<String> {
    for name in [kind, "RelayState", "SigAlg", "Signature"] {
        let count = query
            .split('&')
            .filter(|pair| pair.split('=').next() == Some(name))
            .count();
        if count > 1 {
            return Err(rejected(format!("Duplicate {name} parameter.")));
        }
    }
    let unsigned = || rejected("The logout message is not signed.");
    let message = raw_param(query, kind).ok_or_else(unsigned)?;
    let sig_alg = raw_param(query, "SigAlg").ok_or_else(unsigned)?;
    let signature = raw_param(query, "Signature").ok_or_else(unsigned)?;
    let mut signed = format!("{kind}={message}");
    if let Some(relay_state) = raw_param(query, "RelayState") {
        signed.push_str("&RelayState=");
        signed.push_str(relay_state);
    }
    signed.push_str("&SigAlg=");
    signed.push_str(sig_alg);
    let digest = match url_decode(sig_alg).as_str() {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
        | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => MessageDigest::sha256(),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
        | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => MessageDigest::sha384(),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
        | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => MessageDigest::sha512(),
        other => return Err(rejected(format!("Unsupported SigAlg {other}."))),
    };
    let signature = STANDARD
        .decode(url_decode(signature))
        .map_err(|_| rejected("Invalid logout message signature."))?;
    if !certs
        .iter()
        .any(|cert| verify_with(cert, digest, signed.as_bytes(), &signature))
    {
        return Err(rejected("Invalid logout message signature."));
    }
    Ok(url_decode(message))
}

/// Refuse a message whose root isn't `samlp:<local>` (a signed message of another kind).
fn require_root(xml: &str, local: &str) -> Result<()> {
    let mut reader = NsReader::from_str(xml);
    loop {
        match reader.read_resolved_event() {
            Ok((namespace, XmlEvent::Start(element) | XmlEvent::Empty(element))) => {
                let protocol = matches!(namespace, ResolveResult::Bound(ns) if ns.as_ref() == PROTOCOL_NS.as_bytes());
                return if protocol && element.local_name().as_ref() == local.as_bytes() {
                    Ok(())
                } else {
                    Err(rejected(format!("Expected a {local}.")))
                };
            }
            Ok((_, XmlEvent::Eof)) | Err(_) => {
                return Err(rejected(format!("Expected a {local}.")));
            }
            _ => {}
        }
    }
}

fn check_logout_envelope(
    sp: &ServiceProvider,
    sls: &str,
    issuer: Option<&str>,
    destination: Option<&str>,
    issue_instant: Option<DateTime<Utc>>,
) -> Result<()> {
    if issuer.is_none() || issuer != sp.idp_metadata.entity_id.as_deref() {
        return Err(rejected("The logout message Issuer is not the IdP."));
    }
    if destination.is_some_and(|destination| destination != sls) {
        return Err(rejected("The logout message Destination is not this SLS."));
    }
    let age = issue_instant
        .map(|at| (Utc::now() - at).num_seconds())
        .ok_or_else(|| rejected("The logout message has no IssueInstant."))?;
    if !(-MAX_SKEW..=MAX_AGE).contains(&age) {
        return Err(rejected(
            "The logout message is expired or from the future.",
        ));
    }
    Ok(())
}

/// Verify a logout message from the IdP: `SAMLRequest`/`SAMLResponse` in the query
/// (HTTP-Redirect, query signature) or in `form` (HTTP-POST, XML signature). Unsigned messages
/// are refused. The issuer, destination and age are checked, and a LogoutResponse must answer
/// one of `request_ids` with a Success status.
///
/// # Errors
///
/// [`Error::Rejected`] with the reason, or [`Error::Config`].
pub fn parse_logout(
    config: &Saml2Config,
    tenant: &Tenant,
    query: &str,
    form: &Map<String, Value>,
    request_ids: &[String],
) -> Result<LogoutMessage> {
    let sp = service_provider(config, tenant)?;
    let certs = signing_certs(&sp);
    let kinds = ["SAMLRequest", "SAMLResponse"];
    let (kind, xml) = if let Some(kind) = kinds
        .into_iter()
        .find(|kind| raw_param(query, kind).is_some())
    {
        (kind, inflate(&verify_redirect(query, kind, &certs)?)?)
    } else if let Some((kind, value)) = kinds
        .into_iter()
        .find_map(|kind| Some((kind, form.get(kind)?.as_str()?)))
    {
        let xml = decode_post(value)?;
        let reduced = Crypto::reduce_xml_to_signed_with_allowed_algorithms(
            &xml,
            &certs,
            ReduceMode::ValidateAndMarkNoAncestors,
            Some(&ALLOWED_ALGORITHMS),
        )
        .map_err(|_| rejected("The logout message is not signed by the IdP."))?;
        (kind, reduced)
    } else {
        return Err(rejected("No SAMLRequest or SAMLResponse."));
    };
    let sls = config.urls(tenant).sls;
    if kind == "SAMLRequest" {
        require_root(&xml, "LogoutRequest")?;
        let request: LogoutRequest = xml
            .parse()
            .map_err(|_| rejected("Invalid LogoutRequest."))?;
        check_logout_envelope(
            &sp,
            &sls,
            request.issuer.as_ref().and_then(|i| i.value.as_deref()),
            request.destination.as_deref(),
            request.issue_instant,
        )?;
        let id = request
            .id
            .filter(|id| !id.is_empty())
            .ok_or_else(|| rejected("The LogoutRequest has no ID."))?;
        return Ok(LogoutMessage::Request {
            id,
            name_id: request.name_id.map(|name_id| name_id.value),
        });
    }
    require_root(&xml, "LogoutResponse")?;
    let response: LogoutResponse = xml
        .parse()
        .map_err(|_| rejected("Invalid LogoutResponse."))?;
    check_logout_envelope(
        &sp,
        &sls,
        response.issuer.as_ref().and_then(|i| i.value.as_deref()),
        response.destination.as_deref(),
        response.issue_instant,
    )?;
    let in_response_to = response
        .in_response_to
        .filter(|id| request_ids.contains(id))
        .ok_or_else(|| rejected("The LogoutResponse doesn't answer a request of this browser."))?;
    let status = response
        .status
        .as_ref()
        .and_then(|status| status.status_code.value.as_deref());
    if status != Some(STATUS_SUCCESS) {
        return Err(rejected(format!(
            "The IdP logout failed: {}.",
            status.unwrap_or("no status")
        )));
    }
    Ok(LogoutMessage::Response { in_response_to })
}

/// Dispatched after a response was accepted and the user logged in.
#[derive(Clone, Debug)]
pub struct Saml2SignedIn {
    pub tenant: String,
    pub user: Saml2User,
}

/// Dispatched when the user is logged out locally (SP- or IdP-initiated).
#[derive(Clone, Debug)]
pub struct Saml2SignedOut {
    pub tenant: String,
    pub name_id: Option<String>,
    pub session_index: Option<String>,
}

/// Dispatched when a response (`step` "login") or logout message (`step` "logout") is refused.
#[derive(Clone, Debug)]
pub struct Saml2Failed {
    pub tenant: String,
    pub step: &'static str,
    pub reason: String,
}

/// Maps a SAML user to a local user (find, create or update it). Called on every login; the
/// package then logs that user in with the session guard.
pub trait Saml2Users<U>: Clone + Send + Sync + 'static {
    /// # Errors
    ///
    /// Any error refuses the login.
    fn synchronize(&self, user: &Saml2User) -> impl Future<Output = laravel::Result<U>> + Send;
}

fn settings() -> Saml2Config {
    laravel::config::config().section::<Saml2Config>().clone()
}

fn tenant_of(config: &Saml2Config, request: &Request) -> laravel::Result<Tenant> {
    let key = request.route("tenant").unwrap_or_default();
    config
        .tenant(key)
        .cloned()
        .ok_or_else(|| laravel::abort(404))
}

#[allow(clippy::needless_pass_by_value)]
fn server_error(error: Error) -> laravel::Error {
    tracing::error!(%error, "[saml2] configuration error");
    laravel::abort_with(500, error.to_string())
}

fn query_param(request: &Request, name: &str) -> Option<String> {
    url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn track(request: &Request, tenant: &str, id: &str) -> Cookie {
    let cookie = Cookie::new(TRACK_COOKIE, format!("{tenant}|{id}"))
        .path("/")
        .max_age(10.minutes())
        .http_only(true);
    // Survives the IdP's cross-site POST over HTTPS.
    if request.is_secure() {
        cookie.secure(true).same_site(SameSite::None)
    } else {
        cookie.same_site(SameSite::Lax)
    }
}

fn tracked_ids(request: &Request, tenant: &str) -> Vec<String> {
    request
        .cookie(TRACK_COOKIE)
        .and_then(|value| {
            let (owner, id) = value.rsplit_once('|')?;
            (owner == tenant && !id.is_empty()).then(|| id.to_owned())
        })
        .into_iter()
        .collect()
}

async fn failed(
    request: &Request,
    config: &Saml2Config,
    tenant: &Tenant,
    step: &'static str,
    reason: String,
) -> laravel::Result<Redirect> {
    tracing::warn!(tenant = %tenant.key, step, %reason, "[saml2] {step} failed");
    laravel::event::dispatch(Saml2Failed {
        tenant: tenant.key.clone(),
        step,
        reason: reason.clone(),
    })
    .await?;
    request.session()?.flash(SESSION_ERROR, reason);
    Ok(Redirect::to(config.error_redirect.clone()).without_cookie(TRACK_COOKIE))
}

/// Remember the assertion ID until it expires; `false` when it was already used.
async fn first_use(tenant: &Tenant, user: &Saml2User) -> laravel::Result<bool> {
    let ttl = user.not_on_or_after.map_or(3600, |at| {
        u64::try_from((at - Utc::now()).num_seconds()).unwrap_or(0) + 300
    });
    laravel::cache::add(
        &format!("saml2:assertion:{}:{}", tenant.key, user.assertion_id),
        true,
        Duration::from_secs(ttl),
    )
    .await
}

async fn sign_out<U: Authenticatable>(
    auth: &Auth<U>,
    request: &Request,
    tenant: &Tenant,
) -> laravel::Result<()> {
    let session = request.session()?;
    laravel::event::dispatch(Saml2SignedOut {
        tenant: tenant.key.clone(),
        name_id: session.get(SESSION_NAME_ID),
        session_index: session.get(SESSION_INDEX),
    })
    .await?;
    auth.logout().await
}

/// `GET /saml2/{tenant}/metadata`
///
/// # Errors
///
/// `404` for an unknown tenant, `500` when it is misconfigured.
pub async fn metadata_route(request: Request) -> laravel::Result<Response> {
    let config = settings();
    let tenant = tenant_of(&config, &request)?;
    let xml = metadata(&config, &tenant).map_err(server_error)?;
    Ok(Response::new(xml).with_header("content-type", "text/xml; charset=utf-8"))
}

/// `GET /saml2/{tenant}/login?returnTo=&force=1&login_hint=`: redirect to the IdP.
///
/// # Errors
///
/// `404` for an unknown tenant, `500` when it is misconfigured.
pub async fn login(request: Request) -> laravel::Result<Redirect> {
    let config = settings();
    let tenant = tenant_of(&config, &request)?;
    let return_to = config
        .safe_redirect(
            query_param(&request, "returnTo").as_deref(),
            &request.host(),
        )
        .or_else(|| tenant.relay_state_url.clone())
        .unwrap_or_else(|| config.login_redirect.clone());
    let force = matches!(
        query_param(&request, "force").as_deref(),
        Some("1" | "true")
    );
    let extra: Vec<(String, String)> = config
        .login_query_parameters
        .iter()
        .filter_map(|name| {
            query_param(&request, name)
                .filter(|value| !value.is_empty())
                .map(|value| (name.clone(), value))
        })
        .collect();
    let (url, id) = login_url(&config, &tenant, &return_to, force, &extra).map_err(server_error)?;
    Ok(Redirect::to(url).with_cookie(track(&request, &tenant.key, &id)))
}

/// `POST /saml2/{tenant}/acs`: validate the response, sync and log the user in. A refused
/// response redirects to the error URL with [`SESSION_ERROR`] flashed.
///
/// # Errors
///
/// `404` for an unknown tenant, `500` when it is misconfigured, or the sync error.
pub async fn acs<U: Authenticatable, S: Saml2Users<U>>(
    auth: Auth<U>,
    users: Inject<S>,
    request: Request,
) -> laravel::Result<Redirect> {
    let config = settings();
    let tenant = tenant_of(&config, &request)?;
    let form: Map<String, Value> = request.parse()?;
    let saml_response = form
        .get("SAMLResponse")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ids = tracked_ids(&request, &tenant.key);
    let user = match parse_response(&config, &tenant, saml_response, &ids) {
        Ok(user) => user,
        Err(Error::Rejected(reason)) => {
            return failed(&request, &config, &tenant, "login", reason).await;
        }
        Err(error) => return Err(server_error(error)),
    };
    if !first_use(&tenant, &user).await? {
        let reason = "This SAML assertion was already used.".to_owned();
        return failed(&request, &config, &tenant, "login", reason).await;
    }
    let local = users.synchronize(&user).await?;
    auth.login(&local).await?;
    let session = request.session()?;
    session.put(SESSION_TENANT, &tenant.key);
    session.put(SESSION_NAME_ID, &user.name_id);
    session.put(SESSION_NAME_ID_FORMAT, &user.name_id_format);
    session.put(SESSION_INDEX, &user.session_index);
    let relay_state = form.get("RelayState").and_then(Value::as_str);
    let to = config
        .safe_redirect(relay_state, &request.host())
        .or_else(|| tenant.relay_state_url.clone())
        .unwrap_or_else(|| config.login_redirect.clone());
    laravel::event::dispatch(Saml2SignedIn {
        tenant: tenant.key.clone(),
        user,
    })
    .await?;
    Ok(Redirect::to(to).without_cookie(TRACK_COOKIE))
}

/// `GET /saml2/{tenant}/logout?returnTo=`: log out locally, then at the IdP when it has a
/// SingleLogoutService and the session came from this tenant.
///
/// # Errors
///
/// `404` for an unknown tenant, `500` when it is misconfigured.
pub async fn logout<U: Authenticatable>(
    auth: Auth<U>,
    request: Request,
) -> laravel::Result<Redirect> {
    let config = settings();
    let tenant = tenant_of(&config, &request)?;
    let return_to = config
        .safe_redirect(
            query_param(&request, "returnTo").as_deref(),
            &request.host(),
        )
        .unwrap_or_else(|| config.logout_redirect.clone());
    let session = request.session()?;
    let from_tenant = session.get::<String>(SESSION_TENANT).as_deref() == Some(tenant.key.as_str());
    let name_id: Option<String> = session.get(SESSION_NAME_ID).filter(|_| from_tenant);
    let format: Option<String> = session.get(SESSION_NAME_ID_FORMAT);
    let index: Option<String> = session.get(SESSION_INDEX);
    sign_out(&auth, &request, &tenant).await?;
    let Some(name_id) = name_id else {
        return Ok(Redirect::to(return_to));
    };
    match logout_url(
        &config,
        &tenant,
        &name_id,
        format.as_deref(),
        index.as_deref(),
        &return_to,
    )
    .map_err(server_error)?
    {
        Some((url, id)) => Ok(Redirect::to(url).with_cookie(track(&request, &tenant.key, &id))),
        None => Ok(Redirect::to(return_to)),
    }
}

/// `GET|POST /saml2/{tenant}/sls`: a signed LogoutRequest from the IdP (log out, answer it) or
/// the LogoutResponse to ours (log out, follow `RelayState`).
///
/// # Errors
///
/// `404` for an unknown tenant, `500` when it is misconfigured.
pub async fn sls<U: Authenticatable>(auth: Auth<U>, request: Request) -> laravel::Result<Redirect> {
    let config = settings();
    let tenant = tenant_of(&config, &request)?;
    let form: Map<String, Value> = if request.method() == Method::POST {
        request.parse()?
    } else {
        Map::new()
    };
    let query = request.uri().query().unwrap_or_default().to_owned();
    let ids = tracked_ids(&request, &tenant.key);
    let message = match parse_logout(&config, &tenant, &query, &form, &ids) {
        Ok(message) => message,
        Err(Error::Rejected(reason)) => {
            return failed(&request, &config, &tenant, "logout", reason).await;
        }
        Err(error) => return Err(server_error(error)),
    };
    sign_out(&auth, &request, &tenant).await?;
    let relay_state = query_param(&request, "RelayState").or_else(|| {
        form.get("RelayState")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    match message {
        LogoutMessage::Request { id, .. } => Ok(Redirect::to(
            logout_response_url(
                &config,
                &tenant,
                &id,
                relay_state.as_deref().unwrap_or_default(),
            )
            .map_err(server_error)?
            .unwrap_or_else(|| config.logout_redirect.clone()),
        )),
        LogoutMessage::Response { .. } => {
            let to = config
                .safe_redirect(relay_state.as_deref(), &request.host())
                .unwrap_or_else(|| config.logout_redirect.clone());
            Ok(Redirect::to(to).without_cookie(TRACK_COOKIE))
        }
    }
}

type Configure = Arc<dyn Fn(&mut Saml2Config) + Send + Sync>;

/// Reads `SAML2_*`, registers the users service and the routes (web group; ACS and SLS without
/// CSRF verification, the IdP posts them cross-site and the signatures protect them).
pub struct Saml2ServiceProvider<U, S> {
    users: S,
    configure: Configure,
    user: PhantomData<fn() -> U>,
}

impl<U, S> Saml2ServiceProvider<U, S> {
    #[must_use]
    pub fn new(users: S) -> Self {
        Self {
            users,
            configure: Arc::new(|_| {}),
            user: PhantomData,
        }
    }

    /// Change the config after the env vars: tenants, redirect hosts, attribute map...
    #[must_use]
    pub fn configure(
        mut self,
        configure: impl Fn(&mut Saml2Config) + Send + Sync + 'static,
    ) -> Self {
        self.configure = Arc::new(configure);
        self
    }
}

impl<U: Authenticatable, S: Saml2Users<U>> LaravelServiceProvider for Saml2ServiceProvider<U, S> {
    fn config(&self, config: &mut Config, env: &Env) {
        let string = |key: &str| env.get::<String>(key).filter(|value| !value.is_empty());
        let defaults = Saml2Config::default();
        let mut saml2 = Saml2Config {
            base_url: string("SAML2_BASE_URL")
                .or_else(|| string("APP_URL"))
                .unwrap_or(defaults.base_url.clone()),
            sp_entity_id: string("SAML2_SP_ENTITY_ID"),
            sp_certificate: string("SAML2_SP_X509_CERT").unwrap_or_default(),
            sp_private_key: string("SAML2_SP_PRIVATE_KEY").unwrap_or_default(),
            sign_requests: env.get("SAML2_SIGN_REQUESTS").unwrap_or(false),
            allow_idp_initiated: env.get("SAML2_ALLOW_IDP_INITIATED").unwrap_or(false),
            login_redirect: string("SAML2_LOGIN_REDIRECT")
                .unwrap_or(defaults.login_redirect.clone()),
            logout_redirect: string("SAML2_LOGOUT_REDIRECT")
                .unwrap_or(defaults.logout_redirect.clone()),
            error_redirect: string("SAML2_ERROR_REDIRECT")
                .unwrap_or(defaults.error_redirect.clone()),
            ..defaults
        };
        (self.configure)(&mut saml2);
        config.set(saml2);
    }

    fn register(&self, app: &mut Registrar) {
        app.instance(self.users.clone());
        let prefix = app
            .config()
            .section::<Saml2Config>()
            .prefix
            .trim_matches('/')
            .to_owned();
        app.routing().web(move |route| {
            let path = |end: &str| format!("/{prefix}/{{tenant}}/{end}");
            route.get(&path("metadata"), metadata_route);
            route.get(&path("login"), login);
            route.get(&path("logout"), logout::<U>);
            route
                .post(&path("acs"), acs::<U, S>)
                .without_middleware::<PreventRequestForgery>();
            route
                .on(&[Method::GET, Method::POST], &path("sls"), sls::<U>)
                .without_middleware::<PreventRequestForgery>();
        });
    }
}

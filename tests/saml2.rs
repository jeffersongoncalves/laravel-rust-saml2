use std::io::{Read, Write};
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Duration, Utc};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use laravel::auth::{Authenticatable, RememberToken};
use laravel::config::Env;
use laravel::model::{self, create, model};
use laravel::testing::prelude::*;
use laravel_rust_saml2::{
    Error, LogoutMessage, Saml2Config, Saml2ServiceProvider, Saml2User, Saml2Users, Tenant,
    parse_logout, parse_response,
};
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use samael::attribute::{Attribute, AttributeValue};
use samael::crypto::{
    CertificateDer, Crypto, CryptoProvider, gen_saml_assertion_id, gen_saml_response_id,
};
use samael::idp::{CertificateParams, IdentityProvider, KeyType, Rsa};
use samael::schema::{
    Assertion, AttributeStatement, AudienceRestriction, AuthnStatement, Conditions, Issuer,
    Response, Status, StatusCode, Subject, SubjectConfirmation, SubjectConfirmationData,
    SubjectNameID,
};
use samael::signature::{DigestAlgorithm, Signature};
use samael::traits::ToXml;
use serde_json::{Map, Value, json};
use url::Url;

const IDP_ID: &str = "https://idp.test/entity";
const SP_ID: &str = "http://localhost/saml2/okta/metadata";
const ACS: &str = "http://localhost/saml2/okta/acs";
const SLS: &str = "http://localhost/saml2/okta/sls";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";

struct Idp {
    provider: IdentityProvider,
    cert: CertificateDer,
}

impl Idp {
    fn new() -> Self {
        let provider = IdentityProvider::generate_new(KeyType::Rsa(Rsa::Rsa2048)).unwrap();
        let cert = provider
            .create_certificate(&CertificateParams {
                common_name: "idp.test",
                issuer_name: "idp.test",
                days_until_expiration: 30,
            })
            .unwrap();
        Self { provider, cert }
    }

    fn pem(&self) -> String {
        String::from_utf8(
            X509::from_der(self.cert.der_data())
                .unwrap()
                .to_pem()
                .unwrap(),
        )
        .unwrap()
    }

    fn key(&self) -> PKey<Private> {
        let der = self.provider.export_private_key_der().unwrap();
        PKey::from_rsa(openssl::rsa::Rsa::private_key_from_der(&der).unwrap()).unwrap()
    }

    fn sign(&self, xml: &str) -> String {
        Crypto::sign_xml(xml, &self.provider.export_private_key_der().unwrap()).unwrap()
    }

    /// An enveloped signature template for `id`, with this IdP's certificate in KeyInfo.
    fn template(&self, id: &str, sha1: bool) -> Signature {
        let mut signature = Signature::template(id, &self.cert);
        if !sha1 {
            signature.signed_info.reference[0].digest_method.algorithm = DigestAlgorithm::Sha256;
        }
        signature
    }
}

fn idp() -> &'static Idp {
    static IDP: OnceLock<Idp> = OnceLock::new();
    IDP.get_or_init(Idp::new)
}

fn attacker() -> &'static Idp {
    static ATTACKER: OnceLock<Idp> = OnceLock::new();
    ATTACKER.get_or_init(Idp::new)
}

fn tenant() -> Tenant {
    Tenant {
        key: "okta".into(),
        idp_entity_id: IDP_ID.into(),
        idp_login_url: "https://idp.test/sso".into(),
        idp_logout_url: Some("https://idp.test/slo".into()),
        idp_certificate: idp().pem(),
        name_id_format: Some("emailAddress".into()),
        ..Tenant::default()
    }
}

fn config() -> Saml2Config {
    Saml2Config {
        tenants: vec![tenant()],
        ..Saml2Config::default()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Sign {
    Assertion,
    Response,
    Nothing,
}

#[derive(Clone)]
struct Spec {
    request_id: Option<String>,
    issuer: String,
    audience: Option<String>,
    recipient: String,
    destination: Option<String>,
    name_id: String,
    issued: DateTime<Utc>,
    expires: DateTime<Utc>,
    sign: Sign,
    sha1: bool,
    signer: &'static Idp,
}

impl Default for Spec {
    fn default() -> Self {
        Self {
            request_id: Some("_req1".into()),
            issuer: IDP_ID.into(),
            audience: Some(SP_ID.into()),
            recipient: ACS.into(),
            destination: Some(ACS.into()),
            name_id: "alice@example.com".into(),
            issued: Utc::now(),
            expires: Utc::now() + Duration::minutes(5),
            sign: Sign::Assertion,
            sha1: false,
            signer: idp(),
        }
    }
}

fn attribute(name: &str, values: &[&str]) -> Attribute {
    Attribute {
        friendly_name: None,
        name: Some(name.into()),
        name_format: None,
        values: values
            .iter()
            .map(|value| AttributeValue {
                attribute_type: Some("xs:string".into()),
                value: Some((*value).into()),
            })
            .collect(),
    }
}

fn assertion(spec: &Spec, id: &str) -> Assertion {
    Assertion {
        id: id.into(),
        issue_instant: spec.issued,
        version: "2.0".into(),
        issuer: Issuer {
            value: Some(spec.issuer.clone()),
            ..Issuer::default()
        },
        signature: None,
        subject: Some(Subject {
            name_id: Some(SubjectNameID {
                format: Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".into()),
                value: spec.name_id.clone(),
            }),
            subject_confirmations: Some(vec![SubjectConfirmation {
                method: Some("urn:oasis:names:tc:SAML:2.0:cm:bearer".into()),
                name_id: None,
                subject_confirmation_data: Some(SubjectConfirmationData {
                    not_before: None,
                    not_on_or_after: Some(spec.expires),
                    recipient: Some(spec.recipient.clone()),
                    in_response_to: spec.request_id.clone(),
                    address: None,
                    content: None,
                }),
            }]),
        }),
        conditions: Some(Conditions {
            not_before: Some(spec.issued - Duration::minutes(1)),
            not_on_or_after: Some(spec.expires),
            audience_restrictions: spec.audience.clone().map(|audience| {
                vec![AudienceRestriction {
                    audience: vec![audience],
                }]
            }),
            one_time_use: None,
            proxy_restriction: None,
        }),
        authn_statements: Some(vec![AuthnStatement {
            authn_instant: Some(spec.issued),
            session_index: Some("_session1".into()),
            session_not_on_or_after: None,
            subject_locality: None,
            authn_context: None,
        }]),
        attribute_statements: Some(vec![AttributeStatement {
            attributes: vec![
                attribute("mail", &["Alice@Example.com"]),
                attribute("groups", &["admins", "staff"]),
            ],
        }]),
    }
}

/// A SAML Response as the IdP would post it, signed as `spec` says.
fn response_xml(spec: &Spec) -> String {
    let assertion_id = gen_saml_assertion_id();
    let response_id = gen_saml_response_id();
    let mut assertion = assertion(spec, &assertion_id);
    let mut response = Response {
        id: response_id.clone(),
        in_response_to: spec.request_id.clone(),
        version: "2.0".into(),
        issue_instant: spec.issued,
        destination: spec.destination.clone(),
        consent: None,
        issuer: Some(Issuer {
            value: Some(spec.issuer.clone()),
            ..Issuer::default()
        }),
        signature: None,
        status: Some(Status {
            status_code: StatusCode {
                value: Some(SUCCESS.into()),
            },
            status_message: None,
            status_detail: None,
        }),
        encrypted_assertion: None,
        assertion: None,
    };
    match spec.sign {
        Sign::Assertion => {
            assertion.signature = Some(spec.signer.template(&assertion_id, spec.sha1))
        }
        Sign::Response => response.signature = Some(spec.signer.template(&response_id, spec.sha1)),
        Sign::Nothing => {}
    }
    response.assertion = Some(assertion);
    let xml = response.to_string().unwrap();
    if spec.sign == Sign::Nothing {
        xml
    } else {
        spec.signer.sign(&xml)
    }
}

fn b64(xml: &str) -> String {
    STANDARD.encode(xml)
}

fn ids() -> Vec<String> {
    vec!["_req1".into()]
}

fn parse_xml(xml: &str) -> laravel_rust_saml2::Result<Saml2User> {
    parse_response(&config(), &tenant(), &b64(xml), &ids())
}

fn parse(spec: &Spec) -> laravel_rust_saml2::Result<Saml2User> {
    parse_xml(&response_xml(spec))
}

fn assert_rejected(result: laravel_rust_saml2::Result<Saml2User>, why: &str) {
    match result {
        Err(Error::Rejected(_)) => {}
        other => panic!("{why}: expected a rejection, got {other:?}"),
    }
}

#[test]
fn a_signed_assertion_is_accepted() {
    let user = parse(&Spec::default()).unwrap();
    assert_eq!(user.tenant, "okta");
    assert_eq!(user.name_id, "alice@example.com");
    assert_eq!(user.session_index.as_deref(), Some("_session1"));
    assert_eq!(user.first("mail"), Some("Alice@Example.com"));
    assert_eq!(
        user.mapped("groups").unwrap(),
        ["admins".to_owned(), "staff".to_owned()]
    );
    assert_eq!(user.email().as_deref(), Some("alice@example.com"));
    assert!(user.not_on_or_after.is_some());
}

#[test]
fn a_signed_response_is_accepted() {
    let user = parse(&Spec {
        sign: Sign::Response,
        ..Spec::default()
    })
    .unwrap();
    assert_eq!(user.name_id, "alice@example.com");
}

#[test]
fn an_unsigned_response_is_rejected() {
    assert_rejected(
        parse(&Spec {
            sign: Sign::Nothing,
            ..Spec::default()
        }),
        "unsigned",
    );
}

#[test]
fn a_tampered_assertion_is_rejected() {
    for sign in [Sign::Assertion, Sign::Response] {
        let xml = response_xml(&Spec {
            sign,
            ..Spec::default()
        });
        assert!(xml.contains("alice@example.com"));
        assert_rejected(
            parse_xml(&xml.replace("alice@example.com", "mallory@example.com")),
            "changed NameID",
        );
        assert_rejected(
            parse_xml(&xml.replace(">staff<", ">root<")),
            "changed attribute",
        );
    }
}

#[test]
fn a_response_signed_by_another_key_is_rejected() {
    // The attacker's own certificate is in KeyInfo: only the tenant's certificate counts.
    for sign in [Sign::Assertion, Sign::Response] {
        assert_rejected(
            parse(&Spec {
                sign,
                signer: attacker(),
                ..Spec::default()
            }),
            "wrong key",
        );
    }
}

#[test]
fn sha1_signatures_are_rejected() {
    assert_rejected(
        parse(&Spec {
            sha1: true,
            ..Spec::default()
        }),
        "sha1 digest",
    );
}

#[test]
fn expired_and_stale_responses_are_rejected() {
    assert_rejected(
        parse(&Spec {
            issued: Utc::now() - Duration::minutes(20),
            expires: Utc::now() - Duration::minutes(10),
            ..Spec::default()
        }),
        "expired",
    );
    assert_rejected(
        parse(&Spec {
            issued: Utc::now() - Duration::minutes(10),
            ..Spec::default()
        }),
        "issued too long ago",
    );
    assert_rejected(
        parse(&Spec {
            issued: Utc::now() + Duration::minutes(30),
            expires: Utc::now() + Duration::minutes(40),
            ..Spec::default()
        }),
        "not valid yet",
    );
}

#[test]
fn the_audience_must_be_this_sp() {
    assert_rejected(
        parse(&Spec {
            audience: Some("https://other-sp.test/metadata".into()),
            ..Spec::default()
        }),
        "wrong audience",
    );
    assert_rejected(
        parse(&Spec {
            audience: None,
            ..Spec::default()
        }),
        "no audience",
    );
}

#[test]
fn recipient_destination_and_issuer_are_checked() {
    assert_rejected(
        parse(&Spec {
            recipient: "https://other-sp.test/acs".into(),
            ..Spec::default()
        }),
        "wrong recipient",
    );
    assert_rejected(
        parse(&Spec {
            sign: Sign::Response,
            destination: Some("https://other-sp.test/acs".into()),
            ..Spec::default()
        }),
        "wrong destination",
    );
    assert_rejected(
        parse(&Spec {
            issuer: "https://evil.test/entity".into(),
            ..Spec::default()
        }),
        "wrong issuer",
    );
}

#[test]
fn a_response_must_answer_a_request_of_this_browser() {
    let xml = b64(&response_xml(&Spec::default()));
    assert_rejected(
        parse_response(&config(), &tenant(), &xml, &["_other".into()]),
        "other request",
    );
    assert_rejected(
        parse_response(&config(), &tenant(), &xml, &[]),
        "unsolicited",
    );

    let unsolicited = b64(&response_xml(&Spec {
        request_id: None,
        ..Spec::default()
    }));
    assert_rejected(
        parse_response(&config(), &tenant(), &unsolicited, &[]),
        "IdP-initiated is off by default",
    );
    let allowed = Saml2Config {
        allow_idp_initiated: true,
        ..config()
    };
    assert!(parse_response(&allowed, &tenant(), &unsolicited, &[]).is_ok());
}

fn signed_assertion_xml() -> String {
    response_xml(&Spec::default())
}

fn evil_assertion(id: &str) -> String {
    assertion(
        &Spec {
            name_id: "evil@example.com".into(),
            ..Spec::default()
        },
        id,
    )
    .to_string()
    .unwrap()
}

fn strip_declaration(xml: &str) -> &str {
    xml.find("?>")
        .map_or(xml, |end| xml[end + 2..].trim_start())
}

fn never_evil(result: laravel_rust_saml2::Result<Saml2User>, why: &str) {
    if let Ok(user) = &result {
        assert!(!user.name_id.contains("evil"), "{why}: accepted {user:?}");
    }
}

#[test]
fn xml_signature_wrapping_is_defeated() {
    // An unsigned assertion injected next to the signed one.
    let xml = signed_assertion_xml();
    let at = xml.find("<saml2:Assertion").unwrap();
    let injected = format!("{}{}{}", &xml[..at], evil_assertion("_evil"), &xml[at..]);
    never_evil(parse_xml(&injected), "injected assertion");

    // The evil assertion takes the signed assertion's ID; the original hides in an Extensions.
    let signed_id = {
        let start = xml[at..].find("ID=\"").unwrap() + at + 4;
        xml[start..start + xml[start..].find('"').unwrap()].to_owned()
    };
    let end = xml.find("</saml2:Assertion>").unwrap() + "</saml2:Assertion>".len();
    let wrapped = format!(
        "{}<saml2p:Extensions>{}</saml2p:Extensions>{}{}",
        &xml[..at],
        &xml[at..end],
        evil_assertion(&signed_id),
        &xml[end..]
    );
    assert_rejected(parse_xml(&wrapped), "duplicate ID");

    // A whole signed response nested in an unsigned one that carries the evil assertion.
    let signed_response = response_xml(&Spec {
        sign: Sign::Response,
        ..Spec::default()
    });
    let outer = format!(
        r#"<saml2p:Response xmlns:saml2p="{PROTOCOL}" ID="_outer" Version="2.0" IssueInstant="{}" Destination="{ACS}" InResponseTo="_req1"><saml2:Issuer xmlns:saml2="{ASSERTION}">{IDP_ID}</saml2:Issuer><saml2p:Status><saml2p:StatusCode Value="{SUCCESS}"/></saml2p:Status>{}<saml2p:Extensions>{}</saml2p:Extensions></saml2p:Response>"#,
        Utc::now().to_rfc3339(),
        evil_assertion("_evil2"),
        strip_declaration(&signed_response)
    );
    never_evil(parse_xml(&outer), "nested signed response");
}

#[test]
fn a_tenant_needs_a_signing_certificate() {
    let tenant = Tenant {
        idp_certificate: String::new(),
        ..tenant()
    };
    let config = Saml2Config {
        tenants: vec![tenant.clone()],
        ..Saml2Config::default()
    };
    let xml = b64(&signed_assertion_xml());
    assert!(matches!(
        parse_response(&config, &tenant, &xml, &ids()),
        Err(Error::Config(_))
    ));
}

#[test]
fn a_tenant_can_come_from_idp_metadata() {
    let der = STANDARD.encode(idp().cert.der_data());
    let tenant = Tenant {
        key: "okta".into(),
        idp_metadata: Some(format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IDP_ID}"><md:IDPSSODescriptor protocolSupportEnumeration="{PROTOCOL}"><md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{der}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.test/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#
        )),
        ..Tenant::default()
    };
    let xml = b64(&signed_assertion_xml());
    assert_eq!(
        parse_response(&config(), &tenant, &xml, &ids())
            .unwrap()
            .name_id,
        "alice@example.com"
    );
}

#[test]
fn redirects_stay_on_the_app() {
    let config = Saml2Config {
        base_url: "https://app.test".into(),
        allowed_redirect_hosts: vec!["docs.test".into()],
        ..Saml2Config::default()
    };
    let safe = |target: &str| config.safe_redirect(Some(target), "localhost");
    assert_eq!(safe("/dashboard").as_deref(), Some("/dashboard"));
    assert_eq!(
        safe("https://app.test/x").as_deref(),
        Some("https://app.test/x")
    );
    assert_eq!(
        safe("https://docs.test/x").as_deref(),
        Some("https://docs.test/x")
    );
    assert_eq!(
        safe("http://localhost/x").as_deref(),
        Some("http://localhost/x")
    );
    for evil in [
        "https://evil.test/",
        "//evil.test",
        "/\\evil.test",
        "/\t/evil.test",
        "javascript:alert(1)",
        "https://app.test.evil.test/",
    ] {
        assert_eq!(safe(evil), None, "{evil}");
    }
}

fn deflate(xml: &str) -> String {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes()).unwrap();
    STANDARD.encode(encoder.finish().unwrap())
}

fn inflate(value: &str) -> String {
    let mut xml = String::new();
    DeflateDecoder::new(STANDARD.decode(value).unwrap().as_slice())
        .read_to_string(&mut xml)
        .unwrap();
    xml
}

/// The query string of an HTTP-Redirect binding message, signed by `signer`.
fn redirect_query(kind: &str, xml: &str, relay_state: &str, signer: Option<&Idp>) -> String {
    let mut url = Url::parse(SLS).unwrap();
    url.query_pairs_mut().append_pair(kind, &deflate(xml));
    if !relay_state.is_empty() {
        url.query_pairs_mut().append_pair("RelayState", relay_state);
    }
    if let Some(signer) = signer {
        url = samael::crypto::sign_url(url, &signer.key()).unwrap();
    }
    url.query().unwrap().to_owned()
}

fn logout_request(issuer: &str, issued: DateTime<Utc>) -> String {
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="{PROTOCOL}" xmlns:saml="{ASSERTION}" ID="_lr1" Version="2.0" IssueInstant="{}" Destination="{SLS}"><saml:Issuer>{issuer}</saml:Issuer><saml:NameID>alice@example.com</saml:NameID></samlp:LogoutRequest>"#,
        issued.to_rfc3339()
    )
}

fn logout_response(in_response_to: &str, signature: &str) -> String {
    format!(
        r#"<samlp:LogoutResponse xmlns:samlp="{PROTOCOL}" xmlns:saml="{ASSERTION}" ID="_lresp1" InResponseTo="{in_response_to}" Version="2.0" IssueInstant="{}" Destination="{SLS}"><saml:Issuer>{IDP_ID}</saml:Issuer>{signature}<samlp:Status><samlp:StatusCode Value="{SUCCESS}"/></samlp:Status></samlp:LogoutResponse>"#,
        Utc::now().to_rfc3339()
    )
}

fn logout(
    query: &str,
    form: &Map<String, Value>,
    ids: &[String],
) -> laravel_rust_saml2::Result<LogoutMessage> {
    parse_logout(&config(), &tenant(), query, form, ids)
}

#[test]
fn a_signed_redirect_logout_request_is_accepted() {
    let query = redirect_query(
        "SAMLRequest",
        &logout_request(IDP_ID, Utc::now()),
        "back",
        Some(idp()),
    );
    assert_eq!(
        logout(&query, &Map::new(), &[]).unwrap(),
        LogoutMessage::Request {
            id: "_lr1".into(),
            name_id: Some("alice@example.com".into())
        }
    );
}

#[test]
fn bad_redirect_logout_requests_are_rejected() {
    let request = logout_request(IDP_ID, Utc::now());
    let unsigned = redirect_query("SAMLRequest", &request, "", None);
    assert!(logout(&unsigned, &Map::new(), &[]).is_err(), "unsigned");

    let wrong_key = redirect_query("SAMLRequest", &request, "", Some(attacker()));
    assert!(logout(&wrong_key, &Map::new(), &[]).is_err(), "wrong key");

    let signed = redirect_query("SAMLRequest", &request, "back", Some(idp()));
    let tampered = signed.replace("RelayState=back", "RelayState=evil");
    assert!(logout(&tampered, &Map::new(), &[]).is_err(), "tampered");
    let duplicated = format!("{signed}&RelayState=evil");
    assert!(logout(&duplicated, &Map::new(), &[]).is_err(), "duplicate");

    let other_issuer = redirect_query(
        "SAMLRequest",
        &logout_request("https://evil.test/entity", Utc::now()),
        "",
        Some(idp()),
    );
    assert!(logout(&other_issuer, &Map::new(), &[]).is_err(), "issuer");

    let stale = redirect_query(
        "SAMLRequest",
        &logout_request(IDP_ID, Utc::now() - Duration::minutes(30)),
        "",
        Some(idp()),
    );
    assert!(logout(&stale, &Map::new(), &[]).is_err(), "stale");

    // A signed LogoutResponse can't be replayed as a LogoutRequest.
    let confused = redirect_query("SAMLRequest", &logout_response("_x", ""), "", Some(idp()));
    assert!(logout(&confused, &Map::new(), &[]).is_err(), "message kind");
}

#[test]
fn a_posted_logout_response_needs_a_signature_and_our_request() {
    let template = idp().template("_lresp1", false).to_string().unwrap();
    let signed = idp().sign(&logout_response("_out1", &template));
    let form = |xml: &str| Map::from_iter([("SAMLResponse".to_owned(), json!(b64(xml)))]);

    assert_eq!(
        logout("", &form(&signed), &["_out1".into()]).unwrap(),
        LogoutMessage::Response {
            in_response_to: "_out1".into()
        }
    );
    assert!(logout("", &form(&signed), &[]).is_err(), "not our request");
    assert!(
        logout("", &form(&logout_response("_out1", "")), &["_out1".into()]).is_err(),
        "unsigned"
    );
    let forged = attacker().sign(&logout_response(
        "_out1",
        &attacker().template("_lresp1", false).to_string().unwrap(),
    ));
    assert!(
        logout("", &form(&forged), &["_out1".into()]).is_err(),
        "wrong key"
    );
}

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: Option<laravel::hash::PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

#[derive(Clone)]
struct Users;

impl Saml2Users<User> for Users {
    async fn synchronize(&self, user: &Saml2User) -> laravel::Result<User> {
        let address = user.email().ok_or_else(|| laravel::abort(403))?;
        if let Some(found) = User::query()
            .filter(User::email.eq(address.clone()))
            .first()
            .await?
        {
            return Ok(found);
        }
        create!(User { email: address }).await
    }
}

async fn home(user: laravel::auth::Authenticated<User>) -> String {
    format!("Hello {}", user.email)
}

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("APP_URL", "http://localhost"),
            ("SESSION_DRIVER", "memory"),
            ("CACHE_STORE", "memory"),
            ("DB_CONNECTION", "primary"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("SAML2_ERROR_REDIRECT", "/login-failed"),
        ]))
        .with_providers(|providers| {
            providers.add(
                Saml2ServiceProvider::<User, Users>::new(Users)
                    .configure(|saml2| saml2.tenants.push(tenant())),
            );
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/dashboard", home);
            });
        })
        .refresh_database()
        .create()
}

async fn users_table(app: &Application) {
    app.scope(async || {
        laravel::db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                table.string("email");
                table.string("password").nullable();
                table.remember_token();
            })
            .await
    })
    .await
    .unwrap();
}

fn query_value(location: &str, name: &str) -> String {
    Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

fn id_of(xml: &str) -> String {
    let start = xml.find(" ID=\"").unwrap() + 5;
    xml[start..start + xml[start..].find('"').unwrap()].to_owned()
}

fn form_body(saml_response: &str, relay_state: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", saml_response)
        .append_pair("RelayState", relay_state)
        .finish()
}

#[tokio::test]
async fn a_login_and_logout_round_trip() {
    let app = app();
    users_table(&app).await;

    // The SP sends the browser to the IdP with an AuthnRequest and remembers its ID.
    let start = app
        .get("/saml2/okta/login?returnTo=/dashboard&login_hint=alice")
        .await;
    let location = start.header("location").unwrap().to_owned();
    assert!(
        location.starts_with("https://idp.test/sso?SAMLRequest="),
        "{location}"
    );
    assert_eq!(query_value(&location, "RelayState"), "/dashboard");
    assert_eq!(query_value(&location, "login_hint"), "alice");
    let authn_request = inflate(&query_value(&location, "SAMLRequest"));
    assert!(authn_request.contains(ACS));
    let request_id = id_of(&authn_request);

    // The IdP posts a signed response cross-site (no CSRF token).
    let body = form_body(
        &b64(&response_xml(&Spec {
            request_id: Some(request_id),
            ..Spec::default()
        })),
        "/dashboard",
    );
    let back = app
        .post("/saml2/okta/acs")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body.clone())
        .with_cookies_from(&start)
        .await;
    back.assert_redirect_to("/dashboard");
    app.get("/dashboard")
        .with_cookies_from(&back)
        .await
        .assert_ok()
        .assert_see("Hello alice@example.com");

    // The same assertion can't log in twice.
    app.post("/saml2/okta/acs")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .with_cookies_from(&start)
        .await
        .assert_redirect_to("/login-failed");

    // SP-initiated logout: local logout, then a LogoutRequest to the IdP.
    let out = app.get("/saml2/okta/logout").with_cookies_from(&back).await;
    let location = out.header("location").unwrap().to_owned();
    assert!(
        location.starts_with("https://idp.test/slo?SAMLRequest="),
        "{location}"
    );
    let logout_request = inflate(&query_value(&location, "SAMLRequest"));
    assert!(logout_request.contains("alice@example.com"));

    // The IdP answers with a signed LogoutResponse.
    let answer = logout_response(&id_of(&logout_request), "");
    let query = redirect_query("SAMLResponse", &answer, "/", Some(idp()));
    app.get(format!("/saml2/okta/sls?{query}"))
        .with_cookies_from(&out)
        .await
        .assert_redirect_to("/");
}

#[tokio::test]
async fn a_response_without_the_tracking_cookie_is_refused() {
    let app = app();
    users_table(&app).await;
    let body = form_body(&b64(&signed_assertion_xml()), "/dashboard");
    app.post("/saml2/okta/acs")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .await
        .assert_redirect_to("/login-failed");
}

#[tokio::test]
async fn idp_initiated_logout_is_answered() {
    let app = app();
    let query = redirect_query(
        "SAMLRequest",
        &logout_request(IDP_ID, Utc::now()),
        "state",
        Some(idp()),
    );
    let response = app.get(format!("/saml2/okta/sls?{query}")).await;
    let location = response.header("location").unwrap().to_owned();
    assert!(
        location.starts_with("https://idp.test/slo?SAMLResponse="),
        "{location}"
    );
    assert_eq!(query_value(&location, "RelayState"), "state");
    let answer = inflate(&query_value(&location, "SAMLResponse"));
    assert!(answer.contains(r#"InResponseTo="_lr1""#), "{answer}");

    let unsigned = redirect_query("SAMLRequest", &logout_request(IDP_ID, Utc::now()), "", None);
    app.get(format!("/saml2/okta/sls?{unsigned}"))
        .await
        .assert_redirect_to("/login-failed");
}

#[tokio::test]
async fn metadata_unknown_tenants_and_open_redirects() {
    let app = app();
    let metadata = app.get("/saml2/okta/metadata").await;
    metadata.assert_ok();
    let xml = metadata.text();
    assert!(xml.contains(SP_ID), "{xml}");
    assert!(xml.contains(ACS), "{xml}");

    app.get("/saml2/unknown/login").await.assert_status(404);

    let start = app
        .get("/saml2/okta/login?returnTo=https://evil.test/phish")
        .await;
    let location = start.header("location").unwrap().to_owned();
    assert_eq!(query_value(&location, "RelayState"), "/");
}

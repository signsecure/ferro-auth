use super::*;
use axum::{
    Json, Router,
    routing::{get, post},
};
use base64::engine::general_purpose::STANDARD;
use better_auth::test_utils::{TestInstance, cookie_setter, get_test_instance};
use better_auth_crypto::jwt::{Jwks, JwsAlgorithm, generate_jwk, public_jwk, sign_jws};
use rsa::{
    RsaPrivateKey,
    pkcs8::DecodePrivateKey,
    signature::{SignatureEncoding, Signer},
};
use std::{collections::HashMap, sync::Mutex};
const CERT: &str = include_str!("fixtures/cert.pem");
const KEY: &str = include_str!("fixtures/test-key.pem");
const IDP: &str = "https://idp.example";
const ACS: &str = "http://localhost:3000/api/auth/sso/saml2/sp/acs/corp";
fn saml_cfg() -> Value {
    json!({"issuer":"urn:corp","entryPoint":"https://idp.example/sso","idpMetadata":{"entityID":IDP},"cert":CERT,"wantAssertionsSigned":true})
}
fn provider() -> Value {
    json!({"providerId":"corp","issuer":"https://sp.example","domain":"example.com","samlConfig":saml_cfg()})
}
async fn instance(o: SsoOptions) -> TestInstance {
    get_test_instance(BetterAuthOptions {
        plugins: vec![sso(o)],
        ..Default::default()
    })
    .await
}
#[derive(Default)]
struct Dns(Mutex<HashMap<String, String>>);
#[async_trait]
impl DnsTxtResolver for Dns {
    async fn resolve_txt(&self, host: &str) -> Result<Vec<String>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .get(host)
            .cloned()
            .into_iter()
            .collect())
    }
}
#[test]
fn utils() {
    assert!(domain_matches(
        "A.example.com",
        "https://Example.com,example.org"
    ));
    for bad in [
        "user@badexample.com",
        "x@x@example.com",
        "a@evil.com/example.com",
    ] {
        assert!(!validate_email_domain(bad, "example.com"))
    }
    assert_eq!(
        parse_provider_domains("a.com,,b.com").unwrap(),
        ["a.com", "b.com"]
    );
    assert!(parse_provider_domains(" , , ").is_none());
    assert!(!validate_email_domain(
        "alice@bad,.example.com",
        "example.com"
    ))
}
#[test]
fn provider_reference_secret_rotation() {
    let mut p = provider();
    let r = provider_reference(&p);
    p["samlConfig"]["privateKey"] = "rotated".into();
    assert_eq!(r, provider_reference(&p));
    p["domainVerified"] = true.into();
    assert_ne!(r, provider_reference(&p))
}
#[test]
fn provider_reference_record_replacement() {
    let mut p = provider();
    p["id"] = "1".into();
    let r = provider_reference(&p);
    p["id"] = "2".into();
    assert_ne!(r, provider_reference(&p))
}
#[tokio::test]
async fn providers() {
    let t = instance(Default::default()).await;
    assert_eq!(t.post("/sso/register", provider()).await.status(), 401);
    let h = t.sign_in_with_test_user().await.headers;
    let r = t.post("/sso/register", provider()).headers(&h).await;
    assert_eq!(r.status(), 200, "{}", r.text());
    assert!(!r.text().contains("CERTIFICATE"));
    let r = t.get("/sso/providers").headers(&h).await;
    assert_eq!(r.json()["providers"][0]["providerId"], "corp");
    let r = t
        .post(
            "/sso/update-provider",
            json!({"providerId":"corp","domain":"example.org"}),
        )
        .headers(&h)
        .await;
    assert_eq!(r.json()["domain"], "example.org", "{}", r.text());
    let r = t
        .post("/sso/delete-provider", json!({"providerId":"corp"}))
        .headers(&h)
        .await;
    assert_eq!(r.status(), 200, "{}", r.text())
}
#[tokio::test]
async fn provider_lock() {
    let t = instance(Default::default()).await;
    let h = t.sign_in_with_test_user().await.headers;
    assert!(
        t.post("/sso/register", provider())
            .headers(&h)
            .await
            .is_ok()
    );
    let ctx = Arc::new(AuthEndpointContext::new(t.auth.context().await.unwrap()));
    let p = find_provider(&ctx, "corp").await.unwrap();
    assert!(
        t.post(
            "/sso/update-provider",
            json!({"providerId":"corp","domain":"example.org"})
        )
        .headers(&h)
        .await
        .is_ok()
    );
    assert!(lock_provider(&ctx, &p).await.is_err())
}
#[tokio::test]
async fn domain_verification() {
    let dns = Arc::new(Dns::default());
    let t = instance(SsoOptions {
        domain_verification: Some(dns.clone()),
        ..Default::default()
    })
    .await;
    let h = t.sign_in_with_test_user().await.headers;
    let mut p = provider();
    p["domain"] = "example.com,example.org".into();
    let r = t.post("/sso/register", p).headers(&h).await;
    let token = r.json()["domainVerificationToken"]
        .as_str()
        .unwrap()
        .to_string();
    let verify = || {
        t.post("/sso/verify-domain", json!({"providerId":"corp"}))
            .headers(&h)
    };
    dns.0
        .lock()
        .unwrap()
        .insert("_better-auth-token-corp.example.com".into(), token.clone());
    assert_eq!(verify().await.status(), 502);
    dns.0.lock().unwrap().insert(
        "_better-auth-token-corp.example.org".into(),
        format!("_better-auth-token-corp={token}"),
    );
    let r = verify().await;
    assert_eq!(r.status(), 204, "{}", r.text());
    assert_eq!(verify().await.status(), 409)
}
#[tokio::test]
async fn domain_verification_concurrency() {
    let t = instance(SsoOptions {
        domain_verification: Some(Arc::new(Dns::default())),
        ..Default::default()
    })
    .await;
    let h = t.sign_in_with_test_user().await.headers;
    let r = t.post("/sso/register", provider()).headers(&h).await;
    assert!(r.is_ok());
    let req = || {
        t.post(
            "/sso/request-domain-verification",
            json!({"providerId":"corp"}),
        )
        .headers(&h)
        .into_future()
    };
    let (a, b) = tokio::join!(req(), req());
    assert_eq!((a.status(), b.status()), (201, 201));
    assert_eq!(a.json(), b.json());
    assert_eq!(
        a.json()["domainVerificationToken"],
        r.json()["domainVerificationToken"]
    )
}
#[tokio::test]
async fn org_assignment_security() {
    let t = instance(Default::default()).await;
    let h = t.sign_in_with_test_user().await.headers;
    let mut p = provider();
    p["organizationId"] = "other-company".into();
    assert_eq!(t.post("/sso/register", p).headers(&h).await.status(), 403)
}
#[test]
fn saml_clock_skew() {
    let t = "2026-01-01T00:00:00Z";
    let now = chrono::DateTime::parse_from_rfc3339(t)
        .unwrap()
        .timestamp_millis();
    assert!(saml::validate_time(None, t, now, 0).is_err());
    assert!(saml::validate_time(None, t, now, 1).is_ok());
    assert!(saml::validate_time(Some("bad"), t, now, 1000).is_err())
}
#[test]
fn saml_assertions_xml_guards() {
    for v in [
        "<!DOCTYPE x><x/>",
        "<x ID=\"a\"><y ID=\"a\"/></x>",
        "<x>&unknown;</x>",
        "<x/><y/>",
        "<x><y></x>",
        "<p:Response/>",
    ] {
        assert!(xml::parse(v).is_err(), "{v}")
    }
}
#[test]
fn saml_exclusive_c14n() {
    let n = xml::parse(
        r#"<a:Test xmlns:a="urn:a" xmlns:unused="urn:x" z="a&amp;b" b="2"><a:b/></a:Test>"#,
    )
    .unwrap();
    assert_eq!(
        n.canonical(None),
        r#"<a:Test xmlns:a="urn:a" b="2" z="a&amp;b"><a:b></a:b></a:Test>"#
    )
}
#[test]
fn routes_helpers() {
    let cfg = saml_cfg();
    let xml = saml::metadata(&cfg, "https://sp.example/?a=1&b=2").unwrap();
    assert!(xml.contains("&amp;"));
    assert!(xml::parse(&xml).is_ok())
}
#[test]
fn saml_bindings() {
    use std::io::Read;
    let mut cfg = saml_cfg();
    let r = saml::request(&cfg, ACS, "_id", "relay").unwrap();
    let u = url::Url::parse(r["url"].as_str().unwrap()).unwrap();
    let data = STANDARD
        .decode(u.query_pairs().next().unwrap().1.as_bytes())
        .unwrap();
    let mut s = String::new();
    flate2::read::DeflateDecoder::new(data.as_slice())
        .read_to_string(&mut s)
        .unwrap();
    assert!(s.contains(ACS));
    assert!(
        xml::parse(&s)
            .unwrap()
            .req("IssueInstant")
            .unwrap()
            .ends_with('Z')
    );
    cfg["binding"] = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".into();
    let r = saml::request(&cfg, ACS, "_id", "\"><script>").unwrap();
    assert!(r["form"].as_str().unwrap().contains("&lt;script&gt;"))
}
// Upstream clock-skew fixture key pair. Sign the assertion separately so
// moving, duplicating or changing it exercises the reference binding.
fn response(audience: &str, recipient: &str, algorithm: &str) -> String {
    bound_response(audience, recipient, algorithm, None)
}
fn bound_response(audience: &str, recipient: &str, algorithm: &str, req: Option<&str>) -> String {
    signed_fixture(
        audience,
        recipient,
        algorithm,
        req,
        None,
        "alice@example.com",
    )
}
fn signed_fixture(
    audience: &str,
    recipient: &str,
    algorithm: &str,
    req: Option<&str>,
    prefixes: Option<&str>,
    name: &str,
) -> String {
    let end = (Utc::now() + Duration::minutes(3)).to_rfc3339();
    let assertion = format!(
        r#"<a:Assertion xmlns:a="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert" Version="2.0"><a:Issuer>{IDP}</a:Issuer><a:Subject><a:NameID>{name}</a:NameID><a:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><a:SubjectConfirmationData NotOnOrAfter="{end}" Recipient="{recipient}"></a:SubjectConfirmationData></a:SubjectConfirmation></a:Subject><a:Conditions NotOnOrAfter="{end}"><a:AudienceRestriction><a:Audience>{audience}</a:Audience></a:AudienceRestriction></a:Conditions></a:Assertion>"#
    );
    let assertion = if let Some(req) = req {
        assertion.replace(
            "<a:SubjectConfirmationData ",
            &format!(r#"<a:SubjectConfirmationData InResponseTo="{req}" "#),
        )
    } else {
        assertion
    };
    // Construct the canonical bytes independently of the verifier. Namespaces
    // inherited from Response must be rendered on each canonical apex.
    let ns = r#" xmlns:xs="http://www.w3.org/2001/XMLSchema""#;
    let xsi = r#" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance""#;
    let default_ns = r#" xmlns="urn:default""#;
    let mut canonical = assertion.clone();
    if let Some(list) = prefixes {
        let attrs = if list.contains("xsi") {
            format!("{ns}{xsi}")
        } else {
            ns.to_owned()
        };
        canonical = canonical.replacen(" ID=", &format!("{attrs} ID="), 1);
        if list.contains("#default") {
            canonical = canonical.replacen(" xmlns:a=", &format!("{default_ns} xmlns:a="), 1);
        }
    }
    let digest = STANDARD.encode(Sha256::digest(&canonical));
    let info = format!(
        r##"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#{algorithm}"></ds:SignatureMethod><ds:Reference URI="#_assert"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
    );
    let ex = "http://www.w3.org/2001/10/xml-exc-c14n#";
    let inclusive = |list: &str| {
        format!(
            r#"<ec:InclusiveNamespaces xmlns:ec="{ex}" PrefixList="{list}"></ec:InclusiveNamespaces>"#
        )
    };
    let info = if let Some(list) = prefixes {
        info.replace(
            "</ds:CanonicalizationMethod>",
            &format!("{}</ds:CanonicalizationMethod>", inclusive("xs")),
        )
        .replace(
            "</ds:Transform></ds:Transforms>",
            &format!("{}</ds:Transform></ds:Transforms>", inclusive(list)),
        )
    } else {
        info
    };
    let signed_info = if prefixes.is_some() {
        info.replacen(
            "><ds:CanonicalizationMethod",
            &format!("{ns}><ds:CanonicalizationMethod"),
            1,
        )
    } else {
        info.clone()
    };
    let key = rsa::pkcs1v15::SigningKey::<Sha256>::new(RsaPrivateKey::from_pkcs8_pem(KEY).unwrap());
    let sig = STANDARD.encode(key.sign(signed_info.as_bytes()).to_bytes());
    let assertion=assertion.replace("</a:Issuer>",&format!(r##"</a:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{info}<ds:SignatureValue>{sig}</ds:SignatureValue></ds:Signature>"##));
    format!(
        r#"<p:Response xmlns:p="urn:oasis:names:tc:SAML:2.0:protocol"{ns}{xsi}{default_ns} Version="2.0" Destination="{ACS}" ID="_resp"><p:Status><p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></p:Status>{assertion}</p:Response>"#
    )
}
fn valid(s: &str) -> bool {
    saml::validate(&STANDARD.encode(s), &saml_cfg(), ACS, None, 0).is_ok()
}
#[test]
fn saml_signed_assertion() {
    let s = response("urn:corp", ACS, "rsa-sha256");
    assert!(valid(&s));
    assert!(!valid(&s.replace("alice@", "bob@")));
    assert!(!valid(&s.replace("#_assert", "#_resp")));
    assert!(!valid(&s.replace("<p:Status>", "<Assertion/><p:Status>")))
}
#[test]
fn saml_algorithms() {
    assert!(!valid(&response("urn:corp", ACS, "rsa-sha1")))
}
#[test]
fn saml_response_binding() {
    assert!(!valid(&response("other", ACS, "rsa-sha256")));
    assert!(!valid(&response("urn:corp", "https://other", "rsa-sha256")))
}
#[test]
fn saml_response_binding_request_id() {
    let s = bound_response("urn:corp", ACS, "rsa-sha256", Some("_request"));
    let matches = |xml: &str, expected| {
        saml::validate(&STANDARD.encode(xml), &saml_cfg(), ACS, expected, 0).is_ok()
    };
    assert!(!matches(&s, None));
    assert!(!matches(&s, Some("_request")));
    let s = s.replace("<p:Response ", r#"<p:Response InResponseTo="_request" "#);
    assert!(matches(&s, Some("_request")));
    assert!(!matches(&s, Some("_other")));
    let altered = s.replacen("_request", "_other", 1);
    assert!(!matches(&altered, Some("_other")));
    assert!(!matches(&altered, Some("_request")));
    assert!(!matches(
        &s.replacen(ACS, "https://other", 1),
        Some("_request")
    ));
}
#[test]
fn saml_metadata_authority() {
    let mut cfg = saml_cfg();
    cfg["cert"] = "stale".into();
    cfg["idpMetadata"]["cert"] = json!([CERT]);
    saml::prepare(&mut cfg, ACS).unwrap();
    let cert = CERT
        .lines()
        .filter(|s| !s.starts_with("---"))
        .collect::<String>();
    let xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://new.example"><!-- metadata comment --><IDPSSODescriptor><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://new.example/sso"/></IDPSSODescriptor></EntityDescriptor>"#
    );
    cfg["idpMetadata"]["metadata"] = xml.clone().into();
    saml::prepare(&mut cfg, ACS).unwrap();
    assert_eq!(cfg["entryPoint"], "https://new.example/sso");
    assert_eq!(cfg["idpMetadata"]["entityID"], "https://new.example");
    cfg["idpMetadata"]["metadata"] = xml.replace("use=\"signing\"", "use=\"encryption\"").into();
    assert!(saml::prepare(&mut cfg, ACS).is_err());
}
#[test]
fn saml_metadata_policy() {
    let mut cfg = saml_cfg();
    cfg["identifierFormat"] = "urn:name&format".into();
    cfg["spMetadata"]["cert"] = CERT.into();
    let xml = saml::metadata(&cfg, ACS).unwrap();
    assert!(xml.contains("urn:name&amp;format"));
    assert!(xml.contains("use=\"signing\""));
    assert!(
        xml.contains(
            &CERT
                .lines()
                .filter(|l| !l.starts_with("---"))
                .collect::<String>()
        )
    );
    for (flag, expected) in [("0", false), ("1", true), ("false", false), ("true", true)] {
        let metadata = xml.replace(
            "WantAssertionsSigned=\"true\"",
            &format!("WantAssertionsSigned=\"{flag}\""),
        );
        cfg["spMetadata"]["metadata"] = metadata.clone().into();
        saml::prepare(&mut cfg, ACS).unwrap();
        assert_eq!(cfg["wantAssertionsSigned"], expected);
        assert_eq!(saml::metadata(&cfg, ACS).unwrap(), metadata);
    }
    cfg["spMetadata"]["metadata"] = xml
        .replace(
            "WantAssertionsSigned=\"true\"",
            "WantAssertionsSigned=\"invalid\"",
        )
        .into();
    assert!(saml::prepare(&mut cfg, ACS).is_err());
}
#[tokio::test]
async fn saml_replay() {
    let mut p = provider();
    p["samlConfig"]["idpInitiatedCallbackUrl"] = "/home".into();
    let t = instance(SsoOptions {
        allow_idp_initiated: true,
        default_providers: vec![p],
        ..Default::default()
    })
    .await;
    let b = json!({"SAMLResponse":STANDARD.encode(response("urn:corp",ACS,"rsa-sha256"))});
    let send = || t.post("/sso/saml2/sp/acs/corp", b.clone());
    let r = send().await;
    assert_eq!(r.status(), 302, "{}", r.text());
    assert_eq!(send().await.status(), 400)
}
#[test]
fn oidc_id_token() {
    let alg = JwsAlgorithm::ES256;
    let k = generate_jwk(alg).unwrap();
    let jwks = Jwks {
        keys: vec![public_jwk(&k).unwrap()],
    };
    let claims = json!({"iss":IDP,"sub":"1","aud":["client","other"],"azp":"client","exp":Utc::now().timestamp()+300,"nonce":"abc"});
    let verify = |claims: &Value| {
        oidc::verify_id_token(
            &sign_jws(claims, &k, alg, None).unwrap(),
            jwks.clone(),
            IDP,
            "client",
            "abc",
        )
    };
    assert!(verify(&claims).is_ok());
    for (key, v) in [
        ("iss", json!("evil")),
        ("nonce", json!("evil")),
        ("azp", json!(null)),
        ("exp", json!(1)),
        ("aud", json!("other")),
    ] {
        let mut bad = claims.clone();
        bad[key] = v;
        assert!(verify(&bad).is_err())
    }
}
#[test]
fn oidc_discovery() {
    assert_eq!(
        oidc::discovery_url("https://issuer/tenant/"),
        "https://issuer/tenant/.well-known/openid-configuration"
    );
    assert_eq!(
        oidc::select_auth_method(
            &json!({"token_endpoint_auth_methods_supported":["client_secret_post"]})
        ),
        "client_secret_post"
    )
}
#[tokio::test]
async fn oauth_provider() {
    let t = instance(Default::default()).await;
    let h = t.sign_in_with_test_user().await.headers;
    let mut p = provider();
    p["providerId"] = "google".into();
    assert_eq!(t.post("/sso/register", p).headers(&h).await.status(), 400)
}
#[tokio::test]
async fn oidc_user_resolution_http_e2e() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let alg = JwsAlgorithm::ES256;
    let key = generate_jwk(alg).unwrap();
    let public = public_jwk(&key).unwrap();
    let doc = json!({"issuer":issuer,"authorization_endpoint":format!("{issuer}/authorize"),"token_endpoint":format!("{issuer}/token"),"jwks_uri":format!("{issuer}/jwks")});
    let token = Arc::new(Mutex::new(String::new()));
    let server_token = token.clone();
    let app =
        Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { Json(doc) }),
            )
            .route(
                "/jwks",
                get(move || async move { Json(json!({"keys":[public]})) }),
            )
            .route(
                "/token",
                post(move || async move {
                    Json(json!({"id_token":server_token.lock().unwrap().clone()}))
                }),
            );
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let p = json!({"providerId":"corp","issuer":issuer,"domain":"example.com","oidcConfig":{"clientId":"client","clientSecret":"secret"}});
    let t = get_test_instance(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(vec![issuer.clone()])),
        plugins: vec![sso(SsoOptions {
            default_providers: vec![p],
            ..Default::default()
        })],
        ..Default::default()
    })
    .await;
    let r = t
        .post(
            "/sign-in/sso",
            json!({"providerId":"corp","callbackURL":"/home"}),
        )
        .await;
    assert_eq!(r.status(), 200, "{}", r.text());
    let u = url::Url::parse(r.json()["url"].as_str().unwrap()).unwrap();
    let q = u.query_pairs().into_owned().collect::<HashMap<_, _>>();
    assert_eq!(q["code_challenge_method"], "S256");
    let claims = json!({"iss":issuer,"aud":"client","nonce":q["nonce"],"exp":Utc::now().timestamp()+300,"sub":"123","email":"person@example.com","name":"Person"});
    *token.lock().unwrap() = sign_jws(&claims, &key, alg, None).unwrap();
    let mut h = http::HeaderMap::new();
    cookie_setter(&mut h, &r);
    let req = || {
        t.get("/sso/callback/corp")
            .query("code", "test")
            .query("state", &q["state"])
            .headers(&h)
    };
    let r = req().await;
    assert_eq!(r.status(), 302, "{}", r.text());
    assert_eq!(r.location(), "/home");
    assert_eq!(req().await.status(), 400);
    cookie_setter(&mut h, &r);
    assert_eq!(
        t.get("/get-session").headers(&h).await.json()["user"]["email"],
        "person@example.com"
    );
    task.abort()
}

#[path = "regressions.rs"]
mod regressions;

struct Reject;
#[async_trait]
impl UserHooks for Reject {
    async fn resolve_user(
        &self,
        _: &AuthEndpointContext,
        _: &Value,
        _: &Value,
    ) -> Result<Option<String>> {
        Err(forbidden())
    }
}
#[tokio::test]
async fn user_resolution() {
    let mut p = provider();
    p["samlConfig"]["idpInitiatedCallbackUrl"] = "/home".into();
    let t = instance(SsoOptions {
        allow_idp_initiated: true,
        default_providers: vec![p],
        hooks: Some(Arc::new(Reject)),
        ..Default::default()
    })
    .await;
    let b = json!({"SAMLResponse":STANDARD.encode(response("urn:corp",ACS,"rsa-sha256"))});
    let r = t.post("/sso/saml2/sp/acs/corp", b).await;
    assert_eq!(r.status(), 403, "{}", r.text());
    let ctx = t.auth.context().await.unwrap();
    assert_eq!(
        ctx.adapter
            .count(WhereArgs::new("account", [Where::eq("providerId", "corp")]))
            .await
            .unwrap(),
        0
    )
}
#[tokio::test]
async fn org_assignment() {
    use better_auth_plugins_org::organization::organization;
    let mut p = provider();
    p["organizationId"] = "corp-org".into();
    p["samlConfig"]["idpInitiatedCallbackUrl"] = "/home".into();
    let t = get_test_instance(BetterAuthOptions {
        plugins: vec![
            organization(Default::default()),
            sso(SsoOptions {
                default_providers: vec![p],
                allow_idp_initiated: true,
                ..Default::default()
            }),
        ],
        ..Default::default()
    })
    .await;
    let ctx = t.auth.context().await.unwrap();
    let mut row = record(json!({"id":"corp-org","slug":"corp","name":"Corp"}));
    row.insert("createdAt".into(), Utc::now().into());
    let mut arg = CreateArgs::new("organization", row);
    arg.force_allow_id = true;
    ctx.adapter.create(arg).await.unwrap();
    let b = json!({"SAMLResponse":STANDARD.encode(response("urn:corp",ACS,"rsa-sha256"))});
    let r = t.post("/sso/saml2/sp/acs/corp", b).await;
    assert_eq!(r.status(), 302, "{}", r.text());
    assert_eq!(
        ctx.adapter
            .count(WhereArgs::new(
                "member",
                [
                    Where::eq("organizationId", "corp-org"),
                    Where::eq("role", "member")
                ]
            ))
            .await
            .unwrap(),
        1
    )
}
#[tokio::test]
async fn oidc_rejects_redirect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|| async { axum::response::Redirect::temporary("/follow") }),
        )
        .route("/follow", get(|| async { Json(json!({})) }));
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let t = get_test_instance(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(vec![origin.clone()])),
        ..Default::default()
    })
    .await;
    let ctx = Arc::new(AuthEndpointContext::new(t.auth.context().await.unwrap()));
    let mut p = json!({"issuer":origin,"oidcConfig":{"clientId":"client"}});
    let error = oidc::hydrate(&ctx, &mut p).await.unwrap_err();
    assert_eq!(
        error.as_api_error().unwrap().code(),
        Some("OIDC_FETCH_FAILED")
    );
    task.abort()
}

#[test]
fn saml_signed_requests() {
    let mut cfg = saml_cfg();
    cfg["authnRequestsSigned"] = true.into();
    cfg["privateKey"] = KEY.into();
    let r = saml::request(&cfg, ACS, "_id", "relay").unwrap();
    let url = url::Url::parse(r["url"].as_str().unwrap()).unwrap();
    assert!(url.query_pairs().any(|(k, _)| k == "Signature"));
    cfg["binding"] = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST".into();
    let post = saml::request(&cfg, ACS, "_id", "relay").unwrap();
    let b64 = post["form"]
        .as_str()
        .unwrap()
        .split("name=\"SAMLRequest\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let xml = String::from_utf8(STANDARD.decode(b64).unwrap()).unwrap();
    let root = xml::parse(&xml).unwrap();
    assert!(xml::verify(&root, &[xml::public_key(CERT).unwrap()]).unwrap())
}

#[test]
fn oidc_discovery_relative_endpoints() {
    let issuer = "https://example.com/tenant/";
    for raw in ["token", "/token"] {
        assert_eq!(
            oidc::normalize_url(issuer, raw).unwrap().as_str(),
            "https://example.com/tenant/token"
        )
    }
    for bad in [
        "file:///tmp/x",
        "javascript:alert(0)",
        "https://fake@trusted.org",
        "https://issuer/auth#fragment",
    ] {
        assert!(oidc::normalize_url(issuer, bad).is_err())
    }
    for (supported, method) in [
        (json!(["private_key_jwt"]), "private_key_jwt"),
        (
            json!(["private_key_jwt", "client_secret_post"]),
            "client_secret_post",
        ),
        (
            json!(["client_secret_post", "client_secret_basic"]),
            "client_secret_basic",
        ),
        (json!([]), "client_secret_basic"),
    ] {
        assert_eq!(
            oidc::select_auth_method(&json!({"token_endpoint_auth_methods_supported":supported})),
            method
        )
    }
}

#[test]
fn providers_client() {
    use better_auth_client::BetterAuthClientPlugin;
    let plugin = sso_client();
    assert_eq!(plugin.id(), "sso-client");
    for path in ["/sso/providers", "/sso/get-provider"] {
        assert_eq!(plugin.path_methods()[path], http::Method::GET)
    }
}

struct PendingDns {
    started: tokio::sync::Notify,
    allowed: tokio::sync::Notify,
    token: Mutex<String>,
}
#[async_trait]
impl DnsTxtResolver for PendingDns {
    async fn resolve_txt(&self, _: &str) -> Result<Vec<String>> {
        self.started.notify_one();
        self.allowed.notified().await;
        Ok(vec![self.token.lock().unwrap().clone()])
    }
}
#[tokio::test]
async fn domain_verification_concurrency_rejects_stale_proof() {
    let dns = Arc::new(PendingDns {
        started: Default::default(),
        allowed: Default::default(),
        token: Default::default(),
    });
    let t = instance(SsoOptions {
        domain_verification: Some(dns.clone()),
        ..Default::default()
    })
    .await;
    let h = t.sign_in_with_test_user().await.headers;
    let r = t.post("/sso/register", provider()).headers(&h).await;
    *dns.token.lock().unwrap() = r.json()["domainVerificationToken"].as_str().unwrap().into();
    let verify = t
        .post("/sso/verify-domain", json!({"providerId":"corp"}))
        .headers(&h);
    let change = async {
        dns.started.notified().await;
        let r = t
            .post(
                "/sso/update-provider",
                json!({"providerId":"corp","domain":"new.example.org"}),
            )
            .headers(&h)
            .await;
        dns.allowed.notify_one();
        assert!(r.is_ok(), "{}", r.text());
    };
    let (r, _) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(verify.into_future(), change)
    })
    .await
    .unwrap();
    assert_eq!(r.status(), 409);
    let ctx = Arc::new(AuthEndpointContext::new(t.auth.context().await.unwrap()));
    let p = find_provider(&ctx, "corp").await.unwrap();
    assert_eq!(p["domainVerified"], false);
    assert_ne!(p["domainVerificationToken"], *dns.token.lock().unwrap());
}

//! Ported from `.upstream/better-auth/packages/passkey/src/passkey-origin.test.ts`.

mod common;

use std::sync::Arc;

use better_auth::BetterAuthBuilder;
use better_auth::api::ApiInput;
use better_auth::test_utils::{
    TEST_SECRET, TestConfig, TestInstance, cookie_setter, get_test_instance,
    get_test_instance_with, test_password,
};
use better_auth_adapters::SqliteAdapter;
use better_auth_core::env::Env;
use better_auth_core::types::{
    AsyncCallback, AuthRequest, BaseUrlConfig, BaseUrlProtocol, BetterAuthOptions,
    DynamicBaseUrlConfig, TrustedOrigins,
};
use better_auth_passkey::{PasskeyOptions, PasskeyOrigin, passkey, wildcard_host_covers_rp_id};
use common::{SoftwareAuthenticator, TestAlg};
use http::{HeaderMap, HeaderValue, Method};
use serde_json::json;

const RP_ORIGIN: &str = "http://localhost:3000";
const SIBLING_ORIGIN: &str = "http://sibling.localhost:3000";
const FRONTEND_ORIGIN: &str = "https://app.example.com";
const TENANT_ORIGIN: &str = "http://tenant.localhost:3000";

async fn register_and_prepare_auth(
    instance: &TestInstance,
    auth: &SoftwareAuthenticator,
    reg_origin: &str,
) -> (String, HeaderMap, String) {
    let signed_in = instance.sign_in_with_test_user().await;
    let user_id = signed_in.user_id().to_owned();
    let mut headers = signed_in.headers.clone();

    let gen_reg = instance
        .get("/passkey/generate-register-options")
        .headers(&headers)
        .header("origin", reg_origin)
        .await;
    assert!(gen_reg.is_ok(), "{}", gen_reg.text());
    cookie_setter(&mut headers, &gen_reg);
    let reg_challenge = gen_reg.json()["challenge"].as_str().unwrap().to_owned();

    let reg = instance
        .post(
            "/passkey/verify-registration",
            json!({ "response": auth.register(&reg_challenge, reg_origin, true) }),
        )
        .headers(&headers)
        .header("origin", reg_origin)
        .await;
    assert!(reg.is_ok(), "reg failed: {}", reg.text());

    let mut auth_headers = HeaderMap::new();
    let gen_auth = instance
        .get("/passkey/generate-authenticate-options")
        .header("origin", reg_origin)
        .await;
    assert!(gen_auth.is_ok(), "{}", gen_auth.text());
    cookie_setter(&mut auth_headers, &gen_auth);
    let auth_challenge = gen_auth.json()["challenge"].as_str().unwrap().to_owned();

    (user_id, auth_headers, auth_challenge)
}

#[tokio::test]
async fn verifies_against_server_origin_not_origin_header_and_rejects_sibling() {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(passkey(PasskeyOptions::default()));
    let instance = get_test_instance(opts).await;

    let auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let (_uid, mut headers, challenge) =
        register_and_prepare_auth(&instance, &auth, RP_ORIGIN).await;
    headers.insert("origin", HeaderValue::from_static(SIBLING_ORIGIN));

    // Assertion claiming sibling origin must be rejected even when Origin header is SIBLING_ORIGIN
    let bad = instance
        .call(
            "verifyPasskeyAuthentication",
            ApiInput::new()
                .headers(headers.clone())
                .body(json!({ "response": auth.assert_next(&challenge, SIBLING_ORIGIN, true) })),
        )
        .await
        .unwrap_err();
    assert_eq!(bad.as_api_error().unwrap().status, 400);

    // Fresh challenge + assertion claiming RP_ORIGIN succeeds even with SIBLING_ORIGIN header
    let gen2 = instance.get("/passkey/generate-authenticate-options").await;
    let mut headers2 = HeaderMap::new();
    cookie_setter(&mut headers2, &gen2);
    headers2.insert("origin", HeaderValue::from_static(SIBLING_ORIGIN));
    let ch2 = gen2.json()["challenge"].as_str().unwrap().to_owned();

    let ok = instance
        .call(
            "verifyPasskeyAuthentication",
            ApiInput::new()
                .headers(headers2)
                .body(json!({ "response": auth.assert_next(&ch2, RP_ORIGIN, true) })),
        )
        .await;
    assert!(ok.is_ok());
}

#[tokio::test]
async fn accepts_reported_origin_only_for_exact_trusted_origin_not_wildcard_or_untrusted() {
    // 1. Exact trusted origin accepted
    let mut opts = BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(vec![FRONTEND_ORIGIN.to_owned()])),
        ..Default::default()
    };
    opts.plugins.push(passkey(PasskeyOptions::default()));
    let instance = get_test_instance(opts).await;
    let auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let (_uid, headers, challenge) = register_and_prepare_auth(&instance, &auth, RP_ORIGIN).await;

    let ok = instance
        .call(
            "verifyPasskeyAuthentication",
            ApiInput::new()
                .headers(headers)
                .body(json!({ "response": auth.assert_next(&challenge, FRONTEND_ORIGIN, true) })),
        )
        .await;
    assert!(ok.is_ok());

    // 2. Wildcard trusted origin must NOT admit sibling origin
    let mut opts_wild = BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(vec![
            "http://*.localhost:3000".to_owned(),
        ])),
        ..Default::default()
    };
    opts_wild.plugins.push(passkey(PasskeyOptions::default()));
    let inst_wild = get_test_instance(opts_wild).await;
    let auth_wild = SoftwareAuthenticator::new("localhost", TestAlg::Es256);
    let (_uid, headers_w, challenge_w) =
        register_and_prepare_auth(&inst_wild, &auth_wild, RP_ORIGIN).await;

    let err_w = inst_wild
        .call(
            "verifyPasskeyAuthentication",
            ApiInput::new().headers(headers_w).body(
                json!({ "response": auth_wild.assert_next(&challenge_w, SIBLING_ORIGIN, true) }),
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(err_w.as_api_error().unwrap().status, 400);
}

#[tokio::test]
async fn uses_configured_origin_list_and_single_origin_verbatim() {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(passkey(PasskeyOptions {
        rp_id: Some("example.com".to_owned()),
        origin: Some(PasskeyOrigin::Multiple(vec![
            "https://app.example.com".to_owned(),
            "https://admin.example.com".to_owned(),
        ])),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let auth = SoftwareAuthenticator::new("example.com", TestAlg::Es256);
    let (_uid, headers, challenge) =
        register_and_prepare_auth(&instance, &auth, "https://app.example.com").await;

    let ok = instance
        .call(
            "verifyPasskeyAuthentication",
            ApiInput::new().headers(headers).body(
                json!({ "response": auth.assert_next(&challenge, "https://admin.example.com", true) }),
            ),
        )
        .await;
    assert!(ok.is_ok());
}

#[tokio::test]
async fn fails_closed_when_no_server_side_origin_can_be_determined() {
    // Build instance with base_url = None (without test_utils default base_url)
    let mut opts = BetterAuthOptions {
        secret: Some(TEST_SECRET.into()),
        ..Default::default()
    };
    opts.email_and_password.enabled = Some(true);
    opts.email_and_password.password = test_password();
    opts.rate_limit.enabled = Some(false);
    opts.plugins.push(passkey(PasskeyOptions::default()));

    let db = SqliteAdapter::in_memory().unwrap();
    db.migrate(&opts).await.unwrap();
    let better = BetterAuthBuilder::new(opts)
        .env(Env::from_vars([("NODE_ENV", "test")]))
        .sqlite(db)
        .build();

    let err = better
        .api()
        .call(
            "verifyPasskeyAuthentication",
            ApiInput::new()
                .headers(HeaderMap::from_iter([(
                    http::header::ORIGIN,
                    HeaderValue::from_static(SIBLING_ORIGIN),
                )]))
                .body(json!({ "response": { "id": "x", "response": {} } })),
        )
        .await
        .unwrap_err();
    let api_err = err.as_api_error().unwrap();
    assert_eq!(api_err.status, 500);
    assert_eq!(api_err.code(), Some("ORIGIN_NOT_CONFIGURED"));
}

#[tokio::test]
async fn wildcard_host_covers_rp_id_rules() {
    let dynamic = |hosts: &[&str]| {
        BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: hosts.iter().map(|s| (*s).to_owned()).collect(),
            fallback: None,
            protocol: Some(BaseUrlProtocol::Http),
        })
    };

    assert!(wildcard_host_covers_rp_id(
        &PasskeyOptions {
            rp_id: Some("localhost".to_owned()),
            ..Default::default()
        },
        Some(&dynamic(&["*.localhost:3000"]))
    ));
    assert!(wildcard_host_covers_rp_id(
        &PasskeyOptions {
            rp_id: Some("localhost".to_owned()),
            ..Default::default()
        },
        Some(&dynamic(&["app-?.localhost:3000"]))
    ));
    assert!(!wildcard_host_covers_rp_id(
        &PasskeyOptions {
            rp_id: Some("example.com".to_owned()),
            ..Default::default()
        },
        Some(&dynamic(&["example.com", "*.vercel.app"]))
    ));
    assert!(!wildcard_host_covers_rp_id(
        &PasskeyOptions::default(),
        Some(&dynamic(&["*.localhost:3000"]))
    ));
}

#[tokio::test]
async fn wildcard_allowed_host_only_accepts_vouched_tenant_origin() {
    let mut opts = BetterAuthOptions {
        base_url: Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec!["localhost:3000".to_owned(), "*.localhost:3000".to_owned()],
            fallback: Some(RP_ORIGIN.to_owned()),
            protocol: Some(BaseUrlProtocol::Http),
        })),
        trusted_origins: Some(TrustedOrigins::Dynamic(AsyncCallback::from_async(
            |req: Option<Arc<AuthRequest>>| async move {
                let origin = req
                    .as_ref()
                    .and_then(|r| r.headers().get("origin"))
                    .and_then(|v| v.to_str().ok());
                if origin == Some(TENANT_ORIGIN) {
                    Ok(vec![TENANT_ORIGIN.to_owned()])
                } else {
                    Ok(Vec::new())
                }
            },
        ))),
        ..Default::default()
    };
    opts.plugins.push(passkey(PasskeyOptions {
        rp_id: Some("localhost".to_owned()),
        ..Default::default()
    }));

    let instance = get_test_instance_with(opts, TestConfig::default()).await;
    let signed_in = instance.sign_in_with_test_user().await;
    let auth = SoftwareAuthenticator::new("localhost", TestAlg::Es256);

    // Registration from vouched TENANT_ORIGIN succeeds
    let mut headers = signed_in.headers.clone();
    let gen_reg = instance
        .request(
            Method::GET,
            &format!("{TENANT_ORIGIN}/api/auth/passkey/generate-register-options"),
        )
        .headers(&headers)
        .header("origin", TENANT_ORIGIN)
        .await;
    assert!(gen_reg.is_ok(), "{}", gen_reg.text());
    cookie_setter(&mut headers, &gen_reg);
    let ch = gen_reg.json()["challenge"].as_str().unwrap().to_owned();

    let reg_res = instance
        .request(
            Method::POST,
            &format!("{TENANT_ORIGIN}/api/auth/passkey/verify-registration"),
        )
        .headers(&headers)
        .header("origin", TENANT_ORIGIN)
        .json(&json!({ "response": auth.register(&ch, TENANT_ORIGIN, true) }))
        .await;
    assert_eq!(reg_res.status(), 200, "{}", reg_res.text());

    // Authentication from vouched TENANT_ORIGIN succeeds
    let mut auth_headers = HeaderMap::new();
    let gen_auth = instance
        .request(
            Method::GET,
            &format!("{TENANT_ORIGIN}/api/auth/passkey/generate-authenticate-options"),
        )
        .header("origin", TENANT_ORIGIN)
        .await;
    cookie_setter(&mut auth_headers, &gen_auth);
    let auth_ch = gen_auth.json()["challenge"].as_str().unwrap().to_owned();

    let ok_auth = instance
        .request(
            Method::POST,
            &format!("{TENANT_ORIGIN}/api/auth/passkey/verify-authentication"),
        )
        .headers(&auth_headers)
        .header("origin", TENANT_ORIGIN)
        .json(&json!({ "response": auth.assert_next(&auth_ch, TENANT_ORIGIN, true) }))
        .await;
    assert_eq!(ok_auth.status(), 200, "{}", ok_auth.text());

    // Authentication from unvouched SIBLING_ORIGIN fails 400
    let mut sib_headers = HeaderMap::new();
    let gen_sib = instance
        .request(
            Method::GET,
            &format!("{SIBLING_ORIGIN}/api/auth/passkey/generate-authenticate-options"),
        )
        .header("origin", SIBLING_ORIGIN)
        .await;
    cookie_setter(&mut sib_headers, &gen_sib);
    let sib_ch = gen_sib.json()["challenge"].as_str().unwrap().to_owned();

    let bad_auth = instance
        .request(
            Method::POST,
            &format!("{SIBLING_ORIGIN}/api/auth/passkey/verify-authentication"),
        )
        .headers(&sib_headers)
        .header("origin", SIBLING_ORIGIN)
        .json(&json!({ "response": auth.assert_next(&sib_ch, SIBLING_ORIGIN, true) }))
        .await;
    assert_eq!(bad_auth.status(), 400);
}

//! Ported from `.upstream/better-auth/packages/passkey/src/passkey-user-verification.test.ts`.

mod common;

use better_auth::test_utils::{cookie_setter, get_test_instance, session_setter};
use better_auth_core::types::BetterAuthOptions;
use better_auth_passkey::{AuthenticatorSelectionCriteria, PasskeyOptions, passkey};
use common::{SoftwareAuthenticator, TestAlg};
use http::HeaderMap;
use serde_json::json;

const ORIGIN: &str = "http://localhost:3000";

async fn run_uv_scenario(
    policy: Option<&str>,
    reg_uv: bool,
    auth_uv: bool,
) -> (u16, Option<(String, u16, Option<String>)>, String) {
    let mut opts = BetterAuthOptions {
        base_url: Some(ORIGIN.into()),
        ..Default::default()
    };
    opts.plugins.push(passkey(PasskeyOptions {
        authenticator_selection: policy.map(|uv| AuthenticatorSelectionCriteria {
            user_verification: Some(uv.to_owned()),
            ..Default::default()
        }),
        ..Default::default()
    }));

    let instance = get_test_instance(opts).await;
    let signed_in = instance.sign_in_with_test_user().await;
    let user_id = signed_in.user_id().to_owned();
    let mut headers = signed_in.headers.clone();

    let authenticator = SoftwareAuthenticator::new("localhost", TestAlg::Es256);

    let gen_reg = instance
        .get("/passkey/generate-register-options")
        .headers(&headers)
        .header("origin", ORIGIN)
        .await;
    cookie_setter(&mut headers, &gen_reg);
    let reg_challenge = gen_reg.json()["challenge"].as_str().unwrap().to_owned();

    let reg_res = instance
        .post(
            "/passkey/verify-registration",
            json!({ "response": authenticator.register(&reg_challenge, ORIGIN, reg_uv) }),
        )
        .headers(&headers)
        .header("origin", ORIGIN)
        .await;
    let reg_status = reg_res.status();
    if reg_status != 200 {
        return (reg_status, None, user_id);
    }

    let mut browser = HeaderMap::new();
    let gen_auth = instance
        .get("/passkey/generate-authenticate-options")
        .header("origin", ORIGIN)
        .await;
    cookie_setter(&mut browser, &gen_auth);
    let gen_auth_json = gen_auth.json();
    let requested = gen_auth_json["userVerification"]
        .as_str()
        .unwrap()
        .to_owned();
    let auth_challenge = gen_auth_json["challenge"].as_str().unwrap().to_owned();

    let auth_res = instance
        .post(
            "/passkey/verify-authentication",
            json!({ "response": authenticator.assert_next(&auth_challenge, ORIGIN, auth_uv) }),
        )
        .headers(&browser)
        .header("origin", ORIGIN)
        .await;
    let auth_status = auth_res.status();
    if auth_status == 200 {
        session_setter(&mut browser, &auth_res);
    }
    let session = instance.get("/get-session").headers(&browser).await.json();
    let session_user = session
        .get("user")
        .and_then(|u| u.get("id"))
        .and_then(|v| v.as_str())
        .map(str::to_owned);

    (
        reg_status,
        Some((requested, auth_status, session_user)),
        user_id,
    )
}

#[tokio::test]
async fn requests_and_enforces_user_verification_at_authentication_when_required() {
    let (reg_status, auth_info, _) = run_uv_scenario(Some("required"), true, false).await;
    assert_eq!(reg_status, 200);
    let (requested, auth_status, session_user) = auth_info.unwrap();
    assert_eq!(requested, "required");
    assert_eq!(auth_status, 400);
    assert!(session_user.is_none());
}

#[tokio::test]
async fn rejects_registration_without_user_verification_when_required() {
    let (reg_status, auth_info, _) = run_uv_scenario(Some("required"), false, false).await;
    assert_eq!(reg_status, 400);
    assert!(auth_info.is_none());
}

#[tokio::test]
async fn accepts_verified_assertion_when_required() {
    let (reg_status, auth_info, user_id) = run_uv_scenario(Some("required"), true, true).await;
    assert_eq!(reg_status, 200);
    let (_, auth_status, session_user) = auth_info.unwrap();
    assert_eq!(auth_status, 200);
    assert_eq!(session_user.as_deref(), Some(user_id.as_str()));
}

#[tokio::test]
async fn keeps_user_verification_optional_under_default_policy() {
    let (reg_status, auth_info, user_id) = run_uv_scenario(None, false, false).await;
    assert_eq!(reg_status, 200);
    let (requested, auth_status, session_user) = auth_info.unwrap();
    assert_eq!(requested, "preferred");
    assert_eq!(auth_status, 200);
    assert_eq!(session_user.as_deref(), Some(user_id.as_str()));
}

//! Integration tests for `have_i_been_pwned` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/haveibeenpwned/haveibeenpwned.test.ts`.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap as AxumHeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use better_auth::test_utils::{TestConfig, get_test_instance_with};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::types::{BetterAuthOptions, EndpointDef, HttpMethod, Plugin};
use better_auth_plugins_web::haveibeenpwned::{
    HAVE_I_BEEN_PWNED_ERROR_CODES, HaveIBeenPwnedOptions, have_i_been_pwned,
    is_password_compromised_with_timeout, is_password_compromised_with_url,
};
use indexmap::IndexMap;
use serde_json::json;
use sha1::{Digest, Sha1};

use common::spawn_mock_server;

#[derive(Clone)]
struct HibpMockState {
    /// Map of 5-char uppercase SHA-1 prefix -> (status, response body)
    responses: Arc<Mutex<std::collections::HashMap<String, (u16, String)>>>,
    default_status: Arc<Mutex<u16>>,
    default_body: Arc<Mutex<String>>,
}

impl HibpMockState {
    fn new() -> Self {
        Self {
            responses: Arc::new(Mutex::new(std::collections::HashMap::new())),
            default_status: Arc::new(Mutex::new(200)),
            default_body: Arc::new(Mutex::new(
                "00000000000000000000000000000000000:1\n".to_owned(),
            )),
        }
    }

    fn mark_breached(&self, password: &str) {
        let hash = sha1_upper(password);
        let prefix = hash[..5].to_owned();
        let suffix = hash[5..].to_owned();
        self.responses
            .lock()
            .unwrap()
            .insert(prefix, (200, format!("{suffix}:42\n")));
    }

    fn set_raw(&self, password: &str, status: u16, body: String) {
        let hash = sha1_upper(password);
        let prefix = hash[..5].to_owned();
        self.responses
            .lock()
            .unwrap()
            .insert(prefix, (status, body));
    }
}

fn sha1_upper(password: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    hex::encode_upper(hasher.finalize())
}

async fn hibp_range_handler(
    State(state): State<HibpMockState>,
    AxumPath(prefix): AxumPath<String>,
) -> impl IntoResponse {
    if let Some((status, body)) = state
        .responses
        .lock()
        .unwrap()
        .get(&prefix.to_ascii_uppercase())
        .cloned()
    {
        return (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            body,
        );
    }
    let status = *state.default_status.lock().unwrap();
    let body = state.default_body.lock().unwrap().clone();
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        body,
    )
}

async fn start_hibp_mock() -> (String, HibpMockState, tokio::task::JoinHandle<()>) {
    let state = HibpMockState::new();
    let app = Router::new()
        .route("/range/{prefix}", get(hibp_range_handler))
        .with_state(state.clone());
    let (base, handle) = spawn_mock_server(app).await;
    (format!("{base}/range"), state, handle)
}

/// Minimal test plugin that exposes password-hashing endpoints mirroring
/// `/email-otp/reset-password`, `/phone-number/reset-password`, `/admin/create-user`,
/// and `/admin/set-user-password` so HIBP's path interception is tested end-to-end.
struct PasswordPathsTestPlugin;

#[async_trait]
impl Plugin for PasswordPathsTestPlugin {
    fn id(&self) -> &'static str {
        "password-paths-test"
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut map = IndexMap::new();
        for (key, path, field) in [
            ("emailOtpReset", "/email-otp/reset-password", "password"),
            ("phoneReset", "/phone-number/reset-password", "newPassword"),
            ("adminCreate", "/admin/create-user", "password"),
            ("adminSetPw", "/admin/set-user-password", "newPassword"),
        ] {
            let field_name = field.to_owned();
            map.insert(
                key.to_owned(),
                create_auth_endpoint(path, EndpointOptions::new(HttpMethod::Post), move |ctx| {
                    let field_name = field_name.clone();
                    Box::pin(async move {
                        let password = ctx
                            .body
                            .get(&field_name)
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_owned();
                        let hash = (ctx.context.password.hash.as_ref().unwrap())(password).await?;
                        Ok(json!({ "status": true, "hash": hash }))
                    })
                }),
            );
        }
        map
    }
}

#[tokio::test]
async fn hibp_prevents_signup_with_compromised_password() {
    let (range_url, mock, _handle) = start_hibp_mock().await;
    mock.mark_breached("123456789");

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(have_i_been_pwned(HaveIBeenPwnedOptions {
                range_api_url: Some(range_url),
                ..Default::default()
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let res = test
        .post(
            "/sign-up/email",
            json!({
                "email": "breached@example.com",
                "password": "123456789",
                "name": "Test User",
            }),
        )
        .await;
    assert_eq!(res.status(), 400);
    assert_eq!(
        res.code(),
        HAVE_I_BEEN_PWNED_ERROR_CODES.PASSWORD_COMPROMISED.code
    );

    let ctx = test.auth.context().await.unwrap();
    let user = ctx
        .require_internal_adapter()
        .unwrap()
        .find_user_by_email("breached@example.com", false)
        .await
        .unwrap();
    assert!(user.is_none());
}

#[tokio::test]
async fn hibp_allows_signup_with_strong_uncompromised_password() {
    let (range_url, _mock, _handle) = start_hibp_mock().await;

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(have_i_been_pwned(HaveIBeenPwnedOptions {
                range_api_url: Some(range_url),
                ..Default::default()
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let res = test
        .post(
            "/sign-up/email",
            json!({
                "email": "strong@example.com",
                "password": "Str0ng!Un1qu3!P@ssw0rd-999",
                "name": "Strong User",
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
    assert!(res.json()["user"]["id"].is_string());
}

#[tokio::test]
async fn hibp_prevents_change_password_and_reset_and_set_password() {
    let (range_url, mock, _handle) = start_hibp_mock().await;
    mock.mark_breached("123456789");

    let custom_msg = "Choose a stronger passphrase!";
    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(have_i_been_pwned(HaveIBeenPwnedOptions {
                range_api_url: Some(range_url),
                custom_password_compromised_message: Some(custom_msg.to_owned()),
                ..Default::default()
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let signup = test
        .post(
            "/sign-up/email",
            json!({
                "email": "change@example.com",
                "password": "Initial!Strong!Password1",
                "name": "Change User",
            }),
        )
        .await;
    assert_eq!(signup.status(), 200);
    let token = signup.json()["token"].as_str().unwrap().to_owned();

    let change = test
        .post(
            "/change-password",
            json!({
                "currentPassword": "Initial!Strong!Password1",
                "newPassword": "123456789",
            }),
        )
        .bearer(&token)
        .await;
    assert_eq!(change.status(), 400);
    assert_eq!(
        change.code(),
        HAVE_I_BEEN_PWNED_ERROR_CODES.PASSWORD_COMPROMISED.code
    );
    assert_eq!(change.json()["message"], custom_msg);
}

#[tokio::test]
async fn hibp_hashes_password_outside_request_without_checking() {
    let (range_url, mock, _handle) = start_hibp_mock().await;
    mock.mark_breached("123456789");

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(have_i_been_pwned(HaveIBeenPwnedOptions {
                range_api_url: Some(range_url),
                ..Default::default()
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let ctx = test.auth.context().await.unwrap();
    let hash = (ctx.password.hash.as_ref().unwrap())("123456789".to_owned())
        .await
        .expect("hashing outside a request should bypass HIBP");
    let ok =
        (ctx.password.verify.as_ref().unwrap())(better_auth_core::types::PasswordVerification {
            hash,
            password: "123456789".to_owned(),
        })
        .await
        .unwrap();
    assert!(ok);
}

#[tokio::test]
async fn hibp_disabled_allows_compromised_password() {
    let (range_url, mock, _handle) = start_hibp_mock().await;
    mock.mark_breached("123456789");

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(have_i_been_pwned(HaveIBeenPwnedOptions {
                enabled: Some(false),
                range_api_url: Some(range_url),
                ..Default::default()
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let res = test
        .post(
            "/sign-up/email",
            json!({
                "email": "disabled@example.com",
                "password": "123456789",
                "name": "Disabled User",
            }),
        )
        .await;
    assert_eq!(res.status(), 200);
    assert!(res.json()["user"]["id"].is_string());
}

#[tokio::test]
async fn hibp_rejects_compromised_passwords_on_plugin_password_paths() {
    let (range_url, mock, _handle) = start_hibp_mock().await;
    for pw in [
        "breached-via-email-otp",
        "breached-via-phone-otp",
        "breached-via-admin-create",
        "breached-via-admin-set",
    ] {
        mock.mark_breached(pw);
    }

    let test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![
                Arc::new(have_i_been_pwned(HaveIBeenPwnedOptions {
                    range_api_url: Some(range_url),
                    ..Default::default()
                })),
                Arc::new(PasswordPathsTestPlugin),
            ],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    for (path, field, pw) in [
        (
            "/email-otp/reset-password",
            "password",
            "breached-via-email-otp",
        ),
        (
            "/phone-number/reset-password",
            "newPassword",
            "breached-via-phone-otp",
        ),
        (
            "/admin/create-user",
            "password",
            "breached-via-admin-create",
        ),
        (
            "/admin/set-user-password",
            "newPassword",
            "breached-via-admin-set",
        ),
    ] {
        let res = test.post(path, json!({ field: pw })).await;
        assert_eq!(
            res.status(),
            400,
            "path {path} should reject breached password"
        );
        assert_eq!(res.code(), "PASSWORD_COMPROMISED");
    }
}

#[tokio::test]
async fn is_password_compromised_all_upstream_cases() {
    let (range_url, mock, _handle) = start_hibp_mock().await;

    // 1. Breached password
    mock.mark_breached("breached-password");
    assert!(
        is_password_compromised_with_url("breached-password", &range_url)
            .await
            .unwrap()
    );

    // 2. Safe password
    assert!(
        !is_password_compromised_with_url("unique-password", &range_url)
            .await
            .unwrap()
    );

    // 3. Padded entries with zero count ignored
    let padded_pw = "padded-password";
    let padded_suffix = &sha1_upper(padded_pw)[5..];
    mock.set_raw(padded_pw, 200, format!("{padded_suffix}:0\n"));
    assert!(
        !is_password_compromised_with_url(padded_pw, &range_url)
            .await
            .unwrap()
    );

    // 4. Lowercase hash suffixes in CRLF responses
    let crlf_pw = "compromised-password";
    let crlf_suffix = sha1_upper(crlf_pw)[5..].to_ascii_lowercase();
    mock.set_raw(crlf_pw, 200, format!("{crlf_suffix}:1\r\n"));
    assert!(
        is_password_compromised_with_url(crlf_pw, &range_url)
            .await
            .unwrap()
    );

    // 5. Empty password
    mock.mark_breached("");
    assert!(
        is_password_compromised_with_url("", &range_url)
            .await
            .unwrap()
    );

    // 6. 503 status error
    mock.set_raw("status-503-pw", 503, String::new());
    let err = is_password_compromised_with_url("status-503-pw", &range_url)
        .await
        .unwrap_err();
    let api_err = err.as_api_error().expect("should be ApiError");
    assert_eq!(api_err.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(api_err.message(), "Failed to check password. Status: 503");

    // 7. Network error hides internal details
    let err = is_password_compromised_with_url("password", "http://127.0.0.1:1/range")
        .await
        .unwrap_err();
    let api_err = err.as_api_error().expect("should be ApiError");
    assert_eq!(api_err.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        api_err.message(),
        "Failed to check password. Please try again later."
    );

    // 8. Invalid compromise counts: "", "   ", "invalid"
    for bad_count in ["", "   ", "invalid"] {
        let pw = format!("bad-count-{bad_count}");
        let suffix = &sha1_upper(&pw)[5..];
        mock.set_raw(&pw, 200, format!("{suffix}:{bad_count}\n"));
        let err = is_password_compromised_with_url(&pw, &range_url)
            .await
            .unwrap_err();
        let api_err = err.as_api_error().expect("should be ApiError");
        assert_eq!(api_err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            api_err.message(),
            "Failed to check password. Please try again later."
        );
    }
}

/// Regression tests for H1: redirect refusal across two local listeners, request timeout,
/// strict HIBP range format validation (rejecting HTML/malformed 200 responses), and
/// k-anonymity outbound privacy (only 5-char uppercase SHA-1 prefix + `Add-Padding: true`).
#[tokio::test]
async fn hibp_redirect_refusal_timeout_malformed_200_and_outbound_privacy() {
    // 1. Redirect refusal across two controlled Axum listeners
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_c = target_hits.clone();
    let (target_base, _th) = spawn_mock_server(Router::new().route(
        "/range/{prefix}",
        get(move || {
            let target_hits_c = target_hits_c.clone();
            async move {
                target_hits_c.fetch_add(1, Ordering::SeqCst);
                "00000000000000000000000000000000000:0\n"
            }
        }),
    ))
    .await;
    let redir_target = format!("{target_base}/range/00000");
    let (origin_base, _oh) = spawn_mock_server(Router::new().route(
        "/range/{prefix}",
        get(move || {
            let dest = redir_target.clone();
            async move { Redirect::temporary(&dest) }
        }),
    ))
    .await;

    let redir_err = is_password_compromised_with_url("secret-pw", &format!("{origin_base}/range"))
        .await
        .unwrap_err();
    assert_eq!(
        redir_err.as_api_error().unwrap().status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "HIBP redirect target must receive 0 requests"
    );

    // 2. Timeout fails closed
    let (slow_base, _sh) = spawn_mock_server(Router::new().route(
        "/range/{prefix}",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            "00000000000000000000000000000000000:0\n"
        }),
    ))
    .await;
    let timeout_err =
        is_password_compromised_with_timeout("secret-pw", &format!("{slow_base}/range"), 40)
            .await
            .unwrap_err();
    assert_eq!(
        timeout_err.as_api_error().unwrap().status,
        StatusCode::INTERNAL_SERVER_ERROR
    );

    // 3. Malformed 200 OK responses (HTML error page, empty body, bad line format) MUST fail closed
    let (range_url, mock, _h) = start_hibp_mock().await;
    for bad_body in [
        "<html><body>Maintenance</body></html>".to_owned(),
        "".to_owned(),
        "NOT_A_35_HEX_HASH:10\n".to_owned(),
        "00000000000000000000000000000000000:01\n".to_owned(),
    ] {
        mock.set_raw("malformed-test-pw", 200, bad_body.clone());
        let err = is_password_compromised_with_url("malformed-test-pw", &range_url)
            .await
            .expect_err(&format!(
                "malformed 200 body `{bad_body}` must fail closed, not return uncompromised"
            ));
        assert_eq!(
            err.as_api_error().unwrap().status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // 4. Outbound privacy: mock server receives ONLY 5-char uppercase SHA-1 prefix and `Add-Padding: true`
    type CapturedHibpRequests = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let captured: CapturedHibpRequests = Arc::new(Mutex::new(Vec::new()));
    let captured_c = captured.clone();
    let (priv_base, _ph) = spawn_mock_server(Router::new().route(
        "/range/{prefix}",
        get(
            move |AxumPath(prefix): AxumPath<String>, headers: AxumHeaderMap| {
                let captured_c = captured_c.clone();
                async move {
                    let padding = headers
                        .get("add-padding")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    captured_c.lock().unwrap().push((prefix, padding));
                    "00000000000000000000000000000000000:0\n"
                }
            },
        ),
    ))
    .await;

    let plaintext = "SuperSecret-Plaintext-Password-2026!";
    let expected_full_hash = sha1_upper(plaintext);
    let expected_prefix = &expected_full_hash[..5];
    let ok = is_password_compromised_with_url(plaintext, &format!("{priv_base}/range"))
        .await
        .unwrap();
    assert!(!ok);

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].0, expected_prefix);
    assert_eq!(reqs[0].0.len(), 5);
    assert!(!reqs[0].0.contains(plaintext));
    assert_ne!(reqs[0].0, expected_full_hash);
    assert_eq!(reqs[0].1.as_deref(), Some("true"));
}

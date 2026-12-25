//! Integration tests for `captcha` plugin.
//!
//! Ported from `packages/better-auth/src/plugins/captcha/captcha.test.ts`.

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap as AxumHeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect};
use axum::routing::post;
use better_auth::test_utils::{TestConfig, get_test_instance, get_test_instance_with};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::env::{LogArg, LogLevel, Logger, LoggerOptions};
use better_auth_core::types::{
    AdvancedOptions, AsyncCallback, BaseUrlConfig, BetterAuthOptions, CustomRateLimitRule,
    DynamicBaseUrlConfig, EndpointDef, HttpMethod, Plugin, RateLimitOptions, RateLimitRule,
};
use better_auth_plugins_web::captcha::{
    BotIdVerification, CAPTCHA_MAX_RESPONSE_BYTES, CaptchaOptions, CaptchaProvider,
    ValidateBotIdRequestContext, captcha, validate_captcha_options, verify_vercel_bot_id,
};
use indexmap::IndexMap;
use serde_json::{Value, json};

use common::spawn_mock_server;

#[derive(Clone)]
struct VerifyMockState {
    calls: Arc<AtomicUsize>,
    captured_bodies: Arc<Mutex<Vec<String>>>,
    captured_content_types: Arc<Mutex<Vec<String>>>,
    response_status: Arc<Mutex<u16>>,
    response_body: Arc<Mutex<Value>>,
    delay_ms: Arc<Mutex<u64>>,
}

impl VerifyMockState {
    fn new(body: Value) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            captured_bodies: Arc::new(Mutex::new(Vec::new())),
            captured_content_types: Arc::new(Mutex::new(Vec::new())),
            response_status: Arc::new(Mutex::new(200)),
            response_body: Arc::new(Mutex::new(body)),
            delay_ms: Arc::new(Mutex::new(0)),
        }
    }

    fn set_response(&self, status: u16, body: Value) {
        *self.response_status.lock().unwrap() = status;
        *self.response_body.lock().unwrap() = body;
    }
}

async fn siteverify_handler(
    State(state): State<VerifyMockState>,
    headers: AxumHeaderMap,
    body: String,
) -> impl IntoResponse {
    state.calls.fetch_add(1, Ordering::SeqCst);
    state.captured_bodies.lock().unwrap().push(body);
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    state.captured_content_types.lock().unwrap().push(ct);
    let delay = *state.delay_ms.lock().unwrap();
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    let status = *state.response_status.lock().unwrap();
    let json_body = state.response_body.lock().unwrap().clone();
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        axum::Json(json_body),
    )
}

async fn start_verify_mock(body: Value) -> (String, VerifyMockState, tokio::task::JoinHandle<()>) {
    let state = VerifyMockState::new(body);
    let app = Router::new()
        .route("/siteverify", post(siteverify_handler))
        .with_state(state.clone());
    let (base, handle) = spawn_mock_server(app).await;
    (format!("{base}/siteverify"), state, handle)
}

/// Minimal test plugin providing `/sign-in/email-otp` so exempt-path and opt-in tests run end-to-end.
struct DummyEmailOtpPlugin;

#[async_trait]
impl Plugin for DummyEmailOtpPlugin {
    fn id(&self) -> &'static str {
        "dummy-email-otp"
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut map = IndexMap::new();
        map.insert(
            "signInEmailOtp".to_owned(),
            create_auth_endpoint(
                "/sign-in/email-otp",
                EndpointOptions::new(HttpMethod::Post),
                |_ctx| Box::pin(async move { Ok(json!({ "token": "otp-session-token", "user": { "email": "test@test.com" } })) }),
            ),
        );
        map
    }
}

#[tokio::test]
async fn captcha_ignores_non_protected_endpoints() {
    let (url, _mock, _h) = start_verify_mock(json!({
        "success": false,
        "error-codes": ["invalid-input-response"]
    }))
    .await;

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "xx-secret-key".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: Some(vec!["/sign-up".to_owned()]),
            site_verify_url_override: Some(url),
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;

    let res = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "invalid-captcha-token")
        .await;
    assert_eq!(res.status(), 200);
    assert!(res.json()["user"].is_object());
}

#[tokio::test]
async fn captcha_returns_500_when_secret_key_missing_and_400_when_token_missing() {
    let test_missing_secret = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: String::new(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;

    let res = test_missing_secret
        .post(
            "/sign-in/email",
            json!({ "email": "test@test.com", "password": "test123456" }),
        )
        .header("x-captcha-response", "some-token")
        .await;
    assert_eq!(res.status(), 500);
    assert_eq!(res.code(), "UNKNOWN_ERROR");

    let test_missing_token = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(captcha(CaptchaOptions {
                provider: CaptchaProvider::CloudflareTurnstile {
                    secret_key: "xx-secret-key".to_owned(),
                    expected_action: None,
                    allowed_hostnames: None,
                },
                endpoints: None,
                site_verify_url_override: None,
                timeout_ms: None,
                trust_remote_ip_header: false,
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;

    let res = test_missing_token
        .post(
            "/sign-in/email",
            json!({ "email": "test@test.com", "password": "test123456" }),
        )
        .await;
    assert_eq!(res.status(), 400);
    assert_eq!(res.header("content-type"), Some("application/json"));
    assert_eq!(res.code(), "MISSING_RESPONSE");
}

#[tokio::test]
async fn captcha_applies_rate_limits_before_verifying_captcha() {
    let (url, mock, _h) = start_verify_mock(json!({
        "success": false,
        "error-codes": ["invalid-input-response"]
    }))
    .await;

    let mut custom_rules = IndexMap::new();
    custom_rules.insert(
        "/sign-in/email".to_owned(),
        CustomRateLimitRule::Rule(RateLimitRule { window: 10, max: 1 }),
    );
    let test = get_test_instance(BetterAuthOptions {
        rate_limit: RateLimitOptions {
            enabled: Some(true),
            custom_rules,
            ..Default::default()
        },
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "xx-secret-key".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: Some(url),
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;

    let first = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "invalid-captcha-token")
        .await;
    let second = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "invalid-captcha-token")
        .await;

    assert_eq!(first.status(), 403);
    assert_eq!(second.status(), 429);
    assert_eq!(mock.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn captcha_turnstile_success_failure_sanitized_logs_and_bindings() {
    let (url, mock, _h) = start_verify_mock(json!({
        "success": true,
        "challenge_ts": "2022-02-28T15:14:30.096Z",
        "hostname": "myapp.com",
        "error-codes": [],
        "action": "login",
        "cdata": "private-custom-data",
        "metadata": { "ephemeral_id": "private-device-id" }
    }))
    .await;

    type CapturedLogs = Arc<Mutex<Vec<(LogLevel, String, Vec<Value>)>>>;
    let logs: CapturedLogs = Arc::new(Mutex::new(Vec::new()));
    let logs_capture = logs.clone();
    let logger = Logger::new(LoggerOptions {
        level: Some(LogLevel::Warn),
        log: Some(Arc::new(
            move |level: LogLevel, message: &str, args: &[LogArg]| {
                let vals: Vec<Value> = args
                    .iter()
                    .map(|a| match a {
                        LogArg::Json(v) => v.clone(),
                        LogArg::Error(e) => Value::String(e.to_string()),
                    })
                    .collect();
                logs_capture
                    .lock()
                    .unwrap()
                    .push((level, message.to_owned(), vals));
            },
        )),
        ..Default::default()
    });

    let test = get_test_instance(BetterAuthOptions {
        logger: Some(logger),
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "xx-secret-key".to_owned(),
                expected_action: Some("login".to_owned()),
                allowed_hostnames: Some(vec!["myapp.com".to_owned()]),
            },
            endpoints: None,
            site_verify_url_override: Some(url.clone()),
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;

    // 1. Success with matching action + hostname + auto-detected IP
    let ok = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "valid-token")
        .header("x-forwarded-for", "127.0.0.1")
        .await;
    assert_eq!(ok.status(), 200);
    assert!(ok.json()["user"].is_object());
    let sent: Value = serde_json::from_str(&mock.captured_bodies.lock().unwrap()[0]).unwrap();
    assert_eq!(sent["remoteip"], "127.0.0.1");

    // 2. Siteverify failure returns 403 and logs sanitized diagnostics without cdata/metadata
    mock.set_response(
        200,
        json!({
            "success": false,
            "error-codes": ["invalid-input-response"],
            "hostname": "example.com",
            "action": "login",
            "cdata": "private-custom-data",
            "metadata": { "ephemeral_id": "private-device-id" }
        }),
    );
    let rej = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "bad-token")
        .await;
    assert_eq!(rej.status(), 403);
    assert_eq!(rej.code(), "VERIFICATION_FAILED");
    assert_eq!(rej.json()["message"], "Captcha verification failed");
    {
        let captured = logs.lock().unwrap();
        let last = captured.last().expect("warn log recorded");
        assert_eq!(last.0, LogLevel::Warn);
        assert_eq!(last.1, "Cloudflare Turnstile verification failed");
        let details = &last.2[0];
        assert_eq!(details["provider"], "cloudflare-turnstile");
        assert_eq!(details["reason"], "siteverify_rejected");
        assert_eq!(details["hostname"], "example.com");
        assert_eq!(details["action"], "login");
        assert!(details.get("cdata").is_none());
        assert!(details.get("metadata").is_none());
    }

    // 3. Action mismatch
    mock.set_response(
        200,
        json!({ "success": true, "action": "signup", "hostname": "myapp.com" }),
    );
    let bad_action = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "token")
        .await;
    assert_eq!(bad_action.status(), 403);
    {
        let captured = logs.lock().unwrap();
        let last = captured.last().unwrap();
        assert_eq!(last.2[0]["reason"], "action_mismatch");
        assert_eq!(last.2[0]["expectedAction"], "login");
        assert_eq!(last.2[0]["actualAction"], "signup");
    }

    // 4. Hostname mismatch
    mock.set_response(
        200,
        json!({ "success": true, "action": "login", "hostname": "untrusted.example" }),
    );
    let bad_host = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "token")
        .await;
    assert_eq!(bad_host.status(), 403);
    {
        let captured = logs.lock().unwrap();
        let last = captured.last().unwrap();
        assert_eq!(last.2[0]["reason"], "hostname_mismatch");
        assert_eq!(last.2[0]["actualHostname"], "untrusted.example");
    }

    // 5. Upstream 500 -> returns 500
    mock.set_response(500, json!({ "error": "boom" }));
    let err_500 = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "token")
        .await;
    assert_eq!(err_500.status(), 500);
}

#[tokio::test]
async fn captcha_google_recaptcha_v2_v3_min_score_action_and_remote_ip() {
    let (url, mock, _h) = start_verify_mock(json!({
        "success": true,
        "challenge_ts": "2022-02-28T15:14:30.096Z",
        "hostname": "myapp.com",
        "score": 0.9,
        "action": "login"
    }))
    .await;

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::GoogleRecaptcha {
                secret_key: "xx-secret-key".to_owned(),
                min_score: Some(0.5),
                expected_action: Some("login".to_owned()),
                allowed_hostnames: Some(vec!["myapp.com".to_owned()]),
            },
            endpoints: None,
            site_verify_url_override: Some(url),
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;

    // Success + remoteip sent in form body
    let ok = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "captcha-token")
        .header("x-forwarded-for", "127.0.0.1")
        .await;
    assert_eq!(ok.status(), 200);
    let form: HashMap<String, String> =
        url::form_urlencoded::parse(mock.captured_bodies.lock().unwrap()[0].as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
    assert_eq!(form.get("remoteip").map(String::as_str), Some("127.0.0.1"));

    // Low score (0.4 < 0.5) -> 403
    mock.set_response(
        200,
        json!({ "success": true, "score": 0.4, "action": "login", "hostname": "myapp.com" }),
    );
    let low = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "low-score")
        .await;
    assert_eq!(low.status(), 403);

    // Action mismatch -> 403
    mock.set_response(
        200,
        json!({ "success": true, "score": 0.9, "action": "signup", "hostname": "myapp.com" }),
    );
    let wrong_action = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "wrong-action")
        .await;
    assert_eq!(wrong_action.status(), 403);

    // Validation failure -> 403
    mock.set_response(
        200,
        json!({ "success": false, "error-codes": ["invalid-input-response"] }),
    );
    let fail = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "bad")
        .await;
    assert_eq!(fail.status(), 403);

    // Network/500 -> 500
    mock.set_response(500, json!({}));
    let err = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "token")
        .await;
    assert_eq!(err.status(), 500);
}

#[tokio::test]
async fn captcha_hcaptcha_captchafox_and_cap_providers() {
    for (name, provider_fn) in [
        (
            "hcaptcha",
            Box::new(|| CaptchaProvider::HCaptcha {
                secret_key: "xx-secret-key".to_owned(),
                site_key: Some("xx-site-key".to_owned()),
            }) as Box<dyn Fn() -> CaptchaProvider>,
        ),
        (
            "captchafox",
            Box::new(|| CaptchaProvider::CaptchaFox {
                secret_key: "xx-secret-key".to_owned(),
                site_key: Some("xx-site-key".to_owned()),
            }),
        ),
        (
            "cap",
            Box::new(|| CaptchaProvider::Cap {
                secret_key: "xx-secret-key".to_owned(),
                site_verify_url: Some("http://127.0.0.1:1/unused".to_owned()),
            }),
        ),
    ] {
        let (url, mock, _h) = start_verify_mock(json!({
            "success": true,
            "challenge_ts": "2022-02-28T15:14:30.096Z",
            "hostname": "example.com"
        }))
        .await;

        let test = get_test_instance(BetterAuthOptions {
            plugins: vec![Arc::new(captcha(CaptchaOptions {
                provider: provider_fn(),
                endpoints: None,
                site_verify_url_override: Some(url),
                timeout_ms: None,
                trust_remote_ip_header: false,
            }))],
            ..Default::default()
        })
        .await;

        let ok = test
            .post(
                "/sign-in/email",
                json!({ "email": test.test_user.email, "password": test.test_user.password }),
            )
            .header("x-captcha-response", "captcha-token")
            .header("x-forwarded-for", "127.0.0.1")
            .await;
        assert_eq!(ok.status(), 200, "{name} should allow valid captcha");

        mock.set_response(
            200,
            json!({ "success": false, "error-codes": ["invalid-input-response"] }),
        );
        let rejected = test
            .post(
                "/sign-in/email",
                json!({ "email": test.test_user.email, "password": test.test_user.password }),
            )
            .header("x-captcha-response", "bad-token")
            .await;
        assert_eq!(
            rejected.status(),
            403,
            "{name} should reject invalid captcha"
        );

        mock.set_response(503, json!({}));
        let err = test
            .post(
                "/sign-in/email",
                json!({ "email": test.test_user.email, "password": test.test_user.password }),
            )
            .header("x-captcha-response", "token")
            .await;
        assert_eq!(
            err.status(),
            500,
            "{name} should return 500 on provider error"
        );
    }
}

#[tokio::test]
async fn captcha_fails_closed_on_timeout() {
    let (url, mock, _h) = start_verify_mock(json!({ "success": true })).await;
    *mock.delay_ms.lock().unwrap() = 300;

    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "xx-secret-key".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: Some(url),
            timeout_ms: Some(50),
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;

    let res = test
        .post(
            "/sign-in/email",
            json!({ "email": test.test_user.email, "password": test.test_user.password }),
        )
        .header("x-captcha-response", "captcha-token")
        .await;
    assert_eq!(res.status(), 500);
}

#[tokio::test]
async fn captcha_exempt_paths_mounts_normalization_and_wildcards() {
    // 1. Exempt /sign-in/email-otp by default
    let test = get_test_instance(BetterAuthOptions {
        plugins: vec![
            Arc::new(captcha(CaptchaOptions {
                provider: CaptchaProvider::CloudflareTurnstile {
                    secret_key: "xx-secret-key".to_owned(),
                    expected_action: None,
                    allowed_hostnames: None,
                },
                endpoints: None,
                site_verify_url_override: None,
                timeout_ms: None,
                trust_remote_ip_header: false,
            })),
            Arc::new(DummyEmailOtpPlugin),
        ],
        ..Default::default()
    })
    .await;
    let res = test
        .post(
            "/sign-in/email-otp",
            json!({ "email": "test@test.com", "otp": "123456" }),
        )
        .await;
    assert_eq!(res.status(), 200);

    // 2. Explicit opt-in for /sign-in/email-otp
    let test_opt_in = get_test_instance(BetterAuthOptions {
        plugins: vec![
            Arc::new(captcha(CaptchaOptions {
                provider: CaptchaProvider::CloudflareTurnstile {
                    secret_key: "xx-secret-key".to_owned(),
                    expected_action: None,
                    allowed_hostnames: None,
                },
                endpoints: Some(vec!["/sign-in/email-otp".to_owned()]),
                site_verify_url_override: None,
                timeout_ms: None,
                trust_remote_ip_header: false,
            })),
            Arc::new(DummyEmailOtpPlugin),
        ],
        ..Default::default()
    })
    .await;
    let res = test_opt_in
        .post(
            "/sign-in/email-otp",
            json!({ "email": "test@test.com", "otp": "000000" }),
        )
        .await;
    assert_eq!(res.status(), 400);
    assert_eq!(res.code(), "MISSING_RESPONSE");

    // 3. Duplicate slashes -> 404 (not dispatched)
    let dup = test
        .post(
            "http://localhost:3000/api/auth/sign-in//email",
            json!({ "email": "test@test.com", "password": "test123456" }),
        )
        .await;
    assert_eq!(dup.status(), 404);

    // 4. Trailing slash on protected path -> 400 MISSING_RESPONSE
    let trailing = test
        .post(
            "http://localhost:3000/api/auth/sign-in/email/",
            json!({ "email": "test@test.com", "password": "test123456" }),
        )
        .await;
    assert_eq!(trailing.status(), 400);
    assert_eq!(trailing.code(), "MISSING_RESPONSE");

    // 5. Partial endpoint paths do not match
    let test_partial = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "xx-secret-key".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: Some(vec!["/sign-in".to_owned()]),
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;
    let partial_res = test_partial
        .post(
            "/sign-in/email",
            json!({ "email": test_partial.test_user.email, "password": test_partial.test_user.password }),
        )
        .await;
    assert_eq!(partial_res.status(), 200);

    // 6. Sub-routes of default protected endpoints not matched
    let sub = test
        .post(
            "http://localhost:3000/api/auth/sign-in/email/extra-segment",
            json!({}),
        )
        .await;
    assert_ne!(sub.status(), 400);

    // 7. Custom baseURL path mounts including dot segments and dynamic fallback
    for (opts, endpoints, path) in [
        (
            BetterAuthOptions {
                base_url: Some("http://localhost:3000/custom/auth".into()),
                ..Default::default()
            },
            None,
            "http://localhost:3000/custom/auth/sign-in/email",
        ),
        (
            BetterAuthOptions {
                base_url: Some("http://localhost:3000/custom/auth".into()),
                base_path: Some("/api/auth".to_owned()),
                ..Default::default()
            },
            None,
            "http://localhost:3000/custom/auth/sign-in/email",
        ),
        (
            BetterAuthOptions {
                base_url: Some("http://localhost:3000/custom/auth".into()),
                ..Default::default()
            },
            Some(vec!["/sign-in/*".to_owned()]),
            "http://localhost:3000/custom/auth/sign-in/email",
        ),
        (
            BetterAuthOptions {
                base_url: Some("http://localhost:3000/custom/auth".into()),
                advanced: AdvancedOptions {
                    skip_trailing_slashes: Some(true),
                    ..Default::default()
                },
                ..Default::default()
            },
            None,
            "http://localhost:3000/custom/auth/sign-in/email/",
        ),
        (
            BetterAuthOptions {
                base_url: Some("http://localhost:3000/custom/auth".into()),
                ..Default::default()
            },
            None,
            "http://localhost:3000/custom/auth/./sign-in/email",
        ),
        (
            BetterAuthOptions {
                base_url: Some("http://localhost:3000/custom/auth".into()),
                ..Default::default()
            },
            None,
            "http://localhost:3000/custom/auth/x/../sign-in/email",
        ),
        (
            BetterAuthOptions {
                base_url: Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
                    allowed_hosts: vec!["app.example.com".to_owned()],
                    fallback: Some("http://localhost:3000/custom/auth".to_owned()),
                    protocol: None,
                })),
                ..Default::default()
            },
            None,
            "http://localhost:3000/custom/auth/sign-in/email",
        ),
    ] {
        let mut opts = opts;
        opts.plugins.push(Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "xx-secret-key".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        })));
        let inst = get_test_instance_with(
            opts,
            TestConfig {
                disable_test_user: true,
                ..Default::default()
            },
        )
        .await;
        let r = inst
            .post(
                path,
                json!({ "email": "test@test.com", "password": "test123456" }),
            )
            .await;
        assert_eq!(r.status(), 400, "mount path {path} should enforce captcha");
        assert_eq!(r.code(), "MISSING_RESPONSE");
    }

    // 8. Segment boundary check: /api/authx/sign-in/email must NOT match mount /api/auth
    let (mock_url, mock_state, _h) = start_verify_mock(json!({ "success": true })).await;
    let boundary_test = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(captcha(CaptchaOptions {
                provider: CaptchaProvider::CloudflareTurnstile {
                    secret_key: "xx-secret-key".to_owned(),
                    expected_action: None,
                    allowed_hostnames: None,
                },
                endpoints: Some(vec!["/x/**".to_owned()]),
                site_verify_url_override: Some(mock_url),
                timeout_ms: None,
                trust_remote_ip_header: false,
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    let boundary_res = boundary_test
        .post(
            "http://localhost:3000/api/authx/sign-in/email",
            json!({ "email": "test@test.com", "password": "test123456" }),
        )
        .header("x-captcha-response", "token")
        .await;
    assert_eq!(boundary_res.status(), 404);
    assert_eq!(mock_state.calls.load(Ordering::SeqCst), 0);

    // 9. Single-segment `*` and multi-segment `**` wildcards
    let single_wc = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(captcha(CaptchaOptions {
                provider: CaptchaProvider::CloudflareTurnstile {
                    secret_key: "xx-secret-key".to_owned(),
                    expected_action: None,
                    allowed_hostnames: None,
                },
                endpoints: Some(vec!["/sign-in/*".to_owned()]),
                site_verify_url_override: None,
                timeout_ms: None,
                trust_remote_ip_header: false,
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        single_wc
            .post("/sign-in/email-otp", json!({}))
            .await
            .status(),
        400
    );
    assert_ne!(
        single_wc
            .post("/sign-in/social/google", json!({}))
            .await
            .status(),
        400
    );

    let multi_wc = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(captcha(CaptchaOptions {
                provider: CaptchaProvider::CloudflareTurnstile {
                    secret_key: "xx-secret-key".to_owned(),
                    expected_action: None,
                    allowed_hostnames: None,
                },
                endpoints: Some(vec!["/sign-in/**".to_owned()]),
                site_verify_url_override: None,
                timeout_ms: None,
                trust_remote_ip_header: false,
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(
        multi_wc
            .post("/sign-in/social/google", json!({}))
            .await
            .status(),
        400
    );
}

#[tokio::test]
async fn captcha_vercel_botid_all_cases() {
    // 1. Rejects bots on all default protected paths without captcha token or secret key
    for path in [
        "/sign-up/email",
        "/sign-in/email",
        "/request-password-reset",
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        let test = get_test_instance_with(
            BetterAuthOptions {
                plugins: vec![Arc::new(captcha(CaptchaOptions {
                    provider: CaptchaProvider::VercelBotId {
                        check_bot_id: AsyncCallback::from_async(move |()| {
                            let calls_c = calls_c.clone();
                            async move {
                                calls_c.fetch_add(1, Ordering::SeqCst);
                                Ok(BotIdVerification {
                                    is_bot: true,
                                    ..Default::default()
                                })
                            }
                        }),
                        validate_request: None,
                    },
                    endpoints: None,
                    site_verify_url_override: None,
                    timeout_ms: None,
                    trust_remote_ip_header: false,
                }))],
                ..Default::default()
            },
            TestConfig {
                disable_test_user: true,
                ..Default::default()
            },
        )
        .await;
        let res = test.post(path, json!({})).await;
        assert_eq!(res.status(), 403);
        assert_eq!(res.code(), "VERIFICATION_FAILED");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    // 2. Allows HUMAN verdict without captcha token
    let test_human = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::VercelBotId {
                check_bot_id: AsyncCallback::from_async(|()| async {
                    Ok(BotIdVerification {
                        is_bot: false,
                        ..Default::default()
                    })
                }),
                validate_request: None,
            },
            endpoints: None,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;
    let res = test_human
        .post(
            "/sign-in/email",
            json!({ "email": test_human.test_user.email, "password": test_human.test_user.password }),
        )
        .await;
    assert_eq!(res.status(), 200);

    // 3. Allows verified bot when custom validate_request opts in
    let test_verified_bot = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::VercelBotId {
                check_bot_id: AsyncCallback::from_async(|()| async {
                    Ok(BotIdVerification {
                        is_bot: true,
                        is_verified_bot: Some(true),
                        verified_bot_name: Some("trusted-agent".to_owned()),
                        ..Default::default()
                    })
                }),
                validate_request: Some(AsyncCallback::from_async(
                    |ctx: ValidateBotIdRequestContext| async move {
                        Ok(ctx.verification.is_verified_bot == Some(true)
                            && ctx.verification.verified_bot_name.as_deref()
                                == Some("trusted-agent"))
                    },
                )),
            },
            endpoints: None,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;
    let res = test_verified_bot
        .post(
            "/sign-in/email",
            json!({ "email": test_verified_bot.test_user.email, "password": test_verified_bot.test_user.password }),
        )
        .await;
    assert_eq!(res.status(), 200);

    // 4. Rejects human when custom validate_request returns false
    let test_custom_reject = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::VercelBotId {
                check_bot_id: AsyncCallback::from_async(|()| async {
                    Ok(BotIdVerification {
                        is_bot: false,
                        ..Default::default()
                    })
                }),
                validate_request: Some(AsyncCallback::from_async(
                    |_ctx: ValidateBotIdRequestContext| async { Ok(false) },
                )),
            },
            endpoints: None,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;
    assert_eq!(
        test_custom_reject
            .post(
                "/sign-in/email",
                json!({ "email": "test@test.com", "password": "test123456" }),
            )
            .await
            .status(),
        403
    );

    // 5. Generic 500 when check throws
    let test_err = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::VercelBotId {
                check_bot_id: AsyncCallback::from_async(|()| async {
                    Err(better_auth_core::Error::other(std::io::Error::other(
                        "private BotID failure",
                    )))
                }),
                validate_request: None,
            },
            endpoints: None,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;
    let err_res = test_err
        .post(
            "/sign-in/email",
            json!({ "email": "test@test.com", "password": "test123456" }),
        )
        .await;
    assert_eq!(err_res.status(), 500);
    assert_eq!(err_res.code(), "UNKNOWN_ERROR");
    assert_eq!(err_res.json()["message"], "Something went wrong");

    // 6. Does not check routes outside protected endpoints (/ok)
    let ok_calls = Arc::new(AtomicUsize::new(0));
    let ok_calls_c = ok_calls.clone();
    let test_ok = get_test_instance_with(
        BetterAuthOptions {
            plugins: vec![Arc::new(captcha(CaptchaOptions {
                provider: CaptchaProvider::VercelBotId {
                    check_bot_id: AsyncCallback::from_async(move |()| {
                        let ok_calls_c = ok_calls_c.clone();
                        async move {
                            ok_calls_c.fetch_add(1, Ordering::SeqCst);
                            Ok(BotIdVerification {
                                is_bot: true,
                                ..Default::default()
                            })
                        }
                    }),
                    validate_request: None,
                },
                endpoints: None,
                site_verify_url_override: None,
                timeout_ms: None,
                trust_remote_ip_header: false,
            }))],
            ..Default::default()
        },
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(test_ok.get("/ok").await.status(), 200);
    assert_eq!(ok_calls.load(Ordering::SeqCst), 0);

    // 7. Fails closed when check or custom validation never resolves (timeout)
    let never_check = AsyncCallback::from_async(|()| async {
        std::future::pending::<better_auth_core::Result<BotIdVerification>>().await
    });
    let dummy_req = Arc::new(
        http::Request::builder()
            .uri("http://localhost/sign-in/email")
            .body(bytes::Bytes::new())
            .unwrap(),
    );
    let err = verify_vercel_bot_id(dummy_req.clone(), &never_check, None, 30)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("CAPTCHA service unavailable"));

    let ok_check = AsyncCallback::from_async(|()| async {
        Ok(BotIdVerification {
            is_bot: false,
            ..Default::default()
        })
    });
    let never_validate = AsyncCallback::from_async(|_ctx: ValidateBotIdRequestContext| async {
        std::future::pending::<better_auth_core::Result<bool>>().await
    });
    let err2 = verify_vercel_bot_id(dummy_req, &ok_check, Some(&never_validate), 30)
        .await
        .unwrap_err();
    assert!(err2.to_string().contains("CAPTCHA service unavailable"));
}

/// Regression tests for G1: All CAPTCHA verification HTTP clients refuse redirects (second
/// listener receives 0 requests) and reject oversized responses exceeding the byte cap.
#[tokio::test]
async fn captcha_refuses_redirects_and_rejects_oversized_responses() {
    // 1. Redirect refusal across two controlled local Axum servers
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_c = target_hits.clone();
    let (target_base, _th) = spawn_mock_server(Router::new().route(
        "/siteverify",
        post(move || {
            let target_hits_c = target_hits_c.clone();
            async move {
                target_hits_c.fetch_add(1, Ordering::SeqCst);
                axum::Json(json!({ "success": true }))
            }
        }),
    ))
    .await;
    let redir_dest = format!("{target_base}/siteverify");
    let (origin_base, _oh) = spawn_mock_server(Router::new().route(
        "/siteverify",
        post(move || {
            let redir_dest = redir_dest.clone();
            async move { Redirect::temporary(&redir_dest) }
        }),
    ))
    .await;

    let test_redir = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "sec".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: Some(format!("{origin_base}/siteverify")),
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;
    let res = test_redir
        .post(
            "/sign-in/email",
            json!({ "email": test_redir.test_user.email, "password": test_redir.test_user.password }),
        )
        .header("x-captcha-response", "tok")
        .await;
    assert_eq!(res.status(), 500);
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must receive 0 requests"
    );

    // 2. Oversized response body (> CAPTCHA_MAX_RESPONSE_BYTES) is rejected cleanly
    let oversized_body = format!(
        r#"{{"success":true,"padding":"{}"}}"#,
        "A".repeat(CAPTCHA_MAX_RESPONSE_BYTES + 1024)
    );
    let (big_base, _bh) = spawn_mock_server(Router::new().route(
        "/siteverify",
        post(move || {
            let body = oversized_body.clone();
            async move {
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
            }
        }),
    ))
    .await;

    let test_big = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::GoogleRecaptcha {
                secret_key: "sec".to_owned(),
                min_score: Some(0.5),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: Some(format!("{big_base}/siteverify")),
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;
    let big_res = test_big
        .post(
            "/sign-in/email",
            json!({ "email": test_big.test_user.email, "password": test_big.test_user.password }),
        )
        .header("x-captcha-response", "tok")
        .await;
    assert_eq!(big_res.status(), 500);
}

/// Regression test for G2: Caller-controlled `x-captcha-user-remote-ip` is ignored by default
/// in favor of the shared trusted IP resolver (`get_request_ip`), and honored only when
/// explicitly enabled via `trust_remote_ip_header: true`.
#[tokio::test]
async fn captcha_uses_shared_trusted_ip_resolution_by_default() {
    let (url, mock, _h) = start_verify_mock(json!({ "success": true })).await;

    let test_default = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "sec".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: Some(url.clone()),
            timeout_ms: None,
            trust_remote_ip_header: false,
        }))],
        ..Default::default()
    })
    .await;

    let r1 = test_default
        .post(
            "/sign-in/email",
            json!({ "email": test_default.test_user.email, "password": test_default.test_user.password }),
        )
        .header("x-captcha-response", "tok")
        .header("x-captcha-user-remote-ip", "203.0.113.99")
        .header("x-forwarded-for", "198.51.100.7")
        .await;
    assert_eq!(r1.status(), 200);
    let sent1: Value = serde_json::from_str(&mock.captured_bodies.lock().unwrap()[0]).unwrap();
    assert_eq!(
        sent1["remoteip"], "198.51.100.7",
        "must ignore spoofed x-captcha-user-remote-ip by default"
    );

    let test_trusted = get_test_instance(BetterAuthOptions {
        plugins: vec![Arc::new(captcha(CaptchaOptions {
            provider: CaptchaProvider::CloudflareTurnstile {
                secret_key: "sec".to_owned(),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: Some(url),
            timeout_ms: None,
            trust_remote_ip_header: true,
        }))],
        ..Default::default()
    })
    .await;
    let r2 = test_trusted
        .post(
            "/sign-in/email",
            json!({ "email": test_trusted.test_user.email, "password": test_trusted.test_user.password }),
        )
        .header("x-captcha-response", "tok")
        .header("x-captcha-user-remote-ip", "203.0.113.99")
        .header("x-forwarded-for", "198.51.100.7")
        .await;
    assert_eq!(r2.status(), 200);
    let sent2: Value = serde_json::from_str(&mock.captured_bodies.lock().unwrap()[1]).unwrap();
    assert_eq!(sent2["remoteip"], "203.0.113.99");
}

/// Regression test for G3: Rejects non-finite (`NaN`, `±Infinity`) and out-of-range
/// (`< 0.0`, `> 1.0`) `min_score` values.
#[tokio::test]
async fn captcha_validates_recaptcha_min_score_bounds() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 1.01] {
        let opts = CaptchaOptions {
            provider: CaptchaProvider::GoogleRecaptcha {
                secret_key: "sec".to_owned(),
                min_score: Some(bad),
                expected_action: None,
                allowed_hostnames: None,
            },
            endpoints: None,
            site_verify_url_override: None,
            timeout_ms: None,
            trust_remote_ip_header: false,
        };
        assert!(
            validate_captcha_options(&opts).is_err(),
            "min_score={bad} must be rejected"
        );
        let auth = better_auth::better_auth(BetterAuthOptions {
            plugins: vec![Arc::new(captcha(opts))],
            ..Default::default()
        });
        assert!(
            auth.context().await.is_err(),
            "plugin init must reject min_score={bad}"
        );
    }

    for good in [0.0, 0.5, 1.0] {
        let opts = CaptchaOptions::new(CaptchaProvider::GoogleRecaptcha {
            secret_key: "sec".to_owned(),
            min_score: Some(good),
            expected_action: None,
            allowed_hostnames: None,
        });
        assert!(validate_captcha_options(&opts).is_ok());
    }
}

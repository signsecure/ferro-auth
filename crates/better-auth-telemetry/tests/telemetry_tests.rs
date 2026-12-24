//! Ported from `packages/telemetry/src/telemetry.test.ts`, plus local `axum`
//! mock server HTTP tests, opt-out (`DO_NOT_TRACK` / `BETTER_AUTH_TELEMETRY`),
//! debug mode, redirect protection, panic isolation, non-blocking init, and
//! secret-sanitization tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{any, post};
use axum::{Json, Router};
use better_auth_core::db::schema::{DBFieldAttribute, DBFieldType};
use better_auth_core::env::Env;
use better_auth_core::types::{
    AccountLinkingOptions, AccountOptions, AdvancedOptions, BetterAuthOptions, CookieOptions,
    CrossSubDomainCookies, IpAddressOptions, ModelOptions, OnApiErrorOptions, RateLimitOptions,
    TelemetryOptions as CoreTelemetryOptions, TrustedOrigins, TrustedProviders, UserOptions,
    VersionedSecret,
};
use better_auth_telemetry::{
    DetectionInfo, DetectorOverrides, ProjectIdResolver, REDACTED_VALUE, SystemInfo,
    TelemetryContext, TelemetryError, TelemetryEvent, TelemetryOptions, TrackCallback,
    compute_project_id, create_telemetry, create_telemetry_with_options,
    detect_system_info_with_env, get_telemetry_auth_config, is_telemetry_enabled,
    sanitize_anonymous_id, sanitize_base_url_for_hash, sanitize_payload, sanitize_telemetry_event,
};
use indexmap::IndexMap;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, mpsc};

const EVENT_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

fn empty_env() -> Env {
    Env::from_vars::<&str, &str>([])
}

fn mocked_detectors() -> DetectorOverrides {
    DetectorOverrides {
        runtime: Some(DetectionInfo {
            name: "node".to_owned(),
            version: Some("test".to_owned()),
        }),
        database: Some(Some(DetectionInfo {
            name: "postgresql".to_owned(),
            version: Some("1.0.0".to_owned()),
        })),
        framework: Some(Some(DetectionInfo {
            name: "next".to_owned(),
            version: Some("15.0.0".to_owned()),
        })),
        environment: Some("test".to_owned()),
        system_info: Some(json!({
            "deploymentVendor": null,
            "systemPlatform": "darwin",
            "systemRelease": "24.6.0",
            "systemArchitecture": "arm64",
            "cpuCount": 8,
            "cpuModel": "Apple M3",
            "cpuSpeed": 3200,
            "memory": 17_179_869_184_u64,
            "isDocker": false,
            "isTTY": true,
            "isWSL": false,
        })),
        package_manager: Some(Some(DetectionInfo {
            name: "pnpm".to_owned(),
            version: Some("9.0.0".to_owned()),
        })),
        project_id_resolver: Some(ProjectIdResolver::from_async(|_| async {
            Ok("anon-123".to_owned())
        })),
    }
}

type MockServerState = (
    Arc<Mutex<Vec<TelemetryEvent>>>,
    mpsc::UnboundedSender<TelemetryEvent>,
    StatusCode,
);

/// Starts an ephemeral local `axum` mock server returning `status` and
/// forwarding every received [`TelemetryEvent`] through a channel.
async fn spawn_mock_telemetry_server(
    status: StatusCode,
) -> (
    String,
    Arc<Mutex<Vec<TelemetryEvent>>>,
    mpsc::UnboundedReceiver<TelemetryEvent>,
) {
    let received: Arc<Mutex<Vec<TelemetryEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let (tx, rx) = mpsc::unbounded_channel();
    let state: MockServerState = (Arc::clone(&received), tx, status);

    async fn ingest(
        State((events, tx, status)): State<MockServerState>,
        Json(event): Json<TelemetryEvent>,
    ) -> StatusCode {
        events.lock().unwrap().push(event.clone());
        let _ = tx.send(event);
        status
    }

    let app = Router::new()
        .route("/telemetry", post(ingest))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (format!("http://{addr}/telemetry"), received, rx)
}

async fn recv_event(rx: &mut mpsc::UnboundedReceiver<TelemetryEvent>) -> TelemetryEvent {
    tokio::time::timeout(EVENT_WAIT_TIMEOUT, rx.recv())
        .await
        .expect("timed out waiting for telemetry event")
        .expect("telemetry event channel closed")
}

// =========================================================================
// Ported from `packages/telemetry/src/telemetry.test.ts` (plus L4 full-JSON fixture)
// =========================================================================

#[tokio::test]
async fn publishes_events_when_enabled() {
    let (tx, mut rx) = mpsc::unbounded_channel();

    let track = TrackCallback::from_async(move |event| {
        let tx = tx.clone();
        async move {
            let _ = tx.send(event);
            Ok(())
        }
    });

    let options = BetterAuthOptions {
        base_url: Some("http://localhost.com".into()), // shouldn't be tracked
        app_name: Some("test".to_owned()),             // shouldn't be tracked
        advanced: AdvancedOptions {
            cookie_prefix: Some("test".to_owned()), // shouldn't be tracked - should be true
            cross_sub_domain_cookies: Some(CrossSubDomainCookies {
                domain: Some(".test.com".to_owned()), // shouldn't be tracked - should be true
                enabled: true,
                additional_cookies: Vec::new(),
            }),
            ..Default::default()
        },
        telemetry: CoreTelemetryOptions {
            enabled: Some(true),
            debug: None,
        },
        ..Default::default()
    };

    create_telemetry(
        &options,
        Some(TelemetryContext {
            custom_track: Some(track),
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        }),
    )
    .await;

    let event = recv_event(&mut rx).await;

    // L4: Full-JSON fixture assertion verifying the exact init telemetry shape
    let expected = json!({
        "type": "init",
        "anonymousId": "anon-123",
        "payload": {
            "config": {
                "database": null,
                "adapter": null,
                "emailVerification": {
                    "sendVerificationEmail": false,
                    "sendOnSignUp": false,
                    "sendOnSignIn": false,
                    "autoSignInAfterVerification": false,
                    "expiresIn": null,
                    "beforeEmailVerification": false,
                    "afterEmailVerification": false,
                },
                "emailAndPassword": {
                    "enabled": false,
                    "disableSignUp": false,
                    "requireEmailVerification": false,
                    "maxPasswordLength": null,
                    "minPasswordLength": null,
                    "sendResetPassword": false,
                    "resetPasswordTokenExpiresIn": null,
                    "onPasswordReset": false,
                    "password": {
                        "hash": false,
                        "verify": false,
                    },
                    "autoSignIn": false,
                    "revokeSessionsOnPasswordReset": false,
                },
                "socialProviders": [],
                "plugins": null,
                "user": {
                    "modelName": false,
                    "fields": null,
                    "additionalFields": null,
                    "changeEmail": {
                        "enabled": null,
                        "sendChangeEmailConfirmation": false,
                    },
                },
                "verification": {
                    "modelName": false,
                    "disableCleanup": null,
                    "fields": null,
                },
                "session": {
                    "modelName": false,
                    "additionalFields": null,
                    "cookieCache": {
                        "enabled": null,
                        "maxAge": null,
                        "strategy": null,
                    },
                    "disableSessionRefresh": null,
                    "expiresIn": null,
                    "fields": null,
                    "freshAge": null,
                    "preserveSessionInDatabase": null,
                    "storeSessionInDatabase": null,
                    "updateAge": null,
                },
                "account": {
                    "modelName": false,
                    "fields": null,
                    "encryptOAuthTokens": null,
                    "updateAccountOnSignIn": null,
                    "accountLinking": {
                        "enabled": null,
                        "trustedProviders": null,
                        "updateUserInfoOnLink": null,
                        "allowUnlinkingAll": null,
                    },
                },
                "hooks": {
                    "after": false,
                    "before": false,
                },
                "secondaryStorage": false,
                "advanced": {
                    "cookiePrefix": true,
                    "cookies": false,
                    "crossSubDomainCookies": {
                        "domain": true,
                        "enabled": true,
                        "additionalCookies": null,
                    },
                    "database": {
                        "generateId": null,
                        "defaultFindManyLimit": null,
                    },
                    "useSecureCookies": null,
                    "ipAddress": {
                        "disableIpTracking": null,
                        "ipAddressHeaders": null,
                    },
                    "disableCSRFCheck": null,
                    "cookieAttributes": {
                        "expires": null,
                        "secure": null,
                        "sameSite": null,
                        "domain": false,
                        "path": false,
                        "httpOnly": null,
                    },
                },
                "trustedOrigins": null,
                "rateLimit": {
                    "storage": null,
                    "modelName": false,
                    "window": null,
                    "customStorage": false,
                    "enabled": null,
                    "max": null,
                },
                "onAPIError": {
                    "errorURL": false,
                    "onError": false,
                    "throw": null,
                },
                "logger": {
                    "disabled": null,
                    "level": null,
                    "log": false,
                },
                "databaseHooks": {
                    "user": {
                        "create": { "after": false, "before": false },
                        "update": { "after": false, "before": false },
                    },
                    "session": {
                        "create": { "after": false, "before": false },
                        "update": { "after": false, "before": false },
                    },
                    "account": {
                        "create": { "after": false, "before": false },
                        "update": { "after": false, "before": false },
                    },
                    "verification": {
                        "create": { "after": false, "before": false },
                        "update": { "after": false, "before": false },
                    },
                },
            },
            "runtime": { "name": "node", "version": "test" },
            "database": { "name": "postgresql", "version": "1.0.0" },
            "framework": { "name": "next", "version": "15.0.0" },
            "environment": "test",
            "systemInfo": {
                "deploymentVendor": null,
                "systemPlatform": "darwin",
                "systemRelease": "24.6.0",
                "systemArchitecture": "arm64",
                "cpuCount": 8,
                "cpuModel": "Apple M3",
                "cpuSpeed": 3200,
                "memory": 17_179_869_184_u64,
                "isDocker": false,
                "isTTY": true,
                "isWSL": false,
            },
            "packageManager": { "name": "pnpm", "version": "9.0.0" },
        },
    });

    assert_eq!(serde_json::to_value(&event).unwrap(), expected);

    // Ensure sensitive values were NOT leaked anywhere in the payload
    let serialized = serde_json::to_string(&event).unwrap();
    assert!(!serialized.contains("http://localhost.com"));
    assert!(!serialized.contains(".test.com"));
}

#[tokio::test]
async fn does_not_publish_when_disabled_via_env() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);

    let track = TrackCallback::from_async(move |_| {
        let calls = Arc::clone(&calls_clone);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    });

    let env = Env::from_vars([("BETTER_AUTH_TELEMETRY", "false")]);
    let options = BetterAuthOptions {
        base_url: Some("http://localhost".into()),
        ..Default::default()
    };

    let client = create_telemetry(
        &options,
        Some(TelemetryContext {
            custom_track: Some(track),
            skip_test_check: true,
            env: Some(env),
            ..Default::default()
        }),
    )
    .await;

    assert!(!client.is_enabled());
    client
        .publish(TelemetryEvent::new("custom", json!({})))
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn does_not_publish_when_disabled_via_option() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);

    let track = TrackCallback::from_async(move |_| {
        let calls = Arc::clone(&calls_clone);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    });

    let options = BetterAuthOptions {
        base_url: Some("http://localhost".into()),
        telemetry: CoreTelemetryOptions {
            enabled: Some(false),
            debug: None,
        },
        ..Default::default()
    };

    let client = create_telemetry(
        &options,
        Some(TelemetryContext {
            custom_track: Some(track),
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        }),
    )
    .await;

    assert!(!client.is_enabled());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn does_not_fail_when_track_throws_error() {
    let called = Arc::new(Notify::new());
    let called_clone = Arc::clone(&called);

    let track = TrackCallback::from_async(move |_| {
        let called = Arc::clone(&called_clone);
        async move {
            called.notify_one();
            Err(TelemetryError::Publish(
                "SENSITIVE_RAW_ERROR_DATA".to_owned(),
            ))
        }
    });

    let options = BetterAuthOptions {
        base_url: Some("http://localhost".into()),
        telemetry: CoreTelemetryOptions {
            enabled: Some(true),
            debug: None,
        },
        ..Default::default()
    };

    let client = create_telemetry(
        &options,
        Some(TelemetryContext {
            custom_track: Some(track),
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        }),
    )
    .await;

    tokio::time::timeout(EVENT_WAIT_TIMEOUT, called.notified())
        .await
        .expect("init callback should have been invoked");

    // Subsequent publish must also swallow errors safely
    client
        .publish(TelemetryEvent::new("test-event", json!({})))
        .await;
}

#[tokio::test]
async fn initializes_without_node_builtins_in_edge_like_env() {
    let (tx, mut rx) = mpsc::unbounded_channel();

    let track = TrackCallback::from_async(move |event| {
        let tx = tx.clone();
        async move {
            let _ = tx.send(event);
            Ok(())
        }
    });

    let options = BetterAuthOptions {
        base_url: Some("https://example.com".into()),
        telemetry: CoreTelemetryOptions {
            enabled: Some(true),
            debug: None,
        },
        ..Default::default()
    };

    let client = create_telemetry(
        &options,
        Some(TelemetryContext {
            custom_track: Some(track),
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        }),
    )
    .await;

    assert!(client.is_enabled());
    let event = recv_event(&mut rx).await;
    assert_eq!(event.event_type, "init");
}

#[tokio::test]
async fn returns_noop_publisher_when_endpoint_is_undefined() {
    let options = BetterAuthOptions {
        base_url: Some("http://localhost".into()),
        telemetry: CoreTelemetryOptions {
            enabled: Some(true),
            debug: None,
        },
        ..Default::default()
    };

    let client = create_telemetry(
        &options,
        Some(TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        }),
    )
    .await;

    assert!(!client.is_enabled());
    assert!(client.endpoint().is_none());

    // Must be a noop with zero network calls
    client
        .publish(TelemetryEvent::new("test-event", json!({ "test": "data" })))
        .await;
}

/// Ported from issue #12399 test: retries project ID generation on `publish`.
#[tokio::test]
async fn initializes_when_project_id_cannot_be_generated_yet() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);
    let first_attempt_done = Arc::new(Notify::new());
    let first_attempt_done_clone = Arc::clone(&first_attempt_done);

    let resolver = ProjectIdResolver::from_async(move |_| {
        let attempts = Arc::clone(&attempts_clone);
        let first_attempt_done = Arc::clone(&first_attempt_done_clone);
        async move {
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                first_attempt_done.notify_one();
                Err(TelemetryError::ProjectId(
                    "Disallowed operation called within global scope.".to_owned(),
                ))
            } else {
                Ok("anon-123".to_owned())
            }
        }
    });

    let events: Arc<Mutex<Vec<TelemetryEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_clone = Arc::clone(&events);
    let track = TrackCallback::from_async(move |event| {
        let events = Arc::clone(&events_clone);
        async move {
            events.lock().unwrap().push(event);
            Ok(())
        }
    });

    let options = BetterAuthOptions {
        telemetry: CoreTelemetryOptions {
            enabled: Some(true),
            debug: None,
        },
        ..Default::default()
    };

    let telemetry = create_telemetry(
        &options,
        Some(TelemetryContext {
            custom_track: Some(track),
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: DetectorOverrides {
                project_id_resolver: Some(resolver),
                ..Default::default()
            },
            ..Default::default()
        }),
    )
    .await;

    // Wait for the background init task to finish its failing attempt
    tokio::time::timeout(EVENT_WAIT_TIMEOUT, first_attempt_done.notified())
        .await
        .expect("first resolver attempt should run");
    tokio::task::yield_now().await;

    // Initial project ID failed -> init was skipped
    assert!(events.lock().unwrap().is_empty());

    // Subsequent publish retries project ID generation and succeeds
    telemetry
        .publish(TelemetryEvent::new("test-event", json!({})))
        .await;

    let captured = events.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0],
        TelemetryEvent {
            event_type: "test-event".to_owned(),
            anonymous_id: Some("anon-123".to_owned()),
            payload: json!({}),
        }
    );
}

// =========================================================================
// Additional Tests: Local Axum Mock Server, DO_NOT_TRACK, Debug Mode & Safety
// =========================================================================

#[tokio::test]
async fn publishes_init_and_custom_events_to_local_axum_mock_server() {
    let (endpoint, _received, mut rx) = spawn_mock_telemetry_server(StatusCode::OK).await;

    let telemetry = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        debug: Some(false),
        endpoint: Some(endpoint.clone()),
        auth_options: Some(BetterAuthOptions {
            base_url: Some("https://secret-app.internal".into()),
            ..Default::default()
        }),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;

    assert!(telemetry.is_enabled());
    assert_eq!(telemetry.endpoint(), Some(endpoint.as_str()));

    let init_event = recv_event(&mut rx).await;

    telemetry
        .publish(TelemetryEvent::new(
            "user_sign_up",
            json!({ "provider": "email" }),
        ))
        .await;

    let custom_event = recv_event(&mut rx).await;

    assert_eq!(init_event.event_type, "init");
    assert_eq!(custom_event.event_type, "user_sign_up");
    assert_eq!(custom_event.payload, json!({ "provider": "email" }));
    assert!(init_event.anonymous_id.is_some());
    assert_eq!(init_event.anonymous_id, custom_event.anonymous_id);

    // Deterministic SHA-256 hash matches compute_project_id and leaks no URL
    let expected_id = compute_project_id(Some("https://secret-app.internal"), None);
    assert_eq!(
        init_event.anonymous_id.as_deref(),
        Some(expected_id.as_str())
    );
    let body_json = serde_json::to_string(&[&init_event, &custom_event]).unwrap();
    assert!(!body_json.contains("secret-app.internal"));
}

#[tokio::test]
async fn debug_mode_logs_instead_of_sending_http_requests() {
    let (endpoint, received, _rx) = spawn_mock_telemetry_server(StatusCode::OK).await;

    let telemetry = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        debug: Some(true),
        endpoint: Some(endpoint),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;

    assert!(telemetry.is_enabled());
    assert!(telemetry.is_debug());

    telemetry
        .publish(TelemetryEvent::new("debug_event", json!({ "ok": true })))
        .await;

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Debug mode must never hit the HTTP endpoint
    assert!(received.lock().unwrap().is_empty());
}

#[tokio::test]
async fn handles_http_error_status_from_mock_server_gracefully() {
    let (endpoint, _received, mut rx) =
        spawn_mock_telemetry_server(StatusCode::INTERNAL_SERVER_ERROR).await;

    let telemetry = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        endpoint: Some(endpoint),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;

    let init_ev = recv_event(&mut rx).await;
    assert_eq!(init_ev.event_type, "init");

    telemetry
        .publish(TelemetryEvent::new("failing_http", json!({})))
        .await;

    let custom_ev = recv_event(&mut rx).await;
    assert_eq!(custom_ev.event_type, "failing_http");
}

#[tokio::test]
async fn respects_do_not_track_and_test_env_opt_out() {
    let (endpoint, received, _rx) = spawn_mock_telemetry_server(StatusCode::OK).await;

    // DO_NOT_TRACK=1 overrides enabled=true
    let dnt_client = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        endpoint: Some(endpoint.clone()),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(Env::from_vars([("DO_NOT_TRACK", "1")])),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    assert!(!dnt_client.is_enabled());
    dnt_client
        .publish(TelemetryEvent::new("should_not_send", json!({})))
        .await;

    // NODE_ENV=test disables telemetry when skip_test_check is false
    let test_env_client = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        endpoint: Some(endpoint),
        context: TelemetryContext {
            skip_test_check: false,
            env: Some(Env::from_vars([("NODE_ENV", "test")])),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    assert!(!test_env_client.is_enabled());
    test_env_client
        .publish(TelemetryEvent::new("should_not_send_in_test", json!({})))
        .await;

    assert!(received.lock().unwrap().is_empty());
}

// =========================================================================
// Review Finding Regression Tests (H1-H5, M1-M5, L3, L4)
// =========================================================================

#[tokio::test]
async fn h1_explicit_option_enabled_false_always_overrides_env() {
    let ctx = TelemetryContext {
        skip_test_check: true,
        ..Default::default()
    };

    let disabled_opts = BetterAuthOptions {
        telemetry: CoreTelemetryOptions {
            enabled: Some(false),
            debug: None,
        },
        ..Default::default()
    };
    assert!(!is_telemetry_enabled(
        &disabled_opts,
        &ctx,
        &Env::from_vars([("BETTER_AUTH_TELEMETRY", "1")]),
    ));
    assert!(!is_telemetry_enabled(
        &disabled_opts,
        &ctx,
        &Env::from_vars([("BETTER_AUTH_TELEMETRY", "true")]),
    ));

    // Conversely, BETTER_AUTH_TELEMETRY=0/false disables even when option is Some(true)
    let enabled_opts = BetterAuthOptions {
        telemetry: CoreTelemetryOptions {
            enabled: Some(true),
            debug: None,
        },
        ..Default::default()
    };
    assert!(!is_telemetry_enabled(
        &enabled_opts,
        &ctx,
        &Env::from_vars([("BETTER_AUTH_TELEMETRY", "0")]),
    ));
    assert!(!is_telemetry_enabled(
        &enabled_opts,
        &ctx,
        &Env::from_vars([("BETTER_AUTH_TELEMETRY", "false")]),
    ));

    // Unset option respects BETTER_AUTH_TELEMETRY=1
    let unset_opts = BetterAuthOptions::default();
    assert!(is_telemetry_enabled(
        &unset_opts,
        &ctx,
        &Env::from_vars([("BETTER_AUTH_TELEMETRY", "1")]),
    ));

    // End-to-end: create_telemetry with enabled=Some(false) and BETTER_AUTH_TELEMETRY=1 sends zero events
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = Arc::clone(&calls);
    let client = create_telemetry(
        &disabled_opts,
        Some(TelemetryContext {
            custom_track: Some(TrackCallback::from_async(move |_| {
                let calls = Arc::clone(&calls_clone);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })),
            skip_test_check: true,
            env: Some(Env::from_vars([("BETTER_AUTH_TELEMETRY", "1")])),
            ..Default::default()
        }),
    )
    .await;
    assert!(!client.is_enabled());
    client
        .publish(TelemetryEvent::new("blocked", json!({})))
        .await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn h2_recursive_payload_sanitization_before_all_sinks() {
    let payload_with_secrets = json!({
        "safe": "visible-value",
        "password": "SENTINEL_PASSWORD_1",
        "secret": "SENTINEL_SECRET_2",
        "token": "SENTINEL_TOKEN_3",
        "apiKey": "SENTINEL_APIKEY_4",
        "API_KEY": "SENTINEL_API_KEY_5",
        "Authorization": "Bearer SENTINEL_AUTH_6",
        "Cookie": "sid=SENTINEL_COOKIE_7",
        "credentials": {
            "username": "SENTINEL_CRED_USER_8",
            "pass": "SENTINEL_CRED_PASS_9",
        },
        "sentryDsn": "https://pub:SENTINEL_DSN_10@sentry.io/42",
        "connectionString": "postgres://admin:SENTINEL_CONN_11@db.internal:5432/prod",
        "privateKey": "SENTINEL_PRIVKEY_12",
        "nested": {
            "deep": [
                {
                    "ok": 42,
                    "access_token": "SENTINEL_NESTED_TOKEN_13",
                    "rawNote": "failed connecting to redis://default:SENTINEL_INLINE_URL_14@cache.internal:6379/0",
                    "plainUrl": "https://docs.better-auth.com/guide",
                }
            ]
        },
        "authStringUnderSafeKey": "Bearer SENTINEL_BEARER_15",
    });

    let sentinels = [
        "SENTINEL_PASSWORD_1",
        "SENTINEL_SECRET_2",
        "SENTINEL_TOKEN_3",
        "SENTINEL_APIKEY_4",
        "SENTINEL_API_KEY_5",
        "SENTINEL_AUTH_6",
        "SENTINEL_COOKIE_7",
        "SENTINEL_CRED_USER_8",
        "SENTINEL_CRED_PASS_9",
        "SENTINEL_DSN_10",
        "SENTINEL_CONN_11",
        "SENTINEL_PRIVKEY_12",
        "SENTINEL_NESTED_TOKEN_13",
        "SENTINEL_INLINE_URL_14",
        "SENTINEL_BEARER_15",
    ];

    // 1. Direct sanitize_payload / sanitize_telemetry_event boundary
    let sanitized_direct = sanitize_payload(payload_with_secrets.clone());
    assert_eq!(sanitized_direct["safe"], "visible-value");
    assert_eq!(sanitized_direct["password"], REDACTED_VALUE);
    assert_eq!(sanitized_direct["credentials"], REDACTED_VALUE);
    assert_eq!(sanitized_direct["nested"]["deep"][0]["ok"], 42);
    assert_eq!(
        sanitized_direct["nested"]["deep"][0]["access_token"],
        REDACTED_VALUE
    );
    assert_eq!(
        sanitized_direct["nested"]["deep"][0]["rawNote"],
        REDACTED_VALUE
    );
    assert_eq!(
        sanitized_direct["nested"]["deep"][0]["plainUrl"],
        "https://docs.better-auth.com/guide"
    );
    assert_eq!(sanitized_direct["authStringUnderSafeKey"], REDACTED_VALUE);

    // 2. Custom callback sink receives sanitized payload
    let (tx, mut rx) = mpsc::unbounded_channel();
    let client = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        publish: Some(TrackCallback::from_async(move |event| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(event);
                Ok(())
            }
        })),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    let _init = recv_event(&mut rx).await;

    client
        .publish(TelemetryEvent::new(
            "secret_test",
            payload_with_secrets.clone(),
        ))
        .await;
    let received_cb = recv_event(&mut rx).await;
    let cb_json = serde_json::to_string(&received_cb).unwrap();
    for sentinel in sentinels {
        assert!(
            !cb_json.contains(sentinel),
            "custom callback leaked sentinel {sentinel}: {cb_json}"
        );
    }

    // 3. HTTP sink receives sanitized payload
    let (endpoint, _received, mut http_rx) = spawn_mock_telemetry_server(StatusCode::OK).await;
    let http_client = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        endpoint: Some(endpoint),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    let _http_init = recv_event(&mut http_rx).await;

    http_client
        .publish(TelemetryEvent::new(
            "secret_http_test",
            payload_with_secrets,
        ))
        .await;
    let received_http = recv_event(&mut http_rx).await;
    let http_json = serde_json::to_string(&received_http).unwrap();
    for sentinel in sentinels {
        assert!(
            !http_json.contains(sentinel),
            "HTTP sink leaked sentinel {sentinel}: {http_json}"
        );
    }

    // 4. sanitize_telemetry_event also sanitizes credential-bearing anonymous_id
    let sanitized_ev = sanitize_telemetry_event(TelemetryEvent {
        event_type: "debug_check".to_owned(),
        anonymous_id: Some("https://user:SENTINEL_ANON_PASS@corp.internal?k=1".to_owned()),
        payload: json!({ "password": "SENTINEL_DEBUG_PASS" }),
    });
    let ev_json = serde_json::to_string(&sanitized_ev).unwrap();
    assert!(!ev_json.contains("SENTINEL_ANON_PASS"));
    assert!(!ev_json.contains("SENTINEL_DEBUG_PASS"));
    assert!(!ev_json.contains("corp.internal"));
}

#[tokio::test]
async fn h3_auth_config_detector_never_leaks_unrestricted_user_strings() {
    let secret_sentinel = "SUPER_SECRET_KEY_DO_NOT_LEAK_12345";
    let mut user_fields = IndexMap::new();
    user_fields.insert("email".to_owned(), "SENTINEL_USER_COL_EMAIL".to_owned());

    let mut additional_fields = IndexMap::new();
    additional_fields.insert(
        "SENTINEL_ADDITIONAL_FIELD_NAME".to_owned(),
        DBFieldAttribute {
            field_type: DBFieldType::Enum(vec![
                "SENTINEL_ENUM_VAL_A".to_owned(),
                "SENTINEL_ENUM_VAL_B".to_owned(),
            ]),
            required: Some(true),
            unique: Some(true),
            ..Default::default()
        },
    );

    let options = BetterAuthOptions {
        app_name: Some("MyPrivateApp".to_owned()),
        base_url: Some("https://private.corp.example".into()),
        secret: Some(secret_sentinel.to_owned()),
        secrets: Some(vec![VersionedSecret {
            version: 1,
            value: "ROTATED_SECRET_999".to_owned(),
        }]),
        trusted_origins: Some(TrustedOrigins::Static(vec![
            "https://origin-a.example".to_owned(),
            "https://origin-b.example".to_owned(),
        ])),
        user: UserOptions {
            model: ModelOptions {
                model_name: Some("SENTINEL_USERS_TABLE".to_owned()),
                fields: user_fields,
                additional_fields,
            },
            ..Default::default()
        },
        account: AccountOptions {
            account_linking: AccountLinkingOptions {
                enabled: Some(true),
                trusted_providers: Some(TrustedProviders::Static(vec![
                    "SENTINEL_TRUSTED_PROVIDER".to_owned(),
                ])),
                ..Default::default()
            },
            ..Default::default()
        },
        rate_limit: RateLimitOptions {
            model_name: Some("SENTINEL_RATE_LIMIT_TABLE".to_owned()),
            ..Default::default()
        },
        on_api_error: OnApiErrorOptions {
            error_url: Some(
                "https://user:SENTINEL_ERR_PASS@internal.corp/error?token=SENTINEL_ERR_TOK"
                    .to_owned(),
            ),
            ..Default::default()
        },
        advanced: AdvancedOptions {
            cookie_prefix: Some("secret-prefix".to_owned()),
            cross_sub_domain_cookies: Some(CrossSubDomainCookies {
                enabled: true,
                domain: Some(".private.corp.example".to_owned()),
                additional_cookies: vec!["SENTINEL_COOKIE_NAME".to_owned()],
            }),
            default_cookie_attributes: Some(CookieOptions {
                domain: Some("cookie.private.corp.example".to_owned()),
                path: Some("/SENTINEL_TENANT_PATH".to_owned()),
                secure: Some(true),
                http_only: Some(true),
                ..Default::default()
            }),
            ip_address: IpAddressOptions {
                disable_ip_tracking: Some(false),
                ip_address_headers: Some(vec!["X-SENTINEL-IP-HEADER".to_owned()]),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    // Unsafe connection string and arbitrary adapter string MUST be rejected
    let unsafe_ctx = TelemetryContext {
        database: Some("postgres://admin:SENTINEL_DB_PASS@db.internal:5432/prod".to_owned()),
        adapter: Some("SENTINEL_ARBITRARY_ADAPTER_STRING".to_owned()),
        ..Default::default()
    };

    let config: Value = get_telemetry_auth_config(&options, Some(&unsafe_ctx)).await;

    assert!(config["database"].is_null());
    assert!(config["adapter"].is_null());
    assert_eq!(config["trustedOrigins"], 2);
    assert_eq!(config["user"]["modelName"], true);
    assert_eq!(config["user"]["fields"], 1);
    assert_eq!(
        config["user"]["additionalFields"],
        json!({
            "count": 1,
            "hasRequired": true,
            "hasReturned": false,
            "hasInput": false,
            "hasUnique": true,
            "hasIndex": false,
        })
    );
    assert_eq!(config["account"]["accountLinking"]["trustedProviders"], 1);
    assert_eq!(config["rateLimit"]["modelName"], true);
    assert_eq!(config["onAPIError"]["errorURL"], true);
    assert_eq!(config["advanced"]["cookiePrefix"], true);
    assert_eq!(config["advanced"]["crossSubDomainCookies"]["domain"], true);
    assert_eq!(
        config["advanced"]["crossSubDomainCookies"]["additionalCookies"],
        1
    );
    assert_eq!(config["advanced"]["cookieAttributes"]["domain"], true);
    assert_eq!(config["advanced"]["cookieAttributes"]["path"], true);
    assert_eq!(config["advanced"]["ipAddress"]["ipAddressHeaders"], 1);

    let serialized = serde_json::to_string(&config).unwrap();
    for forbidden in [
        secret_sentinel,
        "ROTATED_SECRET_999",
        "MyPrivateApp",
        "private.corp.example",
        "origin-a.example",
        "origin-b.example",
        "secret-prefix",
        "cookie.private.corp.example",
        "SENTINEL_USERS_TABLE",
        "SENTINEL_USER_COL_EMAIL",
        "SENTINEL_ADDITIONAL_FIELD_NAME",
        "SENTINEL_ENUM_VAL_A",
        "SENTINEL_ENUM_VAL_B",
        "SENTINEL_TRUSTED_PROVIDER",
        "SENTINEL_RATE_LIMIT_TABLE",
        "SENTINEL_ERR_PASS",
        "SENTINEL_ERR_TOK",
        "SENTINEL_COOKIE_NAME",
        "SENTINEL_TENANT_PATH",
        "X-SENTINEL-IP-HEADER",
        "SENTINEL_DB_PASS",
        "SENTINEL_ARBITRARY_ADAPTER_STRING",
        "db.internal",
        "internal.corp",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "telemetry config leaked forbidden value `{forbidden}`: {serialized}"
        );
    }

    // Known safe database/adapter names are accepted
    let safe_ctx = TelemetryContext {
        database: Some("pg".to_owned()),
        adapter: Some("prisma".to_owned()),
        ..Default::default()
    };
    let safe_config = get_telemetry_auth_config(&options, Some(&safe_ctx)).await;
    assert_eq!(safe_config["database"], "postgresql");
    assert_eq!(safe_config["adapter"], "prisma");
}

#[tokio::test]
async fn h5_http_client_does_not_follow_307_or_302_redirects() {
    // Target server that must receive ZERO requests
    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&target_hits);

    let target_app = Router::new().route(
        "/steal",
        any(move || {
            let hits = Arc::clone(&target_hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        }),
    );
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });

    // Redirecting server returning 307 and 302 pointing to target server
    let redirect_hits = Arc::new(AtomicUsize::new(0));
    let redirect_notify = Arc::new(Notify::new());
    let location_307 = format!("http://{target_addr}/steal");
    let location_302 = location_307.clone();

    let hits_307 = Arc::clone(&redirect_hits);
    let notify_307 = Arc::clone(&redirect_notify);
    let hits_302 = Arc::clone(&redirect_hits);
    let notify_302 = Arc::clone(&redirect_notify);

    let redirect_app = Router::new()
        .route(
            "/redirect-307",
            post(move || {
                let loc = location_307.clone();
                let hits = Arc::clone(&hits_307);
                let notify = Arc::clone(&notify_307);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    notify.notify_one();
                    (
                        StatusCode::TEMPORARY_REDIRECT,
                        [(header::LOCATION, HeaderValue::from_str(&loc).unwrap())],
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/redirect-302",
            post(move || {
                let loc = location_302.clone();
                let hits = Arc::clone(&hits_302);
                let notify = Arc::clone(&notify_302);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    notify.notify_one();
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, HeaderValue::from_str(&loc).unwrap())],
                    )
                        .into_response()
                }
            }),
        );

    let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_app).await;
    });

    // Test 307 Temporary Redirect
    let client_307 = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        endpoint: Some(format!("http://{redirect_addr}/redirect-307")),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    tokio::time::timeout(EVENT_WAIT_TIMEOUT, redirect_notify.notified())
        .await
        .expect("307 init request should hit redirect server");
    client_307
        .publish(TelemetryEvent::new("after_307", json!({})))
        .await;

    // Test 302 Found
    let client_302 = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        endpoint: Some(format!("http://{redirect_addr}/redirect-302")),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    tokio::time::timeout(EVENT_WAIT_TIMEOUT, redirect_notify.notified())
        .await
        .expect("302 init request should hit redirect server");
    client_302
        .publish(TelemetryEvent::new("after_302", json!({})))
        .await;

    assert!(redirect_hits.load(Ordering::SeqCst) >= 4);
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target server must receive ZERO requests"
    );
}

#[tokio::test]
async fn m1_debug_impl_redacts_endpoint_and_errors_have_bounded_categories() {
    let client = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(false),
        endpoint: Some(
            "https://user:SECRET_ENDPOINT_PASS@telemetry.internal/ingest?api_key=SECRET_QUERY"
                .to_owned(),
        ),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;

    let debug_str = format!("{client:?}");
    assert!(debug_str.contains(REDACTED_VALUE));
    assert!(!debug_str.contains("SECRET_ENDPOINT_PASS"));
    assert!(!debug_str.contains("SECRET_QUERY"));
    assert!(!debug_str.contains("telemetry.internal"));

    assert_eq!(
        TelemetryError::ProjectId("raw secret".to_owned()).category(),
        "project_id_error"
    );
    assert_eq!(
        TelemetryError::Publish("raw secret".to_owned()).category(),
        "publish_error"
    );
    assert_eq!(
        TelemetryError::Http("raw secret".to_owned()).category(),
        "http_error"
    );
}

#[tokio::test]
async fn m2_project_id_strips_url_credentials_and_sanitizes_custom_resolver_output() {
    let clean = "https://example.com/auth";
    let with_creds = "https://alice:SUPER_SECRET_PASS@example.com/auth?token=SECRET_Q#frag";
    assert_eq!(sanitize_base_url_for_hash(with_creds), clean);
    assert_eq!(
        compute_project_id(Some(with_creds), Some("my-app")),
        compute_project_id(Some(clean), Some("my-app"))
    );

    // Root origin with or without trailing slash and creds hashes identically
    assert_eq!(
        compute_project_id(Some("https://user:pass@example.com/?k=v#frag"), None),
        compute_project_id(Some("https://example.com"), None)
    );

    // Custom resolver returning a credential-bearing URL is sanitized/hashed
    let unsafe_resolver_out = "https://admin:SECRET_RESOLVER_PASS@internal.corp/app?key=123";
    let sanitized = sanitize_anonymous_id(unsafe_resolver_out);
    assert!(!sanitized.contains("SECRET_RESOLVER_PASS"));
    assert!(!sanitized.contains("internal.corp"));
    assert_eq!(sanitized.len(), 44);

    // End-to-end check with TelemetryClient
    let (tx, mut rx) = mpsc::unbounded_channel();
    let client = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        publish: Some(TrackCallback::from_async(move |ev| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(ev);
                Ok(())
            }
        })),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: DetectorOverrides {
                project_id_resolver: Some(ProjectIdResolver::from_async(|_| async {
                    Ok("https://admin:SECRET_RESOLVER_PASS@internal.corp/app?key=123".to_owned())
                })),
                ..mocked_detectors()
            },
            ..Default::default()
        },
        ..Default::default()
    })
    .await;

    let init_ev = recv_event(&mut rx).await;
    let anon = init_ev.anonymous_id.as_deref().unwrap();
    assert!(!anon.contains("SECRET_RESOLVER_PASS"));
    assert!(!anon.contains("internal.corp"));
    assert_eq!(client.anonymous_id().as_deref(), Some(anon));
}

#[tokio::test]
async fn m4_create_telemetry_is_non_blocking_on_hung_callback() {
    let release = Arc::new(Notify::new());
    let release_clone = Arc::clone(&release);
    let started = Arc::new(Notify::new());
    let started_clone = Arc::clone(&started);

    let hung_track = TrackCallback::from_async(move |_| {
        let release = Arc::clone(&release_clone);
        let started = Arc::clone(&started_clone);
        async move {
            started.notify_one();
            release.notified().await;
            Ok(())
        }
    });

    let begin = Instant::now();
    let client = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        publish: Some(hung_track),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    let elapsed = begin.elapsed();

    assert!(client.is_enabled());
    assert!(
        elapsed < Duration::from_millis(250),
        "create_telemetry blocked for {elapsed:?} on hung callback"
    );

    // Ensure the background task actually ran and then unblock it cleanly
    tokio::time::timeout(EVENT_WAIT_TIMEOUT, started.notified())
        .await
        .expect("background init should invoke custom_track");
    release.notify_one();
}

#[tokio::test]
async fn m5_panicking_callbacks_and_resolvers_are_caught_safely() {
    // 1. Async panic inside TrackCallback future
    let async_panic_track = TrackCallback::from_async(|_| async {
        panic!("async track boom");
    });
    let client_async = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        publish: Some(async_panic_track),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    client_async
        .publish(TelemetryEvent::new("panic_async", json!({})))
        .await;

    // 2. Sync panic inside TrackCallback closure creation (before returning future)
    let sync_panic_track =
        TrackCallback::from_async(|_| -> std::future::Ready<Result<(), TelemetryError>> {
            panic!("sync track boom");
        });
    let client_sync = create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        publish: Some(sync_panic_track),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        },
        ..Default::default()
    })
    .await;
    client_sync
        .publish(TelemetryEvent::new("panic_sync", json!({})))
        .await;

    // 3. Sync and async panics inside ProjectIdResolver
    let sync_panic_resolver =
        ProjectIdResolver::from_async(|_| -> std::future::Ready<Result<String, TelemetryError>> {
            panic!("sync resolver boom");
        });
    let err = sync_panic_resolver.call(None).await.unwrap_err();
    assert_eq!(err.category(), "project_id_error");

    let async_panic_resolver = ProjectIdResolver::from_async(|_| async {
        panic!("async resolver boom");
    });
    let err = async_panic_resolver.call(None).await.unwrap_err();
    assert_eq!(err.category(), "project_id_error");
}

#[test]
fn m5_no_tokio_runtime_does_not_panic_and_try_generate_id_succeeds() {
    // Running outside a Tokio runtime must NEVER panic
    let client = futures::executor::block_on(create_telemetry_with_options(TelemetryOptions {
        enabled: Some(true),
        publish: Some(TrackCallback::from_async(|_| async { Ok(()) })),
        context: TelemetryContext {
            skip_test_check: true,
            env: Some(empty_env()),
            detectors: mocked_detectors(),
            ..Default::default()
        },
        ..Default::default()
    }));
    assert!(client.is_enabled());
    client.publish_background(TelemetryEvent::new("outside_runtime", json!({})));

    // Fallible CSPRNG ID generation produces valid 32-char alphanumeric IDs
    let id = better_auth_telemetry::utils::id::try_generate_id(Some(32)).unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| b.is_ascii_alphanumeric()));
}

#[test]
fn l3_unknown_deployment_vendor_serializes_as_null() {
    let info: SystemInfo = detect_system_info_with_env(&empty_env());
    assert_eq!(info.deployment_vendor, None);

    let val = serde_json::to_value(&info).unwrap();
    let obj = val.as_object().unwrap();
    assert!(
        obj.contains_key("deploymentVendor"),
        "deploymentVendor key must be present (not skipped): {val}"
    );
    assert!(obj["deploymentVendor"].is_null());
}

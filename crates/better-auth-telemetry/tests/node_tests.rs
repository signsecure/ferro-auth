//! Ported from `packages/telemetry/src/node.test.ts`, plus filesystem-backed
//! `package.json`, database, framework, project ID, version sanitization (H4),
//! disabled-detector gating (M3), and native system info tests.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use better_auth_core::env::Env;
use better_auth_core::types::{BetterAuthOptions, TelemetryOptions as CoreTelemetryOptions};
use better_auth_telemetry::node::{
    create_telemetry, create_telemetry_in, detect_system_info_with_env,
};
use better_auth_telemetry::utils::package_json::{get_package_version_in, sanitize_version};
use better_auth_telemetry::{
    DetectorOverrides, ProjectIdResolver, TelemetryContext, TelemetryError, TelemetryEvent,
    TrackCallback, compute_project_id, detect_database_in, detect_framework_in, get_project_id_in,
};
use serde_json::json;
use tokio::sync::{Notify, mpsc};

const EVENT_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Ported from `packages/telemetry/src/node.test.ts` (issue #12399).
#[tokio::test]
async fn node_initializes_when_project_id_cannot_be_generated_yet() {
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
            env: Some(Env::from_vars::<&str, &str>([])),
            detectors: DetectorOverrides {
                project_id_resolver: Some(resolver),
                ..Default::default()
            },
            ..Default::default()
        }),
    )
    .await;

    tokio::time::timeout(EVENT_WAIT_TIMEOUT, first_attempt_done.notified())
        .await
        .expect("first resolver attempt should run");
    tokio::task::yield_now().await;

    assert!(events.lock().unwrap().is_empty());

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

#[tokio::test]
async fn node_detects_database_framework_and_deterministic_project_id_from_package_json() {
    let temp_root = std::env::temp_dir().join(format!(
        "better-auth-telemetry-test-{}",
        better_auth_utils::generate_id(Some(12))
    ));
    let node_modules_pg = temp_root.join("node_modules").join("pg");
    tokio::fs::create_dir_all(&node_modules_pg).await.unwrap();

    tokio::fs::write(
        temp_root.join("package.json"),
        r#"{
            "name": "acme-auth-app",
            "dependencies": {
                "pg": "^8.12.0",
                "next": "15.1.0"
            }
        }"#,
    )
    .await
    .unwrap();
    tokio::fs::write(
        node_modules_pg.join("package.json"),
        r#"{ "name": "pg", "version": "8.13.1" }"#,
    )
    .await
    .unwrap();

    let db = detect_database_in(&temp_root).await.unwrap();
    assert_eq!(db.name, "postgresql");
    assert_eq!(db.version.as_deref(), Some("8.13.1"));

    let fw = detect_framework_in(&temp_root).await.unwrap();
    assert_eq!(fw.name, "next");
    assert_eq!(fw.version.as_deref(), Some("15.1.0"));

    let id = get_project_id_in(Some("https://acme.test"), Some(&temp_root)).await;
    assert_eq!(
        id,
        compute_project_id(Some("https://acme.test"), Some("acme-auth-app"))
    );
    assert!(!id.contains("acme-auth-app"));
    assert!(!id.contains("acme.test"));

    // End-to-end node::create_telemetry_in picks up fs detectors and system info
    let (tx, mut rx) = mpsc::unbounded_channel();
    let track = TrackCallback::from_async(move |event| {
        let tx = tx.clone();
        async move {
            let _ = tx.send(event);
            Ok(())
        }
    });

    let options = BetterAuthOptions {
        base_url: Some("https://acme.test".into()),
        telemetry: CoreTelemetryOptions {
            enabled: Some(true),
            debug: None,
        },
        ..Default::default()
    };

    create_telemetry_in(
        &options,
        Some(TelemetryContext {
            custom_track: Some(track),
            skip_test_check: true,
            env: Some(Env::from_vars([("VERCEL", "1")])),
            ..Default::default()
        }),
        Some(temp_root.clone()),
    )
    .await;

    let event = tokio::time::timeout(EVENT_WAIT_TIMEOUT, rx.recv())
        .await
        .expect("timed out waiting for node init event")
        .expect("channel closed");

    assert_eq!(event.anonymous_id.as_deref(), Some(id.as_str()));
    assert_eq!(event.payload["database"]["name"], "postgresql");
    assert_eq!(event.payload["database"]["version"], "8.13.1");
    assert_eq!(event.payload["framework"]["name"], "next");
    assert_eq!(event.payload["framework"]["version"], "15.1.0");
    assert_eq!(event.payload["systemInfo"]["deploymentVendor"], "vercel");
    assert_eq!(
        event.payload["systemInfo"]["systemPlatform"],
        std::env::consts::OS
    );

    let _ = tokio::fs::remove_dir_all(&temp_root).await;
}

#[tokio::test]
async fn h4_rejects_git_urls_paths_and_credential_specs_in_package_versions() {
    // Safe semver/range versions pass
    for safe in [
        "8.13.1",
        "^8.12.0",
        "~15.1.0-canary.1",
        ">=1.0.0 <2.0.0",
        "v22.12.0",
        "1.2.3+build.45",
        "*",
    ] {
        assert_eq!(sanitize_version(safe).as_deref(), Some(safe));
    }

    // Unsafe specs (Git URLs, credentials, filesystem paths, query/fragment, aliases) return None
    for unsafe_spec in [
        "git+https://user:TOKEN@github.com/org/private-repo.git",
        "https://registry.internal.corp/pg-8.12.0.tgz?token=SECRET",
        "file:../secret-internal-pkg",
        "file:///Users/alice/secret",
        "../local/path",
        r"C:\Users\alice\secret-pkg",
        "github:org/private-repo#secret-branch",
        "npm:@private-org/pg@1.0.0",
        "1.0.0?token=xyz",
        "1.0.0#secret",
        "workspace:*",
        "",
        "   ",
    ] {
        assert_eq!(
            sanitize_version(unsafe_spec),
            None,
            "unsafe version spec should be rejected: {unsafe_spec}"
        );
    }

    // End-to-end package.json detection returns None for credential/URL/path dependency specs
    let temp_root = std::env::temp_dir().join(format!(
        "better-auth-telemetry-h4-{}",
        better_auth_utils::generate_id(Some(12))
    ));
    tokio::fs::create_dir_all(&temp_root).await.unwrap();
    tokio::fs::write(
        temp_root.join("package.json"),
        r#"{
            "name": "unsafe-specs-app",
            "dependencies": {
                "pg": "git+https://user:SECRET_TOKEN@github.com/acme/pg-fork.git",
                "next": "file:../private/next-fork",
                "hono": "https://user:PASS@corp.internal/hono.tgz?auth=1"
            }
        }"#,
    )
    .await
    .unwrap();

    assert_eq!(get_package_version_in(&temp_root, "pg").await, None);
    assert_eq!(detect_database_in(&temp_root).await, None);
    assert_eq!(detect_framework_in(&temp_root).await, None);

    let _ = tokio::fs::remove_dir_all(&temp_root).await;
}

#[tokio::test]
async fn m3_disabled_native_telemetry_performs_no_detector_or_resolver_work() {
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let resolver_calls_clone = Arc::clone(&resolver_calls);
    let track_calls = Arc::new(AtomicUsize::new(0));
    let track_calls_clone = Arc::clone(&track_calls);

    let options = BetterAuthOptions {
        telemetry: CoreTelemetryOptions {
            enabled: Some(false),
            debug: None,
        },
        ..Default::default()
    };

    let client = create_telemetry_in(
        &options,
        Some(TelemetryContext {
            custom_track: Some(TrackCallback::from_async(move |_| {
                let c = Arc::clone(&track_calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })),
            skip_test_check: true,
            env: Some(Env::from_vars([("BETTER_AUTH_TELEMETRY", "1")])),
            detectors: DetectorOverrides {
                project_id_resolver: Some(ProjectIdResolver::from_async(move |_| {
                    let c = Arc::clone(&resolver_calls_clone);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Ok("should-not-run".to_owned())
                    }
                })),
                ..Default::default()
            },
            ..Default::default()
        }),
        Some(std::env::temp_dir()),
    )
    .await;

    assert!(!client.is_enabled());
    assert!(client.anonymous_id().is_none());
    assert_eq!(resolver_calls.load(Ordering::SeqCst), 0);
    assert_eq!(track_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn native_system_info_reports_platform_arch_and_vendor() {
    let info = detect_system_info_with_env(&Env::from_vars([("FLY_APP_NAME", "my-app")]));
    assert_eq!(info.deployment_vendor.as_deref(), Some("fly-io"));
    assert_eq!(info.system_platform.as_deref(), Some(std::env::consts::OS));
    assert_eq!(
        info.system_architecture.as_deref(),
        Some(std::env::consts::ARCH)
    );
    assert!(info.cpu_count.unwrap_or(0) >= 1);

    // L3: unknown vendor serializes as null, not skipped
    let unknown = detect_system_info_with_env(&Env::from_vars::<&str, &str>([]));
    let json_val = serde_json::to_value(&unknown).unwrap();
    assert!(
        json_val
            .as_object()
            .unwrap()
            .contains_key("deploymentVendor")
    );
    assert!(json_val["deploymentVendor"].is_null());
}

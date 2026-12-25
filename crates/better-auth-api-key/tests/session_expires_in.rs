//! Ported from `.upstream/better-auth/packages/api-key/src/session-expires-in.test.ts`.

use better_auth::api::ApiInput;
use better_auth::test_utils::get_test_instance;
use better_auth_api_key::{ApiKeyConfigurationOptions, api_key};
use better_auth_core::types::BetterAuthOptions;
use chrono::{DateTime, Utc};
use http::{HeaderMap, HeaderValue};
use serde_json::json;

#[tokio::test]
async fn uses_session_expires_in_as_seconds_for_a_key_with_no_expires_at() {
    let expires_in_seconds: i64 = 60 * 60;
    let mut options = BetterAuthOptions::default();
    options.session.expires_in = Some(expires_in_seconds);
    options.plugins.push(api_key(ApiKeyConfigurationOptions {
        enable_session_for_api_keys: Some(true),
        ..Default::default()
    }));

    let instance = get_test_instance(options).await;
    let signed_in = instance.sign_in_with_test_user().await;

    let created = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({ "userId": signed_in.user_id() })),
        )
        .await
        .expect("createApiKey succeeds")
        .into_json();
    assert!(created["expiresAt"].is_null());

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-api-key",
        HeaderValue::from_str(created["key"].as_str().unwrap()).unwrap(),
    );

    let before = Utc::now();
    let session = instance
        .call("getSession", ApiInput::new().headers(headers))
        .await
        .expect("getSession succeeds")
        .into_json();
    assert!(session["session"].is_object());

    let expires_at_str = session["session"]["expiresAt"].as_str().unwrap();
    let expires_at = DateTime::parse_from_rfc3339(expires_at_str)
        .unwrap()
        .with_timezone(&Utc);
    let ttl_ms = (expires_at - before).num_milliseconds();

    // session.expiresIn is in seconds (3600s = 3,600,000ms). Treating it as ms yields ~3.6s.
    assert!(
        ttl_ms > 30 * 60 * 1000,
        "expected ttl_ms > 30 min, got {ttl_ms}"
    );
    assert!(
        ttl_ms < 2 * expires_in_seconds * 1000,
        "expected ttl_ms < 2h, got {ttl_ms}"
    );
}

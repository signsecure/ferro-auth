//! Security audit regression tests for `better-auth-api-key` (M5, L2, L7).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use better_auth::api::ApiInput;
use better_auth::test_utils::get_test_instance;
use better_auth_api_key::rate_limit::{RateLimitDecision, evaluate_rate_limit};
use better_auth_api_key::{
    API_KEY_ERROR_CODES, API_KEY_TABLE_NAME, ApiKey, ApiKeyConfigurationOptions, ApiKeyStorageMode,
    PredefinedApiKeyOptions, RateLimitOptions, api_key,
};
use better_auth_core::db::adapter::{UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue, SecondaryStorage};
use better_auth_core::error::Result;
use better_auth_core::types::BetterAuthOptions;
use chrono::Utc;
use serde_json::json;

#[derive(Default)]
struct InMemorySecondaryStorage {
    store: Mutex<HashMap<String, String>>,
}

#[async_trait]
impl SecondaryStorage for InMemorySecondaryStorage {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        Ok(self.store.lock().unwrap().get(key).cloned())
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
        Ok(self.store.lock().unwrap().remove(key))
    }

    async fn increment(&self, key: &str, _ttl: u64) -> Result<u64> {
        let mut map = self.store.lock().unwrap();
        let next = map
            .get(key)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            + 1;
        map.insert(key.to_owned(), next.to_string());
        Ok(next)
    }

    async fn set(&self, key: &str, value: &str, _ttl: Option<u64>) -> Result<()> {
        self.store
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.store.lock().unwrap().remove(key);
        Ok(())
    }
}

/// M5: A database row with `rateLimitEnabled = NULL` must not cause an infinite
/// retry loop in `verify_api_key`.
#[tokio::test]
async fn m5_verify_api_key_with_null_rate_limit_enabled_completes_promptly() {
    let mut options = BetterAuthOptions::default();
    options.plugins.push(api_key(ApiKeyConfigurationOptions {
        rate_limit: Some(RateLimitOptions {
            enabled: true,
            time_window: 60_000,
            max_requests: 10,
        }),
        ..Default::default()
    }));

    let instance = get_test_instance(options).await;
    let signed_in = instance.sign_in_with_test_user().await;

    let created = instance
        .post("/api-key/create", json!({ "name": "null-rl-key" }))
        .headers(&signed_in.headers)
        .await
        .json();
    let key_id = created["id"].as_str().unwrap().to_owned();
    let raw_key = created["key"].as_str().unwrap().to_owned();

    // Explicitly set rateLimitEnabled = NULL directly in SQLite
    let mut upd = DbRecord::new();
    upd.insert("rateLimitEnabled".to_owned(), DbValue::Null);
    instance
        .db()
        .await
        .update(UpdateArgs::new(
            API_KEY_TABLE_NAME,
            [Where::eq("id", key_id.as_str())],
            upd,
        ))
        .await
        .unwrap();

    // Verify must complete promptly (no infinite loop!) and succeed
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        instance.call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key })),
        ),
    )
    .await
    .expect("verifyApiKey hung on NULL rateLimitEnabled")
    .unwrap()
    .into_json();

    assert_eq!(res["valid"], true, "expected valid=true, got: {res}");
    assert_eq!(res["key"]["requestCount"], 1);
}

/// L2: Extreme `rateLimitTimeWindow` and `refillInterval` values must not panic
/// on duration subtraction/addition.
#[tokio::test]
async fn l2_checked_duration_arithmetic_handles_extreme_windows_and_refill_intervals() {
    let now = Utc::now();
    let opts = PredefinedApiKeyOptions::from_config(ApiKeyConfigurationOptions::default());

    let mut key = ApiKey {
        id: "k_extreme".to_owned(),
        config_id: "default".to_owned(),
        name: None,
        start: None,
        prefix: None,
        key: "hashed".to_owned(),
        reference_id: "u1".to_owned(),
        refill_interval: Some(i64::MAX),
        refill_amount: Some(10),
        last_refill_at: None,
        enabled: true,
        rate_limit_enabled: true,
        rate_limit_time_window: Some(i64::MAX),
        rate_limit_max: Some(10),
        request_count: 1,
        remaining: Some(5),
        last_request: Some(now),
        expires_at: None,
        created_at: now,
        updated_at: now,
        metadata: None,
        permissions: None,
    };

    // Must not panic for i64::MAX or i64::MIN time_window
    let dec_max = evaluate_rate_limit(&key, &opts);
    assert!(matches!(dec_max, RateLimitDecision::Increment { .. }));

    key.rate_limit_time_window = Some(i64::MIN);
    let dec_min = evaluate_rate_limit(&key, &opts);
    assert!(matches!(dec_min, RateLimitDecision::Skip { .. }));

    // Integration test through verifyApiKey with huge refillInterval and rateLimitTimeWindow in DB
    let mut auth_opts = BetterAuthOptions::default();
    auth_opts
        .plugins
        .push(api_key(ApiKeyConfigurationOptions::default()));
    let instance = get_test_instance(auth_opts).await;
    let signed_in = instance.sign_in_with_test_user().await;

    let created = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "userId": signed_in.user_id(),
                "remaining": 5,
                "refillAmount": 10,
                "refillInterval": 60_000,
                "rateLimitTimeWindow": 60_000,
                "rateLimitMax": 10,
            })),
        )
        .await
        .unwrap()
        .into_json();
    let key_id = created["id"].as_str().unwrap().to_owned();
    let raw_key = created["key"].as_str().unwrap().to_owned();

    let mut upd = DbRecord::new();
    upd.insert("refillInterval".to_owned(), DbValue::Integer(i64::MAX));
    upd.insert("rateLimitTimeWindow".to_owned(), DbValue::Integer(i64::MAX));
    upd.insert("lastRequest".to_owned(), DbValue::Date(Utc::now()));
    instance
        .db()
        .await
        .update(UpdateArgs::new(
            API_KEY_TABLE_NAME,
            [Where::eq("id", key_id.as_str())],
            upd,
        ))
        .await
        .unwrap();

    let verified = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(verified["valid"], true, "got: {verified}");
    assert_eq!(verified["key"]["remaining"], 4);
}

/// L7: In `fallbackToDatabase` mode, `verify_api_key` must recheck `enabled` and
/// `expiresAt` against the authoritative DB row so a stale cached key cannot
/// succeed after being disabled or expired in the database.
#[tokio::test]
async fn l7_fallback_to_database_rechecks_enabled_and_expires_at_against_db() {
    let storage = Arc::new(InMemorySecondaryStorage::default());
    let mut options = BetterAuthOptions {
        secondary_storage: Some(storage),
        ..Default::default()
    };
    options.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        fallback_to_database: Some(true),
        ..Default::default()
    }));

    let instance = get_test_instance(options).await;
    let signed_in = instance.sign_in_with_test_user().await;

    // 1. Key disabled in DB while still cached as enabled=true in secondary storage
    let created1 = instance
        .post("/api-key/create", json!({ "name": "stale-disable" }))
        .headers(&signed_in.headers)
        .await
        .json();
    let key1_id = created1["id"].as_str().unwrap().to_owned();
    let raw_key1 = created1["key"].as_str().unwrap().to_owned();

    // Warm secondary-storage cache
    let first = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key1 })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(first["valid"], true);

    // Disable directly in DB (leaving stale cache entry with enabled=true)
    let mut disable_upd = DbRecord::new();
    disable_upd.insert("enabled".to_owned(), DbValue::Bool(false));
    instance
        .db()
        .await
        .update(UpdateArgs::new(
            API_KEY_TABLE_NAME,
            [Where::eq("id", key1_id.as_str())],
            disable_upd,
        ))
        .await
        .unwrap();

    let after_disable = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key1 })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(
        after_disable["valid"], false,
        "stale cached key must fail after DB disable: {after_disable}"
    );
    assert_eq!(
        after_disable["error"]["code"],
        API_KEY_ERROR_CODES.KEY_DISABLED.code
    );

    // 2. Key expired in DB while still cached with future expiresAt in secondary storage
    let created2 = instance
        .post(
            "/api-key/create",
            json!({ "name": "stale-expire", "expiresIn": 86_400 * 7 }),
        )
        .headers(&signed_in.headers)
        .await
        .json();
    let key2_id = created2["id"].as_str().unwrap().to_owned();
    let raw_key2 = created2["key"].as_str().unwrap().to_owned();

    let first2 = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key2 })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(first2["valid"], true);

    // Move expiresAt into the past directly in DB
    let mut expire_upd = DbRecord::new();
    expire_upd.insert(
        "expiresAt".to_owned(),
        DbValue::Date(Utc::now() - chrono::Duration::hours(1)),
    );
    instance
        .db()
        .await
        .update(UpdateArgs::new(
            API_KEY_TABLE_NAME,
            [Where::eq("id", key2_id.as_str())],
            expire_upd,
        ))
        .await
        .unwrap();

    let after_expire = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key2 })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(
        after_expire["valid"], false,
        "stale cached key must fail after DB expiration: {after_expire}"
    );
    assert_eq!(
        after_expire["error"]["code"],
        API_KEY_ERROR_CODES.KEY_EXPIRED.code
    );
}

//! Ported from `.upstream/better-auth/packages/api-key/src/api-key.test.ts`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth::api::ApiInput;
use better_auth::test_utils::{cookie_setter, get_test_instance};
use better_auth_access::statements;
use better_auth_api_key::{
    API_KEY_ERROR_CODES, API_KEY_TABLE_NAME, ApiKey, ApiKeyConfigurationOptions, ApiKeyOptions,
    ApiKeyPermissionsOptions, ApiKeyReferenceType, ApiKeyStorageMode, ApiKeyValidatorArgs,
    DefaultPermissions, KeyExpirationOptions, KeyGeneratorOptions, RateLimitOptions,
    StartingCharactersConfig, api_key, api_key_client, api_key_configs, default_key_hasher,
    try_api_key_configs,
};
use better_auth_client::plugin::BetterAuthClientPlugin;
use better_auth_core::db::adapter::{FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue, SecondaryStorage};
use better_auth_core::env::{LogLevel, Logger, LoggerOptions};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, Callback};
use better_auth_plugins_org::organization::{OrganizationOptions, organization};
use chrono::{DateTime, Duration, Utc};
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use tokio::sync::Barrier;

#[derive(Default)]
struct InMemorySecondaryStorage {
    store: Mutex<HashMap<String, String>>,
    gated_key: Mutex<Option<String>>,
    fail_reads: AtomicBool,
}

impl InMemorySecondaryStorage {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn set_gated_key(&self, key: Option<String>) {
        *self.gated_key.lock().unwrap() = key;
    }

    fn set_fail_reads(&self, fail: bool) {
        self.fail_reads.store(fail, Ordering::SeqCst);
    }

    fn get_raw(&self, key: &str) -> Option<String> {
        self.store.lock().unwrap().get(key).cloned()
    }

    fn keys(&self) -> Vec<String> {
        self.store.lock().unwrap().keys().cloned().collect()
    }
}

#[async_trait]
impl SecondaryStorage for InMemorySecondaryStorage {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(Error::msg(format!(
                "LOADING Redis is loading (command: get, key: {key})"
            )));
        }
        let gated = self.gated_key.lock().unwrap().clone();
        if gated.as_deref() == Some(key) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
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

fn default_test_options() -> BetterAuthOptions {
    let mut options = BetterAuthOptions::default();
    options.plugins.push(api_key(ApiKeyConfigurationOptions {
        enable_metadata: Some(true),
        permissions: Some(ApiKeyPermissionsOptions {
            default_permissions: Some(DefaultPermissions::Static(statements! {
                "files" => ["read"],
            })),
        }),
        ..Default::default()
    }));
    options
}

#[tokio::test]
async fn create_api_key_validation_and_defaults() {
    let instance = get_test_instance(default_test_options()).await;
    let signed_in = instance.sign_in_with_test_user().await;

    // Client without headers fails 401
    let no_headers = instance.post("/api-key/create", json!({})).await;
    assert_eq!(no_headers.status(), 401);
    assert_eq!(
        no_headers.code(),
        API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION.code
    );

    // Client with headers succeeds
    let created_res = instance
        .post("/api-key/create", json!({}))
        .headers(&signed_in.headers)
        .await;
    assert!(created_res.is_ok(), "{}", created_res.text());
    let created = created_res.json();
    assert!(created["key"].is_string());
    assert_eq!(created["referenceId"], signed_in.user_id());
    assert!(created["name"].is_null());
    assert!(created["prefix"].is_null());
    assert_eq!(created["enabled"], true);
    assert_eq!(created["rateLimitTimeWindow"], 86_400_000);
    assert_eq!(created["rateLimitMax"], 10);
    assert_eq!(created["requestCount"], 0);
    assert!(created["remaining"].is_null());
    assert!(created["lastRequest"].is_null());
    assert!(created["expiresAt"].is_null());
    assert!(created["metadata"].is_null());
    assert_eq!(created["permissions"], json!({ "files": ["read"] }));
    // Start property defaults to first 6 chars
    let key_str = created["key"].as_str().unwrap();
    assert_eq!(created["start"].as_str().unwrap(), &key_str[..6]);

    // Server without headers and userId fails 401
    let err = instance
        .call("createApiKey", ApiInput::new().body(json!({})))
        .await
        .unwrap_err();
    assert_eq!(err.as_api_error().unwrap().status, 401);

    // Client passing userId fails 401
    let client_uid = instance
        .post("/api-key/create", json!({ "userId": signed_in.user_id() }))
        .headers(&signed_in.headers)
        .await;
    assert_eq!(client_uid.status(), 401);

    // Server with userId succeeds and respects rateLimitEnabled: false
    let server_key = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "userId": signed_in.user_id(),
                "rateLimitEnabled": false,
            })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(server_key["rateLimitEnabled"], false);

    // Name length bounds
    let long_name = instance
        .post(
            "/api-key/create",
            json!({ "name": "this-name-is-way-longer-than-thirty-two-characters" }),
        )
        .headers(&signed_in.headers)
        .await;
    assert_eq!(long_name.status(), 400);
    assert_eq!(
        long_name.code(),
        API_KEY_ERROR_CODES.INVALID_NAME_LENGTH.code
    );

    // Prefix format & length
    let with_prefix = instance
        .post("/api-key/create", json!({ "prefix": "my_prefix_" }))
        .headers(&signed_in.headers)
        .await;
    assert!(with_prefix.is_ok());
    let pfx_json = with_prefix.json();
    assert_eq!(pfx_json["prefix"], "my_prefix_");
    assert!(pfx_json["key"].as_str().unwrap().starts_with("my_prefix_"));

    let long_prefix = instance
        .post(
            "/api-key/create",
            json!({ "prefix": "this_prefix_is_much_longer_than_thirty_two_chars" }),
        )
        .headers(&signed_in.headers)
        .await;
    assert_eq!(long_prefix.status(), 400);
    assert_eq!(
        long_prefix.code(),
        API_KEY_ERROR_CODES.INVALID_PREFIX_LENGTH.code
    );

    // Expiration bounds
    let exp_small = instance
        .post("/api-key/create", json!({ "expiresIn": 60 * 60 * 12 }))
        .headers(&signed_in.headers)
        .await;
    assert_eq!(exp_small.status(), 400);
    assert_eq!(
        exp_small.code(),
        API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_SMALL.code
    );

    let exp_large = instance
        .post(
            "/api-key/create",
            json!({ "expiresIn": 60 * 60 * 24 * 365 * 10 }),
        )
        .headers(&signed_in.headers)
        .await;
    assert_eq!(exp_large.status(), 400);
    assert_eq!(
        exp_large.code(),
        API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_LARGE.code
    );

    // Server-only props rejected from client
    for prop in [
        json!({ "refillAmount": 10 }),
        json!({ "refillInterval": 1000 }),
        json!({ "rateLimitMax": 15 }),
        json!({ "rateLimitTimeWindow": 1000 }),
        json!({ "remaining": 5 }),
    ] {
        let res = instance
            .post("/api-key/create", prop)
            .headers(&signed_in.headers)
            .await;
        assert_eq!(res.status(), 400);
        assert_eq!(res.code(), API_KEY_ERROR_CODES.SERVER_ONLY_PROPERTY.code);
    }

    // Refill interval / amount pairing
    let missing_amount = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({ "userId": signed_in.user_id(), "refillInterval": 1000 })),
        )
        .await
        .unwrap_err();
    assert_eq!(
        missing_amount.as_api_error().unwrap().code(),
        Some(API_KEY_ERROR_CODES.REFILL_INTERVAL_AND_AMOUNT_REQUIRED.code)
    );

    let missing_interval = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({ "userId": signed_in.user_id(), "refillAmount": 10 })),
        )
        .await
        .unwrap_err();
    assert_eq!(
        missing_interval.as_api_error().unwrap().code(),
        Some(API_KEY_ERROR_CODES.REFILL_AMOUNT_AND_INTERVAL_REQUIRED.code)
    );

    // Invalid metadata type
    let bad_meta = instance
        .post("/api-key/create", json!({ "metadata": "not-an-object" }))
        .headers(&signed_in.headers)
        .await;
    assert_eq!(bad_meta.status(), 400);
    assert_eq!(
        bad_meta.code(),
        API_KEY_ERROR_CODES.INVALID_METADATA_TYPE.code
    );

    // Valid metadata including constructor key
    let with_meta = instance
        .post(
            "/api-key/create",
            json!({ "metadata": { "test": "123", "constructor": "acme" } }),
        )
        .headers(&signed_in.headers)
        .await
        .json();
    assert_eq!(with_meta["metadata"]["test"], "123");
    assert_eq!(with_meta["metadata"]["constructor"], "acme");
}

#[tokio::test]
async fn create_options_require_name_metadata_disabled_disable_hashing_start_config() {
    // requireName
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        require_name: Some(true),
        enable_metadata: Some(false),
        key_expiration: Some(KeyExpirationOptions {
            disable_custom_expires_time: true,
            ..Default::default()
        }),
        starting_characters_config: Some(StartingCharactersConfig {
            should_store: false,
            characters_length: 6,
        }),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    let res = instance
        .post("/api-key/create", json!({}))
        .headers(&user.headers)
        .await;
    assert_eq!(res.code(), API_KEY_ERROR_CODES.NAME_REQUIRED.code);

    let res = instance
        .post(
            "/api-key/create",
            json!({ "name": "ok", "metadata": { "a": 1 } }),
        )
        .headers(&user.headers)
        .await;
    assert_eq!(res.code(), API_KEY_ERROR_CODES.METADATA_DISABLED.code);

    let res = instance
        .post(
            "/api-key/create",
            json!({ "name": "ok", "expiresIn": 86_400 * 2 }),
        )
        .headers(&user.headers)
        .await;
    assert_eq!(res.code(), API_KEY_ERROR_CODES.KEY_DISABLED_EXPIRATION.code);

    let res = instance
        .post("/api-key/create", json!({ "name": "ok" }))
        .headers(&user.headers)
        .await;
    assert!(res.is_ok());
    assert!(res.json()["start"].is_null());

    // disableKeyHashing + custom starting length + customKeyGenerator
    let mut opts2 = BetterAuthOptions::default();
    opts2.plugins.push(api_key(ApiKeyConfigurationOptions {
        disable_key_hashing: Some(true),
        starting_characters_config: Some(StartingCharactersConfig {
            should_store: true,
            characters_length: 3,
        }),
        custom_key_generator: Some(AsyncCallback::from_async(
            |o: KeyGeneratorOptions| async move {
                Ok(format!(
                    "{}custom_{}",
                    o.prefix.unwrap_or_default(),
                    "x".repeat(o.length)
                ))
            },
        )),
        ..Default::default()
    }));
    let inst2 = get_test_instance(opts2).await;
    let u2 = inst2.sign_in_with_test_user().await;

    let created = inst2
        .post("/api-key/create", json!({}))
        .headers(&u2.headers)
        .await
        .json();
    assert_eq!(created["start"], "cus");

    let db_row = inst2
        .db()
        .await
        .find_one(FindOneArgs::new(
            API_KEY_TABLE_NAME,
            [Where::eq("id", created["id"].as_str().unwrap())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        db_row.get("key").and_then(DbValue::as_str),
        created["key"].as_str()
    );

    let verified = inst2
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": created["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(verified["valid"], true);
}

#[tokio::test]
async fn verify_rate_limit_remaining_refill_expiry_and_permissions() {
    let clock_now = Arc::new(Mutex::new(Utc::now()));
    let clock_ref = clock_now.clone();

    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        rate_limit: Some(RateLimitOptions {
            enabled: true,
            time_window: 1_000,
            max_requests: 3,
        }),
        clock: Some(Callback(Arc::new(move || *clock_ref.lock().unwrap()))),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    // Invalid key fails
    let invalid = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": "invalid" })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(invalid["valid"], false);
    assert_eq!(invalid["error"]["code"], "INVALID_API_KEY");

    // Rate limit 3 requests per 1000ms window
    let rl_key = instance
        .post("/api-key/create", json!({}))
        .headers(&user.headers)
        .await
        .json();
    for i in 0..5 {
        let res = instance
            .call(
                "verifyApiKey",
                ApiInput::new().body(json!({ "key": rl_key["key"] })),
            )
            .await
            .unwrap()
            .into_json();
        if i < 3 {
            assert_eq!(res["valid"], true);
            assert_eq!(res["key"]["requestCount"], i + 1);
        } else {
            assert_eq!(res["valid"], false);
            assert_eq!(res["error"]["code"], "RATE_LIMITED");
        }
    }

    // Advance past window -> resets requestCount to 1
    *clock_now.lock().unwrap() += Duration::milliseconds(1_500);
    let after_window = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": rl_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(after_window["valid"], true);
    assert_eq!(after_window["key"]["requestCount"], 1);

    // Remaining decrements and rejects when exhausted; refills after refillInterval
    let quota_key = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "userId": user.user_id(),
                "remaining": 1,
                "refillAmount": 2,
                "refillInterval": 60_000,
                "rateLimitMax": 10,
                "rateLimitTimeWindow": 600_000,
            })),
        )
        .await
        .unwrap()
        .into_json();

    let v1 = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": quota_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(v1["valid"], true);
    assert_eq!(v1["key"]["remaining"], 0);
    assert_eq!(v1["key"]["requestCount"], 1);

    // Exhausted -> USAGE_EXCEEDED without consuming rate-limit slot
    let v2 = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": quota_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(v2["valid"], false);
    assert_eq!(v2["error"]["code"], "USAGE_EXCEEDED");

    let stored = instance
        .get("/api-key/get")
        .query("id", quota_key["id"].as_str().unwrap())
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(stored["requestCount"], 1);

    // Advance past refillInterval -> refills to 2, consumes 1 -> remaining = 1
    *clock_now.lock().unwrap() += Duration::milliseconds(61_000);
    let v3 = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": quota_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(v3["valid"], true);
    assert_eq!(v3["key"]["remaining"], 1);
    assert_eq!(v3["key"]["requestCount"], 2);

    // Rate-limited request does not consume remaining
    let rl_quota_key = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "userId": user.user_id(),
                "remaining": 5,
                "rateLimitEnabled": true,
                "rateLimitMax": 1,
                "rateLimitTimeWindow": 60_000,
            })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(
        instance
            .call(
                "verifyApiKey",
                ApiInput::new().body(json!({ "key": rl_quota_key["key"] })),
            )
            .await
            .unwrap()
            .into_json()["valid"],
        true
    );
    let blocked = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": rl_quota_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(blocked["error"]["code"], "RATE_LIMITED");
    let stored_rl = instance
        .get("/api-key/get")
        .query("id", rl_quota_key["id"].as_str().unwrap())
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(stored_rl["remaining"], 4);

    // Expiration
    let exp_key = instance
        .post("/api-key/create", json!({ "expiresIn": 86_400 }))
        .headers(&user.headers)
        .await
        .json();
    *clock_now.lock().unwrap() += Duration::days(2);
    let expired = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": exp_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(expired["valid"], false);
    assert_eq!(expired["error"]["code"], "KEY_EXPIRED");

    // Permissions verification
    let perm_key = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "userId": user.user_id(),
                "permissions": { "files": ["read", "write"], "users": ["read"] },
            })),
        )
        .await
        .unwrap()
        .into_json();

    let ok_perm = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({
                "key": perm_key["key"],
                "permissions": { "files": ["read"] },
            })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(ok_perm["valid"], true);

    let bad_perm = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({
                "key": perm_key["key"],
                "permissions": { "files": ["delete"] },
            })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(bad_perm["valid"], false);
    assert_eq!(bad_perm["error"]["code"], "KEY_NOT_FOUND");
}

#[tokio::test]
async fn update_get_list_pagination_sorting_and_delete() {
    let instance = get_test_instance(default_test_options()).await;
    let user = instance.sign_in_with_test_user().await;

    let k1 = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "userId": user.user_id(),
                "name": "aaa-key",
                "remaining": 100,
            })),
        )
        .await
        .unwrap()
        .into_json();
    let k2 = instance
        .post("/api-key/create", json!({ "name": "mmm-key" }))
        .headers(&user.headers)
        .await
        .json();
    let k3 = instance
        .post("/api-key/create", json!({ "name": "zzz-key" }))
        .headers(&user.headers)
        .await
        .json();

    // Update name does NOT touch lastRequest or remaining
    let updated = instance
        .call(
            "updateApiKey",
            ApiInput::new().body(json!({
                "keyId": k1["id"],
                "userId": user.user_id(),
                "name": "aaa-updated",
                "metadata": { "foo": "bar" },
            })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(updated["name"], "aaa-updated");
    assert_eq!(updated["remaining"], 100);
    assert!(updated["lastRequest"].is_null());
    assert_eq!(updated["metadata"]["foo"], "bar");

    // Empty update fails
    let no_vals = instance
        .post("/api-key/update", json!({ "keyId": k1["id"] }))
        .headers(&user.headers)
        .await;
    assert_eq!(no_vals.status(), 400);
    assert_eq!(no_vals.code(), API_KEY_ERROR_CODES.NO_VALUES_TO_UPDATE.code);

    // Get existing & non-existent
    let got = instance
        .get("/api-key/get")
        .query("id", k1["id"].as_str().unwrap())
        .headers(&user.headers)
        .await;
    assert!(got.is_ok());
    assert_eq!(got.json()["id"], k1["id"]);

    let missing = instance
        .get("/api-key/get")
        .query("id", "does-not-exist")
        .headers(&user.headers)
        .await;
    assert_eq!(missing.status(), 404);

    // List with pagination & sorting
    let page1 = instance
        .get("/api-key/list")
        .query("limit", "2")
        .query("offset", "0")
        .query("sortBy", "name")
        .query("sortDirection", "asc")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(page1["total"], 3);
    assert_eq!(page1["limit"], 2);
    assert_eq!(page1["offset"], 0);
    assert_eq!(page1["apiKeys"].as_array().unwrap().len(), 2);
    assert_eq!(page1["apiKeys"][0]["name"], "aaa-updated");

    let desc = instance
        .get("/api-key/list")
        .query("sortBy", "name")
        .query("sortDirection", "desc")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(desc["apiKeys"][0]["name"], "zzz-key");

    // Delete existing & non-existent
    let del_ok = instance
        .post("/api-key/delete", json!({ "keyId": k2["id"] }))
        .headers(&user.headers)
        .await;
    assert!(del_ok.is_ok());
    assert_eq!(del_ok.json()["success"], true);

    let del_missing = instance
        .post("/api-key/delete", json!({ "keyId": "invalid" }))
        .headers(&user.headers)
        .await;
    assert_eq!(del_missing.status(), 404);

    // Verify k3 still listed
    let remaining_list = instance
        .get("/api-key/list")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(remaining_list["total"], 2);
    let ids: Vec<&str> = remaining_list["apiKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(ids.contains(&k3["id"].as_str().unwrap()));
}

#[tokio::test]
async fn enable_session_for_api_keys_rate_limit_429_validator_once_and_config_scoping() {
    let validator_calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = validator_calls.clone();

    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        enable_session_for_api_keys: Some(true),
        rate_limit: Some(RateLimitOptions {
            enabled: true,
            time_window: 60_000,
            max_requests: 2,
        }),
        custom_api_key_validator: Some(AsyncCallback::from_async(
            move |_a: ApiKeyValidatorArgs| {
                let calls_ref = calls_ref.clone();
                async move {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(true)
                }
            },
        )),
        ..Default::default()
    }));

    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;
    let created = instance
        .post("/api-key/create", json!({}))
        .headers(&user.headers)
        .await
        .json();
    let key = created["key"].as_str().unwrap();

    // First two calls succeed, validator called once per call
    for expected_calls in 1..=2 {
        let res = instance.get("/get-session").header("x-api-key", key).await;
        assert!(res.is_ok(), "{}", res.text());
        assert_eq!(res.json()["user"]["id"], user.user_id());
        assert_eq!(validator_calls.load(Ordering::SeqCst), expected_calls);
    }

    // 3rd call hits 429 via before hook
    let res = instance.get("/get-session").header("x-api-key", key).await;
    assert_eq!(res.status(), 429);

    // Multi-config session scoping: key from secondary must not work under primary
    let mut opts2 = BetterAuthOptions::default();
    opts2.plugins.push(api_key_configs(
        vec![
            ApiKeyConfigurationOptions {
                config_id: Some("primary".to_owned()),
                enable_session_for_api_keys: Some(true),
                ..Default::default()
            },
            ApiKeyConfigurationOptions {
                config_id: Some("secondary".to_owned()),
                enable_session_for_api_keys: Some(true),
                ..Default::default()
            },
        ],
        ApiKeyOptions::default(),
    ));
    let inst2 = get_test_instance(opts2).await;
    let u2 = inst2.sign_in_with_test_user().await;
    let sec_key = inst2
        .call(
            "createApiKey",
            ApiInput::new().body(json!({ "configId": "secondary", "userId": u2.user_id() })),
        )
        .await
        .unwrap()
        .into_json();
    let denied = inst2
        .get("/get-session")
        .header("x-api-key", sec_key["key"].as_str().unwrap())
        .await;
    assert_eq!(denied.status(), 401);
}

#[tokio::test]
async fn secondary_storage_fallback_and_concurrent_creates() {
    // 1. Secondary storage only + concurrent creates preserve both keys in ref list
    let storage = InMemorySecondaryStorage::new();
    let mut opts = BetterAuthOptions {
        secondary_storage: Some(storage.clone()),
        ..Default::default()
    };
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        enable_metadata: Some(true),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    storage.set_gated_key(Some(format!("api-key:by-ref:{}", user.user_id())));
    let (k_a, k_b) = tokio::join!(
        instance.call(
            "createApiKey",
            ApiInput::new()
                .body(json!({ "name": "2024-01-01T00:00:00Z", "metadata": { "since": "2025-06-01T00:00:00Z" } }))
                .headers(user.headers.clone()),
        ),
        instance.call(
            "createApiKey",
            ApiInput::new()
                .body(json!({ "metadata": { "constructor": "acme" } }))
                .headers(user.headers.clone()),
        ),
    );
    storage.set_gated_key(None);

    let key_a = k_a.unwrap().into_json();
    let key_b = k_b.unwrap().into_json();

    let listed = instance
        .get("/api-key/list")
        .headers(&user.headers)
        .await
        .json();
    let ids: Vec<&str> = listed["apiKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(ids.contains(&key_a["id"].as_str().unwrap()));
    assert!(ids.contains(&key_b["id"].as_str().unwrap()));

    // Date-like strings stay strings
    let got_a = instance
        .get("/api-key/get")
        .query("id", key_a["id"].as_str().unwrap())
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(got_a["name"], "2024-01-01T00:00:00Z");
    assert_eq!(got_a["metadata"]["since"], "2025-06-01T00:00:00Z");

    // Verify both keys
    for k in [&key_a, &key_b] {
        let v = instance
            .call(
                "verifyApiKey",
                ApiInput::new().body(json!({ "key": k["key"] })),
            )
            .await
            .unwrap()
            .into_json();
        assert_eq!(v["valid"], true);
    }

    // 2. Secondary storage with fallbackToDatabase
    let fb_storage = InMemorySecondaryStorage::new();
    let mut fb_opts = BetterAuthOptions {
        secondary_storage: Some(fb_storage.clone()),
        ..Default::default()
    };
    fb_opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        fallback_to_database: Some(true),
        ..Default::default()
    }));
    let fb_inst = get_test_instance(fb_opts).await;
    let fb_user = fb_inst.sign_in_with_test_user().await;
    let fb_key = fb_inst
        .post("/api-key/create", json!({ "name": "fb-key" }))
        .headers(&fb_user.headers)
        .await
        .json();

    // Clear secondary storage; lookup falls back to DB and repopulates cache
    fb_storage.store.lock().unwrap().clear();
    let verified = fb_inst
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": fb_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(verified["valid"], true);
    assert!(
        fb_storage
            .get_raw(&format!("api-key:by-id:{}", fb_key["id"].as_str().unwrap()))
            .is_some()
    );
}

#[tokio::test]
async fn multiple_configurations_and_verify_scoping() {
    // Missing / duplicate configId errors
    let missing_err = try_api_key_configs(
        vec![ApiKeyConfigurationOptions::default()],
        ApiKeyOptions::default(),
    );
    assert!(missing_err.is_err());

    let dup_err = try_api_key_configs(
        vec![
            ApiKeyConfigurationOptions {
                config_id: Some("dup".to_owned()),
                ..Default::default()
            },
            ApiKeyConfigurationOptions {
                config_id: Some("dup".to_owned()),
                ..Default::default()
            },
        ],
        ApiKeyOptions::default(),
    );
    assert!(dup_err.is_err());

    let default_validator_hits = Arc::new(AtomicUsize::new(0));
    let custom_validator_hits = Arc::new(AtomicUsize::new(0));
    let d_hits = default_validator_hits.clone();
    let c_hits = custom_validator_hits.clone();

    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(api_key_configs(
        vec![
            ApiKeyConfigurationOptions {
                config_id: Some("default".to_owned()),
                default_prefix: Some("def_".to_owned()),
                custom_api_key_validator: Some(AsyncCallback::from_async(
                    move |_a: ApiKeyValidatorArgs| {
                        let d_hits = d_hits.clone();
                        async move {
                            d_hits.fetch_add(1, Ordering::SeqCst);
                            Ok(true)
                        }
                    },
                )),
                ..Default::default()
            },
            ApiKeyConfigurationOptions {
                config_id: Some("public".to_owned()),
                default_prefix: Some("pub_".to_owned()),
                custom_api_key_validator: Some(AsyncCallback::from_async(
                    move |_a: ApiKeyValidatorArgs| {
                        let c_hits = c_hits.clone();
                        async move {
                            c_hits.fetch_add(1, Ordering::SeqCst);
                            Ok(true)
                        }
                    },
                )),
                ..Default::default()
            },
        ],
        ApiKeyOptions::default(),
    ));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    let def_key = instance
        .post("/api-key/create", json!({}))
        .headers(&user.headers)
        .await
        .json();
    let pub_key = instance
        .post("/api-key/create", json!({ "configId": "public" }))
        .headers(&user.headers)
        .await
        .json();

    assert!(def_key["key"].as_str().unwrap().starts_with("def_"));
    assert!(pub_key["key"].as_str().unwrap().starts_with("pub_"));

    // Unscoped verify of non-default key runs its own validator, NOT default's
    let v_pub = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": pub_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(v_pub["valid"], true);
    assert_eq!(custom_validator_hits.load(Ordering::SeqCst), 1);
    assert_eq!(default_validator_hits.load(Ordering::SeqCst), 0);

    // Scoped verify to wrong configId rejects
    let wrong_scope = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({
                "key": pub_key["key"],
                "configId": "default",
            })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(wrong_scope["valid"], false);
    assert_eq!(wrong_scope["error"]["code"], "INVALID_API_KEY");

    // List filtered by configId
    let only_pub = instance
        .get("/api-key/list")
        .query("configId", "public")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(only_pub["total"], 1);
    assert_eq!(only_pub["apiKeys"][0]["id"], pub_key["id"]);
}

#[tokio::test]
async fn concurrent_verification_enforces_atomic_counters() {
    let concurrency = 8;
    let barrier_slot: Arc<Mutex<Option<Arc<Barrier>>>> = Arc::new(Mutex::new(None));
    let b_ref = barrier_slot.clone();

    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        custom_api_key_validator: Some(AsyncCallback::from_async(
            move |_a: ApiKeyValidatorArgs| {
                let b_ref = b_ref.clone();
                async move {
                    let maybe_barrier = b_ref.lock().unwrap().clone();
                    if let Some(b) = maybe_barrier {
                        b.wait().await;
                    }
                    Ok(true)
                }
            },
        )),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    // 1. Remaining never drops below 0
    let k1 = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({ "remaining": 1, "userId": user.user_id() })),
        )
        .await
        .unwrap()
        .into_json();

    *barrier_slot.lock().unwrap() = Some(Arc::new(Barrier::new(concurrency)));
    let futs = (0..concurrency).map(|_| {
        let inst = instance.clone();
        let key = k1["key"].clone();
        async move {
            inst.call("verifyApiKey", ApiInput::new().body(json!({ "key": key })))
                .await
                .unwrap()
                .into_json()
        }
    });
    let results = futures::future::join_all(futs).await;
    *barrier_slot.lock().unwrap() = None;

    let accepted = results.iter().filter(|r| r["valid"] == true).count();
    assert_eq!(accepted, 1);
    for r in &results {
        if r["valid"] != true {
            assert_eq!(r["error"]["code"], "USAGE_EXCEEDED");
        }
    }

    // 2. Per-key rate limit never exceeded under concurrency
    let k2 = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "rateLimitEnabled": true,
                "rateLimitMax": 2,
                "rateLimitTimeWindow": 60_000,
                "userId": user.user_id(),
            })),
        )
        .await
        .unwrap()
        .into_json();
    // Prime window with 1 request
    let _ = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": k2["key"] })),
        )
        .await
        .unwrap();

    *barrier_slot.lock().unwrap() = Some(Arc::new(Barrier::new(concurrency)));
    let futs2 = (0..concurrency).map(|_| {
        let inst = instance.clone();
        let key = k2["key"].clone();
        async move {
            inst.call("verifyApiKey", ApiInput::new().body(json!({ "key": key })))
                .await
                .unwrap()
                .into_json()
        }
    });
    let results2 = futures::future::join_all(futs2).await;
    *barrier_slot.lock().unwrap() = None;

    assert_eq!(results2.iter().filter(|r| r["valid"] == true).count(), 1);
    let stored2 = instance
        .get("/api-key/get")
        .query("id", k2["id"].as_str().unwrap())
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(stored2["requestCount"], 2);
}

#[tokio::test]
async fn fresh_session_rejects_revoked_session_with_valid_cookie_cache() {
    let mut opts = BetterAuthOptions::default();
    opts.session.cookie_cache.enabled = Some(true);
    opts.session.cookie_cache.max_age = Some(60 * 5);
    opts.plugins
        .push(api_key(ApiKeyConfigurationOptions::default()));

    let instance = get_test_instance(opts).await;
    let sign_in_res = instance
        .post(
            "/sign-in/email",
            json!({
                "email": instance.test_user.email,
                "password": instance.test_user.password,
            }),
        )
        .await;
    assert!(sign_in_res.is_ok());
    let user_id = sign_in_res.json()["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut headers = HeaderMap::new();
    cookie_setter(&mut headers, &sign_in_res);
    assert!(
        headers
            .get("cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("session_data")
    );

    // Live session succeeds
    let first = instance
        .post("/api-key/create", json!({}))
        .headers(&headers)
        .await;
    assert!(first.is_ok());

    // Revoke DB sessions while cookie cache remains valid
    let ctx = instance.auth.context().await.unwrap();
    ctx.require_internal_adapter()
        .unwrap()
        .delete_user_sessions(&user_id)
        .await
        .unwrap();

    // Must reject with 401
    let second = instance
        .post("/api-key/create", json!({}))
        .headers(&headers)
        .await;
    assert_eq!(second.status(), 401);
}

#[tokio::test]
async fn legacy_double_stringified_metadata_migration_and_custom_storage_error_redaction() {
    // 1. Legacy double-stringified metadata migration
    let instance = get_test_instance(default_test_options()).await;
    let user = instance.sign_in_with_test_user().await;
    let created = instance
        .post("/api-key/create", json!({ "metadata": { "tier": "pro" } }))
        .headers(&user.headers)
        .await
        .json();
    let key_id = created["id"].as_str().unwrap();

    // Manually write a double-stringified JSON string into DB
    let mut rec = DbRecord::new();
    rec.insert(
        "metadata".to_owned(),
        DbValue::String(r#"{"tier":"migrated"}"#.to_owned()),
    );
    instance
        .db()
        .await
        .update(UpdateArgs::new(
            API_KEY_TABLE_NAME,
            [Where::eq("id", key_id)],
            rec,
        ))
        .await
        .unwrap();

    let got = instance
        .get("/api-key/get")
        .query("id", key_id)
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(got["metadata"], json!({ "tier": "migrated" }));

    // 2. Custom storage error redaction keeps plaintext key out of logs
    let custom_storage = InMemorySecondaryStorage::new();
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_ref = logs.clone();

    let mut opts = BetterAuthOptions {
        logger: Some(Logger::new(LoggerOptions {
            level: Some(LogLevel::Debug),
            log: Some(Arc::new(move |level, message, args| {
                logs_ref
                    .lock()
                    .unwrap()
                    .push(format!("{level:?} {message} {args:?}"));
            })),
            ..Default::default()
        })),
        ..Default::default()
    };
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        disable_key_hashing: Some(true),
        custom_storage: Some(custom_storage.clone()),
        ..Default::default()
    }));

    let inst2 = get_test_instance(opts).await;
    let u2 = inst2.sign_in_with_test_user().await;
    let k = inst2
        .post("/api-key/create", json!({}))
        .headers(&u2.headers)
        .await
        .json();
    let raw_key = k["key"].as_str().unwrap();

    custom_storage.set_fail_reads(true);
    logs.lock().unwrap().clear();
    let res = inst2
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key })),
        )
        .await
        .unwrap()
        .into_json();
    custom_storage.set_fail_reads(false);

    assert_eq!(res["valid"], false);
    let combined = logs.lock().unwrap().join("\n");
    assert!(combined.contains("Failed to validate API key:"));
    assert!(!combined.contains(raw_key));

    // 3. Organization-owned API keys cannot be used for session mocking
    let mut org_opts = BetterAuthOptions::default();
    org_opts
        .plugins
        .push(organization(OrganizationOptions::default()));
    org_opts.plugins.push(api_key_configs(
        vec![ApiKeyConfigurationOptions {
            config_id: Some("org-keys".to_owned()),
            references: Some(ApiKeyReferenceType::Organization),
            enable_session_for_api_keys: Some(true),
            ..Default::default()
        }],
        ApiKeyOptions::default(),
    ));
    let org_inst = get_test_instance(org_opts).await;
    let org_user = org_inst.sign_in_with_test_user().await;
    let org = org_inst
        .call(
            "createOrganization",
            ApiInput::new()
                .body(json!({ "name": "NoSessionOrg", "slug": "no-session-org" }))
                .headers(org_user.headers.clone()),
        )
        .await
        .unwrap()
        .into_json();
    let org_key = org_inst
        .post(
            "/api-key/create",
            json!({ "configId": "org-keys", "organizationId": org["id"] }),
        )
        .headers(&org_user.headers)
        .await
        .json();

    let session_try = org_inst
        .get("/get-session")
        .header("x-api-key", org_key["key"].as_str().unwrap())
        .await;
    assert_eq!(session_try.status(), 401);
    assert_eq!(
        session_try.code(),
        API_KEY_ERROR_CODES.INVALID_REFERENCE_ID_FROM_API_KEY.code
    );

    // 4. Client plugin metadata sanity check & deleteAllExpiredApiKeys
    let client_plugin = api_key_client();
    assert_eq!(client_plugin.id(), "api-key");
    assert_eq!(client_plugin.path_methods().len(), 3);
    assert!(!client_plugin.error_codes().is_empty());

    let del_exp = instance
        .call("deleteAllExpiredApiKeys", ApiInput::new())
        .await
        .unwrap()
        .into_json();
    assert_eq!(del_exp["success"], true);

    // Verify secondary storage key deleted during verification is not recreated
    let s2 = InMemorySecondaryStorage::new();
    let mut s2_opts = BetterAuthOptions {
        secondary_storage: Some(s2.clone()),
        ..Default::default()
    };
    let delete_on_validate: Arc<
        Mutex<Option<(better_auth::test_utils::TestInstance, HeaderMap, String)>>,
    > = Arc::new(Mutex::new(None));
    let d_ref = delete_on_validate.clone();
    s2_opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        custom_api_key_validator: Some(AsyncCallback::from_async(
            move |_a: ApiKeyValidatorArgs| {
                let d_ref = d_ref.clone();
                async move {
                    let target = d_ref.lock().unwrap().take();
                    if let Some((inst, hdrs, id)) = target {
                        let _ = inst
                            .post("/api-key/delete", json!({ "keyId": id }))
                            .headers(&hdrs)
                            .await;
                    }
                    Ok(true)
                }
            },
        )),
        ..Default::default()
    }));
    let s2_inst = get_test_instance(s2_opts).await;
    let s2_user = s2_inst.sign_in_with_test_user().await;
    let s2_key = s2_inst
        .post("/api-key/create", json!({}))
        .headers(&s2_user.headers)
        .await
        .json();
    *delete_on_validate.lock().unwrap() = Some((
        s2_inst.clone(),
        s2_user.headers.clone(),
        s2_key["id"].as_str().unwrap().to_owned(),
    ));
    let v_deleted = s2_inst
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": s2_key["key"] })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(v_deleted["valid"], false);
    assert!(s2.keys().iter().all(|k| !k.starts_with("api-key:")));
    let _ = (
        Value::Null,
        DateTime::<Utc>::UNIX_EPOCH,
        HeaderValue::from_static("x"),
    );
}

#[tokio::test]
async fn list_api_keys_handles_more_than_100_rows_with_exact_total_and_pagination() {
    let mut opts = BetterAuthOptions::default();
    opts.plugins
        .push(api_key(ApiKeyConfigurationOptions::default()));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    let ctx = instance.auth.context().await.unwrap();
    let now = Utc::now();
    for idx in 0..125 {
        let mut rec = DbRecord::new();
        rec.insert("configId".to_owned(), DbValue::from("default"));
        rec.insert("name".to_owned(), DbValue::from(format!("key-{idx:03}")));
        rec.insert("key".to_owned(), DbValue::from(format!("hashed-{idx:03}")));
        rec.insert("referenceId".to_owned(), DbValue::from(user.user_id()));
        rec.insert("enabled".to_owned(), DbValue::from(true));
        rec.insert("rateLimitEnabled".to_owned(), DbValue::from(true));
        rec.insert("requestCount".to_owned(), DbValue::from(0i64));
        rec.insert("createdAt".to_owned(), DbValue::from(now));
        rec.insert("updatedAt".to_owned(), DbValue::from(now));
        ctx.adapter
            .create(better_auth_core::db::adapter::CreateArgs::new(
                API_KEY_TABLE_NAME,
                rec,
            ))
            .await
            .unwrap();
    }

    // Unbounded list returns all 125 rows with exact total (not truncated at 100)
    let all = instance
        .get("/api-key/list")
        .query("sortBy", "name")
        .query("sortDirection", "asc")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(all["total"], 125);
    assert_eq!(all["apiKeys"].as_array().unwrap().len(), 125);

    // Page past row 100
    let page_after_100 = instance
        .get("/api-key/list")
        .query("sortBy", "name")
        .query("sortDirection", "asc")
        .query("offset", "100")
        .query("limit", "10")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(page_after_100["total"], 125);
    let page_items = page_after_100["apiKeys"].as_array().unwrap();
    assert_eq!(page_items.len(), 10);
    assert_eq!(page_items[0]["name"], "key-100");
    assert_eq!(page_items[9]["name"], "key-109");

    // Tail page
    let tail_page = instance
        .get("/api-key/list")
        .query("sortBy", "name")
        .query("sortDirection", "asc")
        .query("offset", "120")
        .query("limit", "10")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(tail_page["total"], 125);
    let tail_items = tail_page["apiKeys"].as_array().unwrap();
    assert_eq!(tail_items.len(), 5);
    assert_eq!(tail_items[0]["name"], "key-120");
    assert_eq!(tail_items[4]["name"], "key-124");
}

#[tokio::test]
async fn secondary_storage_fallback_repairs_partial_eviction_and_stale_ref_lists() {
    let storage = InMemorySecondaryStorage::new();
    let mut opts = BetterAuthOptions {
        secondary_storage: Some(storage.clone()),
        ..Default::default()
    };
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        fallback_to_database: Some(true),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    let k1 = instance
        .post("/api-key/create", json!({ "name": "k1" }))
        .headers(&user.headers)
        .await
        .json();
    let k2 = instance
        .post("/api-key/create", json!({ "name": "k2" }))
        .headers(&user.headers)
        .await
        .json();
    let k3 = instance
        .post("/api-key/create", json!({ "name": "k3" }))
        .headers(&user.headers)
        .await
        .json();

    let id1 = k1["id"].as_str().unwrap().to_owned();
    let id2 = k2["id"].as_str().unwrap().to_owned();
    let id3 = k3["id"].as_str().unwrap().to_owned();
    let ref_key = format!("api-key:by-ref:{}", user.user_id());

    // Prime the cached ref list
    let initial = instance
        .get("/api-key/list")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(initial["total"], 3);
    assert!(storage.get_raw(&ref_key).is_some());

    // 1. Partial eviction: evict only k2's individual key entry while keeping ref list intact
    storage
        .store
        .lock()
        .unwrap()
        .remove(&format!("api-key:by-id:{id2}"));

    let after_partial_eviction = instance
        .get("/api-key/list")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(after_partial_eviction["total"], 3);
    let returned_ids: Vec<&str> = after_partial_eviction["apiKeys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["id"].as_str())
        .collect();
    assert!(returned_ids.contains(&id1.as_str()));
    assert!(returned_ids.contains(&id2.as_str()));
    assert!(returned_ids.contains(&id3.as_str()));
    // Cache must be repaired
    assert!(storage.get_raw(&format!("api-key:by-id:{id2}")).is_some());

    // 2. Stale reference list containing a nonexistent/deleted key ID alongside real IDs
    let stale_ids = serde_json::to_string(&vec![&id1, &id2, &id3, &"ghost-id".to_owned()]).unwrap();
    storage
        .store
        .lock()
        .unwrap()
        .insert(ref_key.clone(), stale_ids);

    let after_stale_ref = instance
        .get("/api-key/list")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(after_stale_ref["total"], 3);
    let repaired_ref: Vec<String> =
        serde_json::from_str(&storage.get_raw(&ref_key).unwrap()).unwrap();
    assert_eq!(repaired_ref.len(), 3);
    assert!(!repaired_ref.contains(&"ghost-id".to_owned()));

    // 3. Stale reference list when DB has 0 keys removes the stale ref entry
    for id in [&id1, &id2, &id3] {
        let del = instance
            .post("/api-key/delete", json!({ "keyId": id }))
            .headers(&user.headers)
            .await;
        assert!(del.is_ok());
    }
    storage
        .store
        .lock()
        .unwrap()
        .insert(ref_key.clone(), r#"["ghost-only"]"#.to_owned());

    let after_empty_db = instance
        .get("/api-key/list")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(after_empty_db["total"], 0);
    assert!(storage.get_raw(&ref_key).is_none());
}

#[tokio::test]
async fn legacy_secondary_storage_json_deserializes_absent_and_null_config_id() {
    let now = Utc::now().to_rfc3339();
    let legacy_absent = json!({
        "id": "legacy_absent_1",
        "name": "legacy-absent",
        "key": default_key_hasher("raw_legacy_absent_key"),
        "referenceId": "user_1",
        "enabled": true,
        "rateLimitEnabled": true,
        "requestCount": 0,
        "createdAt": now,
        "updatedAt": now,
    });
    let parsed_absent: ApiKey = serde_json::from_value(legacy_absent).unwrap();
    assert_eq!(parsed_absent.config_id, "default");

    let legacy_null = json!({
        "id": "legacy_null_1",
        "configId": Value::Null,
        "name": "legacy-null",
        "key": default_key_hasher("raw_legacy_null_key"),
        "referenceId": "user_1",
        "enabled": true,
        "rateLimitEnabled": true,
        "requestCount": 0,
        "createdAt": now,
        "updatedAt": now,
    });
    let parsed_null: ApiKey = serde_json::from_value(legacy_null).unwrap();
    assert_eq!(parsed_null.config_id, "default");

    // End-to-end secondary storage read/list/verify with legacy JSON entries
    let storage = InMemorySecondaryStorage::new();
    let mut opts = BetterAuthOptions {
        secondary_storage: Some(storage.clone()),
        ..Default::default()
    };
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    let hash_absent = default_key_hasher("legacy_secret_absent");
    let hash_null = default_key_hasher("legacy_secret_null");

    let raw_absent = json!({
        "id": "ss_legacy_absent",
        "name": "absent-cfg",
        "key": hash_absent,
        "referenceId": user.user_id(),
        "enabled": true,
        "rateLimitEnabled": false,
        "requestCount": 0,
        "createdAt": now,
        "updatedAt": now,
    })
    .to_string();
    let raw_null = json!({
        "id": "ss_legacy_null",
        "configId": Value::Null,
        "name": "null-cfg",
        "key": hash_null,
        "referenceId": user.user_id(),
        "enabled": true,
        "rateLimitEnabled": false,
        "requestCount": 0,
        "createdAt": now,
        "updatedAt": now,
    })
    .to_string();

    {
        let mut map = storage.store.lock().unwrap();
        map.insert(
            "api-key:by-id:ss_legacy_absent".to_owned(),
            raw_absent.clone(),
        );
        map.insert(format!("api-key:{hash_absent}"), raw_absent);
        map.insert("api-key:by-id:ss_legacy_null".to_owned(), raw_null.clone());
        map.insert(format!("api-key:{hash_null}"), raw_null);
        map.insert(
            format!("api-key:by-ref:{}", user.user_id()),
            r#"["ss_legacy_absent","ss_legacy_null"]"#.to_owned(),
        );
    }

    let listed = instance
        .get("/api-key/list")
        .headers(&user.headers)
        .await
        .json();
    assert_eq!(listed["total"], 2);

    let v_null = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": "legacy_secret_null" })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(v_null["valid"], true);
    assert_eq!(v_null["key"]["configId"], "default");

    let v_absent = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": "legacy_secret_absent" })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(v_absent["valid"], true);
    assert_eq!(v_absent["key"]["configId"], "default");
}

#[tokio::test]
async fn unicode_name_length_validation_counts_utf16_code_units() {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        minimum_name_length: Some(2),
        maximum_name_length: Some(32),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    // 32 CJK chars = 96 UTF-8 bytes, 32 UTF-16 code units -> accepted
    let cjk_32 = "鍵".repeat(32);
    assert_eq!(cjk_32.len(), 96);
    assert_eq!(cjk_32.encode_utf16().count(), 32);
    let ok_cjk = instance
        .post("/api-key/create", json!({ "name": cjk_32 }))
        .headers(&user.headers)
        .await;
    assert!(ok_cjk.is_ok(), "{}", ok_cjk.text());
    let key_id = ok_cjk.json()["id"].as_str().unwrap().to_owned();

    // 33 CJK chars = 33 UTF-16 code units -> rejected
    let cjk_33 = "鍵".repeat(33);
    let bad_cjk = instance
        .post("/api-key/create", json!({ "name": cjk_33 }))
        .headers(&user.headers)
        .await;
    assert_eq!(bad_cjk.status(), 400);
    assert_eq!(bad_cjk.code(), API_KEY_ERROR_CODES.INVALID_NAME_LENGTH.code);

    // 16 surrogate-pair emoji = 64 UTF-8 bytes, 32 UTF-16 code units -> accepted
    let emoji_16 = "🔑".repeat(16);
    assert_eq!(emoji_16.encode_utf16().count(), 32);
    let ok_emoji = instance
        .post("/api-key/create", json!({ "name": emoji_16 }))
        .headers(&user.headers)
        .await;
    assert!(ok_emoji.is_ok(), "{}", ok_emoji.text());

    // 17 surrogate-pair emoji = 34 UTF-16 code units -> rejected
    let emoji_17 = "🔑".repeat(17);
    assert_eq!(emoji_17.encode_utf16().count(), 34);
    let bad_emoji = instance
        .post("/api-key/create", json!({ "name": emoji_17 }))
        .headers(&user.headers)
        .await;
    assert_eq!(bad_emoji.status(), 400);
    assert_eq!(
        bad_emoji.code(),
        API_KEY_ERROR_CODES.INVALID_NAME_LENGTH.code
    );

    // Single CJK char = 3 UTF-8 bytes, 1 UTF-16 code unit (< min 2) -> rejected
    let cjk_1 = "鍵";
    let too_short = instance
        .post("/api-key/create", json!({ "name": cjk_1 }))
        .headers(&user.headers)
        .await;
    assert_eq!(too_short.status(), 400);
    assert_eq!(
        too_short.code(),
        API_KEY_ERROR_CODES.INVALID_NAME_LENGTH.code
    );

    // Single surrogate-pair emoji = 2 UTF-16 code units (== min 2) -> accepted on update
    let upd_ok = instance
        .post("/api-key/update", json!({ "keyId": key_id, "name": "🔑" }))
        .headers(&user.headers)
        .await;
    assert!(upd_ok.is_ok(), "{}", upd_ok.text());

    // Update with 33 CJK chars -> rejected
    let upd_bad = instance
        .post(
            "/api-key/update",
            json!({ "keyId": key_id, "name": "鍵".repeat(33) }),
        )
        .headers(&user.headers)
        .await;
    assert_eq!(upd_bad.status(), 400);
    assert_eq!(upd_bad.code(), API_KEY_ERROR_CODES.INVALID_NAME_LENGTH.code);
}

#[tokio::test]
async fn defer_updates_persists_secondary_storage_usage_in_background() {
    let storage = InMemorySecondaryStorage::new();
    let mut opts = BetterAuthOptions {
        secondary_storage: Some(storage.clone()),
        ..Default::default()
    };
    opts.plugins.push(api_key(ApiKeyConfigurationOptions {
        storage: Some(ApiKeyStorageMode::SecondaryStorage),
        defer_updates: Some(true),
        ..Default::default()
    }));
    let instance = get_test_instance(opts).await;
    let user = instance.sign_in_with_test_user().await;

    let created = instance
        .call(
            "createApiKey",
            ApiInput::new().body(json!({
                "userId": user.user_id(),
                "remaining": 5,
                "rateLimitEnabled": true,
                "rateLimitMax": 10,
                "rateLimitTimeWindow": 60_000,
            })),
        )
        .await
        .unwrap()
        .into_json();
    let raw_key = created["key"].as_str().unwrap().to_owned();
    let key_id = created["id"].as_str().unwrap().to_owned();

    let verified = instance
        .call(
            "verifyApiKey",
            ApiInput::new().body(json!({ "key": raw_key })),
        )
        .await
        .unwrap()
        .into_json();
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["key"]["remaining"], 4);
    assert_eq!(verified["key"]["requestCount"], 1);

    // Wait briefly for deferred background write to settle in secondary storage
    let mut persisted_remaining = None;
    for _ in 0..20 {
        if let Some(raw) = storage.get_raw(&format!("api-key:by-id:{key_id}"))
            && let Ok(parsed) = serde_json::from_str::<ApiKey>(&raw)
            && parsed.remaining == Some(4)
        {
            persisted_remaining = parsed.remaining;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(persisted_remaining, Some(4));
}

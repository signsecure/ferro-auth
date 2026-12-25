//! Route handlers and configuration resolution for the API Key plugin.

pub mod create_api_key;
pub mod delete_all_expired_api_keys;
pub mod delete_api_key;
pub mod get_api_key;
pub mod list_api_keys;
pub mod update_api_key;
pub mod verify_api_key;

use std::sync::{Arc, Mutex};

use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{Operator, Where, WhereArgs};
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{AuthContext, EndpointDef};
use chrono::{DateTime, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::error_codes::API_KEY_ERROR_CODES;
use crate::schema::API_KEY_TABLE_NAME;
use crate::types::{ApiKey, CustomKeyGenerator, PredefinedApiKeyOptions};

/// Resolves the matching configuration for `config_id`, falling back to the
/// default configuration (one with `config_id` unset or `"default"`).
pub fn resolve_configuration(
    auth_context: &AuthContext,
    configurations: &[PredefinedApiKeyOptions],
    config_id: Option<&str>,
) -> Result<PredefinedApiKeyOptions> {
    let get_default = || -> Result<PredefinedApiKeyOptions> {
        let found = configurations
            .iter()
            .find(|c| is_default_config_id(c.config_id.as_deref()));
        let Some(cfg) = found else {
            auth_context.logger.error(
                "No default api-key configuration found. Either provide an api-key configuration with configId 'default' or provide a configuration with no `configId` set.",
                &[],
            );
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.NO_DEFAULT_API_KEY_CONFIGURATION_FOUND,
            )
            .into());
        };
        let mut cloned = cfg.clone();
        cloned.config_id = Some("default".to_owned());
        Ok(cloned)
    };

    match config_id {
        None | Some("") => get_default(),
        Some(id) => match configurations
            .iter()
            .find(|c| c.config_id.as_deref() == Some(id))
        {
            Some(cfg) => Ok(cfg.clone()),
            None => get_default(),
        },
    }
}

/// Returns `true` if `config_id` represents the default configuration (`None`, `""`, or `"default"`).
pub fn is_default_config_id(config_id: Option<&str>) -> bool {
    matches!(config_id, None | Some("") | Some("default"))
}

/// Returns `true` if `key_config_id` matches `expected_config_id`, treating
/// `None`/`""`/`"default"` as equivalent.
pub fn config_id_matches(key_config_id: Option<&str>, expected_config_id: Option<&str>) -> bool {
    if is_default_config_id(key_config_id) && is_default_config_id(expected_config_id) {
        return true;
    }
    key_config_id == expected_config_id
}

static LAST_EXPIRED_CHECK: Mutex<Option<DateTime<Utc>>> = Mutex::new(None);

/// Deletes all expired API keys from the database, throttled to once every 10 seconds
/// unless `bypass_last_check_time` is `true`.
pub async fn delete_all_expired_api_keys(
    ctx: &AuthContext,
    bypass_last_check_time: bool,
) -> Result<()> {
    let now = Utc::now();
    {
        let mut guard = LAST_EXPIRED_CHECK.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = *guard
            && !bypass_last_check_time
            && (now - last).num_milliseconds() < 10_000
        {
            return Ok(());
        }
        *guard = Some(now);
    }

    if let Err(error) = ctx
        .adapter
        .delete_many(WhereArgs::new(
            API_KEY_TABLE_NAME,
            [
                Where::new("expiresAt", Operator::Lt, now),
                Where::new("expiresAt", Operator::Ne, DbValue::Null),
            ],
        ))
        .await
    {
        ctx.logger
            .error("Failed to delete expired API keys:", &[error.into()]);
    }
    Ok(())
}

/// Formats an [`ApiKey`] into the public JSON response shape (omitting `key` unless
/// `include_key` is `Some(plaintext_key)`).
pub fn format_api_key_response(
    api_key: &ApiKey,
    include_key: Option<&str>,
    metadata: Option<Value>,
) -> Value {
    let permissions_val = api_key
        .permissions
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or(Value::Null);

    let mut map = Map::new();
    map.insert("id".to_owned(), json!(api_key.id));
    map.insert("configId".to_owned(), json!(api_key.config_id));
    map.insert("name".to_owned(), json!(api_key.name));
    map.insert("start".to_owned(), json!(api_key.start));
    map.insert("prefix".to_owned(), json!(api_key.prefix));
    if let Some(raw_key) = include_key {
        map.insert("key".to_owned(), json!(raw_key));
    }
    map.insert("referenceId".to_owned(), json!(api_key.reference_id));
    map.insert("refillInterval".to_owned(), json!(api_key.refill_interval));
    map.insert("refillAmount".to_owned(), json!(api_key.refill_amount));
    map.insert(
        "lastRefillAt".to_owned(),
        api_key
            .last_refill_at
            .map_or(Value::Null, |d| json!(d.to_rfc3339())),
    );
    map.insert("enabled".to_owned(), json!(api_key.enabled));
    map.insert(
        "rateLimitEnabled".to_owned(),
        json!(api_key.rate_limit_enabled),
    );
    map.insert(
        "rateLimitTimeWindow".to_owned(),
        json!(api_key.rate_limit_time_window),
    );
    map.insert("rateLimitMax".to_owned(), json!(api_key.rate_limit_max));
    map.insert("requestCount".to_owned(), json!(api_key.request_count));
    map.insert("remaining".to_owned(), json!(api_key.remaining));
    map.insert(
        "lastRequest".to_owned(),
        api_key
            .last_request
            .map_or(Value::Null, |d| json!(d.to_rfc3339())),
    );
    map.insert(
        "expiresAt".to_owned(),
        api_key
            .expires_at
            .map_or(Value::Null, |d| json!(d.to_rfc3339())),
    );
    map.insert(
        "createdAt".to_owned(),
        json!(api_key.created_at.to_rfc3339()),
    );
    map.insert(
        "updatedAt".to_owned(),
        json!(api_key.updated_at.to_rfc3339()),
    );
    map.insert("metadata".to_owned(), metadata.unwrap_or(Value::Null));
    map.insert("permissions".to_owned(), permissions_val);
    Value::Object(map)
}

/// Builds all 7 API Key plugin endpoints.
pub fn create_api_key_routes(
    default_key_generator: CustomKeyGenerator,
    configurations: Arc<Vec<PredefinedApiKeyOptions>>,
) -> IndexMap<String, EndpointDef> {
    let mut endpoints = IndexMap::new();
    endpoints.insert(
        "createApiKey".to_owned(),
        create_api_key::create_api_key(default_key_generator, configurations.clone()),
    );
    endpoints.insert(
        "verifyApiKey".to_owned(),
        verify_api_key::verify_api_key(configurations.clone()),
    );
    endpoints.insert(
        "getApiKey".to_owned(),
        get_api_key::get_api_key(configurations.clone()),
    );
    endpoints.insert(
        "updateApiKey".to_owned(),
        update_api_key::update_api_key(configurations.clone()),
    );
    endpoints.insert(
        "deleteApiKey".to_owned(),
        delete_api_key::delete_api_key(configurations.clone()),
    );
    endpoints.insert(
        "listApiKeys".to_owned(),
        list_api_keys::list_api_keys(configurations),
    );
    endpoints.insert(
        "deleteAllExpiredApiKeys".to_owned(),
        delete_all_expired_api_keys::delete_all_expired_api_keys_endpoint(),
    );
    endpoints
}

//! Database schema for the API Key plugin (`apikey` table).

use better_auth_core::db::DbValue;
use better_auth_core::db::schema::{BetterAuthPluginDBSchema, DBFieldAttribute, PluginTableSchema};
use better_auth_core::types::AsyncCallback;
use indexmap::IndexMap;

/// Table name for API keys (`"apikey"`).
pub const API_KEY_TABLE_NAME: &str = "apikey";

/// Builds the plugin database schema for the `apikey` table.
pub fn api_key_schema(
    default_rate_limit_max: i64,
    default_time_window: i64,
) -> BetterAuthPluginDBSchema {
    let metadata_input = AsyncCallback::from_async(|value: Option<DbValue>| async move {
        match value {
            None | Some(DbValue::Null) => Ok(None),
            Some(DbValue::String(s)) => {
                // Serialize string as JSON string so adapter behavior matches upstream JSON.stringify.
                Ok(Some(DbValue::String(
                    serde_json::to_string(&s).unwrap_or(s),
                )))
            }
            Some(other) => {
                let json: serde_json::Value = other.into();
                let serialized = serde_json::to_string(&json)?;
                Ok(Some(DbValue::String(serialized)))
            }
        }
    });

    let metadata_output = AsyncCallback::from_async(|value: Option<DbValue>| async move {
        match value {
            None | Some(DbValue::Null) => Ok(Some(DbValue::Null)),
            Some(DbValue::String(s)) => {
                if s.is_empty() {
                    return Ok(Some(DbValue::Null));
                }
                match serde_json::from_str::<serde_json::Value>(&s) {
                    Ok(parsed) => Ok(Some(DbValue::from(parsed))),
                    Err(_) => Ok(Some(DbValue::String(s))),
                }
            }
            Some(other) => Ok(Some(other)),
        }
    });

    let fields = [
        (
            "configId",
            DBFieldAttribute::string()
                .required(true)
                .default_value("default")
                .input(false)
                .index(),
        ),
        (
            "name",
            DBFieldAttribute::string().required(false).input(false),
        ),
        (
            "start",
            DBFieldAttribute::string().required(false).input(false),
        ),
        (
            "referenceId",
            DBFieldAttribute::string()
                .required(true)
                .input(false)
                .index(),
        ),
        (
            "prefix",
            DBFieldAttribute::string().required(false).input(false),
        ),
        (
            "key",
            DBFieldAttribute::string()
                .required(true)
                .input(false)
                .index(),
        ),
        (
            "refillInterval",
            DBFieldAttribute::number().required(false).input(false),
        ),
        (
            "refillAmount",
            DBFieldAttribute::number().required(false).input(false),
        ),
        (
            "lastRefillAt",
            DBFieldAttribute::date().required(false).input(false),
        ),
        (
            "enabled",
            DBFieldAttribute::boolean()
                .required(false)
                .input(false)
                .default_value(true),
        ),
        (
            "rateLimitEnabled",
            DBFieldAttribute::boolean()
                .required(false)
                .input(false)
                .default_value(true),
        ),
        (
            "rateLimitTimeWindow",
            DBFieldAttribute::number()
                .required(false)
                .input(false)
                .default_value(default_time_window),
        ),
        (
            "rateLimitMax",
            DBFieldAttribute::number()
                .required(false)
                .input(false)
                .default_value(default_rate_limit_max),
        ),
        (
            "requestCount",
            DBFieldAttribute::number()
                .required(false)
                .input(false)
                .default_value(0i64),
        ),
        (
            "remaining",
            DBFieldAttribute::number().required(false).input(false),
        ),
        (
            "lastRequest",
            DBFieldAttribute::date().required(false).input(false),
        ),
        (
            "expiresAt",
            DBFieldAttribute::date().required(false).input(false),
        ),
        (
            "createdAt",
            DBFieldAttribute::date().required(true).input(false),
        ),
        (
            "updatedAt",
            DBFieldAttribute::date().required(true).input(false),
        ),
        (
            "permissions",
            DBFieldAttribute::string().required(false).input(false),
        ),
        (
            "metadata",
            DBFieldAttribute::string()
                .required(false)
                .input(true)
                .transform_input(metadata_input)
                .transform_output(metadata_output),
        ),
    ];

    let mut schema = IndexMap::new();
    schema.insert(
        API_KEY_TABLE_NAME.to_owned(),
        PluginTableSchema::new(fields),
    );
    schema
}

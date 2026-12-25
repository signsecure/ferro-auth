//! Shared utilities for web plugins.

use std::collections::BTreeMap;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::types::SessionWithUser;
use http::StatusCode;
use serde_json::{Value, json};

/// Builds an [`ApiError`] with a status and a [`RawError`].
pub(crate) fn fail(status: StatusCode, error: RawError) -> Error {
    ApiError::from(status, error).into()
}

/// Builds a `400 Bad Request` error from a [`RawError`].
pub(crate) fn bad_request(error: RawError) -> Error {
    fail(StatusCode::BAD_REQUEST, error)
}

/// Builds an [`ApiError`] with a custom code and message.
pub(crate) fn fail_with(status: StatusCode, code: &str, message: &str) -> Error {
    let body = json!({ "message": message, "code": code });
    ApiError::from_status(status, Some(body)).into()
}

/// Builds a `401 Unauthorized` error.
pub(crate) fn unauthorized() -> Error {
    fail_with(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Unauthorized")
}

/// Returns a 302 redirect error targeting `url` and sets the `Location` header on `ctx`.
pub(crate) fn redirect(ctx: &AuthEndpointContext, url: &str) -> Error {
    match http::HeaderValue::try_from(url) {
        Ok(value) => {
            ctx.set_header(http::header::LOCATION, value.clone());
            let headers = [(http::header::LOCATION, value)].into_iter().collect();
            ApiError::from_status(StatusCode::FOUND, None)
                .with_headers(headers)
                .into()
        }
        Err(_) => bad_request(BASE_ERROR_CODES.INVALID_CALLBACK_URL),
    }
}

/// Extracts a non-empty string field from the request body.
pub(crate) fn body_str<'a>(ctx: &'a AuthEndpointContext, name: &str) -> Option<&'a str> {
    let value = ctx.body.get(name)?.as_str()?;
    (!value.is_empty()).then_some(value)
}

/// Extracts a boolean field from the request body.
pub(crate) fn body_flag(ctx: &AuthEndpointContext, name: &str) -> Option<bool> {
    ctx.body.get(name)?.as_bool()
}

/// Extracts a non-empty string field from the query parameters.
pub(crate) fn query_str<'a>(ctx: &'a AuthEndpointContext, name: &str) -> Option<&'a str> {
    let value = ctx.query.get(name).and_then(Value::as_str)?;
    (!value.is_empty()).then_some(value)
}

/// Requires an authenticated session on `ctx`.
pub(crate) fn require_session(ctx: &AuthEndpointContext) -> Result<SessionWithUser> {
    ctx.session().ok_or_else(unauthorized)
}

/// Custom model and field name overrides for a plugin table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableSchemaOverride {
    /// Overrides the database table name.
    pub model_name: Option<String>,
    /// Overrides column names by field key.
    pub fields: BTreeMap<String, String>,
}

/// Custom schema overrides keyed by table schema key.
pub type PluginSchemaOverrides = BTreeMap<String, TableSchemaOverride>;

/// Merges user-supplied model/field name overrides into a plugin DB schema.
pub(crate) fn merge_plugin_schema(
    mut schema: BetterAuthPluginDBSchema,
    overrides: Option<&PluginSchemaOverrides>,
) -> BetterAuthPluginDBSchema {
    let Some(overrides) = overrides else {
        return schema;
    };
    for (table_key, table_override) in overrides {
        if let Some(table) = schema.get_mut(table_key) {
            if let Some(model_name) = &table_override.model_name
                && !model_name.is_empty()
            {
                table.model_name = Some(model_name.clone());
            }
            for (field_key, column_name) in &table_override.fields {
                if let Some(field) = table.fields.get_mut(field_key)
                    && !column_name.is_empty()
                {
                    field.field_name = Some(column_name.clone());
                }
            }
        }
    }
    schema
}

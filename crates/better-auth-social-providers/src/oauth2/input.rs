//! Checks values for the additional fields of a model.

use better_auth_core::db::schema::DBFields;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::types::BetterAuthOptions;
use http::StatusCode;
use serde_json::json;

/// What the values are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputAction {
    /// A new row, which needs defaults and all required fields.
    Create,
    /// Some fields of an existing row.
    Update,
}

fn bad_request(error: RawError, message: String) -> Error {
    let body = json!({ "code": error.code, "message": message });
    ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into()
}

fn is_truthy(value: &DbValue) -> bool {
    match value {
        DbValue::Null => false,
        DbValue::Bool(value) => *value,
        DbValue::Integer(value) => *value != 0,
        DbValue::Float(value) => *value != 0.0 && !value.is_nan(),
        DbValue::String(value) => !value.is_empty(),
        _ => true,
    }
}

/// Keeps the values of declared fields, validating and transforming them.
///
/// # Errors
///
/// Fails with a `400` error when a value is set for a field with
/// `input: false`, when a validator rejects a value, and when a required
/// field of a new row is missing.
pub async fn parse_input_data(
    mut data: DbRecord,
    fields: &DBFields,
    action: InputAction,
) -> Result<DbRecord> {
    let mut parsed = DbRecord::new();
    for (key, field) in fields {
        let default = field.default_value.as_ref();
        let Some(value) = data.shift_remove(key) else {
            if action == InputAction::Create {
                if let Some(default) = default {
                    parsed.insert(key.clone(), default.resolve());
                } else if field.required == Some(true) {
                    let message = format!("{key} is required");
                    return Err(bad_request(BASE_ERROR_CODES.MISSING_FIELD, message));
                }
            }
            continue;
        };
        if field.input == Some(false) {
            if let Some(default) = default
                && action == InputAction::Create
            {
                parsed.insert(key.clone(), default.resolve());
            } else if is_truthy(&value) {
                let message = format!("{key} is not allowed to be set");
                return Err(bad_request(BASE_ERROR_CODES.FIELD_NOT_ALLOWED, message));
            }
            continue;
        }
        let validator = field.validator.as_ref().and_then(|v| v.input.as_ref());
        let transform = field.transform.as_ref().and_then(|t| t.input.as_ref());
        let value = if let Some(validate) = validator {
            validate(value).map_err(|message| {
                let message = Some(message).filter(|message| !message.is_empty());
                let message = message.unwrap_or_else(|| "Validation Error".to_owned());
                bad_request(BASE_ERROR_CODES.VALIDATION_ERROR, message)
            })?
        } else if let Some(transform) = transform {
            match transform(Some(value)).await? {
                Some(value) => value,
                None => continue,
            }
        } else {
            value
        };
        parsed.insert(key.clone(), value);
    }
    Ok(parsed)
}

/// The fields of the user model that the application or a plugin added.
fn user_input_fields(options: &BetterAuthOptions) -> DBFields {
    let mut fields = options.user.model.additional_fields.clone();
    for plugin in &options.plugins {
        if let Some(table) = plugin
            .schema()
            .and_then(|mut schema| schema.shift_remove("user"))
        {
            fields.extend(table.fields);
        }
    }
    fields
}

/// Checks the additional user fields a client sent. See [`parse_input_data`].
pub async fn parse_user_input(
    options: &BetterAuthOptions,
    user: DbRecord,
    action: InputAction,
) -> Result<DbRecord> {
    parse_input_data(user, &user_input_fields(options), action).await
}

/// Checks the additional user fields a provider profile was mapped to.
///
/// Values for fields with `input: false` are ignored rather than refused: the
/// server owns those fields, and a provider that happens to use the same name
/// should not break the sign-in. See [`parse_input_data`] for the rest.
pub async fn parse_additional_user_input_from_provider_profile(
    options: &BetterAuthOptions,
    mut profile: DbRecord,
    action: InputAction,
) -> Result<DbRecord> {
    let fields = user_input_fields(options);
    profile.retain(|key, _| {
        fields
            .get(key)
            .is_none_or(|field| field.input != Some(false))
    });
    parse_input_data(profile, &fields, action).await
}

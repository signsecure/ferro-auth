//! `POST /api-key/update` endpoint.

use std::sync::Arc;

use better_auth::api::routes::session::{GetSessionOptions, get_session_from_ctx};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{EndpointDef, EndpointMetadata, HttpMethod};
use chrono::Duration;
use http::StatusCode;
use serde_json::{Value, json};

use crate::adapter::{
    api_key_from_record, get_api_key_by_id, migrate_double_stringified_metadata, set_api_key,
};
use crate::error_codes::API_KEY_ERROR_CODES;
use crate::org_authorization::{ApiKeyPermissionAction, check_org_api_key_permission};
use crate::routes::{
    config_id_matches, delete_all_expired_api_keys, format_api_key_response, resolve_configuration,
};
use crate::schema::API_KEY_TABLE_NAME;
use crate::types::{ApiKeyReferenceType, ApiKeyStorageMode, PredefinedApiKeyOptions};

fn coerce_opt_string(val: Option<&Value>) -> Option<String> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        Some(_) => None,
    }
}

fn parse_opt_i64(val: Option<&Value>, field: &str) -> Result<Option<i64>> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                Ok(Some(i))
            } else if let Some(f) = n.as_f64() {
                Ok(Some(f as i64))
            } else {
                Err(ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid number for field {field}"),
                )
                .into())
            }
        }
        Some(_) => Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            format!("Invalid number for field {field}"),
        )
        .into()),
    }
}

/// Creates the `POST /api-key/update` endpoint.
pub fn update_api_key(configurations: Arc<Vec<PredefinedApiKeyOptions>>) -> EndpointDef {
    let options = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "Update an existing API key by ID",
            "responses": {
                "200": {
                    "description": "API key updated successfully"
                }
            }
        })),
        ..Default::default()
    });

    create_auth_endpoint("/api-key/update", options, move |ctx| {
        let configurations = configurations.clone();
        Box::pin(async move { handle_update_api_key(ctx, &configurations).await })
    })
}

async fn handle_update_api_key(
    ctx: Arc<AuthEndpointContext>,
    configurations: &[PredefinedApiKeyOptions],
) -> Result<Value> {
    let body = ctx.body.as_object();
    let config_id = body.and_then(|b| b.get("configId")).and_then(Value::as_str);
    let Some(key_id) = body.and_then(|b| b.get("keyId")).and_then(Value::as_str) else {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Missing required field: keyId",
        )
        .into());
    };

    let body_user_id = coerce_opt_string(body.and_then(|b| b.get("userId")));
    let name = body.and_then(|b| b.get("name")).and_then(Value::as_str);
    let enabled = body.and_then(|b| b.get("enabled")).and_then(Value::as_bool);
    let remaining = parse_opt_i64(body.and_then(|b| b.get("remaining")), "remaining")?;
    let refill_amount = parse_opt_i64(body.and_then(|b| b.get("refillAmount")), "refillAmount")?;
    let refill_interval =
        parse_opt_i64(body.and_then(|b| b.get("refillInterval")), "refillInterval")?;
    let metadata_entry = body.and_then(|b| b.get("metadata"));
    let expires_in_entry = body.and_then(|b| b.get("expiresIn"));
    let expires_in = parse_opt_i64(expires_in_entry, "expiresIn")?;
    let rate_limit_enabled = body
        .and_then(|b| b.get("rateLimitEnabled"))
        .and_then(Value::as_bool);
    let rate_limit_time_window = parse_opt_i64(
        body.and_then(|b| b.get("rateLimitTimeWindow")),
        "rateLimitTimeWindow",
    )?;
    let rate_limit_max = parse_opt_i64(body.and_then(|b| b.get("rateLimitMax")), "rateLimitMax")?;
    let permissions_entry = body.and_then(|b| b.get("permissions"));

    if let Some(rem) = remaining
        && rem < 1
    {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "remaining must be at least 1",
        )
        .into());
    }
    if let Some(exp) = expires_in
        && exp < 1
    {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "expiresIn must be at least 1",
        )
        .into());
    }

    // Authoritative session lookup (bypass cookie cache) for credential mutation.
    let session = get_session_from_ctx(
        &ctx,
        GetSessionOptions {
            disable_cookie_cache: true,
            disable_refresh: false,
        },
    )
    .await;

    let auth_required = ctx.request.is_some() || !ctx.headers.is_empty();
    let user_id = if auth_required {
        session.as_ref().map(|s| s.user.id.clone())
    } else {
        session
            .as_ref()
            .map(|s| s.user.id.clone())
            .or_else(|| body_user_id.clone())
    };

    let Some(user_id) = user_id else {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
        )
        .into());
    };

    if let (Some(sess), Some(b_uid)) = (&session, &body_user_id)
        && sess.user.id != *b_uid
    {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
        )
        .into());
    }

    if auth_required
        && (refill_amount.is_some()
            || refill_interval.is_some()
            || rate_limit_max.is_some()
            || rate_limit_time_window.is_some()
            || rate_limit_enabled.is_some()
            || remaining.is_some()
            || permissions_entry.is_some())
    {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            API_KEY_ERROR_CODES.SERVER_ONLY_PROPERTY,
        )
        .into());
    }

    let lookup_opts = resolve_configuration(&ctx.context, configurations, config_id)?;

    let Some(api_key) = get_api_key_by_id(&ctx, key_id, &lookup_opts).await? else {
        return Err(
            ApiError::from(StatusCode::NOT_FOUND, API_KEY_ERROR_CODES.KEY_NOT_FOUND).into(),
        );
    };

    if !config_id_matches(Some(&api_key.config_id), lookup_opts.config_id.as_deref()) {
        return Err(
            ApiError::from(StatusCode::NOT_FOUND, API_KEY_ERROR_CODES.KEY_NOT_FOUND).into(),
        );
    }

    let opts = resolve_configuration(&ctx.context, configurations, Some(&api_key.config_id))?;

    match opts.references {
        ApiKeyReferenceType::Organization => {
            check_org_api_key_permission(
                &ctx,
                &user_id,
                &api_key.reference_id,
                ApiKeyPermissionAction::Update,
            )
            .await?;
        }
        ApiKeyReferenceType::User => {
            if api_key.reference_id != user_id {
                return Err(ApiError::from(
                    StatusCode::NOT_FOUND,
                    API_KEY_ERROR_CODES.KEY_NOT_FOUND,
                )
                .into());
            }
        }
    }

    let mut update_rec = DbRecord::new();
    let mut updated_struct = api_key.clone();

    if let Some(n) = name {
        let name_len = n.encode_utf16().count();
        if name_len < opts.minimum_name_length || name_len > opts.maximum_name_length {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.INVALID_NAME_LENGTH,
            )
            .into());
        }
        update_rec.insert("name".to_owned(), DbValue::from(n));
        updated_struct.name = Some(n.to_owned());
    }

    if let Some(en) = enabled {
        update_rec.insert("enabled".to_owned(), DbValue::from(en));
        updated_struct.enabled = en;
    }

    if let Some(exp_val) = expires_in_entry {
        if opts.key_expiration.disable_custom_expires_time {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.KEY_DISABLED_EXPIRATION,
            )
            .into());
        }
        if exp_val.is_null() {
            update_rec.insert("expiresAt".to_owned(), DbValue::Null);
            updated_struct.expires_at = None;
        } else if let Some(exp_secs) = expires_in {
            let exp_days = exp_secs as f64 / (60.0 * 60.0 * 24.0);
            if exp_days < opts.key_expiration.min_expires_in {
                return Err(ApiError::from(
                    StatusCode::BAD_REQUEST,
                    API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_SMALL,
                )
                .into());
            }
            if exp_days > opts.key_expiration.max_expires_in {
                return Err(ApiError::from(
                    StatusCode::BAD_REQUEST,
                    API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_LARGE,
                )
                .into());
            }
            let expires_at = Duration::try_seconds(exp_secs)
                .and_then(|d| opts.now().checked_add_signed(d))
                .ok_or_else(|| {
                    ApiError::from(
                        StatusCode::BAD_REQUEST,
                        API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_LARGE,
                    )
                })?;
            update_rec.insert("expiresAt".to_owned(), DbValue::from(expires_at));
            updated_struct.expires_at = Some(expires_at);
        }
    }

    if let Some(meta) = metadata_entry
        && opts.enable_metadata
    {
        if !meta.is_null() && !meta.is_object() {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.INVALID_METADATA_TYPE,
            )
            .into());
        }
        if meta.is_null() {
            update_rec.insert("metadata".to_owned(), DbValue::Null);
            updated_struct.metadata = None;
        } else {
            update_rec.insert("metadata".to_owned(), DbValue::from(meta.clone()));
            updated_struct.metadata = Some(meta.clone());
        }
    }

    if let Some(rem) = remaining {
        update_rec.insert("remaining".to_owned(), DbValue::from(rem));
        updated_struct.remaining = Some(rem);
    }

    if refill_amount.is_some() || refill_interval.is_some() {
        if refill_amount.is_some() && refill_interval.is_none() {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.REFILL_AMOUNT_AND_INTERVAL_REQUIRED,
            )
            .into());
        }
        if refill_interval.is_some() && refill_amount.is_none() {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.REFILL_INTERVAL_AND_AMOUNT_REQUIRED,
            )
            .into());
        }
        let ra = refill_amount.unwrap();
        let ri = refill_interval.unwrap();
        update_rec.insert("refillAmount".to_owned(), DbValue::from(ra));
        update_rec.insert("refillInterval".to_owned(), DbValue::from(ri));
        updated_struct.refill_amount = Some(ra);
        updated_struct.refill_interval = Some(ri);
    }

    if let Some(rle) = rate_limit_enabled {
        update_rec.insert("rateLimitEnabled".to_owned(), DbValue::from(rle));
        updated_struct.rate_limit_enabled = rle;
    }
    if let Some(rltw) = rate_limit_time_window {
        update_rec.insert("rateLimitTimeWindow".to_owned(), DbValue::from(rltw));
        updated_struct.rate_limit_time_window = Some(rltw);
    }
    if let Some(rlm) = rate_limit_max {
        update_rec.insert("rateLimitMax".to_owned(), DbValue::from(rlm));
        updated_struct.rate_limit_max = Some(rlm);
    }

    if let Some(perms) = permissions_entry {
        let perms_str = if perms.is_null() {
            "null".to_owned()
        } else {
            serde_json::to_string(perms)?
        };
        update_rec.insert("permissions".to_owned(), DbValue::from(perms_str.clone()));
        updated_struct.permissions = Some(perms_str);
    }

    if update_rec.is_empty() {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            API_KEY_ERROR_CODES.NO_VALUES_TO_UPDATE,
        )
        .into());
    }

    let now = opts.now();
    update_rec.insert("updatedAt".to_owned(), DbValue::from(now));
    updated_struct.updated_at = now;

    let new_api_key = match opts.storage {
        ApiKeyStorageMode::SecondaryStorage if opts.fallback_to_database => {
            let db_updated = ctx
                .context
                .adapter
                .update(UpdateArgs::new(
                    API_KEY_TABLE_NAME,
                    [Where::eq("id", api_key.id.clone())],
                    update_rec,
                ))
                .await
                .map_err(|e| {
                    ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                })?;
            if let Some(rec) = db_updated {
                let parsed = api_key_from_record(rec)?;
                set_api_key(&ctx, &parsed, &opts).await.map_err(|e| {
                    ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                })?;
                parsed
            } else {
                api_key
            }
        }
        ApiKeyStorageMode::Database => {
            let db_updated = ctx
                .context
                .adapter
                .update(UpdateArgs::new(
                    API_KEY_TABLE_NAME,
                    [Where::eq("id", api_key.id.clone())],
                    update_rec,
                ))
                .await
                .map_err(|e| {
                    ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                })?;
            match db_updated {
                Some(rec) => api_key_from_record(rec)?,
                None => api_key,
            }
        }
        ApiKeyStorageMode::SecondaryStorage => {
            set_api_key(&ctx, &updated_struct, &opts)
                .await
                .map_err(|e| {
                    ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                })?;
            updated_struct
        }
    };

    let auth_ctx = ctx.context.clone();
    ctx.context
        .run_in_background(async move { delete_all_expired_api_keys(&auth_ctx, false).await });

    let migrated_metadata = migrate_double_stringified_metadata(&ctx, &new_api_key, &opts).await;

    Ok(format_api_key_response(
        &new_api_key,
        None,
        migrated_metadata,
    ))
}

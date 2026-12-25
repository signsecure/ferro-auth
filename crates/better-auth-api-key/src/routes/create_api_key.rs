//! `POST /api-key/create` endpoint.

use std::sync::Arc;

use better_auth::api::routes::session::{GetSessionOptions, get_session_from_ctx};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::CreateArgs;
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{EndpointDef, EndpointMetadata, HttpMethod};
use better_auth_core::utils::generate_id;
use chrono::Duration;
use http::StatusCode;
use serde_json::{Value, json};

use crate::adapter::{api_key_from_record, api_key_to_create_record, set_api_key};
use crate::default_key_hasher;
use crate::error_codes::API_KEY_ERROR_CODES;
use crate::org_authorization::{ApiKeyPermissionAction, check_org_api_key_permission};
use crate::routes::{delete_all_expired_api_keys, format_api_key_response, resolve_configuration};
use crate::schema::API_KEY_TABLE_NAME;
use crate::types::{
    ApiKey, ApiKeyReferenceType, ApiKeyStorageMode, CustomKeyGenerator, DefaultPermissions,
    KeyGeneratorOptions, PredefinedApiKeyOptions,
};

fn is_valid_prefix_format(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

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

/// Creates the `POST /api-key/create` endpoint.
pub fn create_api_key(
    default_key_generator: CustomKeyGenerator,
    configurations: Arc<Vec<PredefinedApiKeyOptions>>,
) -> EndpointDef {
    let options = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "Create a new API key for a user",
            "responses": {
                "200": {
                    "description": "API key created successfully",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "id": { "type": "string" },
                                    "createdAt": { "type": "string", "format": "date-time" },
                                    "updatedAt": { "type": "string", "format": "date-time" },
                                    "name": { "type": ["string", "null"] },
                                    "prefix": { "type": ["string", "null"] },
                                    "start": { "type": ["string", "null"] },
                                    "key": { "type": "string" },
                                    "enabled": { "type": "boolean" },
                                    "expiresAt": { "type": ["string", "null"], "format": "date-time" },
                                    "referenceId": { "type": "string" },
                                    "lastRefillAt": { "type": ["string", "null"], "format": "date-time" },
                                    "lastRequest": { "type": ["string", "null"], "format": "date-time" },
                                    "metadata": { "type": ["object", "null"], "additionalProperties": true },
                                    "rateLimitMax": { "type": ["number", "null"] },
                                    "rateLimitTimeWindow": { "type": ["number", "null"] },
                                    "remaining": { "type": ["number", "null"] },
                                    "refillAmount": { "type": ["number", "null"] },
                                    "refillInterval": { "type": ["number", "null"] },
                                    "rateLimitEnabled": { "type": "boolean" },
                                    "requestCount": { "type": "number" },
                                    "permissions": {
                                        "type": ["object", "null"],
                                        "additionalProperties": {
                                            "type": "array",
                                            "items": { "type": "string" }
                                        }
                                    }
                                },
                                "required": [
                                    "id",
                                    "createdAt",
                                    "updatedAt",
                                    "key",
                                    "enabled",
                                    "referenceId",
                                    "rateLimitEnabled",
                                    "requestCount"
                                ]
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });

    create_auth_endpoint("/api-key/create", options, move |ctx| {
        let default_key_generator = default_key_generator.clone();
        let configurations = configurations.clone();
        Box::pin(async move {
            handle_create_api_key(ctx, &default_key_generator, &configurations).await
        })
    })
}

async fn handle_create_api_key(
    ctx: Arc<AuthEndpointContext>,
    default_key_generator: &CustomKeyGenerator,
    configurations: &[PredefinedApiKeyOptions],
) -> Result<Value> {
    let body = ctx.body.as_object();

    let config_id = body.and_then(|b| b.get("configId")).and_then(Value::as_str);
    let name = body.and_then(|b| b.get("name")).and_then(Value::as_str);
    let prefix = body.and_then(|b| b.get("prefix")).and_then(Value::as_str);
    let expires_in = parse_opt_i64(body.and_then(|b| b.get("expiresIn")), "expiresIn")?;
    let remaining_val = body.and_then(|b| b.get("remaining"));
    let remaining_explicit_null = matches!(remaining_val, Some(Value::Null));
    let remaining = parse_opt_i64(remaining_val, "remaining")?;
    let metadata = body
        .and_then(|b| b.get("metadata"))
        .filter(|v| !v.is_null());
    let refill_amount = parse_opt_i64(body.and_then(|b| b.get("refillAmount")), "refillAmount")?;
    let refill_interval =
        parse_opt_i64(body.and_then(|b| b.get("refillInterval")), "refillInterval")?;
    let rate_limit_max = parse_opt_i64(body.and_then(|b| b.get("rateLimitMax")), "rateLimitMax")?;
    let rate_limit_time_window = parse_opt_i64(
        body.and_then(|b| b.get("rateLimitTimeWindow")),
        "rateLimitTimeWindow",
    )?;
    let rate_limit_enabled = body
        .and_then(|b| b.get("rateLimitEnabled"))
        .and_then(Value::as_bool);
    let permissions = body
        .and_then(|b| b.get("permissions"))
        .filter(|v| !v.is_null());
    let body_user_id = coerce_opt_string(body.and_then(|b| b.get("userId")));
    let body_org_id = coerce_opt_string(body.and_then(|b| b.get("organizationId")));

    if let Some(exp) = expires_in
        && exp < 1
    {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "expiresIn must be at least 1",
        )
        .into());
    }
    if let Some(rem) = remaining
        && rem < 0
    {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            API_KEY_ERROR_CODES.INVALID_REMAINING,
        )
        .into());
    }
    if let Some(ra) = refill_amount
        && ra < 1
    {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "refillAmount must be at least 1",
        )
        .into());
    }
    if let Some(pfx) = prefix
        && !is_valid_prefix_format(pfx)
    {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Invalid prefix format, must be alphanumeric and contain only underscores and hyphens.",
        )
        .into());
    }

    let opts = resolve_configuration(&ctx.context, configurations, config_id)?;

    // Always resolve session authoritatively (bypass cookie cache) when minting a long-lived key.
    let session = get_session_from_ctx(
        &ctx,
        GetSessionOptions {
            disable_cookie_cache: true,
            disable_refresh: false,
        },
    )
    .await;

    let is_client_request = ctx.request.is_some() || !ctx.headers.is_empty();

    let is_using_server_only_props = refill_amount.is_some()
        || refill_interval.is_some()
        || rate_limit_max.is_some()
        || rate_limit_time_window.is_some()
        || rate_limit_enabled.is_some()
        || permissions.is_some()
        || remaining.is_some();

    if is_client_request && is_using_server_only_props {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            API_KEY_ERROR_CODES.SERVER_ONLY_PROPERTY,
        )
        .into());
    }

    if ctx.request.is_some() && body_user_id.is_some() {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
        )
        .into());
    }

    let reference_id = match opts.references {
        ApiKeyReferenceType::Organization => {
            let Some(org_id) = body_org_id else {
                return Err(ApiError::from(
                    StatusCode::BAD_REQUEST,
                    API_KEY_ERROR_CODES.ORGANIZATION_ID_REQUIRED,
                )
                .into());
            };
            let user_id = session.as_ref().map(|s| s.user.id.clone()).or(body_user_id);
            let Some(user_id) = user_id else {
                return Err(ApiError::from(
                    StatusCode::UNAUTHORIZED,
                    API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
                )
                .into());
            };
            check_org_api_key_permission(&ctx, &user_id, &org_id, ApiKeyPermissionAction::Create)
                .await?;
            org_id
        }
        ApiKeyReferenceType::User => {
            if is_client_request {
                let Some(sess) = session.as_ref() else {
                    return Err(ApiError::from(
                        StatusCode::UNAUTHORIZED,
                        API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
                    )
                    .into());
                };
                sess.user.id.clone()
            } else {
                let session_user_id = session.as_ref().map(|s| s.user.id.clone());
                if session_user_id.is_none() && body_user_id.is_none() {
                    return Err(ApiError::from(
                        StatusCode::UNAUTHORIZED,
                        API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
                    )
                    .into());
                }
                if let (Some(sess_uid), Some(body_uid)) = (&session_user_id, &body_user_id)
                    && sess_uid != body_uid
                {
                    return Err(ApiError::from(
                        StatusCode::UNAUTHORIZED,
                        API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
                    )
                    .into());
                }
                session_user_id.or(body_user_id).expect("checked above")
            }
        }
    };

    if let Some(meta) = metadata {
        if !opts.enable_metadata {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.METADATA_DISABLED,
            )
            .into());
        }
        if !meta.is_object() {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.INVALID_METADATA_TYPE,
            )
            .into());
        }
    }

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

    if let Some(exp_secs) = expires_in {
        if opts.key_expiration.disable_custom_expires_time {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.KEY_DISABLED_EXPIRATION,
            )
            .into());
        }
        let exp_days = exp_secs as f64 / (60.0 * 60.0 * 24.0);
        if opts.key_expiration.min_expires_in > exp_days {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_SMALL,
            )
            .into());
        }
        if opts.key_expiration.max_expires_in < exp_days {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_LARGE,
            )
            .into());
        }
    }

    if let Some(pfx) = prefix {
        let pfx_len = pfx.encode_utf16().count();
        if pfx_len < opts.minimum_prefix_length || pfx_len > opts.maximum_prefix_length {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.INVALID_PREFIX_LENGTH,
            )
            .into());
        }
    }

    if let Some(n) = name {
        let name_len = n.encode_utf16().count();
        if name_len < opts.minimum_name_length || name_len > opts.maximum_name_length {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                API_KEY_ERROR_CODES.INVALID_NAME_LENGTH,
            )
            .into());
        }
    } else if opts.require_name {
        return Err(
            ApiError::from(StatusCode::BAD_REQUEST, API_KEY_ERROR_CODES.NAME_REQUIRED).into(),
        );
    }

    // Fire-and-forget expired key cleanup (matches upstream behavior).
    let auth_ctx = ctx.context.clone();
    ctx.context
        .run_in_background(async move { delete_all_expired_api_keys(&auth_ctx, false).await });

    let effective_prefix = prefix
        .map(str::to_owned)
        .or_else(|| opts.default_prefix.clone());
    let key_gen = opts
        .custom_key_generator
        .as_ref()
        .unwrap_or(default_key_generator);
    let key = key_gen(KeyGeneratorOptions {
        length: opts.default_key_length,
        prefix: effective_prefix.clone(),
    })
    .await?;

    let hashed = if opts.disable_key_hashing {
        key.clone()
    } else {
        default_key_hasher(&key)
    };

    let start = if opts.starting_characters_config.should_store {
        let len = opts.starting_characters_config.characters_length;
        Some(key.chars().take(len).collect::<String>())
    } else {
        None
    };

    let permissions_to_apply: Option<String> = if let Some(perms) = permissions {
        Some(serde_json::to_string(perms)?)
    } else if let Some(ref default_perms) = opts
        .permissions
        .as_ref()
        .and_then(|p| p.default_permissions.as_ref())
    {
        let stmts = match default_perms {
            DefaultPermissions::Static(s) => s.clone(),
            DefaultPermissions::Dynamic(f) => f((reference_id.clone(), ctx.clone())).await?,
        };
        Some(serde_json::to_string(&stmts)?)
    } else {
        None
    };

    let now = opts.now();
    let expires_at = match expires_in {
        Some(secs) => Some(
            Duration::try_seconds(secs)
                .and_then(|d| now.checked_add_signed(d))
                .ok_or_else(|| {
                    ApiError::from(
                        StatusCode::BAD_REQUEST,
                        API_KEY_ERROR_CODES.EXPIRES_IN_IS_TOO_LARGE,
                    )
                })?,
        ),
        None => opts
            .key_expiration
            .default_expires_in
            .and_then(|secs| Duration::try_seconds(secs).and_then(|d| now.checked_add_signed(d))),
    };

    let resolved_remaining = if remaining_explicit_null {
        None
    } else {
        remaining
    };

    let resolved_config_id = opts
        .config_id
        .clone()
        .unwrap_or_else(|| "default".to_owned());

    let draft = ApiKey {
        id: String::new(),
        config_id: resolved_config_id,
        name: name.map(str::to_owned),
        start,
        prefix: effective_prefix,
        key: hashed,
        reference_id,
        refill_interval,
        refill_amount,
        last_refill_at: None,
        enabled: true,
        rate_limit_enabled: rate_limit_enabled.unwrap_or(opts.rate_limit.enabled),
        rate_limit_time_window: Some(rate_limit_time_window.unwrap_or(opts.rate_limit.time_window)),
        rate_limit_max: Some(rate_limit_max.unwrap_or(opts.rate_limit.max_requests)),
        request_count: 0,
        remaining: resolved_remaining,
        last_request: None,
        expires_at,
        created_at: now,
        updated_at: now,
        metadata: metadata.cloned(),
        permissions: permissions_to_apply,
    };

    let api_key = match opts.storage {
        ApiKeyStorageMode::SecondaryStorage if opts.fallback_to_database => {
            let rec = ctx
                .context
                .adapter
                .create(CreateArgs::new(
                    API_KEY_TABLE_NAME,
                    api_key_to_create_record(&draft),
                ))
                .await?;
            let created = api_key_from_record(rec)?;
            set_api_key(&ctx, &created, &opts).await?;
            created
        }
        ApiKeyStorageMode::SecondaryStorage => {
            let id = ctx
                .context
                .generate_id(API_KEY_TABLE_NAME, None)
                .unwrap_or_else(|| generate_id(None));
            let mut created = draft;
            created.id = id;
            set_api_key(&ctx, &created, &opts).await?;
            created
        }
        ApiKeyStorageMode::Database => {
            let rec = ctx
                .context
                .adapter
                .create(CreateArgs::new(
                    API_KEY_TABLE_NAME,
                    api_key_to_create_record(&draft),
                ))
                .await?;
            api_key_from_record(rec)?
        }
    };

    Ok(format_api_key_response(
        &api_key,
        Some(&key),
        metadata.cloned(),
    ))
}

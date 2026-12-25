//! Server-only `verifyApiKey` endpoint and shared `validate_api_key` logic.

use std::sync::Arc;

use better_auth_access::{Connector, Statements, Subset, role, subset_to_permission_request};
use better_auth_core::api::{EndpointOptions, create_server_only_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{FindOneArgs, IncrementArgs, Operator, Where, WhereArgs};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{EndpointDef, HttpMethod};
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use crate::adapter::{
    api_key_from_record, delete_api_key_from_secondary, get_api_key,
    migrate_double_stringified_metadata, set_api_key,
};
use crate::default_key_hasher;
use crate::error_codes::API_KEY_ERROR_CODES;
use crate::rate_limit::{RateLimitDecision, evaluate_rate_limit};
use crate::routes::{
    config_id_matches, delete_all_expired_api_keys, format_api_key_response, resolve_configuration,
};
use crate::schema::API_KEY_TABLE_NAME;
use crate::types::{ApiKey, ApiKeyStorageMode, ApiKeyValidatorArgs, PredefinedApiKeyOptions};

/// Result of [`validate_api_key`].
#[derive(Debug, Clone)]
pub struct ValidatedApiKey {
    pub api_key: ApiKey,
    pub opts: PredefinedApiKeyOptions,
}

/// Validates an API key, checking hash (constant-time), configId scoping,
/// custom validator, enabled flag, expiration, permissions, quota (`remaining` + refill),
/// and rate limit, atomically updating counters.
#[allow(clippy::too_many_arguments)]
pub async fn validate_api_key(
    key: &str,
    ctx: Arc<AuthEndpointContext>,
    lookup_opts: &PredefinedApiKeyOptions,
    configurations: &[PredefinedApiKeyOptions],
    permissions: Option<&Subset>,
    expected_config_id: Option<&str>,
    run_custom_validator: bool,
) -> Result<ValidatedApiKey> {
    let hashed_key = if lookup_opts.disable_key_hashing {
        key.to_owned()
    } else {
        default_key_hasher(key)
    };

    let Some(api_key) = get_api_key(&ctx, &hashed_key, lookup_opts).await? else {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            API_KEY_ERROR_CODES.INVALID_API_KEY,
        )
        .into());
    };

    // Constant-time comparison against stored hash/key to prevent timing side-channels
    // or case-insensitive DB collation bypasses.
    if !bool::from(api_key.key.as_bytes().ct_eq(hashed_key.as_bytes())) {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            API_KEY_ERROR_CODES.INVALID_API_KEY,
        )
        .into());
    }

    if expected_config_id.is_some()
        && !config_id_matches(Some(&api_key.config_id), expected_config_id)
    {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            API_KEY_ERROR_CODES.INVALID_API_KEY,
        )
        .into());
    }

    let opts = resolve_configuration(&ctx.context, configurations, Some(&api_key.config_id))?;

    if run_custom_validator && let Some(ref validator) = opts.custom_api_key_validator {
        let valid = validator(ApiKeyValidatorArgs {
            ctx: ctx.clone(),
            key: key.to_owned(),
        })
        .await?;
        if !valid {
            return Err(ApiError::from(
                StatusCode::UNAUTHORIZED,
                API_KEY_ERROR_CODES.KEY_NOT_FOUND,
            )
            .into());
        }
    }

    if !api_key.enabled {
        return Err(
            ApiError::from(StatusCode::UNAUTHORIZED, API_KEY_ERROR_CODES.KEY_DISABLED).into(),
        );
    }

    if let Some(expires_at) = api_key.expires_at {
        let now = opts.now();
        if now > expires_at {
            delete_key_now_or_deferred(&ctx, &api_key, &opts).await?;
            return Err(
                ApiError::from(StatusCode::UNAUTHORIZED, API_KEY_ERROR_CODES.KEY_EXPIRED).into(),
            );
        }
    }

    if let Some(required_perms) = permissions {
        let key_perms: Option<Statements> = api_key
            .permissions
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let Some(key_perms) = key_perms else {
            return Err(ApiError::from(
                StatusCode::UNAUTHORIZED,
                API_KEY_ERROR_CODES.KEY_NOT_FOUND,
            )
            .into());
        };
        let r = role(key_perms);
        let req = subset_to_permission_request(required_perms);
        if !r.authorize(&req, Connector::And).is_success() {
            return Err(ApiError::from(
                StatusCode::UNAUTHORIZED,
                API_KEY_ERROR_CODES.KEY_NOT_FOUND,
            )
            .into());
        }
    }

    // Non-refillable exhausted key is removed and rejected.
    if api_key.remaining == Some(0) && api_key.refill_amount.is_none() {
        delete_key_now_or_deferred(&ctx, &api_key, &opts).await?;
        return Err(ApiError::from(
            StatusCode::TOO_MANY_REQUESTS,
            API_KEY_ERROR_CODES.USAGE_EXCEEDED,
        )
        .into());
    }

    let uses_database = opts.storage == ApiKeyStorageMode::Database
        || (opts.storage == ApiKeyStorageMode::SecondaryStorage && opts.fallback_to_database);

    let updated = if uses_database {
        claim_usage_in_database(&ctx, &api_key, &opts).await?
    } else {
        claim_usage_in_secondary_storage(&ctx, &api_key, &opts).await?
    };

    Ok(ValidatedApiKey {
        api_key: updated,
        opts,
    })
}

async fn delete_key_now_or_deferred(
    ctx: &Arc<AuthEndpointContext>,
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
) -> Result<()> {
    let ctx_clone = ctx.clone();
    let api_key_clone = api_key.clone();
    let opts_clone = opts.clone();
    let task = async move {
        match opts_clone.storage {
            ApiKeyStorageMode::SecondaryStorage if opts_clone.fallback_to_database => {
                delete_api_key_from_secondary(&ctx_clone, &api_key_clone, &opts_clone).await?;
                ctx_clone
                    .context
                    .adapter
                    .delete(WhereArgs::new(
                        API_KEY_TABLE_NAME,
                        [Where::eq("id", api_key_clone.id.clone())],
                    ))
                    .await?;
            }
            ApiKeyStorageMode::SecondaryStorage => {
                delete_api_key_from_secondary(&ctx_clone, &api_key_clone, &opts_clone).await?;
            }
            ApiKeyStorageMode::Database => {
                ctx_clone
                    .context
                    .adapter
                    .delete(WhereArgs::new(
                        API_KEY_TABLE_NAME,
                        [Where::eq("id", api_key_clone.id.clone())],
                    ))
                    .await?;
            }
        }
        Ok::<(), Error>(())
    };

    if opts.defer_updates {
        let logger = ctx.context.logger.clone();
        ctx.context.run_in_background(async move {
            if let Err(err) = task.await {
                logger.error("Deferred update failed:", &[err.into()]);
            }
            Ok(())
        });
    } else {
        task.await?;
    }
    Ok(())
}

struct UsageClaim {
    where_clause: Vec<Where>,
    increment: IndexMap<String, f64>,
    set: DbRecord,
}

const MAX_CLAIM_RETRIES: usize = 32;

async fn claim_usage_in_database(
    ctx: &Arc<AuthEndpointContext>,
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
) -> Result<ApiKey> {
    for _ in 0..MAX_CLAIM_RETRIES {
        let raw_rec = ctx
            .context
            .adapter
            .find_one(FindOneArgs::new(
                API_KEY_TABLE_NAME,
                [Where::eq("id", api_key.id.clone())],
            ))
            .await?;

        let Some(raw_rec) = raw_rec else {
            if opts.storage == ApiKeyStorageMode::SecondaryStorage && opts.fallback_to_database {
                let _ = delete_api_key_from_secondary(ctx, api_key, opts).await;
            }
            return Err(ApiError::from(
                StatusCode::UNAUTHORIZED,
                API_KEY_ERROR_CODES.INVALID_API_KEY,
            )
            .into());
        };

        let rate_limit_enabled_is_null =
            matches!(raw_rec.get("rateLimitEnabled"), None | Some(DbValue::Null));
        let enabled_is_null = matches!(raw_rec.get("enabled"), None | Some(DbValue::Null));
        let row = api_key_from_record(raw_rec)?;

        // Recheck authoritative enabled/expiresAt flags from the DB row so stale
        // secondary-storage cache entries in `fallbackToDatabase` mode cannot
        // authenticate a disabled or expired key.
        if !row.enabled {
            if opts.storage == ApiKeyStorageMode::SecondaryStorage && opts.fallback_to_database {
                let _ = delete_api_key_from_secondary(ctx, &row, opts).await;
            }
            return Err(
                ApiError::from(StatusCode::UNAUTHORIZED, API_KEY_ERROR_CODES.KEY_DISABLED).into(),
            );
        }

        if let Some(expires_at) = row.expires_at
            && opts.now() > expires_at
        {
            delete_key_now_or_deferred(ctx, &row, opts).await?;
            return Err(
                ApiError::from(StatusCode::UNAUTHORIZED, API_KEY_ERROR_CODES.KEY_EXPIRED).into(),
            );
        }

        let quota = claim_remaining(&row, opts)?;
        let rate_limit = claim_rate_limit(&row, opts, rate_limit_enabled_is_null)?;

        let mut where_clause = vec![
            Where::eq("id", api_key.id.clone()),
            Where::eq(
                "enabled",
                if enabled_is_null {
                    DbValue::Null
                } else {
                    DbValue::Bool(true)
                },
            ),
        ];
        where_clause.extend(quota.where_clause);
        where_clause.extend(rate_limit.where_clause);

        let mut increment = quota.increment;
        for (k, v) in rate_limit.increment {
            increment.insert(k, v);
        }

        let mut set = quota.set;
        for (k, v) in rate_limit.set {
            set.insert(k, v);
        }
        set.insert("updatedAt".to_owned(), DbValue::from(opts.now()));

        let claimed = ctx
            .context
            .adapter
            .increment_one(IncrementArgs {
                model: API_KEY_TABLE_NAME.to_owned(),
                where_clause,
                increment,
                set: Some(set),
            })
            .await?;

        if let Some(rec) = claimed {
            let updated = api_key_from_record(rec)?;
            if opts.storage == ApiKeyStorageMode::SecondaryStorage && opts.fallback_to_database {
                set_api_key(ctx, &updated, opts).await?;
            }
            return Ok(updated);
        }
        // Guard failed due to concurrent update; re-read authoritative row and retry.
    }

    Err(ApiError::from(
        StatusCode::INTERNAL_SERVER_ERROR,
        API_KEY_ERROR_CODES.FAILED_TO_UPDATE_API_KEY,
    )
    .into())
}

fn claim_remaining(api_key: &ApiKey, opts: &PredefinedApiKeyOptions) -> Result<UsageClaim> {
    let Some(remaining) = api_key.remaining else {
        return Ok(UsageClaim {
            where_clause: vec![Where::eq("remaining", DbValue::Null)],
            increment: IndexMap::new(),
            set: DbRecord::new(),
        });
    };

    let now = opts.now();
    let refill_interval = api_key.refill_interval;
    let refill_amount = api_key.refill_amount;
    let last_refill_at = api_key.last_refill_at;

    let refill_before = match refill_interval {
        Some(iv) if iv > 0 => {
            Duration::try_milliseconds(iv).and_then(|d| now.checked_sub_signed(d))
        }
        _ => None,
    };
    let reference_time = last_refill_at.unwrap_or(api_key.created_at);

    if let (Some(amount), Some(interval), Some(before)) =
        (refill_amount, refill_interval, refill_before)
        && amount > 0
        && reference_time < before
    {
        let refill_guard = match last_refill_at {
            Some(_) => Where::new("lastRefillAt", Operator::Lt, before),
            None => Where::eq("lastRefillAt", DbValue::Null),
        };
        let mut set = DbRecord::new();
        set.insert("remaining".to_owned(), DbValue::from(amount - 1));
        set.insert("lastRefillAt".to_owned(), DbValue::from(now));
        return Ok(UsageClaim {
            where_clause: vec![
                refill_guard,
                Where::eq("refillAmount", amount),
                Where::eq("refillInterval", interval),
            ],
            increment: IndexMap::new(),
            set,
        });
    }

    if remaining <= 0 {
        return Err(ApiError::from(
            StatusCode::TOO_MANY_REQUESTS,
            API_KEY_ERROR_CODES.USAGE_EXCEEDED,
        )
        .into());
    }

    Ok(UsageClaim {
        where_clause: vec![Where::new("remaining", Operator::Gt, 0i64)],
        increment: IndexMap::from([("remaining".to_owned(), -1.0)]),
        set: DbRecord::new(),
    })
}

fn rate_limited_error(message: &str, try_again_in: i64) -> Error {
    ApiError::from_status(
        StatusCode::TOO_MANY_REQUESTS,
        Some(json!({
            "message": message,
            "code": "RATE_LIMITED",
            "details": { "tryAgainIn": try_again_in }
        })),
    )
    .into()
}

fn claim_rate_limit(
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
    rate_limit_enabled_is_null: bool,
) -> Result<UsageClaim> {
    let decision = evaluate_rate_limit(api_key, opts);

    let policy_guard = vec![
        Where::eq(
            "rateLimitEnabled",
            if rate_limit_enabled_is_null {
                DbValue::Null
            } else {
                DbValue::Bool(api_key.rate_limit_enabled)
            },
        ),
        Where::eq(
            "rateLimitMax",
            api_key.rate_limit_max.map_or(DbValue::Null, DbValue::from),
        ),
        Where::eq(
            "rateLimitTimeWindow",
            api_key
                .rate_limit_time_window
                .map_or(DbValue::Null, DbValue::from),
        ),
    ];

    match decision {
        RateLimitDecision::Deny {
            message,
            try_again_in,
        } => Err(rate_limited_error(&message, try_again_in)),
        RateLimitDecision::Skip { last_request } => {
            let mut set = DbRecord::new();
            if let Some(lr) = last_request {
                set.insert("lastRequest".to_owned(), DbValue::from(lr));
            }
            Ok(UsageClaim {
                where_clause: policy_guard,
                increment: IndexMap::new(),
                set,
            })
        }
        RateLimitDecision::Increment {
            now,
            max,
            window_start,
        } => {
            let mut where_clause = vec![
                Where::new("lastRequest", Operator::Gte, window_start),
                Where::new("requestCount", Operator::Lt, max),
            ];
            where_clause.extend(policy_guard);
            let mut set = DbRecord::new();
            set.insert("lastRequest".to_owned(), DbValue::from(now));
            Ok(UsageClaim {
                where_clause,
                increment: IndexMap::from([("requestCount".to_owned(), 1.0)]),
                set,
            })
        }
        RateLimitDecision::Start { now } => {
            let mut where_clause = vec![Where::eq("lastRequest", DbValue::Null)];
            where_clause.extend(policy_guard);
            let mut set = DbRecord::new();
            set.insert("requestCount".to_owned(), DbValue::from(1i64));
            set.insert("lastRequest".to_owned(), DbValue::from(now));
            Ok(UsageClaim {
                where_clause,
                increment: IndexMap::new(),
                set,
            })
        }
        RateLimitDecision::Reset { now, window_start } => {
            let mut where_clause = vec![Where::new("lastRequest", Operator::Lt, window_start)];
            where_clause.extend(policy_guard);
            let mut set = DbRecord::new();
            set.insert("requestCount".to_owned(), DbValue::from(1i64));
            set.insert("lastRequest".to_owned(), DbValue::from(now));
            Ok(UsageClaim {
                where_clause,
                increment: IndexMap::new(),
                set,
            })
        }
    }
}

struct SnapshotRateLimit {
    last_request: Option<DateTime<Utc>>,
    request_count: Option<i64>,
}

fn apply_rate_limit_to_snapshot(
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
) -> Result<SnapshotRateLimit> {
    match evaluate_rate_limit(api_key, opts) {
        RateLimitDecision::Deny {
            message,
            try_again_in,
        } => Err(rate_limited_error(&message, try_again_in)),
        RateLimitDecision::Skip { last_request } => Ok(SnapshotRateLimit {
            last_request,
            request_count: None,
        }),
        RateLimitDecision::Start { now } | RateLimitDecision::Reset { now, .. } => {
            Ok(SnapshotRateLimit {
                last_request: Some(now),
                request_count: Some(1),
            })
        }
        RateLimitDecision::Increment { now, .. } => Ok(SnapshotRateLimit {
            last_request: Some(now),
            request_count: Some(api_key.request_count + 1),
        }),
    }
}

async fn claim_usage_in_secondary_storage(
    ctx: &Arc<AuthEndpointContext>,
    api_key: &ApiKey,
    opts: &PredefinedApiKeyOptions,
) -> Result<ApiKey> {
    let mut remaining = api_key.remaining;
    let mut last_refill_at = api_key.last_refill_at;
    let now = opts.now();

    if let Some(rem) = remaining {
        let mut current = rem;
        let last_time = last_refill_at.unwrap_or(api_key.created_at);
        if let (Some(interval), Some(amount)) = (api_key.refill_interval, api_key.refill_amount)
            && interval > 0
            && amount > 0
            && now
                .timestamp_millis()
                .saturating_sub(last_time.timestamp_millis())
                > interval
        {
            current = amount;
            last_refill_at = Some(now);
        }
        if current <= 0 {
            return Err(ApiError::from(
                StatusCode::TOO_MANY_REQUESTS,
                API_KEY_ERROR_CODES.USAGE_EXCEEDED,
            )
            .into());
        }
        remaining = Some(current - 1);
    }

    let rl = apply_rate_limit_to_snapshot(api_key, opts)?;

    let apply_mutations = move |target: &mut ApiKey| {
        if let Some(lr) = rl.last_request {
            target.last_request = Some(lr);
        }
        if let Some(rc) = rl.request_count {
            target.request_count = rc;
        }
        target.remaining = remaining;
        target.last_refill_at = last_refill_at;
        target.updated_at = now;
    };

    let ctx_clone = ctx.clone();
    let key_hash = api_key.key.clone();
    let opts_clone = opts.clone();

    if opts.defer_updates {
        let mut optimistic = api_key.clone();
        apply_mutations(&mut optimistic);
        let logger = ctx.context.logger.clone();
        ctx.context.run_in_background(async move {
            let res: Result<()> = async {
                if let Some(mut fresh) = get_api_key(&ctx_clone, &key_hash, &opts_clone).await? {
                    apply_mutations(&mut fresh);
                    set_api_key(&ctx_clone, &fresh, &opts_clone).await?;
                }
                Ok(())
            }
            .await;
            if let Err(err) = res {
                logger.error("Failed to update API key:", &[err.into()]);
            }
            Ok(())
        });
        return Ok(optimistic);
    }

    let Some(mut fresh) = get_api_key(ctx, &api_key.key, opts).await? else {
        return Err(ApiError::from(
            StatusCode::INTERNAL_SERVER_ERROR,
            API_KEY_ERROR_CODES.FAILED_TO_UPDATE_API_KEY,
        )
        .into());
    };
    apply_mutations(&mut fresh);
    set_api_key(ctx, &fresh, opts).await?;
    Ok(fresh)
}

/// Creates the server-only `verifyApiKey` endpoint.
pub fn verify_api_key(configurations: Arc<Vec<PredefinedApiKeyOptions>>) -> EndpointDef {
    create_server_only_endpoint(EndpointOptions::new(HttpMethod::Post), move |ctx| {
        let configurations = configurations.clone();
        Box::pin(async move { handle_verify_api_key(ctx, &configurations).await })
    })
}

async fn handle_verify_api_key(
    ctx: Arc<AuthEndpointContext>,
    configurations: &[PredefinedApiKeyOptions],
) -> Result<Value> {
    let body = ctx.body.as_object();
    let config_id = body.and_then(|b| b.get("configId")).and_then(Value::as_str);
    let Some(key) = body.and_then(|b| b.get("key")).and_then(Value::as_str) else {
        return Err(
            ApiError::with_message(StatusCode::BAD_REQUEST, "Missing required field: key").into(),
        );
    };

    let permissions: Option<Subset> = match body.and_then(|b| b.get("permissions")) {
        None | Some(Value::Null) => None,
        Some(v) => Some(serde_json::from_value(v.clone()).map_err(|_| {
            ApiError::with_message(StatusCode::BAD_REQUEST, "Invalid permissions format")
        })?),
    };

    let lookup_opts = resolve_configuration(&ctx.context, configurations, config_id)?;

    if config_id.is_some()
        && let Some(ref validator) = lookup_opts.custom_api_key_validator
    {
        let valid = validator(ApiKeyValidatorArgs {
            ctx: ctx.clone(),
            key: key.to_owned(),
        })
        .await?;
        if !valid {
            return Ok(json!({
                "valid": false,
                "error": {
                    "message": API_KEY_ERROR_CODES.INVALID_API_KEY.message,
                    "code": "KEY_NOT_FOUND",
                },
                "key": Value::Null,
            }));
        }
    }

    let validated = match validate_api_key(
        key,
        ctx.clone(),
        &lookup_opts,
        configurations,
        permissions.as_ref(),
        config_id,
        config_id.is_none(),
    )
    .await
    {
        Ok(res) => res,
        Err(error) => {
            ctx.context
                .logger
                .error("Failed to validate API key:", &[error.clone().into()]);
            if let Some(api_err) = error.as_api_error() {
                let mut err_obj = api_err
                    .body
                    .as_ref()
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                if !err_obj.contains_key("message") {
                    err_obj.insert("message".to_owned(), json!(api_err.message()));
                }
                if !err_obj.contains_key("code")
                    && let Some(code) = api_err.code()
                {
                    err_obj.insert("code".to_owned(), json!(code));
                }
                return Ok(json!({
                    "valid": false,
                    "error": Value::Object(err_obj),
                    "key": Value::Null,
                }));
            }
            return Ok(json!({
                "valid": false,
                "error": {
                    "message": API_KEY_ERROR_CODES.INVALID_API_KEY.message,
                    "code": "INVALID_API_KEY",
                },
                "key": Value::Null,
            }));
        }
    };

    if validated.opts.defer_updates {
        let auth_ctx = ctx.context.clone();
        ctx.context
            .run_in_background(async move { delete_all_expired_api_keys(&auth_ctx, false).await });
    }

    let migrated_metadata =
        migrate_double_stringified_metadata(&ctx, &validated.api_key, &validated.opts).await;

    let formatted = format_api_key_response(&validated.api_key, None, migrated_metadata);

    Ok(json!({
        "valid": true,
        "error": Value::Null,
        "key": formatted,
    }))
}

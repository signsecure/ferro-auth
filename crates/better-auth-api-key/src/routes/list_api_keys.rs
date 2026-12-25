//! `GET /api-key/list` endpoint.

use std::collections::HashSet;
use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::SortDirection;
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{EndpointDef, EndpointMetadata, HttpMethod};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::adapter::{
    ListApiKeysOptions, apply_sorting_and_pagination, batch_migrate_legacy_metadata,
    list_api_keys as list_api_keys_from_storage, parse_double_stringified_metadata,
};
use crate::error_codes::API_KEY_ERROR_CODES;
use crate::org_authorization::{ApiKeyPermissionAction, check_org_api_key_permission};
use crate::routes::{
    config_id_matches, delete_all_expired_api_keys, format_api_key_response, is_default_config_id,
    resolve_configuration,
};
use crate::types::{ApiKey, ApiKeyReferenceType, ApiKeyStorageMode, PredefinedApiKeyOptions};

fn get_storage_identifier(config: &PredefinedApiKeyOptions) -> String {
    if config.storage == ApiKeyStorageMode::Database {
        return "database".to_owned();
    }
    if config.custom_storage.is_some() {
        return format!(
            "custom:{}",
            config.config_id.as_deref().unwrap_or("default")
        );
    }
    if config.fallback_to_database {
        "secondary-storage-with-fallback".to_owned()
    } else {
        "secondary-storage".to_owned()
    }
}

fn parse_query_usize(val: Option<&Value>, field: &str) -> Result<Option<usize>> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Ok(Some(u as usize))
            } else {
                Err(ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid non-negative integer for query param {field}"),
                )
                .into())
            }
        }
        Some(Value::String(s)) => {
            if s.is_empty() {
                return Ok(None);
            }
            s.parse::<usize>().map(Some).map_err(|_| {
                ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid non-negative integer for query param {field}"),
                )
                .into()
            })
        }
        Some(_) => Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            format!("Invalid non-negative integer for query param {field}"),
        )
        .into()),
    }
}

/// Creates the `GET /api-key/list` endpoint.
pub fn list_api_keys(configurations: Arc<Vec<PredefinedApiKeyOptions>>) -> EndpointDef {
    let mut options = EndpointOptions::new(HttpMethod::Get).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "List all API keys for the authenticated user or for a specific organization",
            "responses": {
                "200": {
                    "description": "API keys retrieved successfully"
                }
            }
        })),
        ..Default::default()
    });
    options.middlewares.push(session_middleware());

    create_auth_endpoint("/api-key/list", options, move |ctx| {
        let configurations = configurations.clone();
        Box::pin(async move { handle_list_api_keys(ctx, &configurations).await })
    })
}

async fn handle_list_api_keys(
    ctx: Arc<AuthEndpointContext>,
    configurations: &[PredefinedApiKeyOptions],
) -> Result<Value> {
    let Some(session) = ctx.session() else {
        return Err(ApiError::from(
            StatusCode::UNAUTHORIZED,
            API_KEY_ERROR_CODES.UNAUTHORIZED_SESSION,
        )
        .into());
    };

    let config_id = ctx.query.get("configId").and_then(Value::as_str);
    let organization_id = ctx.query.get("organizationId").and_then(Value::as_str);
    let limit = parse_query_usize(ctx.query.get("limit"), "limit")?;
    let offset = parse_query_usize(ctx.query.get("offset"), "offset")?;
    let sort_by = ctx
        .query
        .get("sortBy")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let sort_direction = match ctx.query.get("sortDirection").and_then(Value::as_str) {
        None => None,
        Some("asc") => Some(SortDirection::Asc),
        Some("desc") => Some(SortDirection::Desc),
        Some(_) => {
            return Err(ApiError::with_message(
                StatusCode::BAD_REQUEST,
                "Invalid sortDirection, expected 'asc' or 'desc'",
            )
            .into());
        }
    };

    if let Some(org_id) = organization_id {
        check_org_api_key_permission(&ctx, &session.user.id, org_id, ApiKeyPermissionAction::Read)
            .await?;
    }

    let reference_id = organization_id.unwrap_or(&session.user.id);
    let expected_references_type = if organization_id.is_some() {
        ApiKeyReferenceType::Organization
    } else {
        ApiKeyReferenceType::User
    };

    let query_opts = ListApiKeysOptions {
        limit: None,
        offset: None,
        sort_by: sort_by.clone(),
        sort_direction,
    };

    let mut all_api_keys: Vec<ApiKey> = Vec::new();
    let mut merged_multiple_groups = false;

    if let Some(cid) = config_id {
        let resolved_config = resolve_configuration(&ctx.context, configurations, Some(cid))?;
        let res =
            list_api_keys_from_storage(&ctx, reference_id, &resolved_config, &query_opts).await?;
        all_api_keys = res.api_keys;
    } else {
        let mut storage_groups: IndexMap<String, &PredefinedApiKeyOptions> = IndexMap::new();
        for cfg in configurations {
            let sid = get_storage_identifier(cfg);
            storage_groups.entry(sid).or_insert(cfg);
        }
        merged_multiple_groups = storage_groups.len() > 1;
        let futs = storage_groups
            .values()
            .map(|opts| list_api_keys_from_storage(&ctx, reference_id, opts, &query_opts));
        let group_results = futures::future::try_join_all(futs).await?;
        let mut seen_ids = HashSet::new();
        for res in group_results {
            for key in res.api_keys {
                if seen_ids.insert(key.id.clone()) {
                    all_api_keys.push(key);
                }
            }
        }
    }

    let mut filtered: Vec<ApiKey> = all_api_keys
        .into_iter()
        .filter(|key| {
            let key_cfg = configurations.iter().find(|c| {
                if is_default_config_id(Some(&key.config_id)) {
                    is_default_config_id(c.config_id.as_deref())
                } else {
                    c.config_id.as_deref() == Some(key.config_id.as_str())
                }
            });
            let refs_type = key_cfg
                .map(|c| c.references)
                .unwrap_or(ApiKeyReferenceType::User);
            refs_type == expected_references_type && key.reference_id == reference_id
        })
        .collect();

    if let Some(cid) = config_id {
        filtered.retain(|key| config_id_matches(Some(&key.config_id), Some(cid)));
    }

    let total = filtered.len();

    let paginated: Vec<ApiKey> = if merged_multiple_groups && sort_by.is_some() {
        apply_sorting_and_pagination(filtered, sort_by.as_deref(), sort_direction, limit, offset)
    } else {
        let mut slice = filtered;
        if let Some(off) = offset {
            if off >= slice.len() {
                slice.clear();
            } else {
                slice = slice.split_off(off);
            }
        }
        if let Some(lim) = limit {
            slice.truncate(lim);
        }
        slice
    };

    let auth_ctx = ctx.context.clone();
    ctx.context
        .run_in_background(async move { delete_all_expired_api_keys(&auth_ctx, false).await });

    let returning: Vec<Value> = paginated
        .iter()
        .map(|k| {
            let metadata = parse_double_stringified_metadata(&k.metadata);
            format_api_key_response(k, None, metadata)
        })
        .collect();

    if let Some(db_config) = configurations
        .iter()
        .find(|c| c.storage == ApiKeyStorageMode::Database || c.fallback_to_database)
        .cloned()
    {
        let ctx_clone = ctx.clone();
        let keys_clone = paginated;
        ctx.context
            .run_in_background_or_await(async move {
                batch_migrate_legacy_metadata(&ctx_clone, &keys_clone, &db_config).await;
                Ok(())
            })
            .await;
    }

    let mut res = Map::new();
    res.insert("apiKeys".to_owned(), Value::Array(returning));
    res.insert("total".to_owned(), json!(total));
    if let Some(l) = limit {
        res.insert("limit".to_owned(), json!(l));
    }
    if let Some(o) = offset {
        res.insert("offset".to_owned(), json!(o));
    }
    Ok(Value::Object(res))
}

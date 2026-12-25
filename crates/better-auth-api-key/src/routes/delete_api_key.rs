//! `POST /api-key/delete` endpoint.

use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{Where, WhereArgs};
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{EndpointDef, EndpointMetadata, HttpMethod};
use http::StatusCode;
use serde_json::{Value, json};

use crate::adapter::{delete_api_key_from_secondary, get_api_key_by_id};
use crate::error_codes::API_KEY_ERROR_CODES;
use crate::org_authorization::{ApiKeyPermissionAction, check_org_api_key_permission};
use crate::routes::{config_id_matches, delete_all_expired_api_keys, resolve_configuration};
use crate::schema::API_KEY_TABLE_NAME;
use crate::types::{ApiKeyReferenceType, ApiKeyStorageMode, PredefinedApiKeyOptions};

/// Creates the `POST /api-key/delete` endpoint.
pub fn delete_api_key(configurations: Arc<Vec<PredefinedApiKeyOptions>>) -> EndpointDef {
    let mut options = EndpointOptions::new(HttpMethod::Post).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "Delete an existing API key",
            "requestBody": {
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "keyId": {
                                    "type": "string",
                                    "description": "The id of the API key to delete"
                                }
                            },
                            "required": ["keyId"]
                        }
                    }
                }
            },
            "responses": {
                "200": {
                    "description": "API key deleted successfully",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "success": { "type": "boolean" }
                                },
                                "required": ["success"]
                            }
                        }
                    }
                }
            }
        })),
        ..Default::default()
    });
    options.middlewares.push(session_middleware());

    create_auth_endpoint("/api-key/delete", options, move |ctx| {
        let configurations = configurations.clone();
        Box::pin(async move { handle_delete_api_key(ctx, &configurations).await })
    })
}

async fn handle_delete_api_key(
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

    if session.user.additional_fields.get("banned") == Some(&Value::Bool(true)) {
        return Err(
            ApiError::from(StatusCode::UNAUTHORIZED, API_KEY_ERROR_CODES.USER_BANNED).into(),
        );
    }

    let body = ctx.body.as_object();
    let config_id = body.and_then(|b| b.get("configId")).and_then(Value::as_str);
    let Some(key_id) = body.and_then(|b| b.get("keyId")).and_then(Value::as_str) else {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Missing required field: keyId",
        )
        .into());
    };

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
                &session.user.id,
                &api_key.reference_id,
                ApiKeyPermissionAction::Delete,
            )
            .await?;
        }
        ApiKeyReferenceType::User => {
            if api_key.reference_id != session.user.id {
                return Err(ApiError::from(
                    StatusCode::NOT_FOUND,
                    API_KEY_ERROR_CODES.KEY_NOT_FOUND,
                )
                .into());
            }
        }
    }

    let delete_res: Result<()> = match opts.storage {
        ApiKeyStorageMode::SecondaryStorage if opts.fallback_to_database => {
            delete_api_key_from_secondary(&ctx, &api_key, &opts).await?;
            ctx.context
                .adapter
                .delete(WhereArgs::new(
                    API_KEY_TABLE_NAME,
                    [Where::eq("id", api_key.id.clone())],
                ))
                .await
        }
        ApiKeyStorageMode::Database => {
            ctx.context
                .adapter
                .delete(WhereArgs::new(
                    API_KEY_TABLE_NAME,
                    [Where::eq("id", api_key.id.clone())],
                ))
                .await
        }
        ApiKeyStorageMode::SecondaryStorage => {
            delete_api_key_from_secondary(&ctx, &api_key, &opts).await
        }
    };

    if let Err(err) = delete_res {
        return Err(
            ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into(),
        );
    }

    let auth_ctx = ctx.context.clone();
    ctx.context
        .run_in_background(async move { delete_all_expired_api_keys(&auth_ctx, false).await });

    Ok(json!({ "success": true }))
}

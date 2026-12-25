//! `GET /api-key/get` endpoint.

use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{EndpointDef, EndpointMetadata, HttpMethod};
use http::StatusCode;
use serde_json::{Value, json};

use crate::adapter::{get_api_key_by_id, migrate_double_stringified_metadata};
use crate::error_codes::API_KEY_ERROR_CODES;
use crate::org_authorization::{ApiKeyPermissionAction, check_org_api_key_permission};
use crate::routes::{
    config_id_matches, delete_all_expired_api_keys, format_api_key_response, resolve_configuration,
};
use crate::types::{ApiKeyReferenceType, PredefinedApiKeyOptions};

/// Creates the `GET /api-key/get` endpoint.
pub fn get_api_key(configurations: Arc<Vec<PredefinedApiKeyOptions>>) -> EndpointDef {
    let mut options = EndpointOptions::new(HttpMethod::Get).metadata(EndpointMetadata {
        openapi: Some(json!({
            "description": "Retrieve an existing API key by ID",
            "responses": {
                "200": {
                    "description": "API key retrieved successfully"
                }
            }
        })),
        ..Default::default()
    });
    options.middlewares.push(session_middleware());

    create_auth_endpoint("/api-key/get", options, move |ctx| {
        let configurations = configurations.clone();
        Box::pin(async move { handle_get_api_key(ctx, &configurations).await })
    })
}

async fn handle_get_api_key(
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
    let Some(id) = ctx.query.get("id").and_then(Value::as_str) else {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Missing required query parameter: id",
        )
        .into());
    };

    let lookup_opts = resolve_configuration(&ctx.context, configurations, config_id)?;

    let Some(api_key) = get_api_key_by_id(&ctx, id, &lookup_opts).await? else {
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
                ApiKeyPermissionAction::Read,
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

    let auth_ctx = ctx.context.clone();
    ctx.context
        .run_in_background(async move { delete_all_expired_api_keys(&auth_ctx, false).await });

    let metadata = migrate_double_stringified_metadata(&ctx, &api_key, &opts).await;

    Ok(format_api_key_response(&api_key, None, metadata))
}

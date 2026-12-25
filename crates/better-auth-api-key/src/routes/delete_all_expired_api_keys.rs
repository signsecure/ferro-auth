//! Server-only `deleteAllExpiredApiKeys` endpoint.

use better_auth_core::api::{EndpointOptions, create_server_only_endpoint};
use better_auth_core::types::{EndpointDef, HttpMethod};
use serde_json::{Value, json};

use crate::routes::delete_all_expired_api_keys;

/// Creates the server-only `deleteAllExpiredApiKeys` endpoint.
pub fn delete_all_expired_api_keys_endpoint() -> EndpointDef {
    create_server_only_endpoint(EndpointOptions::new(HttpMethod::Post), |ctx| {
        Box::pin(async move {
            match delete_all_expired_api_keys(&ctx.context, true).await {
                Ok(()) => Ok(json!({ "success": true, "error": Value::Null })),
                Err(error) => {
                    ctx.context.logger.error(
                        "[API KEY PLUGIN] Failed to delete expired API keys:",
                        &[error.clone().into()],
                    );
                    Ok(json!({ "success": false, "error": error.to_string() }))
                }
            }
        })
    })
}

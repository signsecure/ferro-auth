//! Better Auth API Key management plugin (`@better-auth/api-key`).
//!
//! Ported from `packages/api-key/src/`.

pub mod adapter;
pub mod client;
pub mod error_codes;
pub mod org_authorization;
pub mod rate_limit;
pub mod routes;
pub mod schema;
pub mod types;

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth::api::get_request_ip;
use better_auth::api::state::mark_session_outside_store;
use better_auth::db::{parse_session_output, parse_user_output};
use better_auth_adapters::field_validator::merge_schema;
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::error::{ApiError, BetterAuthError, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, Callback, EndpointDef, EndpointResponse, HookEndpointContext, MiddlewareOutcome,
    Plugin, PluginHook, PluginHooks, Session, SessionWithUser,
};
use better_auth_crypto::{Alphabet, generate_random_string};
use chrono::Duration;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::json;
use sha2::{Digest, Sha256};

pub use client::{ApiKeyClientPlugin, api_key_client};
pub use error_codes::{API_KEY_ERROR_CODES, ApiKeyErrorCodes};
pub use routes::delete_all_expired_api_keys;
pub use schema::{API_KEY_TABLE_NAME, api_key_schema};
pub use types::*;

/// Default SHA-256 base64url (no padding) API key hasher.
#[must_use]
pub fn default_key_hasher(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn default_key_generator() -> CustomKeyGenerator {
    AsyncCallback::from_async(|opts: KeyGeneratorOptions| async move {
        let alphabet =
            Alphabet::Custom("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".to_owned());
        let key = generate_random_string(opts.length, alphabet)
            .map_err(|e| BetterAuthError::new(e.to_string()))?;
        Ok(format!("{}{key}", opts.prefix.as_deref().unwrap_or("")))
    })
}

fn get_api_key_from_config(
    ctx: &HookEndpointContext,
    config: &PredefinedApiKeyOptions,
) -> Option<String> {
    if let Some(ref getter) = config.custom_api_key_getter {
        return getter(ctx);
    }
    match &config.api_key_headers {
        ApiKeyHeaders::Single(header) => ctx
            .headers
            .get(header.as_str())
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        ApiKeyHeaders::Multiple(headers) => {
            for header in headers {
                if let Some(val) = ctx
                    .headers
                    .get(header.as_str())
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| !s.is_empty())
                {
                    return Some(val.to_owned());
                }
            }
            None
        }
    }
}

fn find_api_key_and_config(
    ctx: &HookEndpointContext,
    configurations: &[PredefinedApiKeyOptions],
) -> Option<(String, PredefinedApiKeyOptions)> {
    for config in configurations {
        if !config.enable_session_for_api_keys {
            continue;
        }
        if let Some(key) = get_api_key_from_config(ctx, config) {
            return Some((key, config.clone()));
        }
    }
    None
}

/// The Better Auth API Key plugin.
#[derive(Debug, Clone)]
pub struct ApiKeyPlugin {
    configurations: Arc<Vec<PredefinedApiKeyOptions>>,
    schema: BetterAuthPluginDBSchema,
    default_key_generator: CustomKeyGenerator,
}

/// Creates an [`ApiKeyPlugin`] with a single configuration.
pub fn api_key(config: ApiKeyConfigurationOptions) -> Arc<ApiKeyPlugin> {
    let schema_overrides = config.schema.clone().unwrap_or_default();
    let options = ApiKeyOptions {
        schema: schema_overrides,
    };
    let cfg = PredefinedApiKeyOptions::from_config(config);
    build_plugin(vec![cfg], options)
}

/// Validates and creates an [`ApiKeyPlugin`] with multiple configurations.
///
/// # Errors
///
/// Fails with [`BetterAuthError`] if any configuration in a non-empty list is
/// missing `config_id` or if duplicate `config_id` values are provided.
pub fn try_api_key_configs(
    configurations: Vec<ApiKeyConfigurationOptions>,
    options: ApiKeyOptions,
) -> Result<Arc<ApiKeyPlugin>> {
    if !configurations.is_empty() {
        if !configurations
            .iter()
            .all(|c| c.config_id.as_deref().is_some_and(|id| !id.is_empty()))
        {
            return Err(BetterAuthError::new(
                "configId is required for each API key configuration in the api-key plugin.",
            )
            .into());
        }
        let mut seen = HashSet::new();
        for cfg in &configurations {
            let id = cfg.config_id.as_deref().unwrap_or_default();
            if !seen.insert(id) {
                return Err(BetterAuthError::new(
                    "configId must be unique for each API key configuration in the api-key plugin.",
                )
                .into());
            }
        }
    }

    let predefined: Vec<PredefinedApiKeyOptions> = if configurations.is_empty() {
        vec![PredefinedApiKeyOptions::from_config(
            ApiKeyConfigurationOptions::default(),
        )]
    } else {
        configurations
            .into_iter()
            .map(PredefinedApiKeyOptions::from_config)
            .collect()
    };

    Ok(build_plugin(predefined, options))
}

/// Creates an [`ApiKeyPlugin`] with multiple configurations, panicking on
/// missing or duplicate `config_id`. Prefer [`try_api_key_configs`] for fallible construction.
pub fn api_key_configs(
    configurations: Vec<ApiKeyConfigurationOptions>,
    options: ApiKeyOptions,
) -> Arc<ApiKeyPlugin> {
    try_api_key_configs(configurations, options).expect("valid api-key configurations")
}

fn build_plugin(
    configurations: Vec<PredefinedApiKeyOptions>,
    options: ApiKeyOptions,
) -> Arc<ApiKeyPlugin> {
    let default_rate_limit_max = if configurations.len() == 1 {
        configurations[0].rate_limit.max_requests
    } else {
        10
    };
    let default_time_window = if configurations.len() == 1 {
        configurations[0].rate_limit.time_window
    } else {
        1000 * 60 * 60 * 24
    };

    let base_schema = api_key_schema(default_rate_limit_max, default_time_window);
    let schema = merge_schema(&base_schema, &options.schema);

    Arc::new(ApiKeyPlugin {
        configurations: Arc::new(configurations),
        schema,
        default_key_generator: default_key_generator(),
    })
}

#[async_trait]
impl Plugin for ApiKeyPlugin {
    fn id(&self) -> &str {
        "api-key"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        routes::create_api_key_routes(
            self.default_key_generator.clone(),
            self.configurations.clone(),
        )
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(self.schema.clone())
    }

    fn error_codes(&self) -> &[RawError] {
        ApiKeyErrorCodes::ALL
    }

    fn hooks(&self) -> PluginHooks {
        let matcher_configs = self.configurations.clone();
        let handler_configs = self.configurations.clone();

        let before_hook = PluginHook {
            matcher: Callback(Arc::new(move |ctx: &HookEndpointContext| {
                find_api_key_and_config(ctx, &matcher_configs).is_some()
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let configurations = handler_configs.clone();
                Box::pin(async move {
                    let Some((key, config)) = find_api_key_and_config(&ctx, &configurations) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    if key.len() < config.default_key_length {
                        return Err(ApiError::from(
                            StatusCode::FORBIDDEN,
                            API_KEY_ERROR_CODES.INVALID_API_KEY,
                        )
                        .into());
                    }

                    if let Some(ref validator) = config.custom_api_key_validator {
                        let is_valid = validator(ApiKeyValidatorArgs {
                            ctx: ctx.endpoint.clone(),
                            key: key.clone(),
                        })
                        .await?;
                        if !is_valid {
                            return Err(ApiError::from(
                                StatusCode::FORBIDDEN,
                                API_KEY_ERROR_CODES.INVALID_API_KEY,
                            )
                            .into());
                        }
                    }

                    let validated = routes::verify_api_key::validate_api_key(
                        &key,
                        ctx.endpoint.clone(),
                        &config,
                        &configurations,
                        None,
                        config.config_id.as_deref(),
                        false,
                    )
                    .await?;

                    let cleanup_ctx = ctx.context.clone();
                    if config.defer_updates {
                        ctx.context.run_in_background(async move {
                            delete_all_expired_api_keys(&cleanup_ctx, false).await
                        });
                    } else {
                        let _ = delete_all_expired_api_keys(&cleanup_ctx, false).await;
                    }

                    if config.references != ApiKeyReferenceType::User {
                        return Err(ApiError::from(
                            StatusCode::UNAUTHORIZED,
                            API_KEY_ERROR_CODES.INVALID_REFERENCE_ID_FROM_API_KEY,
                        )
                        .into());
                    }

                    let user = ctx
                        .context
                        .require_internal_adapter()?
                        .find_user_by_id(&validated.api_key.reference_id)
                        .await?;
                    let Some(user) = user else {
                        return Err(ApiError::from(
                            StatusCode::UNAUTHORIZED,
                            API_KEY_ERROR_CODES.INVALID_REFERENCE_ID_FROM_API_KEY,
                        )
                        .into());
                    };

                    let now = config.now();
                    let expires_in_secs = ctx
                        .context
                        .options
                        .session
                        .expires_in
                        .filter(|&v| v > 0)
                        .unwrap_or(60 * 60 * 24 * 7);
                    let expires_at = validated.api_key.expires_at.unwrap_or_else(|| {
                        Duration::try_seconds(expires_in_secs)
                            .and_then(|d| now.checked_add_signed(d))
                            .unwrap_or_else(|| now + Duration::days(7))
                    });

                    let user_agent = ctx
                        .request
                        .as_ref()
                        .and_then(|r| r.headers().get(http::header::USER_AGENT))
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let ip_address = ctx
                        .request
                        .as_ref()
                        .and_then(|r| get_request_ip(&ctx.context, r));

                    let session = SessionWithUser {
                        user,
                        session: Session {
                            id: validated.api_key.id.clone(),
                            token: key.clone(),
                            user_id: validated.api_key.reference_id.clone(),
                            user_agent,
                            ip_address,
                            created_at: now,
                            updated_at: now,
                            expires_at,
                            additional_fields: IndexMap::new(),
                        },
                    };

                    mark_session_outside_store(key).await?;
                    ctx.set_session(Some(session.clone()));

                    if ctx.path == "/get-session" {
                        let body = json!({
                            "session": parse_session_output(&ctx.context.options, &session.session)?,
                            "user": parse_user_output(&ctx.context.options, &session.user)?,
                        });
                        return Ok(MiddlewareOutcome::Respond(EndpointResponse::Json(body)));
                    }

                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        PluginHooks {
            before: vec![before_hook],
            after: Vec::new(),
        }
    }
}

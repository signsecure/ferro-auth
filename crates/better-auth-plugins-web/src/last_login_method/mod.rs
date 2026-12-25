//! Last login method tracking plugin.
//!
//! Ported from `packages/better-auth/src/plugins/last-login-method/`.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth::cookies::{parse_set_cookie_header, set_cookie};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::{BetterAuthPluginDBSchema, DBFieldAttribute, PluginTableSchema};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::Result;
use better_auth_core::types::{
    AsyncCallback, AuthContext, BetterAuthCookie, Callback, DatabaseHooks, EndpointResponse,
    HookData, HookDecision, HookEndpointContext, MiddlewareOutcome, ModelHooks, OperationHooks,
    PartialBetterAuthOptions, Plugin, PluginHook, PluginHooks, PluginInit,
};
use chrono::Utc;
use http::HeaderMap;
use http::header::SET_COOKIE;
use indexmap::IndexMap;
use serde_json::Value;

/// Default cookie name used to store the last used login method.
pub const DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME: &str = "better-auth.last_used_login_method";

/// Default cookie lifetime in seconds (30 days).
pub const DEFAULT_LAST_LOGIN_METHOD_MAX_AGE: i64 = 60 * 60 * 24 * 30;

/// Schema field override for the `lastLoginMethod` column on `user`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LastLoginMethodSchema {
    /// Custom column name for `user.lastLoginMethod`.
    pub user_last_login_method: Option<String>,
}

/// Custom login-method resolver callback for [`LastLoginMethodOptions::custom_resolve_method`].
pub type ResolveLoginMethodCallback =
    Callback<dyn Fn(&AuthEndpointContext) -> Option<String> + Send + Sync>;

/// Options for the [`last_login_method`] plugin.
#[derive(Clone, Default)]
pub struct LastLoginMethodOptions {
    /// Cookie name storing the last login method.
    /// Defaults to `"better-auth.last_used_login_method"`.
    pub cookie_name: Option<String>,
    /// Cookie max-age in seconds. Defaults to 30 days (`2592000`).
    pub max_age: Option<i64>,
    /// Custom resolver returning a method name for the current endpoint context.
    pub custom_resolve_method: Option<ResolveLoginMethodCallback>,
    /// When `true`, adds `user.lastLoginMethod` and persists it on user creation and session creation.
    pub store_in_database: bool,
    /// Optional async guard invoked before setting the cookie (e.g. GDPR consent).
    /// Returning `Ok(false)` or `Err(_)` skips setting the cookie without failing authentication.
    pub before_store_cookie: Option<AsyncCallback<(Arc<AuthEndpointContext>, String), bool>>,
    /// Optional schema override for the `lastLoginMethod` column name.
    pub schema: Option<LastLoginMethodSchema>,
}

impl std::fmt::Debug for LastLoginMethodOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LastLoginMethodOptions")
            .field("cookie_name", &self.cookie_name)
            .field("max_age", &self.max_age)
            .field("store_in_database", &self.store_in_database)
            .field(
                "has_custom_resolve_method",
                &self.custom_resolve_method.is_some(),
            )
            .field(
                "has_before_store_cookie",
                &self.before_store_cookie.is_some(),
            )
            .field("schema", &self.schema)
            .finish()
    }
}

/// Default method resolution logic matching upstream Better Auth.
pub fn default_resolve_method(ctx: &AuthEndpointContext) -> Option<String> {
    let path = ctx.path.as_str();
    if path.is_empty() {
        return None;
    }
    if path.starts_with("/callback/") || path.starts_with("/oauth2/callback/") {
        if let Some(id) = ctx
            .params
            .get("id")
            .or_else(|| ctx.params.get("providerId"))
            && !id.is_empty()
        {
            return Some(id.clone());
        }
        return path
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }
    if path == "/one-tap/callback" {
        return Some("google".to_owned());
    }
    if path == "/sign-in/email" || path == "/sign-up/email" {
        return Some("email".to_owned());
    }
    if path.contains("siwe") {
        return Some("siwe".to_owned());
    }
    if path.contains("/passkey/verify-authentication") {
        return Some("passkey".to_owned());
    }
    if path.starts_with("/magic-link/verify") {
        return Some("magic-link".to_owned());
    }
    if path == "/sign-in/email-otp" {
        return Some("email-otp".to_owned());
    }
    if path == "/sign-in/username" {
        return Some("username".to_owned());
    }
    if path == "/sign-in/phone-number" {
        return Some("phone-number".to_owned());
    }
    None
}

/// Checks whether the final `Set-Cookie` directive for the exact `cookie_name`
/// establishes an active, non-empty, non-expired cookie (ignoring substring matches,
/// `Max-Age=0`, empty values, and epoch `Expires`).
fn has_active_session_cookie(headers: Option<&HeaderMap>, cookie_name: &str) -> bool {
    let Some(headers) = headers else {
        return false;
    };
    let mut final_active: Option<bool> = None;
    for raw in headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        let parsed = parse_set_cookie_header(raw);
        if let Some(cookie) = parsed.get(cookie_name) {
            let cleared_by_value = cookie.value.is_empty();
            let cleared_by_max_age = cookie.max_age.is_some_and(|ma| ma <= 0);
            let cleared_by_expires = cookie.expires.is_some_and(|exp| exp <= Utc::now());
            final_active = Some(!cleared_by_value && !cleared_by_max_age && !cleared_by_expires);
        }
    }
    final_active.unwrap_or(false)
}

fn is_two_factor_pending(ctx: &HookEndpointContext) -> bool {
    if let Some(Ok(EndpointResponse::Json(body))) = &ctx.returned
        && body.get("twoFactorRedirect").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    let tf_cookie = ctx
        .context
        .create_auth_cookie
        .as_ref()
        .map(|create| create("two_factor", None).name)
        .unwrap_or_else(|| "better-auth.two_factor".to_owned());
    has_active_session_cookie(ctx.response_headers.as_ref(), &tf_cookie)
}

fn resolve_method(options: &LastLoginMethodOptions, ctx: &AuthEndpointContext) -> Option<String> {
    if let Some(custom) = &options.custom_resolve_method
        && let Some(method) = custom(ctx)
    {
        return Some(method);
    }
    default_resolve_method(ctx)
}

/// Formats the `document.cookie` clearing string for client-side expiration,
/// matching `lastLoginMethodClient({ cookieName, domain }).clearLastUsedLoginMethod()`.
pub fn clear_last_used_login_method_cookie_string(
    cookie_name: Option<&str>,
    domain: Option<&str>,
) -> String {
    let name = cookie_name.unwrap_or(DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME);
    match domain.filter(|d| !d.is_empty()) {
        Some(domain) => format!("{name}=; path=/; domain={domain}; max-age=0"),
        None => format!("{name}=; path=/; max-age=0"),
    }
}

/// Plugin tracking the user's last used login method via cookie and/or database field.
#[derive(Debug, Clone)]
pub struct LastLoginMethodPlugin {
    options: Arc<LastLoginMethodOptions>,
}

/// Creates a new [`LastLoginMethodPlugin`].
pub fn last_login_method(options: LastLoginMethodOptions) -> LastLoginMethodPlugin {
    LastLoginMethodPlugin {
        options: Arc::new(options),
    }
}

#[async_trait]
impl Plugin for LastLoginMethodPlugin {
    fn id(&self) -> &str {
        "last-login-method"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, ctx: &AuthContext) -> Result<PluginInit> {
        let opts_user = self.options.clone();
        let opts_session = self.options.clone();
        let fallback_adapter = ctx.internal_adapter.clone();
        let logger = ctx.logger.clone();

        let user_create_before = AsyncCallback::from_async(move |hook_data: HookData| {
            let opts = opts_user.clone();
            Box::pin(async move {
                if !opts.store_in_database {
                    return Ok(HookDecision::Continue);
                }
                let Some(endpoint_ctx) = hook_data.context.as_deref() else {
                    return Ok(HookDecision::Continue);
                };
                if let Some(method) = resolve_method(&opts, endpoint_ctx) {
                    let mut updated = hook_data.data;
                    updated.insert("lastLoginMethod".to_owned(), DbValue::String(method));
                    return Ok(HookDecision::Replace(updated));
                }
                Ok(HookDecision::Continue)
            })
        });

        let session_create_after = AsyncCallback::from_async(move |hook_data: HookData| {
            let opts = opts_session.clone();
            let fallback_adapter = fallback_adapter.clone();
            let logger = logger.clone();
            Box::pin(async move {
                if !opts.store_in_database {
                    return Ok(());
                }
                let Some(endpoint_ctx) = hook_data.context.as_deref() else {
                    return Ok(());
                };
                let Some(method) = resolve_method(&opts, endpoint_ctx) else {
                    return Ok(());
                };
                let Some(user_id) = hook_data.data.get("userId").and_then(DbValue::as_str) else {
                    return Ok(());
                };
                let adapter = endpoint_ctx
                    .context
                    .internal_adapter
                    .as_ref()
                    .or(fallback_adapter.as_ref());
                if let Some(adapter) = adapter {
                    let mut update = DbRecord::new();
                    update.insert("lastLoginMethod".to_owned(), DbValue::String(method));
                    if let Err(err) = adapter.update_user(user_id, update).await {
                        logger.error("Failed to update lastLoginMethod", &[err.into()]);
                    }
                }
                Ok(())
            })
        });

        let database_hooks = DatabaseHooks {
            user: ModelHooks {
                create: OperationHooks {
                    before: Some(user_create_before),
                    after: None,
                },
                ..Default::default()
            },
            session: ModelHooks {
                create: OperationHooks {
                    before: None,
                    after: Some(session_create_after),
                },
                ..Default::default()
            },
            ..Default::default()
        };

        Ok(PluginInit {
            context: None,
            options: Some(PartialBetterAuthOptions {
                database_hooks: Some(database_hooks),
                ..Default::default()
            }),
        })
    }

    fn hooks(&self) -> PluginHooks {
        let opts = self.options.clone();
        let after = PluginHook {
            matcher: Callback(Arc::new(|_: &HookEndpointContext| true)),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let opts = opts.clone();
                Box::pin(async move {
                    let Some(method) = resolve_method(&opts, &ctx) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    if is_two_factor_pending(&ctx) {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    let session_token_name = &ctx.context.auth_cookies.session_token.name;
                    if !has_active_session_cookie(ctx.response_headers.as_ref(), session_token_name)
                    {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    let mut attributes = ctx.context.auth_cookies.session_token.attributes.clone();
                    attributes.max_age =
                        Some(opts.max_age.unwrap_or(DEFAULT_LAST_LOGIN_METHOD_MAX_AGE));
                    attributes.http_only = Some(false);

                    let is_permitted = match &opts.before_store_cookie {
                        Some(hook) => match hook((ctx.endpoint.clone(), method.clone())).await {
                            Ok(permitted) => permitted,
                            Err(err) => {
                                ctx.context.logger.error(
                                    "[LastLoginMethod] Error in beforeStoreCookie hook",
                                    &[err.into()],
                                );
                                false
                            }
                        },
                        None => true,
                    };

                    if !is_permitted {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    let cookie_name = opts
                        .cookie_name
                        .clone()
                        .unwrap_or_else(|| DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME.to_owned());
                    let cookie = BetterAuthCookie {
                        name: cookie_name,
                        attributes,
                    };
                    set_cookie(&ctx, &cookie, &method)?;
                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        PluginHooks {
            before: Vec::new(),
            after: vec![after],
        }
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        if !self.options.store_in_database {
            return None;
        }
        let field_name = self
            .options
            .schema
            .as_ref()
            .and_then(|s| s.user_last_login_method.clone())
            .unwrap_or_else(|| "lastLoginMethod".to_owned());
        Some(IndexMap::from([(
            "user".to_owned(),
            PluginTableSchema::new([(
                "lastLoginMethod",
                DBFieldAttribute::string()
                    .input(false)
                    .required(false)
                    .field_name(field_name),
            )]),
        )]))
    }
}

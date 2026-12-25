//! Lets admins manage users: create, list, update, ban, impersonate, and
//! remove them, and set their roles and passwords.

mod access;
mod error_codes;
mod has_permission;
mod routes;
mod schema;
mod types;

use std::sync::Arc;

use async_trait::async_trait;
use better_auth_adapters::field_validator::merge_schema;
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, BetterAuthError, RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, AuthContext, Callback, DatabaseHooks, EndpointDef, HookData, HookDecision,
    HookEndpointContext, InternalAdapter, MiddlewareOutcome, PartialBetterAuthOptions, Plugin,
    PluginHook, PluginHooks, PluginInit, User,
};
use chrono::Utc;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};

pub use access::{admin_ac, default_ac, default_roles, default_statements, user_ac};
pub use error_codes::{ADMIN_ERROR_CODES, AdminErrorCodes};
pub use has_permission::has_permission;
pub use schema::schema;
pub use types::{AdminOptions, BannedUserMessage};

use crate::route::{returned_json, user_field};

const DEFAULT_BANNED_USER_MESSAGE: &str = "You have been banned from this application. \
    Please contact support if you believe this is an error.";

/// The admin plugin. See the [module](self).
#[derive(Debug, Clone)]
pub struct Admin {
    options: Arc<AdminOptions>,
}

/// Creates the admin plugin.
///
/// # Errors
///
/// Fails when [`admin_roles`](AdminOptions::admin_roles) contains a role that
/// does not exist.
pub fn admin(options: AdminOptions) -> Result<Arc<Admin>, BetterAuthError> {
    options.validate()?;
    let options = Arc::new(options);
    Ok(Arc::new(Admin { options }))
}

/// Whether the ban of a user has an end that has passed.
fn is_ban_over(user: &User) -> bool {
    let expires = user.additional_fields.get("banExpires");
    let expires = expires.and_then(|expires| match expires {
        Value::Number(time) => chrono::DateTime::from_timestamp_millis(time.as_i64()?),
        expires => better_auth_core::db::parse_date(expires.as_str()?),
    });
    expires.is_some_and(|expires| expires < Utc::now())
}

/// Keeps banned users from signing in, and lifts bans that are over.
async fn check_ban(
    options: &AdminOptions,
    adapter: Option<&Arc<dyn InternalAdapter>>,
    hook: HookData,
) -> Result<HookDecision> {
    let context = hook.context.as_ref().map(|ctx| &ctx.context);
    let adapter = context
        .and_then(|context| context.internal_adapter.as_ref())
        .or(adapter);
    let user_id = hook.data.get("userId").and_then(DbValue::as_str);
    let (Some(adapter), Some(user_id)) = (adapter, user_id) else {
        return Ok(HookDecision::Continue);
    };
    let Some(user) = adapter.find_user_by_id(user_id).await? else {
        return Ok(HookDecision::Continue);
    };
    if user.additional_fields.get("banned") != Some(&json!(true)) {
        return Ok(HookDecision::Continue);
    }
    if is_ban_over(&user) {
        let lifted = record! {
            "banned" => false,
            "banReason" => DbValue::Null,
            "banExpires" => DbValue::Null,
        };
        adapter.update_user(user_id, lifted).await?;
        return Ok(HookDecision::Continue);
    }
    let message = match &options.banned_user_message {
        Some(message) => message.resolve(user).await?,
        None => DEFAULT_BANNED_USER_MESSAGE.to_owned(),
    };
    let body = json!({ "message": message, "code": "BANNED_USER" });
    Err(ApiError::from_status(StatusCode::FORBIDDEN, Some(body)).into())
}

/// Hides impersonations from the sessions a user can list.
async fn hide_impersonations(ctx: HookEndpointContext) -> Result<MiddlewareOutcome> {
    let Some(Value::Array(mut sessions)) = returned_json(&ctx) else {
        return Ok(MiddlewareOutcome::Continue);
    };
    sessions.retain(|session| {
        let admin = session.get("impersonatedBy").and_then(Value::as_str);
        admin.is_none_or(str::is_empty)
    });
    Ok(MiddlewareOutcome::Respond(Value::Array(sessions).into()))
}

#[async_trait]
impl Plugin for Admin {
    fn id(&self) -> &str {
        "admin"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, context: &AuthContext) -> Result<PluginInit> {
        let mut hooks = DatabaseHooks::default();
        let options = self.options.clone();
        hooks.user.create.before = Some(AsyncCallback::from_async(move |hook: HookData| {
            let role = options.default_role.clone();
            async move {
                if hook.data.contains_key("role") {
                    return Ok(HookDecision::Continue);
                }
                let role = role.unwrap_or_else(|| "user".to_owned());
                let role = DbRecord::from([("role".to_owned(), role.into())]);
                Ok(HookDecision::Replace(role))
            }
        }));
        let options = self.options.clone();
        let adapter = context.internal_adapter.clone();
        hooks.session.create.before = Some(AsyncCallback::from_async(move |hook: HookData| {
            let options = options.clone();
            let adapter = adapter.clone();
            async move { check_ban(&options, adapter.as_ref(), hook).await }
        }));
        Ok(PluginInit {
            options: Some(PartialBetterAuthOptions {
                database_hooks: Some(hooks),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        routes::all(&self.options)
    }

    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            after: vec![PluginHook {
                matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                    ctx.path == "/list-sessions"
                })),
                handler: AsyncCallback::from_async(hide_impersonations),
            }],
            ..Default::default()
        }
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(merge_schema(&schema(), &self.options.schema))
    }

    /// The internal adapter reads `impersonationSessionDuration` from here, to
    /// remember a revocation for as long as an impersonation may last.
    fn options(&self) -> Option<Value> {
        Some(self.options.to_json())
    }

    fn error_codes(&self) -> &[RawError] {
        AdminErrorCodes::ALL
    }
}

/// The role of a user, which may be several separated by commas.
pub(crate) fn role_of(user: &User) -> Option<&str> {
    user_field(user, "role")
}

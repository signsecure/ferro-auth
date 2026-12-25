//! Checks what the signed-in user may access.
//!
//! These middlewares read the session of the call, so they must come after
//! [`session_middleware`](crate::api::routes::session::session_middleware).

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{DbAdapter, FindOneArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, HookEndpointContext, MiddlewareOutcome,
};
use http::StatusCode;
use serde_json::Value;

use crate::api::call_state;

/// The resource that [`require_resource_ownership`] let the user access.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedResource(pub DbRecord);

impl VerifiedResource {
    /// The resource of the current call, so that its endpoint does not have to
    /// read it again. Returns `None` if the middleware did not run.
    pub fn current() -> Option<Arc<Self>> {
        call_state::get()
    }
}

/// The membership that [`require_org_role`] accepted.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedMember(pub DbRecord);

impl VerifiedMember {
    /// The membership of the current call, so that its endpoint does not have
    /// to read it again. Returns `None` if the middleware did not run.
    pub fn current() -> Option<Arc<Self>> {
        call_state::get()
    }
}

/// Where a request carries an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum IdSource {
    Body,
    Query,
}

impl IdSource {
    fn read(self, ctx: &AuthEndpointContext, name: &str) -> Result<String> {
        let value = match self {
            Self::Body => ctx.body.get(name),
            Self::Query => ctx.query.get(name),
        };
        match value.and_then(Value::as_str) {
            Some(id) if !id.is_empty() => Ok(id.to_owned()),
            _ => Err(ApiError::with_message(
                StatusCode::BAD_REQUEST,
                format!("Missing required parameter: {name}"),
            )
            .into()),
        }
    }
}

/// The status of a refused access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub enum ForbiddenStatus {
    #[default]
    Forbidden,
    Unauthorized,
}

/// Which resource a user has to own.
#[derive(Debug, Clone)]
pub struct ResourceOwnershipConfig {
    /// The database model.
    pub model: String,
    /// The parameter that holds the id.
    pub id_param: String,
    /// Where the parameter is.
    pub id_source: IdSource,
    /// The field with the id of the owner, by default `userId`.
    pub owner_field: Option<String>,
    /// Replaces the error for a missing resource.
    pub not_found_error: Option<RawError>,
    /// Replaces the error for a resource of someone else.
    pub forbidden_error: Option<RawError>,
    /// The status for a resource of someone else.
    pub forbidden_status: ForbiddenStatus,
}

impl ResourceOwnershipConfig {
    /// A resource whose id is in the body or query.
    pub fn new(model: impl Into<String>, id_param: impl Into<String>, id_source: IdSource) -> Self {
        Self {
            model: model.into(),
            id_param: id_param.into(),
            id_source,
            owner_field: None,
            not_found_error: None,
            forbidden_error: None,
            forbidden_status: ForbiddenStatus::default(),
        }
    }
}

fn error(status: StatusCode, raw: Option<RawError>) -> ApiError {
    match raw {
        Some(raw) => ApiError::from(status, raw),
        None => ApiError::from_status(status, None),
    }
}

fn user_id(ctx: &AuthEndpointContext) -> Result<String> {
    match ctx.session() {
        Some(session) if !session.user.id.is_empty() => Ok(session.user.id),
        _ => Err(ApiError::from_status(StatusCode::UNAUTHORIZED, None).into()),
    }
}

async fn find_one(
    adapter: &Arc<dyn DbAdapter>,
    model: &str,
    where_clause: Vec<Where>,
) -> Result<Option<DbRecord>> {
    let args = FindOneArgs::new(model, where_clause);
    adapter.find_one(args).await
}

/// Finds a resource and checks that the signed-in user owns it.
///
/// # Errors
///
/// Fails with `UNAUTHORIZED` without a session, `BAD_REQUEST` without an id,
/// `NOT_FOUND` without a resource, and the configured status when it belongs
/// to someone else.
pub async fn verify_resource_ownership(
    ctx: &AuthEndpointContext,
    config: &ResourceOwnershipConfig,
) -> Result<DbRecord> {
    let user_id = user_id(ctx)?;
    let id = config.id_source.read(ctx, &config.id_param)?;
    let where_clause = vec![Where::eq("id", id)];
    let resource = find_one(&ctx.context.adapter, &config.model, where_clause)
        .await?
        .ok_or_else(|| error(StatusCode::NOT_FOUND, config.not_found_error))?;
    let owner_field = config.owner_field.as_deref().unwrap_or("userId");
    if resource.get(owner_field) != Some(&DbValue::from(user_id)) {
        let status = match config.forbidden_status {
            ForbiddenStatus::Forbidden => StatusCode::FORBIDDEN,
            ForbiddenStatus::Unauthorized => StatusCode::UNAUTHORIZED,
        };
        return Err(error(status, config.forbidden_error).into());
    }
    Ok(resource)
}

/// A middleware that runs [`verify_resource_ownership`]. The endpoint gets the
/// resource from [`VerifiedResource::current`].
pub fn require_resource_ownership(config: ResourceOwnershipConfig) -> AuthMiddleware {
    let config = Arc::new(config);
    AsyncCallback::from_async(move |ctx: HookEndpointContext| {
        let config = config.clone();
        async move {
            let resource = verify_resource_ownership(&ctx, &config).await?;
            call_state::insert(VerifiedResource(resource));
            Ok(MiddlewareOutcome::Continue)
        }
    })
}

/// Which organization a user has to be a member of.
#[derive(Debug, Clone)]
pub struct OrgRoleConfig {
    /// The parameter that holds the id of the organization.
    pub org_id_param: String,
    /// Where the parameter is.
    pub org_id_source: IdSource,
    /// The roles that may proceed. Any role when empty.
    pub allowed_roles: Vec<String>,
}

/// Finds the membership of the signed-in user and checks its role.
///
/// # Errors
///
/// Fails with `UNAUTHORIZED` without a session, `BAD_REQUEST` without an id or
/// the organization plugin, and `FORBIDDEN` without a sufficient role.
pub async fn verify_org_role(
    ctx: &AuthEndpointContext,
    config: &OrgRoleConfig,
) -> Result<DbRecord> {
    let user_id = user_id(ctx)?;
    if !ctx.context.has_plugin("organization") {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Organization plugin is required for org role authorization",
        )
        .into());
    }
    let organization_id = config.org_id_source.read(ctx, &config.org_id_param)?;
    let where_clause = vec![
        Where::eq("userId", user_id),
        Where::eq("organizationId", organization_id),
    ];
    let forbidden = |message: &str| ApiError::with_message(StatusCode::FORBIDDEN, message);
    let member = find_one(&ctx.context.adapter, "member", where_clause)
        .await?
        .ok_or_else(|| forbidden("Not a member of this organization"))?;
    if !config.allowed_roles.is_empty() {
        let roles = member.get("role").and_then(DbValue::as_str);
        let mut roles = roles.unwrap_or_default().split(',').map(str::trim);
        if !roles.any(|role| config.allowed_roles.iter().any(|allowed| allowed == role)) {
            return Err(forbidden("Insufficient role for this operation").into());
        }
    }
    Ok(member)
}

/// A middleware that runs [`verify_org_role`]. The endpoint gets the membership
/// from [`VerifiedMember::current`].
pub fn require_org_role(config: OrgRoleConfig) -> AuthMiddleware {
    let config = Arc::new(config);
    AsyncCallback::from_async(move |ctx: HookEndpointContext| {
        let config = config.clone();
        async move {
            let member = verify_org_role(&ctx, &config).await?;
            call_state::insert(VerifiedMember(member));
            Ok(MiddlewareOutcome::Continue)
        }
    })
}

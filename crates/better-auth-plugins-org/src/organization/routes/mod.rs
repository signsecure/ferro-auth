//! The endpoints of the plugin.

mod access_control;
mod invitations;
mod members;
mod organizations;
mod teams;

use std::sync::Arc;

use better_auth::api::routes::session::{
    GetSessionOptions, get_session_from_ctx, session_middleware,
};
use better_auth::cookies::set_session_cookie;
use better_auth_access::statements;
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{FindManyArgs, Operator, Where};
use better_auth_core::error::{Error, RawError, Result};
use better_auth_core::types::{EndpointDef, Session, SessionWithUser, User};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::adapter::{OrganizationAdapter, get_org_adapter};
use super::has_permission::{PermissionCheck, has_permission};
use super::{
    Member, ORGANIZATION_ERROR_CODES as ERRORS, Organization, OrganizationHooks,
    OrganizationOptions,
};
use crate::route::{
    Ctx, Route, bad_request, body_str, fail, fail_status, fail_with, from_json, internal,
    is_from_client, permissions_in, query_str, require_session, session_field,
};
use crate::validation::{Input, Type, object, optional, required};

/// What clients may ask to do, with the resource first.
type Action = (&'static str, &'static str);

const ORGANIZATION_ID: &str = "organizationId";
const ACTIVE_ORGANIZATION: &str = "activeOrganizationId";
const ACTIVE_TEAM: &str = "activeTeamId";

/// Every endpoint by its name in the server API.
pub(super) fn all(options: &Arc<OrganizationOptions>) -> IndexMap<String, EndpointDef> {
    let mut routes = organizations::all(options);
    routes.extend(invitations::all(options));
    routes.extend(members::all(options));
    if options.teams.enabled {
        routes.extend(teams::all(options));
    }
    if options.dynamic_access_control.enabled {
        routes.extend(access_control::all(options));
    }
    routes.push(("hasPermission", check_permission(options)));
    let routes = routes.into_iter();
    routes.map(|(name, it)| (name.to_owned(), it)).collect()
}

/// A call of an endpoint.
struct Call {
    ctx: Ctx,
    options: Arc<OrganizationOptions>,
    adapter: OrganizationAdapter,
}

/// Completes an endpoint.
fn endpoint<F, Fut>(route: Route, options: &Arc<OrganizationOptions>, handler: F) -> EndpointDef
where
    F: Fn(Call) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value>> + Send + 'static,
{
    let options = options.clone();
    route.handle(move |ctx| {
        let adapter = get_org_adapter(&ctx.context, &options);
        let options = options.clone();
        handler(Call {
            ctx,
            options,
            adapter,
        })
    })
}

/// The fields of an object in the body, or of the whole body.
fn record(value: &Value) -> DbRecord {
    from_json(value.clone())
}

fn not_signed_in() -> Error {
    fail_status(StatusCode::UNAUTHORIZED)
}

fn active_organization(session: &SessionWithUser) -> Option<&str> {
    session_field(&session.session, ACTIVE_ORGANIZATION)
}

impl Call {
    fn hooks(&self) -> &OrganizationHooks {
        &self.options.organization_hooks
    }

    /// The session a middleware looked up.
    fn session(&self) -> Result<SessionWithUser> {
        require_session(&self.ctx)
    }

    /// The session of a call that may have none.
    async fn find_session(&self) -> Option<SessionWithUser> {
        get_session_from_ctx(&self.ctx, GetSessionOptions::default()).await
    }

    /// The session of a call that only server code may make without one.
    async fn session_unless_server(&self) -> Result<Option<SessionWithUser>> {
        let session = self.find_session().await;
        if session.is_none() && is_from_client(&self.ctx).await {
            return Err(not_signed_in());
        }
        Ok(session)
    }

    /// The organization the body names, or the active one.
    fn body_organization(&self, session: &SessionWithUser, missing: RawError) -> Result<String> {
        let id = body_str(&self.ctx, ORGANIZATION_ID).or_else(|| active_organization(session));
        id.map(str::to_owned).ok_or_else(|| bad_request(missing))
    }

    /// The organization the query names by slug or id, or the active one.
    async fn query_organization(&self, session: &SessionWithUser) -> Result<String> {
        if let Some(slug) = query_str(&self.ctx, "organizationSlug") {
            let organization = self.adapter.find_organization_by_slug(slug).await?;
            let organization =
                organization.ok_or_else(|| bad_request(ERRORS.ORGANIZATION_NOT_FOUND))?;
            return Ok(organization.id().to_owned());
        }
        let id = query_str(&self.ctx, ORGANIZATION_ID).or_else(|| active_organization(session));
        id.map(str::to_owned)
            .ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))
    }

    async fn require_organization(&self, id: &str) -> Result<Organization> {
        let organization = self.adapter.find_organization_by_id(id).await?;
        organization.ok_or_else(|| bad_request(ERRORS.ORGANIZATION_NOT_FOUND))
    }

    async fn require_user(&self, id: &str) -> Result<User> {
        let user = internal(&self.ctx)?.find_user_by_id(id).await?;
        user.ok_or_else(|| fail_with(StatusCode::BAD_REQUEST, "User not found"))
    }

    /// The membership of a user, or a failure.
    async fn require_member(
        &self,
        user_id: &str,
        organization_id: &str,
        status: StatusCode,
        error: RawError,
    ) -> Result<Member> {
        let member = self.adapter.find_member_by_org_id(user_id, organization_id);
        member.await?.ok_or_else(|| fail(status, error))
    }

    async fn is_allowed(&self, member: &Member, (resource, action): Action) -> Result<bool> {
        let check = PermissionCheck {
            organization_id: member.organization_id(),
            role: member.role(),
            options: &self.options,
            permissions: Some(&statements! { resource => [action] }),
            allow_creator_all_permissions: false,
            use_memory_cache: false,
        };
        has_permission(check, &self.ctx).await
    }

    /// Fails unless a member may do something.
    async fn authorize(
        &self,
        member: &Member,
        action: Action,
        status: StatusCode,
        error: RawError,
    ) -> Result<()> {
        if self.is_allowed(member, action).await? {
            Ok(())
        } else {
            Err(fail(status, error))
        }
    }

    /// Those roles that neither the options nor the organization define.
    async fn unknown_roles(&self, roles: &[&str], organization_id: &str) -> Result<Vec<String>> {
        let roles = roles
            .iter()
            .filter(|role| !self.options.is_static_role(role));
        let mut unknown: Vec<String> = roles.map(|role| (*role).to_owned()).collect();
        if !unknown.is_empty() && self.options.dynamic_access_control.enabled {
            let conditions = [
                Where::eq(ORGANIZATION_ID, organization_id),
                Where::new("role", Operator::In, unknown.clone()),
            ];
            let args = FindManyArgs::new("organizationRole", conditions);
            let created = self.ctx.context.adapter.find_many(args).await?;
            unknown.retain(|role| !created.iter().any(|it| it["role"].as_str() == Some(role)));
        }
        Ok(unknown)
    }

    /// How many members a team may have.
    async fn team_member_limit(
        &self,
        team_id: &str,
        organization_id: &str,
        session: Option<&SessionWithUser>,
    ) -> Result<Option<u64>> {
        use super::{Limit, TeamMemberLimitArgs};

        let Some(limit) = &self.options.teams.maximum_members_per_team else {
            return Ok(None);
        };
        if let Limit::Fixed(limit) = limit {
            return Ok(Some(*limit));
        }
        let session = session.cloned().ok_or_else(not_signed_in)?;
        let limit = limit.resolve(|| TeamMemberLimitArgs {
            team_id: team_id.to_owned(),
            session,
            organization_id: organization_id.to_owned(),
        });
        Ok(Some(limit.await?))
    }

    /// Sends the cookie of a changed session.
    async fn set_session_cookie(&self, session: Option<Session>, user: &User) -> Result<()> {
        let found = SessionWithUser {
            session: session.ok_or_else(not_signed_in)?,
            user: user.clone(),
        };
        set_session_cookie(&self.ctx, found, None).await
    }
}

fn check_permission(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let permissions = |name| object([required(name, Type::permissions())]);
    let body = Type::All(vec![
        object([optional(ORGANIZATION_ID, Type::String)]),
        Type::OneOf(vec![permissions("permission"), permissions("permissions")]),
    ]);
    let route = Route::post("/organization/has-permission")
        .describe("Check if the user has permission")
        .input(Input::new().body(body).headers())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = call.body_organization(&session, ERRORS.NO_ACTIVE_ORGANIZATION)?;
        let error = ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION;
        let member = call.require_member(&session.user.id, &id, StatusCode::UNAUTHORIZED, error);
        let member = member.await?;
        let permissions = permissions_in(&call.ctx)?;
        let check = PermissionCheck {
            organization_id: &id,
            role: member.role(),
            options: &call.options,
            permissions: permissions.as_ref(),
            allow_creator_all_permissions: false,
            use_memory_cache: false,
        };
        let is_allowed = has_permission(check, &call.ctx).await?;
        Ok(json!({ "error": null, "success": is_allowed }))
    })
}

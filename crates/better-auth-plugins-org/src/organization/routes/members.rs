//! Adds, lists, changes, and removes members.

use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{Operator, Where};
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Result};
use better_auth_core::types::{EndpointDef, SessionWithUser, User};
use http::StatusCode;
use serde_json::{Value, json};

use super::{Call, ERRORS, ORGANIZATION_ID, active_organization, endpoint, record};
use crate::organization::adapter::ListMembersQuery;
use crate::organization::has_permission::{PermissionCheck, has_permission};
use crate::organization::hooks::{
    BeforeAddMember, BeforeUpdateMemberRole, MemberEvent, MemberRoleUpdated, run,
};
use crate::organization::roles::{has_role, parse_role_list};
use crate::organization::{Member, Organization, OrganizationOptions};
use crate::route::{
    Route, bad_request, body_str, fail_status, fail_with, forbidden, internal, list_to_json,
    query_number, query_operator, query_sort, query_str, required_str,
};
use crate::validation::{Input, Type, WHERE_OPERATORS, object, object_with, optional, required};

pub(super) fn all(options: &Arc<OrganizationOptions>) -> Vec<(&'static str, EndpointDef)> {
    vec![
        ("addMember", add_member(options)),
        ("removeMember", remove_member(options)),
        ("updateMemberRole", update_member_role(options)),
        ("getActiveMember", get_active_member(options)),
        ("leaveOrganization", leave_organization(options)),
        ("listMembers", list_members(options)),
        ("getActiveMemberRole", get_active_member_role(options)),
    ]
}

/// The role names in a value that is a string or a list of strings.
pub(super) fn role_names(value: &Value) -> Vec<&str> {
    let roles: Vec<&str> = match value {
        Value::Array(roles) => roles.iter().filter_map(Value::as_str).collect(),
        role => role.as_str().into_iter().collect(),
    };
    roles
        .iter()
        .flat_map(|role| better_auth_access::parse_organization_role_list(role))
        .collect()
}

fn add_member(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let fields = [
        required("userId", Type::Text),
        required("role", Type::roles()),
        optional(ORGANIZATION_ID, Type::String),
        optional("teamId", Type::String),
    ];
    let body = object_with(fields, options.additional_fields("member"));
    let route = Route::server_only().input(Input::new().body(body));
    endpoint(route, options, add)
}

/// Fails when an organization is full.
pub(super) async fn check_membership_limit(
    call: &Call,
    user: &User,
    organization: &Organization,
) -> Result<()> {
    let count = call.adapter.count_members(organization.id()).await?;
    if count >= call.options.membership_limit(user, organization).await? {
        return Err(forbidden(ERRORS.ORGANIZATION_MEMBERSHIP_LIMIT_REACHED));
    }
    Ok(())
}

/// Adds a user to a team of an organization, unless it is full.
pub(super) async fn join_team(
    call: &Call,
    team_id: &str,
    user_id: &str,
    organization_id: &str,
    session: Option<&SessionWithUser>,
) -> Result<crate::organization::TeamMember> {
    let maximum = call.team_member_limit(team_id, organization_id, session);
    let member = call
        .adapter
        .add_team_member(team_id, user_id, maximum.await?);
    let member = member.await?;
    member.ok_or_else(|| forbidden(ERRORS.TEAM_MEMBER_LIMIT_REACHED))
}

async fn add(call: Call) -> Result<Value> {
    let user_id = body_str(&call.ctx, "userId");
    let session = match user_id {
        Some(_) => call.find_session().await,
        None => None,
    };
    let id = body_str(&call.ctx, ORGANIZATION_ID)
        .or_else(|| active_organization(session.as_ref()?))
        .ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))?;
    let team_id = body_str(&call.ctx, "teamId");
    if team_id.is_some() && !call.options.teams.enabled {
        call.ctx.context.logger.error("Teams are not enabled", &[]);
        return Err(fail_with(StatusCode::BAD_REQUEST, "Teams are not enabled"));
    }
    let user = internal(&call.ctx)?
        .find_user_by_id(user_id.unwrap_or_default())
        .await?;
    let user = user.ok_or_else(|| bad_request(BASE_ERROR_CODES.USER_NOT_FOUND))?;
    let existing = call.adapter.find_member_by_email(&user.email, id).await?;
    if existing.is_some() {
        let error = ERRORS.USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION;
        return Err(bad_request(error));
    }
    if let Some(team_id) = team_id {
        let team = call.adapter.find_team_by_id(team_id, Some(id)).await?;
        team.ok_or_else(|| bad_request(ERRORS.TEAM_NOT_FOUND))?;
    }
    let organization = call.require_organization(id).await?;
    check_membership_limit(&call, &user, &organization).await?;

    let mut data = record(&call.ctx.body);
    let role = role_names(&call.ctx.body["role"]).join(",");
    data.insert("userId".to_owned(), user.id.as_str().into());
    data.insert(ORGANIZATION_ID.to_owned(), id.into());
    data.insert("role".to_owned(), role.into());
    let changes = run(&call.hooks().before_add_member, || BeforeAddMember {
        member: data.clone(),
        user: user.clone(),
        organization: organization.clone(),
    });
    data.extend(changes.await?.unwrap_or_default());
    let member = call.adapter.create_member(data).await?;
    if let Some(team_id) = team_id {
        let joined = join_team(&call, team_id, &user.id, id, session.as_ref()).await;
        if let Err(error) = joined {
            call.adapter.delete_member(&member).await?;
            return Err(error);
        }
    }
    run(&call.hooks().after_add_member, || MemberEvent {
        member: member.clone(),
        user,
        organization,
    })
    .await?;
    Ok(call.adapter.member_output(member).into())
}

fn remove_member(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/remove-member")
        .describe("Remove a member from an organization")
        .input(
            Input::new()
                .body(object([
                    required("memberIdOrEmail", Type::String),
                    optional(ORGANIZATION_ID, Type::String),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, remove)
}

async fn remove(call: Call) -> Result<Value> {
    let session = call.session()?;
    let id = call.body_organization(&session, ERRORS.NO_ACTIVE_ORGANIZATION)?;
    let not_found = || bad_request(ERRORS.MEMBER_NOT_FOUND);
    let caller = call.adapter.find_member_by_org_id(&session.user.id, &id);
    let caller = caller.await?.ok_or_else(not_found)?;
    let id_or_email = required_str(&call.ctx, "memberIdOrEmail");
    let member = if id_or_email.contains('@') {
        call.adapter.find_member_by_email(id_or_email, &id).await?
    } else {
        let mut member = call.adapter.find_member_by_id(id_or_email).await?;
        if let Some(member) = &mut member {
            member.shift_remove("user");
        }
        member
    };
    // Before any other check, since those would tell members of one organization
    // about the members of another.
    let member = member
        .filter(|member| member.organization_id() == id)
        .ok_or_else(not_found)?;

    let creator_role = call.options.creator_role();
    if has_role(member.role(), creator_role) {
        let creators = call.adapter.count_members_with_role(&id, creator_role);
        if !has_role(caller.role(), creator_role) || creators.await? <= 1 {
            let error = ERRORS.YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER;
            return Err(bad_request(error));
        }
    }
    let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_MEMBER;
    let action = ("member", "delete");
    call.authorize(&caller, action, StatusCode::UNAUTHORIZED, error)
        .await?;
    let organization = call.require_organization(&id).await?;
    let user = call.require_user(member.user_id()).await?;

    let payload = || MemberEvent {
        member: member.clone(),
        user: user.clone(),
        organization: organization.clone(),
    };
    run(&call.hooks().before_remove_member, payload).await?;
    call.adapter.delete_member(&member).await?;
    if session.user.id == member.user_id() && active_organization(&session) == Some(&id) {
        let token = &session.session.token;
        call.adapter.set_active_organization(token, None).await?;
    }
    run(&call.hooks().after_remove_member, payload).await?;
    let member = call.adapter.member_output(member);
    Ok(json!({ "member": Value::from(member) }))
}

fn update_member_role(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/update-member-role")
        .operation("updateOrganizationMemberRole")
        .describe("Update the role of a member in an organization")
        .input(
            Input::new()
                .body(object([
                    required("role", Type::roles()),
                    required("memberId", Type::String),
                    optional(ORGANIZATION_ID, Type::String),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, update_role)
}

/// Fails unless `caller` may give `member` these roles.
async fn check_new_roles(
    call: &Call,
    caller: &Member,
    member: &Member,
    roles: &[&str],
) -> Result<()> {
    let id = caller.organization_id();
    let not_allowed = || forbidden(ERRORS.YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER);
    if member.organization_id() != id {
        return Err(not_allowed());
    }
    let creator_role = call.options.creator_role();
    let is_creator = has_role(caller.role(), creator_role);
    let gives_creator_role = roles.contains(&creator_role);
    if !is_creator && (gives_creator_role || has_role(member.role(), creator_role)) {
        return Err(not_allowed());
    }
    if is_creator && caller.id() == member.id() && !gives_creator_role {
        let creators = call.adapter.count_members_with_role(id, creator_role);
        if creators.await? <= 1 {
            let error = ERRORS.YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER;
            return Err(bad_request(error));
        }
    }
    let check = PermissionCheck {
        organization_id: id,
        role: caller.role(),
        options: &call.options,
        permissions: Some(&better_auth_access::statements! { "member" => ["update"] }),
        allow_creator_all_permissions: true,
        use_memory_cache: false,
    };
    if !has_permission(check, &call.ctx).await? {
        return Err(not_allowed());
    }
    let unknown = call.unknown_roles(roles, id).await?;
    if !unknown.is_empty() {
        let code = ERRORS.ROLE_NOT_FOUND.code;
        let message = format!("{code}: {}", unknown.join(", "));
        let body = json!({ "code": code, "message": message });
        return Err(ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into());
    }
    Ok(())
}

async fn update_role(call: Call) -> Result<Value> {
    let session = call.session()?;
    let roles = role_names(&call.ctx.body["role"]);
    if roles.is_empty() {
        return Err(fail_status(StatusCode::BAD_REQUEST));
    }
    let id = call.body_organization(&session, ERRORS.NO_ACTIVE_ORGANIZATION)?;
    let not_found = || bad_request(ERRORS.MEMBER_NOT_FOUND);
    let caller = call.adapter.find_member_by_org_id(&session.user.id, &id);
    let caller = caller.await?.ok_or_else(not_found)?;
    let member_id = required_str(&call.ctx, "memberId");
    let member = if caller.id() == member_id {
        caller.clone()
    } else {
        let member = call.adapter.find_member_by_id(member_id).await?;
        member
            .filter(|member| member.organization_id() == id)
            .ok_or_else(not_found)?
    };
    check_new_roles(&call, &caller, &member, &roles).await?;
    let organization = call.require_organization(&id).await?;
    let user = call.require_user(member.user_id()).await?;

    let new_role = parse_role_list(&roles).join(",");
    let before = &call.hooks().before_update_member_role;
    let changed = run(before, || BeforeUpdateMemberRole {
        member: member.clone(),
        new_role: new_role.clone(),
        user: user.clone(),
        organization: organization.clone(),
    });
    let changed = changed.await?.filter(|role| !role.is_empty());
    let new_role = changed.unwrap_or(new_role);
    let updated = call.adapter.update_member(member_id, &new_role).await?;
    let updated = updated.ok_or_else(not_found)?;
    let after = &call.hooks().after_update_member_role;
    run(after, || MemberRoleUpdated {
        member: updated.clone(),
        previous_role: member.role().to_owned(),
        user,
        organization,
    })
    .await?;
    Ok(call.adapter.member_output(updated).into())
}

fn get_active_member(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/get-active-member")
        .operation("getActiveOrganizationMember")
        .describe("Get the member details of the active organization")
        .input(Input::new().headers())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = active_organization(&session)
            .ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))?;
        let error = ERRORS.MEMBER_NOT_FOUND;
        let member = call.require_member(&session.user.id, id, StatusCode::BAD_REQUEST, error);
        Ok(call.adapter.member_output(member.await?).into())
    })
}

fn leave_organization(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/leave")
        .input(
            Input::new()
                .body(object([required(ORGANIZATION_ID, Type::String)]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = required_str(&call.ctx, ORGANIZATION_ID);
        let error = ERRORS.MEMBER_NOT_FOUND;
        let member = call.require_member(&session.user.id, id, StatusCode::BAD_REQUEST, error);
        let member = member.await?;
        let creator_role = call.options.creator_role();
        if has_role(member.role(), creator_role) {
            let creators = call.adapter.count_members_with_role(id, creator_role);
            if creators.await? <= 1 {
                let error = ERRORS.YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER;
                return Err(bad_request(error));
            }
        }
        call.adapter.delete_member(&member).await?;
        if active_organization(&session) == Some(id) {
            let token = &session.session.token;
            call.adapter.set_active_organization(token, None).await?;
        }
        Ok(call.adapter.member_output(member).into())
    })
}

/// The caller's membership in the organization a query names.
async fn caller(call: &Call, session: &SessionWithUser) -> Result<Member> {
    let id = call.query_organization(session).await?;
    let error = ERRORS.YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION;
    call.require_member(&session.user.id, &id, StatusCode::FORBIDDEN, error)
        .await
}

fn list_members(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list-members")
        .input(
            Input::new()
                .query(object([
                    optional("limit", Type::number_like()),
                    optional("offset", Type::number_like()),
                    optional("sortBy", Type::String),
                    optional("sortDirection", Type::Enum(&["asc", "desc"])),
                    optional("filterField", Type::String),
                    optional("filterValue", Type::filter_value()),
                    optional("filterOperator", Type::Enum(WHERE_OPERATORS)),
                    optional(ORGANIZATION_ID, Type::String),
                    optional("organizationSlug", Type::String),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let caller = caller(&call, &session).await?;
        let ctx = &call.ctx;
        let filter = match query_str(ctx, "filterField") {
            Some(field) => {
                let hidden = call
                    .options
                    .additional_fields("member")
                    .get(field)
                    .is_some_and(|def| def.returned == Some(false));
                if hidden {
                    return Err(fail_with(
                        StatusCode::BAD_REQUEST,
                        "Cannot filter by non-returned field",
                    ));
                }
                let operator = query_operator(ctx, "filterOperator", Operator::Eq)?;
                let value = ctx.query.get("filterValue").cloned().unwrap_or_default();
                Some(Where::new(field, operator, DbValue::from(value)))
            }
            None => None,
        };
        let query = ListMembersQuery {
            limit: query_number(ctx, "limit"),
            offset: query_number(ctx, "offset"),
            sort_by: query_sort(ctx),
            filter,
        };
        let id = caller.organization_id();
        let (members, total) = call.adapter.list_members(id, query).await?;
        let members = members.into_iter();
        let members = members.map(|member| call.adapter.member_output(member));
        let members: Vec<_> = members.collect();
        Ok(json!({ "members": list_to_json(members), "total": total }))
    })
}

fn get_active_member_role(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/get-active-member-role")
        .input(
            Input::new()
                .query(object([
                    optional("userId", Type::String),
                    optional(ORGANIZATION_ID, Type::String),
                    optional("organizationSlug", Type::String),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let mut member = caller(&call, &session).await?;
        if let Some(user_id) = query_str(&call.ctx, "userId") {
            let error = ERRORS.YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION;
            let id = member.organization_id().to_owned();
            let found = call.require_member(user_id, &id, StatusCode::FORBIDDEN, error);
            member = found.await?;
        }
        Ok(json!({ "role": member.role() }))
    })
}

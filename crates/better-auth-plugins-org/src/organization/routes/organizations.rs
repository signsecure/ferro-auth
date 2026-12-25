//! Creates, reads, changes, and deletes organizations.

use std::sync::Arc;

use better_auth::api::routes::session::{request_only_session_middleware, session_middleware};
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::Where;
use better_auth_core::error::{RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{EndpointDef, SessionWithUser, User};
use http::StatusCode;
use serde_json::{Value, json};

use super::{
    ACTIVE_ORGANIZATION, Call, ERRORS, ORGANIZATION_ID, active_organization, endpoint,
    not_signed_in, record,
};
use crate::organization::has_permission::without_creator_role_invitations;
use crate::organization::hooks::{
    BeforeAddMember, BeforeCreateOrganization, BeforeCreateTeam, BeforeUpdateOrganization,
    MemberEvent, OrganizationCreated, OrganizationDeletion, OrganizationUpdated, TeamEvent, run,
};
use crate::organization::{
    Member, Organization, OrganizationCreation, OrganizationLimit, OrganizationOptions, TeamMember,
};
use crate::route::{
    Route, bad_request, body_str, fail, fail_status, fail_with, forbidden, internal, list_to_json,
    now, query_number, query_str, required_str, session_field,
};
use crate::validation::{Field, Input, Type, object, object_with, optional, partial, required};

pub(super) fn all(options: &Arc<OrganizationOptions>) -> Vec<(&'static str, EndpointDef)> {
    vec![
        ("createOrganization", create_organization(options)),
        ("updateOrganization", update_organization(options)),
        ("deleteOrganization", delete_organization(options)),
        ("setActiveOrganization", set_active_organization(options)),
        ("getOrganization", get_organization(options)),
        ("getFullOrganization", get_full_organization(options)),
        ("listOrganizations", list_organizations(options)),
        ("checkOrganizationSlug", check_organization_slug(options)),
    ]
}

/// What both creating and changing an organization accept.
fn details() -> [Field; 4] {
    [
        required("name", Type::NonEmpty(None)),
        required("slug", Type::NonEmpty(None)),
        optional("logo", Type::String.nullable()),
        optional("metadata", Type::record(Type::Any)),
    ]
}

fn create_organization(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let mut fields = Vec::from(details());
    fields.extend([
        optional("userId", Type::Text),
        optional("keepCurrentActiveOrganization", Type::Boolean),
    ]);
    let body = object_with(fields, options.additional_fields("organization"));
    let route = Route::post("/organization/create")
        .describe("Create an organization")
        .input(Input::new().body(body));
    endpoint(route, options, create)
}

/// Whose organization to create.
async fn creator(call: &Call, session: Option<&SessionWithUser>) -> Result<User> {
    if let Some(session) = session {
        return Ok(session.user.clone());
    }
    let id = body_str(&call.ctx, "userId").ok_or_else(not_signed_in)?;
    let user = internal(&call.ctx)?.find_user_by_id(id).await?;
    user.ok_or_else(not_signed_in)
}

/// Fails when a user may not create an organization.
async fn check_creator(call: &Call, user: &User, is_server: bool) -> Result<()> {
    let is_allowed = match &call.options.allow_user_to_create_organization {
        OrganizationCreation::Fixed(is_allowed) => *is_allowed,
        OrganizationCreation::Dynamic(is_allowed) => is_allowed(user.clone()).await?,
    };
    if !is_allowed && !is_server {
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION;
        return Err(forbidden(error));
    }
    let has_reached_limit = match &call.options.organization_limit {
        None => false,
        Some(OrganizationLimit::Max(limit)) => {
            let organizations = call.adapter.list_organizations(&user.id).await?;
            organizations.len() as u64 >= *limit
        }
        Some(OrganizationLimit::Reached(is_reached)) => is_reached(user.clone()).await?,
    };
    if has_reached_limit {
        let error = ERRORS.YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS;
        return Err(forbidden(error));
    }
    Ok(())
}

async fn add_creator(call: &Call, user: &User, organization: &Organization) -> Result<Member> {
    let mut data = record! {
        "userId" => user.id.as_str(),
        "organizationId" => organization.id(),
        "role" => call.options.creator_role(),
    };
    let changes = run(&call.hooks().before_add_member, || BeforeAddMember {
        member: data.clone(),
        user: user.clone(),
        organization: organization.clone(),
    });
    data.extend(changes.await?.unwrap_or_default());
    let member = call.adapter.create_member(data).await?;
    run(&call.hooks().after_add_member, || MemberEvent {
        member: member.clone(),
        user: user.clone(),
        organization: organization.clone(),
    })
    .await?;
    Ok(member)
}

/// Creates the first team of an organization, with its creator.
async fn create_default_team(
    call: &Call,
    user: &User,
    organization: &Organization,
) -> Result<Option<TeamMember>> {
    let mut data = record! {
        "organizationId" => organization.id(),
        "name" => organization.name(),
    };
    let changes = run(&call.hooks().before_create_team, || BeforeCreateTeam {
        team: data.clone(),
        user: Some(user.clone()),
        organization: organization.clone(),
    })
    .await?;
    let team = match &call.options.teams.default_team.custom_create_default_team {
        Some(create) => create((organization.clone(), call.ctx.clone())).await?,
        None => {
            data.insert("createdAt".to_owned(), now().into());
            data.extend(changes.unwrap_or_default());
            call.adapter.create_team(data).await?
        }
    };
    let member = call.adapter.add_team_member(team.id(), &user.id, None);
    let member = member.await?;
    run(&call.hooks().after_create_team, || TeamEvent {
        team,
        user: Some(user.clone()),
        organization: organization.clone(),
    })
    .await?;
    Ok(member)
}

async fn create(call: Call) -> Result<Value> {
    let session = call.session_unless_server().await?;
    let user = creator(&call, session.as_ref()).await?;
    check_creator(&call, &user, session.is_none()).await?;
    let slug = required_str(&call.ctx, "slug");
    let existing = call.adapter.find_organization_by_slug(slug).await?;
    if existing.is_some() {
        return Err(bad_request(ERRORS.ORGANIZATION_ALREADY_EXISTS));
    }

    let mut data = record(&call.ctx.body);
    data.shift_remove("keepCurrentActiveOrganization");
    data.shift_remove("userId");
    let before = &call.hooks().before_create_organization;
    let changes = run(before, || BeforeCreateOrganization {
        organization: data.clone(),
        user: user.clone(),
    });
    data.extend(changes.await?.unwrap_or_default());
    data.insert("createdAt".to_owned(), now().into());
    let organization = call.adapter.create_organization(data).await?;
    let member = add_creator(&call, &user, &organization).await?;

    let teams = &call.options.teams;
    let team_member = if teams.enabled && teams.default_team.enabled {
        create_default_team(&call, &user, &organization).await?
    } else {
        None
    };
    run(&call.hooks().after_create_organization, || {
        OrganizationCreated {
            organization: organization.clone(),
            member: member.clone(),
            user,
        }
    })
    .await?;

    let keeps_active = call.ctx.body["keepCurrentActiveOrganization"] == true;
    if let Some(session) = session.filter(|_| !keeps_active) {
        let token = &session.session.token;
        let id = Some(organization.id());
        call.adapter.set_active_organization(token, id).await?;
        if let Some(member) = team_member {
            let id = Some(member.team_id());
            call.adapter.set_active_team(token, id).await?;
        }
    }
    let member = call.adapter.member_output(member);
    let mut created = Value::from(organization);
    created["members"] = json!([Value::from(member)]);
    Ok(created)
}

fn check_organization_slug(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/check-slug")
        .input(Input::new().body(object([required("slug", Type::String)])))
        .with(request_only_session_middleware());
    endpoint(route, options, |call| async move {
        let slug = required_str(&call.ctx, "slug");
        match call.adapter.find_organization_by_slug(slug).await? {
            None => Ok(json!({ "status": true })),
            Some(_) => Err(bad_request(ERRORS.ORGANIZATION_SLUG_ALREADY_TAKEN)),
        }
    })
}

/// The caller's membership in an organization they want to change or delete.
async fn authorize(
    call: &Call,
    session: &SessionWithUser,
    organization_id: &str,
    action: &'static str,
    error: RawError,
) -> Result<Member> {
    let not_a_member = ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION;
    let status = StatusCode::BAD_REQUEST;
    let member = call.require_member(&session.user.id, organization_id, status, not_a_member);
    let member = member.await?;
    let action = ("organization", action);
    call.authorize(&member, action, StatusCode::FORBIDDEN, error)
        .await?;
    Ok(member)
}

fn update_organization(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let data = object_with(details(), options.additional_fields("organization"));
    let route = Route::post("/organization/update")
        .describe("Update an organization")
        .input(
            Input::new()
                .body(object([
                    required("data", partial(data)),
                    optional(ORGANIZATION_ID, Type::String),
                ]))
                .headers(),
        );
    endpoint(route, options, update)
}

async fn update(call: Call) -> Result<Value> {
    let session = call.find_session().await;
    let session = session.ok_or_else(|| fail_with(StatusCode::UNAUTHORIZED, "User not found"))?;
    let id = call.body_organization(&session, ERRORS.ORGANIZATION_NOT_FOUND)?;
    let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_ORGANIZATION;
    let member = authorize(&call, &session, &id, "update", error).await?;

    let mut data = record(&call.ctx.body["data"]);
    if let Some(slug) = data.get("slug").and_then(DbValue::as_str) {
        let existing = call.adapter.find_organization_by_slug(slug).await?;
        if existing.is_some_and(|existing| existing.id() != id) {
            return Err(bad_request(ERRORS.ORGANIZATION_SLUG_ALREADY_TAKEN));
        }
    }
    let before = &call.hooks().before_update_organization;
    let changes = run(before, || BeforeUpdateOrganization {
        organization: data.clone(),
        user: session.user.clone(),
        member: member.clone(),
    });
    data.extend(changes.await?.unwrap_or_default());
    let updated = call.adapter.update_organization(&id, data).await?;
    run(&call.hooks().after_update_organization, || {
        OrganizationUpdated {
            organization: updated.clone(),
            user: session.user,
            member,
        }
    })
    .await?;
    Ok(updated.into())
}

fn delete_organization(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/delete")
        .describe("Delete an organization")
        .input(
            Input::new()
                .body(object([required(ORGANIZATION_ID, Type::String)]))
                .headers(),
        );
    endpoint(route, options, delete)
}

async fn delete(call: Call) -> Result<Value> {
    if call.options.disable_organization_deletion {
        let error = RawError::new(
            "ORGANIZATION_DELETION_DISABLED",
            "Organization deletion is disabled",
        );
        return Err(fail(StatusCode::NOT_FOUND, error));
    }
    let session = call.find_session().await.ok_or_else(not_signed_in)?;
    let id = body_str(&call.ctx, ORGANIZATION_ID)
        .ok_or_else(|| bad_request(ERRORS.ORGANIZATION_NOT_FOUND))?;
    let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION;
    authorize(&call, &session, id, "delete", error).await?;
    let organization = call.adapter.find_organization_by_id(id).await?;
    let organization = organization.ok_or_else(|| fail_status(StatusCode::BAD_REQUEST))?;

    let payload = || OrganizationDeletion {
        organization: organization.clone(),
        user: session.user.clone(),
        context: call.ctx.clone(),
    };
    run(&call.hooks().before_delete_organization, payload).await?;
    call.adapter.delete_organization(id).await?;
    if active_organization(&session) == Some(id) {
        let token = &session.session.token;
        call.adapter.set_active_organization(token, None).await?;
    }
    run(&call.hooks().after_delete_organization, payload).await?;
    Ok(organization.into())
}

/// The membership of the caller. The organization stops being the active one
/// when they are not a member.
async fn require_membership(
    call: &Call,
    session: &SessionWithUser,
    organization_id: &str,
) -> Result<Member> {
    let member = call
        .adapter
        .check_membership(&session.user.id, organization_id);
    if let Some(member) = member.await? {
        return Ok(member);
    }
    let token = &session.session.token;
    call.adapter.set_active_organization(token, None).await?;
    Err(forbidden(ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION))
}

/// Finds the organization a query names, or else the active one.
fn query_condition(call: &Call, session: &SessionWithUser) -> Option<Where> {
    if let Some(slug) = query_str(&call.ctx, "organizationSlug") {
        return Some(Where::eq("slug", slug));
    }
    let id = query_str(&call.ctx, ORGANIZATION_ID);
    let id = id.or_else(|| active_organization(session));
    id.map(|id| Where::eq("id", id))
}

fn organization_query() -> [Field; 2] {
    [
        optional(ORGANIZATION_ID, Type::String),
        optional("organizationSlug", Type::String),
    ]
}

fn get_organization(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/get-organization")
        .operation("getOrganization")
        .describe("Get the organization metadata")
        .input(Input::new().query(object(organization_query())).headers())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        // Having no active organization is common, and not an error.
        let Some(by) = query_condition(&call, &session) else {
            return Ok(Value::Null);
        };
        let value = by.value.as_str().unwrap_or_default();
        let organization = if by.field == "slug" {
            call.adapter.find_organization_by_slug(value).await?
        } else {
            call.adapter.find_organization_by_id(value).await?
        };
        let organization =
            organization.ok_or_else(|| bad_request(ERRORS.ORGANIZATION_NOT_FOUND))?;
        require_membership(&call, &session, organization.id()).await?;
        Ok(organization.into())
    })
}

fn get_full_organization(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let mut query = Vec::from(organization_query());
    let limit = Type::Union(vec![Type::Number, Type::IntegerText]);
    query.push(optional("membersLimit", limit));
    let route = Route::get("/organization/get-full-organization")
        .operation("getFullOrganization")
        .describe("Get the full organization")
        .input(Input::new().query(object(query)).headers())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let Some(by) = query_condition(&call, &session) else {
            return Ok(Value::Null);
        };
        let include_teams = call.options.teams.enabled;
        let limit = query_number(&call.ctx, "membersLimit");
        let found = call
            .adapter
            .find_full_organization(by, include_teams, limit);
        let found = found.await?;
        let found = found.ok_or_else(|| bad_request(ERRORS.ORGANIZATION_NOT_FOUND))?;
        let member = require_membership(&call, &session, found.organization.id()).await?;

        // Ids of invitations work as invitation links. Members who may create
        // some can make such links anyway, and others must not see them.
        let can_view = !found.invitations.is_empty()
            && call.is_allowed(&member, ("invitation", "create")).await?;
        let invitations = if can_view {
            without_creator_role_invitations(found.invitations, member.role(), &call.options)
        } else {
            Vec::new()
        };
        let mut organization = Value::from(found.organization);
        organization["invitations"] = list_to_json(invitations);
        organization["members"] = list_to_json(found.members);
        if let Some(teams) = found.teams {
            organization["teams"] = list_to_json(teams);
        }
        Ok(organization)
    })
}

fn set_active_organization(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/set-active")
        .operation("setActiveOrganization")
        .describe("Set the active organization")
        .input(
            Input::new()
                .body(object([
                    optional(ORGANIZATION_ID, Type::String.nullable()),
                    optional("organizationSlug", Type::String),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, set_active)
}

async fn set_active(call: Call) -> Result<Value> {
    let session = call.session()?;
    let token = &session.session.token;
    let active = session_field(&session.session, ACTIVE_ORGANIZATION);
    if call.ctx.body.get(ORGANIZATION_ID) == Some(&Value::Null) {
        if active.is_some() {
            let updated = call.adapter.set_active_organization(token, None).await?;
            call.set_session_cookie(updated, &session.user).await?;
        }
        return Ok(Value::Null);
    }
    let id = match (
        body_str(&call.ctx, ORGANIZATION_ID),
        body_str(&call.ctx, "organizationSlug"),
    ) {
        (Some(id), _) => id.to_owned(),
        (None, Some(slug)) => {
            let organization = call.adapter.find_organization_by_slug(slug).await?;
            let organization =
                organization.ok_or_else(|| bad_request(ERRORS.ORGANIZATION_NOT_FOUND))?;
            organization.id().to_owned()
        }
        (None, None) => match active {
            Some(active) => active.to_owned(),
            None => return Ok(Value::Null),
        },
    };
    require_membership(&call, &session, &id).await?;
    let organization = call.require_organization(&id).await?;
    let id = Some(organization.id());
    let updated = call.adapter.set_active_organization(token, id).await?;
    call.set_session_cookie(updated, &session.user).await?;
    Ok(organization.into())
}

fn list_organizations(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list")
        .describe("List all organizations")
        .input(Input::new().headers())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let user_id = &call.session()?.user.id;
        let organizations = call.adapter.list_organizations(user_id).await?;
        Ok(list_to_json(organizations))
    })
}

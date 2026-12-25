//! Manages teams and their members.

use std::collections::HashMap;
use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth_core::context::{current_adapter, run_with_transaction};
use better_auth_core::db::adapter::{UpdateArgs, Where};
use better_auth_core::error::{RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{EndpointDef, SessionWithUser, User};
use http::StatusCode;
use serde_json::{Value, json};

use super::members::join_team;
use super::{
    ACTIVE_ORGANIZATION, ACTIVE_TEAM, Call, ERRORS, ORGANIZATION_ID, active_organization, endpoint,
    not_signed_in, record,
};
use crate::organization::hooks::{
    BeforeAddTeamMember, BeforeCreateTeam, BeforeUpdateTeam, TeamEvent, TeamMemberEvent,
    TeamUpdated, run,
};
use crate::organization::{Limit, Organization, OrganizationOptions, Team, TeamLimitArgs};
use crate::route::{
    Route, bad_request, body_str, forbidden, is_from_client, list_to_json, now, query_str,
    required_str, session_field,
};
use crate::validation::{Input, Type, object, object_with, optional, partial, required};

pub(super) fn all(options: &Arc<OrganizationOptions>) -> Vec<(&'static str, EndpointDef)> {
    vec![
        ("createTeam", create_team(options)),
        ("listOrganizationTeams", list_teams(options)),
        ("removeTeam", remove_team(options)),
        ("updateTeam", update_team(options)),
        ("setActiveTeam", set_active_team(options)),
        ("listUserTeams", list_user_teams(options)),
        ("listTeamMembers", list_team_members(options)),
        ("addTeamMember", add_team_member(options)),
        ("removeTeamMember", remove_team_member(options)),
    ]
}

impl Call {
    async fn require_team(&self, id: &str, organization_id: &str) -> Result<Team> {
        let team = self.adapter.find_team_by_id(id, Some(organization_id));
        team.await?
            .ok_or_else(|| bad_request(ERRORS.TEAM_NOT_FOUND))
    }

    /// The organization a call that server code may make is about.
    fn organization_of(&self, session: Option<&SessionWithUser>) -> Result<String> {
        let id =
            body_str(&self.ctx, ORGANIZATION_ID).or_else(|| session.and_then(active_organization));
        id.map(str::to_owned)
            .ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))
    }
}

fn create_team(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let fields = [
        required("name", Type::String),
        optional(ORGANIZATION_ID, Type::String),
    ];
    let body = object_with(fields, options.additional_fields("team"));
    let route = Route::post("/organization/create-team")
        .describe("Create a new team within an organization")
        .input(Input::new().body(body));
    endpoint(route, options, create)
}

async fn create(call: Call) -> Result<Value> {
    let session = call.session_unless_server().await?;
    let id = call.organization_of(session.as_ref())?;
    if let Some(session) = &session {
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION;
        let status = StatusCode::FORBIDDEN;
        let member = call.require_member(&session.user.id, &id, status, error);
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_CREATE_TEAMS_IN_THIS_ORGANIZATION;
        call.authorize(&member.await?, ("team", "create"), status, error)
            .await?;
    }
    if let Some(limit) = &call.options.teams.maximum_teams {
        let limit: &Limit<_> = limit;
        let limit = limit.resolve(|| TeamLimitArgs {
            organization_id: id.clone(),
            session: session.clone(),
            context: call.ctx.clone(),
        });
        let limit = limit.await?;
        let count = call.adapter.list_teams(&id).await?.len() as u64;
        if limit > 0 && count >= limit {
            let error = ERRORS.YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_TEAMS;
            return Err(bad_request(error));
        }
    }
    let organization = call.require_organization(&id).await?;

    let user = session.map(|session| session.user);
    let mut data = record(&call.ctx.body);
    data.insert(ORGANIZATION_ID.to_owned(), id.into());
    let changes = run(&call.hooks().before_create_team, || BeforeCreateTeam {
        team: data.clone(),
        user: user.clone(),
        organization: organization.clone(),
    });
    let changes = changes.await?.unwrap_or_default();
    let mut team = record! { "createdAt" => now(), "updatedAt" => now() };
    team.extend(data);
    team.extend(changes);
    let team = call.adapter.create_team(team).await?;
    run(&call.hooks().after_create_team, || TeamEvent {
        team: team.clone(),
        user,
        organization,
    })
    .await?;
    Ok(team.into())
}

fn remove_team(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/remove-team")
        .describe("Remove a team from an organization")
        .input(Input::new().body(object([
            required("teamId", Type::String),
            optional(ORGANIZATION_ID, Type::String),
        ])));
    endpoint(route, options, remove)
}

/// Deletes a team, and drops it from pending invitations, so that they can
/// still be accepted.
async fn delete_team(call: &Call, team: &Team) -> Result<()> {
    run_with_transaction(&call.ctx.context.adapter, || {
        let (adapter, team) = (call.adapter.clone(), team.clone());
        let fallback = call.ctx.context.adapter.clone();
        async move {
            adapter.delete_team(team.id()).await?;
            let organization_id = team.organization_id();
            for invitation in adapter.find_pending_invitations(organization_id).await? {
                let ids = invitation.team_id().split(',');
                let (removed, left): (Vec<_>, Vec<_>) = ids.partition(|id| *id == team.id());
                if removed.is_empty() {
                    continue;
                }
                let left = Some(left.join(",")).filter(|left| !left.is_empty());
                let by_id = [Where::eq("id", invitation.id())];
                let args = UpdateArgs::new("invitation", by_id, record! { "teamId" => left });
                current_adapter(&fallback).update(args).await?;
            }
            Ok(())
        }
    })
    .await
}

async fn remove(call: Call) -> Result<Value> {
    let session = call.find_session().await;
    let id = call.organization_of(session.as_ref())?;
    if session.is_none() && is_from_client(&call.ctx).await {
        return Err(not_signed_in());
    }
    let team_id = required_str(&call.ctx, "teamId");
    if let Some(session) = &session {
        let status = StatusCode::FORBIDDEN;
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM;
        let member = call.require_member(&session.user.id, &id, status, error);
        let member = member.await?;
        if session_field(&session.session, ACTIVE_TEAM) == Some(team_id) {
            return Err(forbidden(error));
        }
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_DELETE_TEAMS_IN_THIS_ORGANIZATION;
        call.authorize(&member, ("team", "delete"), status, error)
            .await?;
    }
    let team = call.require_team(team_id, &id).await?;
    if !call.options.teams.allow_removing_all_teams
        && call.adapter.list_teams(&id).await?.len() <= 1
    {
        return Err(bad_request(ERRORS.UNABLE_TO_REMOVE_LAST_TEAM));
    }
    let organization = call.require_organization(&id).await?;

    let payload = || TeamEvent {
        team: team.clone(),
        user: session.as_ref().map(|session| session.user.clone()),
        organization: organization.clone(),
    };
    run(&call.hooks().before_delete_team, payload).await?;
    delete_team(&call, &team).await?;
    run(&call.hooks().after_delete_team, payload).await?;
    Ok(json!({ "message": "Team removed successfully." }))
}

fn update_team(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let fields = [
        required("name", Type::NonEmpty(None)),
        required(ORGANIZATION_ID, Type::String),
    ];
    let data = object_with(fields, options.additional_fields("team"));
    let route = Route::post("/organization/update-team")
        .describe("Update an existing team in an organization")
        .input(
            Input::new()
                .body(object([
                    required("teamId", Type::String),
                    required("data", partial(data)),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, update)
}

async fn update(call: Call) -> Result<Value> {
    let session = call.session()?;
    let mut updates = record(&call.ctx.body["data"]);
    let id = updates.shift_remove(ORGANIZATION_ID);
    let id = id.as_ref().and_then(|id| id.as_str());
    let id = id
        .filter(|id| !id.is_empty())
        .or_else(|| active_organization(&session))
        .ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))?;
    let status = StatusCode::FORBIDDEN;
    let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_TEAM;
    let member = call.require_member(&session.user.id, id, status, error);
    call.authorize(&member.await?, ("team", "update"), status, error)
        .await?;
    let team = call
        .require_team(required_str(&call.ctx, "teamId"), id)
        .await?;
    let organization = call.require_organization(id).await?;

    let changes = run(&call.hooks().before_update_team, || BeforeUpdateTeam {
        team: team.clone(),
        updates: updates.clone(),
        user: session.user.clone(),
        organization: organization.clone(),
    });
    let updates = changes.await?.unwrap_or(updates);
    let updated = call.adapter.update_team(team.id(), updates).await?;
    run(&call.hooks().after_update_team, || TeamUpdated {
        team: updated.clone(),
        user: session.user,
        organization,
    })
    .await?;
    Ok(updated.into())
}

fn list_teams(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list-teams")
        .describe("List all teams in an organization")
        .input(
            Input::new()
                .query(object([optional(ORGANIZATION_ID, Type::String)]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = query_str(&call.ctx, ORGANIZATION_ID)
            .or_else(|| active_organization(&session))
            .ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))?;
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_ACCESS_THIS_ORGANIZATION;
        call.require_member(&session.user.id, id, StatusCode::FORBIDDEN, error)
            .await?;
        Ok(list_to_json(call.adapter.list_teams(id).await?))
    })
}

fn set_active_team(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/set-active-team")
        .describe("Set the active team")
        .input(
            Input::new()
                .body(object([optional("teamId", Type::String.nullable())]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let token = &session.session.token;
        let active = session_field(&session.session, ACTIVE_TEAM);
        if call.ctx.body.get("teamId") == Some(&Value::Null) {
            if active.is_some() {
                let updated = call.adapter.set_active_team(token, None).await?;
                call.set_session_cookie(updated, &session.user).await?;
            }
            return Ok(Value::Null);
        }
        let Some(id) = body_str(&call.ctx, "teamId").or(active) else {
            return Ok(Value::Null);
        };
        let organization_id = session_field(&session.session, ACTIVE_ORGANIZATION)
            .ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))?;
        let team = call.require_team(id, organization_id).await?;
        let member = call.adapter.find_team_member(id, &session.user.id).await?;
        member.ok_or_else(|| forbidden(ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_TEAM))?;
        let updated = call.adapter.set_active_team(token, Some(team.id()));
        call.set_session_cookie(updated.await?, &session.user)
            .await?;
        Ok(team.into())
    })
}

fn list_user_teams(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list-user-teams")
        .describe("List all teams that a user is a part of")
        .input(
            Input::new()
                .query(object([
                    optional("userId", Type::String),
                    optional(ORGANIZATION_ID, Type::String),
                ]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, list_teams_of_user)
}

async fn list_teams_of_user(call: Call) -> Result<Value> {
    let session = call.session()?;
    let caller_id = session.user.id.as_str();
    let user_id = query_str(&call.ctx, "userId").unwrap_or(caller_id);
    let named_id = query_str(&call.ctx, ORGANIZATION_ID);
    let status = StatusCode::FORBIDDEN;
    let error = ERRORS.YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION;

    let organization_id = if user_id == caller_id {
        named_id
    } else {
        let id = named_id.or_else(|| active_organization(&session));
        Some(id.ok_or_else(|| bad_request(ERRORS.NO_ACTIVE_ORGANIZATION))?)
    };
    let Some(id) = organization_id else {
        // Being in a team is not enough to see it. A leftover row must not
        // reveal the teams of an organization the user is not a member of.
        let mut teams = call.adapter.list_teams_by_user(user_id).await?;
        let mut memberships = HashMap::new();
        for team in &teams {
            let id = team.organization_id();
            if !memberships.contains_key(id) {
                let member = call.adapter.check_membership(user_id, id).await?;
                memberships.insert(id.to_owned(), member.is_some());
            }
        }
        teams.retain(|team| memberships[team.organization_id()]);
        return Ok(list_to_json(teams));
    };
    let caller = call.require_member(caller_id, id, status, error).await?;
    if user_id != caller_id {
        // The teams of others are for those who manage members.
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER;
        call.authorize(&caller, ("member", "update"), status, error)
            .await?;
        let error = ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION;
        call.require_member(user_id, id, StatusCode::BAD_REQUEST, error)
            .await?;
    }
    let mut teams = call.adapter.list_teams_by_user(user_id).await?;
    teams.retain(|team| team.organization_id() == id);
    Ok(list_to_json(teams))
}

fn list_team_members(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list-team-members")
        .describe("List the members of the given team")
        .input(
            Input::new()
                .query(object([optional("teamId", Type::String)]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = query_str(&call.ctx, "teamId")
            .or_else(|| session_field(&session.session, ACTIVE_TEAM))
            .ok_or_else(|| bad_request(ERRORS.YOU_DO_NOT_HAVE_AN_ACTIVE_TEAM))?;
        let team = call.adapter.find_team_by_id(id, None).await?;
        let team = team.ok_or_else(|| bad_request(ERRORS.TEAM_NOT_FOUND))?;
        // A leftover row in the team must not reveal its members, so the caller
        // must be in the organization too.
        let not_a_member = || bad_request(ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_TEAM);
        let user_id = &session.user.id;
        let member = call
            .adapter
            .check_membership(user_id, team.organization_id());
        member.await?.ok_or_else(not_a_member)?;
        let member = call.adapter.find_team_member(id, user_id).await?;
        member.ok_or_else(not_a_member)?;
        Ok(list_to_json(call.adapter.list_team_members(id).await?))
    })
}

fn team_member_input() -> Input {
    Input::new()
        .body(object([
            required("teamId", Type::String),
            required("userId", Type::Text),
            optional(ORGANIZATION_ID, Type::String),
        ]))
        .headers()
}

/// The team and user a call is about.
struct Target {
    session: SessionWithUser,
    organization: Organization,
    team: Team,
    user: User,
}

/// Finds the team and user, if the caller may change who is in the team.
async fn find_target(call: &Call, action: &'static str, error: RawError) -> Result<Target> {
    let session = call.session()?;
    let id = call.body_organization(&session, ERRORS.NO_ACTIVE_ORGANIZATION)?;
    let status = StatusCode::BAD_REQUEST;
    let not_a_member = ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION;
    let caller = call.require_member(&session.user.id, &id, status, not_a_member);
    let action = ("member", action);
    call.authorize(&caller.await?, action, StatusCode::FORBIDDEN, error)
        .await?;
    let user_id = required_str(&call.ctx, "userId");
    call.require_member(user_id, &id, status, not_a_member)
        .await?;
    let team_id = required_str(&call.ctx, "teamId");
    Ok(Target {
        team: call.require_team(team_id, &id).await?,
        organization: call.require_organization(&id).await?,
        user: call.require_user(user_id).await?,
        session,
    })
}

fn add_team_member(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/add-team-member")
        .describe("Add a member to a team")
        .input(team_member_input())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM_MEMBER;
        let target = find_target(&call, "update", error).await?;
        let Target {
            session,
            organization,
            team,
            user,
        } = target;
        run(&call.hooks().before_add_team_member, || {
            BeforeAddTeamMember {
                team_member: record! { "teamId" => team.id(), "userId" => user.id.as_str() },
                team: team.clone(),
                user: user.clone(),
                organization: organization.clone(),
            }
        })
        .await?;
        let organization_id = organization.id();
        let member = join_team(&call, team.id(), &user.id, organization_id, Some(&session));
        let member = member.await?;
        run(&call.hooks().after_add_team_member, || TeamMemberEvent {
            team_member: member.clone(),
            team,
            user,
            organization,
        })
        .await?;
        Ok(member.into())
    })
}

fn remove_team_member(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/remove-team-member")
        .describe("Remove a member from a team")
        .input(team_member_input())
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_REMOVE_A_TEAM_MEMBER;
        let target = find_target(&call, "delete", error).await?;
        let (team, user) = (&target.team, &target.user);
        let member = call.adapter.find_team_member(team.id(), &user.id).await?;
        let member = member.ok_or_else(|| bad_request(ERRORS.USER_IS_NOT_A_MEMBER_OF_THE_TEAM))?;
        let payload = || TeamMemberEvent {
            team_member: member.clone(),
            team: team.clone(),
            user: user.clone(),
            organization: target.organization.clone(),
        };
        run(&call.hooks().before_remove_team_member, payload).await?;
        call.adapter.remove_team_member(team.id(), &user.id).await?;
        run(&call.hooks().after_remove_team_member, payload).await?;
        Ok(json!({ "message": "Team member removed successfully." }))
    })
}

//! Invites people, and lets them answer.

use std::sync::Arc;

use better_auth::api::routes::session::session_middleware;
use better_auth_core::context::run_with_transaction;
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{UpdateArgs, Where};
use better_auth_core::error::{BASE_ERROR_CODES, RawError, Result};
use better_auth_core::record;
use better_auth_core::types::{EndpointDef, GenerateId, SessionWithUser, User};
use better_auth_utils::is_valid_email;
use chrono::Utc;
use http::StatusCode;
use serde_json::{Value, json};

use super::members::{check_membership_limit, join_team, role_names};
use super::{Call, ERRORS, ORGANIZATION_ID, active_organization, endpoint, record};
use crate::organization::has_permission::without_creator_role_invitations;
use crate::organization::hooks::{
    BeforeCreateInvitation, InvitationAccepted, InvitationCancellation, InvitationCreated,
    InvitationEvent, run,
};
use crate::organization::roles::{has_role, parse_roles};
use crate::organization::{
    Invitation, InvitationEmail, InvitationLimitArgs, Inviter, Member, Organization,
    OrganizationOptions,
};
use crate::route::{
    Route, bad_request, fail_with, forbidden, in_seconds, list_to_json, query_str, required_str,
};
use crate::validation::{Input, Type, object, object_with, optional, required};

pub(super) fn all(options: &Arc<OrganizationOptions>) -> Vec<(&'static str, EndpointDef)> {
    vec![
        ("createInvitation", create_invitation(options)),
        ("cancelInvitation", cancel_invitation(options)),
        ("acceptInvitation", accept_invitation(options)),
        ("getInvitation", get_invitation(options)),
        ("rejectInvitation", reject_invitation(options)),
        ("listInvitations", list_invitations(options)),
        ("listUserInvitations", list_user_invitations(options)),
    ]
}

impl Call {
    /// Invitations without the fields that are never returned.
    fn invitations_json(&self, invitations: Vec<Invitation>) -> Value {
        let invitations = invitations.into_iter();
        let invitations = invitations.map(|it| self.adapter.invitation_output(it));
        list_to_json(invitations.collect::<Vec<_>>())
    }
}

/// Whether invitees must have verified their email address to use the id of an
/// invitation. By default they must when it may be guessed.
fn requires_verified_email(call: &Call) -> bool {
    let required = call.options.require_email_verification_on_invitation;
    let generate = &call.ctx.context.options.advanced.database.generate_id;
    required.unwrap_or(!matches!(generate, None | Some(GenerateId::Uuid)))
}

fn create_invitation(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let fields = [
        required("email", Type::String),
        required("role", Type::roles()),
        optional(ORGANIZATION_ID, Type::String),
        optional("resend", Type::Boolean),
        optional("teamId", Type::roles()),
    ];
    let body = object_with(fields, options.additional_fields("invitation"));
    let route = Route::post("/organization/invite-member")
        .operation("createOrganizationInvitation")
        .describe("Create an invitation to an organization")
        .input(Input::new().body(body).headers())
        .with(session_middleware());
    endpoint(route, options, create)
}

/// Who invites someone, and to what.
struct Sender {
    session: SessionWithUser,
    member: Member,
    organization: Organization,
}

impl Sender {
    async fn send(&self, call: &Call, invitation: &Invitation) {
        let Some(send) = &call.options.send_invitation_email else {
            return;
        };
        let email = InvitationEmail {
            id: invitation.id().to_owned(),
            role: invitation.role().to_owned(),
            email: invitation.email().to_lowercase(),
            organization: self.organization.clone(),
            invitation: invitation.clone(),
            inviter: Inviter {
                member: self.member.clone(),
                user: self.session.user.clone(),
            },
            request: call.ctx.request.clone(),
        };
        call.ctx
            .context
            .run_in_background_or_await(send(email))
            .await;
    }
}

/// The roles in the body, if the inviter may give them.
async fn check_roles(call: &Call, member: &Member) -> Result<String> {
    // What is checked here is also what is stored.
    let roles = role_names(&call.ctx.body["role"]);
    if roles.is_empty() {
        return Err(bad_request(ERRORS.ROLE_NOT_FOUND));
    }
    let unknown = call.unknown_roles(&roles, member.organization_id()).await?;
    if !unknown.is_empty() {
        let code = ERRORS.ROLE_NOT_FOUND.code;
        let message = format!("{code}: {}", unknown.join(", "));
        return Err(fail_with(StatusCode::BAD_REQUEST, &message));
    }
    let creator_role = call.options.creator_role();
    if roles.contains(&creator_role) && !has_role(member.role(), creator_role) {
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE;
        return Err(forbidden(error));
    }
    Ok(roles.join(","))
}

/// The teams in the body, if they exist and have room.
async fn check_teams(call: &Call, sender: &Sender) -> Result<Vec<String>> {
    let ids: Vec<String> = match call.ctx.body.get("teamId") {
        Some(Value::String(id)) if !id.is_empty() => vec![id.clone()],
        Some(Value::Array(ids)) => ids
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    if !call.options.teams.enabled {
        return Ok(ids);
    }
    if ids.iter().any(|id| id.contains(',')) {
        return Err(bad_request(ERRORS.INVALID_TEAM_ID));
    }
    let organization_id = sender.organization.id();
    for id in &ids {
        let team = call.adapter.find_team_by_id(id, Some(organization_id));
        team.await?
            .ok_or_else(|| bad_request(ERRORS.TEAM_NOT_FOUND))?;
    }
    for id in &ids {
        let limit = call.team_member_limit(id, organization_id, Some(&sender.session));
        if let Some(limit) = limit.await?
            && call.adapter.count_team_members(id).await? >= limit
        {
            return Err(forbidden(ERRORS.TEAM_MEMBER_LIMIT_REACHED));
        }
    }
    Ok(ids)
}

/// Extends an invitation and sends it again.
async fn resend(call: &Call, sender: &Sender, mut invitation: Invitation) -> Result<Value> {
    let creator_role = call.options.creator_role();
    if has_role(invitation.role(), creator_role) && !has_role(sender.member.role(), creator_role) {
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE;
        return Err(forbidden(error));
    }
    let update = record! {
        "expiresAt" => in_seconds(call.options.invitation_expires_in()),
    };
    let by_id = [Where::eq("id", invitation.id())];
    let args = UpdateArgs::new("invitation", by_id, update.clone());
    call.ctx.context.adapter.update(args).await?;
    invitation.extend(update);
    sender.send(call, &invitation).await;
    Ok(call.adapter.invitation_output(invitation).into())
}

async fn create(call: Call) -> Result<Value> {
    let session = call.session()?;
    let id = call.body_organization(&session, ERRORS.ORGANIZATION_NOT_FOUND)?;
    let email = required_str(&call.ctx, "email").to_lowercase();
    if !is_valid_email(&email) {
        return Err(bad_request(BASE_ERROR_CODES.INVALID_EMAIL));
    }
    let error = ERRORS.MEMBER_NOT_FOUND;
    let member = call.require_member(&session.user.id, &id, StatusCode::BAD_REQUEST, error);
    let member = member.await?;
    let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION;
    let action = ("invitation", "create");
    call.authorize(&member, action, StatusCode::FORBIDDEN, error)
        .await?;
    let role = check_roles(&call, &member).await?;

    let existing = call.adapter.find_member_by_email(&email, &id).await?;
    if existing.is_some() {
        let error = ERRORS.USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION;
        return Err(bad_request(error));
    }
    let pending = call.adapter.find_pending_invitation(&email, &id).await?;
    let pending = pending.into_iter().next();
    let resends = call.ctx.body["resend"] == true;
    let cancels = call.options.cancel_pending_invitations_on_re_invite;
    if pending.is_some() && !resends && !cancels {
        let error = ERRORS.USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION;
        return Err(bad_request(error));
    }
    let sender = Sender {
        organization: call.require_organization(&id).await?,
        session,
        member,
    };
    if let Some(pending) = pending {
        if resends {
            return resend(&call, &sender, pending).await;
        }
        let canceled = call
            .adapter
            .update_invitation(pending.id(), "canceled", None);
        canceled.await?;
    }

    let limit = call.options.invitation_limit(|| InvitationLimitArgs {
        user: sender.session.user.clone(),
        organization: sender.organization.clone(),
        member: sender.member.clone(),
        context: call.ctx.context.clone(),
    });
    let limit = limit.await?;
    let pending = call.adapter.find_pending_invitations(&id).await?;
    if pending.len() as u64 >= limit {
        return Err(forbidden(ERRORS.INVITATION_LIMIT_REACHED));
    }
    let team_ids = check_teams(&call, &sender).await?;

    let mut data = record(&call.ctx.body);
    data.shift_remove("resend");
    data.shift_remove("teamId");
    data.extend(record! {
        "email" => email,
        "role" => role,
        "organizationId" => id,
        "teamIds" => team_ids.clone(),
    });
    let user = &sender.session.user;
    let before = &call.hooks().before_create_invitation;
    let changes = run(before, || {
        let mut invitation = data.clone();
        invitation.insert("inviterId".to_owned(), user.id.as_str().into());
        if let Some(id) = team_ids.first() {
            invitation.insert("teamId".to_owned(), id.into());
        }
        BeforeCreateInvitation {
            invitation,
            inviter: user.clone(),
            organization: sender.organization.clone(),
        }
    });
    data.extend(changes.await?.unwrap_or_default());
    let invitation = call.adapter.create_invitation(data, &user.id).await?;
    sender.send(&call, &invitation).await;
    let after = &call.hooks().after_create_invitation;
    run(after, || InvitationCreated {
        invitation: invitation.clone(),
        inviter: user.clone(),
        organization: sender.organization.clone(),
    })
    .await?;
    Ok(call.adapter.invitation_output(invitation).into())
}

fn invitation_id() -> Input {
    Input::new()
        .body(object([required("invitationId", Type::String)]))
        .headers()
}

fn is_expired(invitation: &Invitation) -> bool {
    let expires = invitation.get("expiresAt").and_then(DbValue::as_date);
    expires.is_none_or(|expires| expires < Utc::now())
}

/// Fails unless an invitation is for a user who may use it.
fn check_recipient(
    call: &Call,
    user: &User,
    invitation: &Invitation,
    unverified: RawError,
) -> Result<()> {
    if invitation.email().to_lowercase() != user.email.to_lowercase() {
        let error = ERRORS.YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION;
        return Err(forbidden(error));
    }
    if requires_verified_email(call) && !user.email_verified {
        return Err(forbidden(unverified));
    }
    Ok(())
}

fn accept_invitation(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/accept-invitation")
        .describe("Accept an invitation to an organization")
        .input(invitation_id())
        .with(session_middleware());
    endpoint(route, options, |call| accept(Arc::new(call)))
}

async fn accept(call: Arc<Call>) -> Result<Value> {
    let session = call.session()?;
    let id = required_str(&call.ctx, "invitationId");
    let not_found = || bad_request(ERRORS.INVITATION_NOT_FOUND);
    let invitation = call.adapter.find_invitation_by_id(id).await?;
    let invitation = invitation
        .filter(|it| it.status() == "pending" && !is_expired(it))
        .ok_or_else(not_found)?;
    let error = ERRORS.EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION;
    check_recipient(&call, &session.user, &invitation, error)?;
    let organization = call
        .require_organization(invitation.organization_id())
        .await?;
    check_membership_limit(&call, &session.user, &organization).await?;
    run(&call.hooks().before_accept_invitation, || InvitationEvent {
        invitation,
        user: session.user.clone(),
        organization: organization.clone(),
    })
    .await?;

    // Only one of several concurrent calls gets the invitation. When it then
    // cannot join, the invitation becomes pending again, so that the invitee
    // can retry.
    let claimed = call
        .adapter
        .update_invitation(id, "accepted", Some("pending"));
    let invitation = claimed.await?.ok_or_else(not_found)?;
    let joined = run_with_transaction(&call.ctx.context.adapter, || {
        let (call, session) = (call.clone(), session.clone());
        let invitation = invitation.clone();
        async move { join(&call, &session, &invitation).await }
    });
    let member = match joined.await {
        Ok(member) => member,
        Err(error) => {
            call.adapter
                .update_invitation(id, "pending", Some("accepted"))
                .await?;
            return Err(error);
        }
    };
    run(&call.hooks().after_accept_invitation, || {
        InvitationAccepted {
            invitation: invitation.clone(),
            member: member.clone(),
            user: session.user,
            organization,
        }
    })
    .await?;
    let invitation = call.adapter.invitation_output(invitation);
    let member = call.adapter.member_output(member);
    Ok(json!({ "invitation": Value::from(invitation), "member": Value::from(member) }))
}

/// Adds the invitee to the organization and its teams.
async fn join(call: &Call, session: &SessionWithUser, invitation: &Invitation) -> Result<Member> {
    let organization_id = invitation.organization_id();
    let token = &session.session.token;
    if call.options.teams.enabled && !invitation.team_id().is_empty() {
        let team_ids: Vec<_> = invitation.team_id().split(',').collect();
        for team_id in &team_ids {
            // The team may have been removed since the invitation.
            let team = call.adapter.find_team_by_id(team_id, Some(organization_id));
            team.await?
                .ok_or_else(|| bad_request(ERRORS.TEAM_NOT_FOUND))?;
            let user_id = &session.user.id;
            join_team(call, team_id, user_id, organization_id, Some(session)).await?;
        }
        if let [team_id] = team_ids[..] {
            let updated = call.adapter.set_active_team(token, Some(team_id)).await?;
            call.set_session_cookie(updated, &session.user).await?;
        }
    }
    let member = record! {
        "organizationId" => organization_id,
        "userId" => session.user.id.as_str(),
        // Older invitations may have spaces around the names.
        "role" => parse_roles(&[invitation.role()]),
    };
    let member = call.adapter.create_member(member).await?;
    let id = Some(organization_id);
    call.adapter.set_active_organization(token, id).await?;
    Ok(member)
}

fn reject_invitation(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/reject-invitation")
        .describe("Reject an invitation to an organization")
        .input(invitation_id())
        .with(session_middleware());
    endpoint(route, options, reject)
}

async fn reject(call: Call) -> Result<Value> {
    let session = call.session()?;
    let id = required_str(&call.ctx, "invitationId");
    let invitation = call.adapter.find_invitation_by_id(id).await?;
    let invitation = invitation.filter(|it| it.status() == "pending");
    let invitation = invitation.ok_or_else(|| {
        let code = ERRORS.INVITATION_NOT_FOUND.code;
        bad_request(RawError::new(code, "Invitation not found!"))
    })?;
    let error = ERRORS.EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION;
    check_recipient(&call, &session.user, &invitation, error)?;
    let organization = call
        .require_organization(invitation.organization_id())
        .await?;
    run(&call.hooks().before_reject_invitation, || InvitationEvent {
        invitation: invitation.clone(),
        user: session.user.clone(),
        organization: organization.clone(),
    })
    .await?;
    let rejected = call.adapter.update_invitation(id, "rejected", None).await?;
    run(&call.hooks().after_reject_invitation, || InvitationEvent {
        invitation: rejected.clone().unwrap_or(invitation),
        user: session.user,
        organization,
    })
    .await?;
    let rejected = rejected.map(|it| call.adapter.invitation_output(it));
    Ok(json!({ "invitation": Value::from(rejected), "member": null }))
}

fn cancel_invitation(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::post("/organization/cancel-invitation")
        .operation("cancelOrganizationInvitation")
        .describe("Cancel an invitation to an organization")
        .input(invitation_id())
        .with(session_middleware());
    endpoint(route, options, cancel)
}

async fn cancel(call: Call) -> Result<Value> {
    let session = call.session()?;
    let id = required_str(&call.ctx, "invitationId");
    let invitation = call.adapter.find_invitation_by_id(id).await?;
    let invitation = invitation.ok_or_else(|| bad_request(ERRORS.INVITATION_NOT_FOUND))?;
    let organization_id = invitation.organization_id();
    let error = ERRORS.MEMBER_NOT_FOUND;
    let status = StatusCode::BAD_REQUEST;
    let member = call.require_member(&session.user.id, organization_id, status, error);
    let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_CANCEL_THIS_INVITATION;
    let action = ("invitation", "cancel");
    call.authorize(&member.await?, action, StatusCode::FORBIDDEN, error)
        .await?;
    let organization = call.require_organization(organization_id).await?;

    run(&call.hooks().before_cancel_invitation, || {
        InvitationCancellation {
            invitation: invitation.clone(),
            cancelled_by: session.user.clone(),
            organization: organization.clone(),
        }
    })
    .await?;
    let canceled = call.adapter.update_invitation(id, "canceled", None).await?;
    run(&call.hooks().after_cancel_invitation, || {
        InvitationCancellation {
            invitation: canceled.clone().unwrap_or(invitation),
            cancelled_by: session.user,
            organization,
        }
    })
    .await?;
    let canceled = canceled.map(|it| call.adapter.invitation_output(it));
    Ok(canceled.into())
}

fn get_invitation(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/get-invitation")
        .operation("getOrganizationInvitation")
        .describe("Get an invitation by ID")
        .input(
            Input::new()
                .query(object([required("id", Type::String)]))
                .headers(),
        );
    endpoint(route, options, get)
}

async fn get(call: Call) -> Result<Value> {
    let session = call.find_session().await;
    let session =
        session.ok_or_else(|| fail_with(StatusCode::UNAUTHORIZED, "Not authenticated"))?;
    let id = query_str(&call.ctx, "id").unwrap_or_default();
    let invitation = call.adapter.find_invitation_by_id(id).await?;
    let invitation = invitation
        .filter(|it| it.status() == "pending" && !is_expired(it))
        .ok_or_else(|| bad_request(ERRORS.INVITATION_NOT_FOUND))?;
    let error = ERRORS.EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION;
    check_recipient(&call, &session.user, &invitation, error)?;
    let organization_id = invitation.organization_id();
    let organization = call.require_organization(organization_id).await?;
    let error = ERRORS.INVITER_IS_NO_LONGER_A_MEMBER_OF_THE_ORGANIZATION;
    let status = StatusCode::BAD_REQUEST;
    let inviter = call.require_member(invitation.inviter_id(), organization_id, status, error);
    let inviter = inviter.await?;
    let user = inviter.get("user").and_then(DbValue::as_object);
    let email = user.and_then(|user| user.get("email")).cloned();
    let mut invitation = call.adapter.invitation_output(invitation);
    invitation.extend(record! {
        "organizationName" => organization.name(),
        "organizationSlug" => organization.slug(),
        "inviterEmail" => email,
    });
    Ok(invitation.into())
}

fn list_invitations(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list-invitations")
        .input(
            Input::new()
                .query(object([optional(ORGANIZATION_ID, Type::String)]))
                .headers(),
        )
        .with(session_middleware());
    endpoint(route, options, |call| async move {
        let session = call.session()?;
        let id = query_str(&call.ctx, ORGANIZATION_ID).or_else(|| active_organization(&session));
        let id =
            id.ok_or_else(|| fail_with(StatusCode::BAD_REQUEST, "Organization ID is required"))?;
        let member = call.adapter.find_member_by_org_id(&session.user.id, id);
        let member = member.await?.ok_or_else(|| {
            let message = "You are not a member of this organization";
            fail_with(StatusCode::FORBIDDEN, message)
        })?;
        let error = ERRORS.YOU_ARE_NOT_ALLOWED_TO_LIST_INVITATIONS;
        let action = ("invitation", "create");
        call.authorize(&member, action, StatusCode::FORBIDDEN, error)
            .await?;
        let invitations = call.adapter.list_invitations(id).await?;
        let invitations =
            without_creator_role_invitations(invitations, member.role(), &call.options);
        Ok(call.invitations_json(invitations))
    })
}

fn list_user_invitations(options: &Arc<OrganizationOptions>) -> EndpointDef {
    let route = Route::get("/organization/list-user-invitations")
        .describe("List all invitations a user has received")
        .input(Input::new().query(object([optional("email", Type::String)])));
    endpoint(route, options, |call| async move {
        let session = call.find_session().await;
        let email = query_str(&call.ctx, "email");
        if call.ctx.request.is_some() && email.is_some() {
            let message = "User email cannot be passed for client side API calls.";
            return Err(fail_with(StatusCode::BAD_REQUEST, message));
        }
        let user = session.as_ref().map(|session| &session.user);
        if user.is_some_and(|user| !user.email_verified) {
            let error = ERRORS.EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION;
            return Err(forbidden(error));
        }
        let email = user.map(|user| user.email.as_str()).or(email);
        let email = email.ok_or_else(|| {
            let message = "Missing session headers, or email query parameter.";
            fail_with(StatusCode::BAD_REQUEST, message)
        })?;
        let mut invitations = call.adapter.list_user_invitations(email).await?;
        invitations.retain(|invitation| invitation.status() == "pending");
        Ok(call.invitations_json(invitations))
    })
}

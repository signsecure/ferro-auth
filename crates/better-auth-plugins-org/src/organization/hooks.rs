//! The hooks that run before and after changes to organizations.

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbRecord;
use better_auth_core::error::Result;
use better_auth_core::types::{AsyncCallback, User};

use super::{Invitation, Member, Organization, Team, TeamMember};

/// A function to call, if there is one. An error from it fails the request.
pub type Hook<A, T = ()> = Option<AsyncCallback<A, T>>;

/// A hook that may return fields to add to the data, or to replace in it.
pub type DataHook<A> = Hook<A, Option<DbRecord>>;

macro_rules! payloads {
    ($($(#[$doc:meta])* $name:ident {
        $($(#[$field_doc:meta])* $field:ident: $type:ty,)*
    })*) => {$(
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name {
            $($(#[$field_doc])* pub $field: $type,)*
        }
    )*};
}

payloads! {
    /// An organization is about to be created.
    BeforeCreateOrganization {
        /// The fields it will have.
        organization: DbRecord,
        /// Its creator.
        user: User,
    }

    /// An organization was created.
    OrganizationCreated {
        /// The organization.
        organization: Organization,
        /// The membership of its creator.
        member: Member,
        /// Its creator.
        user: User,
    }

    /// An organization is about to change.
    BeforeUpdateOrganization {
        /// The changed fields.
        organization: DbRecord,
        /// Who changes it.
        user: User,
        /// Their membership.
        member: Member,
    }

    /// An organization changed.
    OrganizationUpdated {
        /// The organization, unless it was deleted in the meantime.
        organization: Option<Organization>,
        /// Who changed it.
        user: User,
        /// Their membership.
        member: Member,
    }

    /// An organization is about to be deleted, or was deleted.
    OrganizationDeletion {
        /// The organization.
        organization: Organization,
        /// Who deletes it.
        user: User,
        /// The context of the call.
        context: Arc<AuthEndpointContext>,
    }

    /// A user is about to become a member.
    BeforeAddMember {
        /// The fields of the membership.
        member: DbRecord,
        /// The user.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// A member was added, is about to be removed, or was removed.
    MemberEvent {
        /// The membership.
        member: Member,
        /// The user.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// The roles of a member are about to change.
    BeforeUpdateMemberRole {
        /// The membership.
        member: Member,
        /// The roles the member will have, separated by commas.
        new_role: String,
        /// The user.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// The roles of a member changed.
    MemberRoleUpdated {
        /// The membership.
        member: Member,
        /// The roles the member had, separated by commas.
        previous_role: String,
        /// The user.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// Someone is about to be invited.
    BeforeCreateInvitation {
        /// The fields of the invitation. The list `teamIds` has every team.
        invitation: DbRecord,
        /// Who invites them.
        inviter: User,
        /// The organization.
        organization: Organization,
    }

    /// Someone was invited.
    InvitationCreated {
        /// The invitation.
        invitation: Invitation,
        /// Who invited them.
        inviter: User,
        /// The organization.
        organization: Organization,
    }

    /// An invitation is about to be accepted or rejected, or was rejected.
    InvitationEvent {
        /// The invitation.
        invitation: Invitation,
        /// Who is invited.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// An invitation was accepted.
    InvitationAccepted {
        /// The invitation.
        invitation: Invitation,
        /// The new membership.
        member: Member,
        /// The new member.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// An invitation is about to be canceled, or was canceled.
    InvitationCancellation {
        /// The invitation.
        invitation: Invitation,
        /// Who cancels it.
        cancelled_by: User,
        /// The organization.
        organization: Organization,
    }

    /// A team is about to be created.
    BeforeCreateTeam {
        /// The fields it will have.
        team: DbRecord,
        /// Its creator, unless server code creates it.
        user: Option<User>,
        /// The organization.
        organization: Organization,
    }

    /// A team was created, is about to be deleted, or was deleted.
    TeamEvent {
        /// The team.
        team: Team,
        /// Who does it, unless it is server code.
        user: Option<User>,
        /// The organization.
        organization: Organization,
    }

    /// A team is about to change.
    BeforeUpdateTeam {
        /// The team.
        team: Team,
        /// The changed fields.
        updates: DbRecord,
        /// Who changes it.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// A team changed.
    TeamUpdated {
        /// The team, unless it was deleted in the meantime.
        team: Option<Team>,
        /// Who changed it.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// A member is about to join a team.
    BeforeAddTeamMember {
        /// The `teamId` and `userId` of the membership.
        team_member: DbRecord,
        /// The team.
        team: Team,
        /// The user.
        user: User,
        /// The organization.
        organization: Organization,
    }

    /// A member joined a team, is about to leave it, or left it.
    TeamMemberEvent {
        /// The membership.
        team_member: TeamMember,
        /// The team.
        team: Team,
        /// The user.
        user: User,
        /// The organization.
        organization: Organization,
    }
}

/// Functions to call before and after changes.
#[derive(Debug, Clone, Default)]
pub struct OrganizationHooks {
    /// Runs before an organization is created.
    pub before_create_organization: DataHook<BeforeCreateOrganization>,
    /// Runs after an organization was created.
    pub after_create_organization: Hook<OrganizationCreated>,
    /// Runs before an organization changes.
    pub before_update_organization: DataHook<BeforeUpdateOrganization>,
    /// Runs after an organization changed.
    pub after_update_organization: Hook<OrganizationUpdated>,
    /// Runs before an organization is deleted.
    pub before_delete_organization: Hook<OrganizationDeletion>,
    /// Runs after an organization was deleted.
    pub after_delete_organization: Hook<OrganizationDeletion>,
    /// Runs before a member is added, including the creator.
    pub before_add_member: DataHook<BeforeAddMember>,
    /// Runs after a member was added, including the creator.
    pub after_add_member: Hook<MemberEvent>,
    /// Runs before a member is removed.
    pub before_remove_member: Hook<MemberEvent>,
    /// Runs after a member was removed.
    pub after_remove_member: Hook<MemberEvent>,
    /// Runs before the roles of a member change. It may return other roles.
    pub before_update_member_role: Hook<BeforeUpdateMemberRole, Option<String>>,
    /// Runs after the roles of a member changed.
    pub after_update_member_role: Hook<MemberRoleUpdated>,
    /// Runs before someone is invited.
    pub before_create_invitation: DataHook<BeforeCreateInvitation>,
    /// Runs after someone was invited.
    pub after_create_invitation: Hook<InvitationCreated>,
    /// Runs before an invitation is accepted.
    pub before_accept_invitation: Hook<InvitationEvent>,
    /// Runs after an invitation was accepted.
    pub after_accept_invitation: Hook<InvitationAccepted>,
    /// Runs before an invitation is rejected.
    pub before_reject_invitation: Hook<InvitationEvent>,
    /// Runs after an invitation was rejected.
    pub after_reject_invitation: Hook<InvitationEvent>,
    /// Runs before an invitation is canceled.
    pub before_cancel_invitation: Hook<InvitationCancellation>,
    /// Runs after an invitation was canceled.
    pub after_cancel_invitation: Hook<InvitationCancellation>,
    /// Runs before a team is created, including the default team.
    pub before_create_team: DataHook<BeforeCreateTeam>,
    /// Runs after a team was created, including the default team.
    pub after_create_team: Hook<TeamEvent>,
    /// Runs before a team changes. The fields it returns replace all changes.
    pub before_update_team: DataHook<BeforeUpdateTeam>,
    /// Runs after a team changed.
    pub after_update_team: Hook<TeamUpdated>,
    /// Runs before a team is deleted.
    pub before_delete_team: Hook<TeamEvent>,
    /// Runs after a team was deleted.
    pub after_delete_team: Hook<TeamEvent>,
    /// Runs before a member joins a team.
    pub before_add_team_member: Hook<BeforeAddTeamMember>,
    /// Runs after a member joined a team.
    pub after_add_team_member: Hook<TeamMemberEvent>,
    /// Runs before a member is removed from a team.
    pub before_remove_team_member: Hook<TeamMemberEvent>,
    /// Runs after a member was removed from a team.
    pub after_remove_team_member: Hook<TeamMemberEvent>,
}

/// Calls a hook, if there is one, and returns what it does.
pub(super) async fn run<A, T: Default>(
    hook: &Hook<A, T>,
    payload: impl FnOnce() -> A + Send,
) -> Result<T> {
    match hook {
        Some(hook) => hook(payload()).await,
        None => Ok(T::default()),
    }
}

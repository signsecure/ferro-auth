//! The options of the plugin.

use std::sync::{Arc, LazyLock};

use better_auth_access::{AccessControl, Role};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::DBFields;
use better_auth_core::error::Result;
use better_auth_core::types::{
    AsyncCallback, AuthContext, AuthRequest, ModelOptions, SessionWithUser, User,
};
use indexmap::IndexMap;

use super::{Invitation, Member, Organization, OrganizationHooks, Team, default_roles};

/// A limit that is fixed or depends on the call.
#[derive(Debug, Clone)]
pub enum Limit<A> {
    /// Always the same.
    Fixed(u64),
    /// Computed for each call.
    Dynamic(AsyncCallback<A, u64>),
}

impl<A> From<u64> for Limit<A> {
    fn from(limit: u64) -> Self {
        Self::Fixed(limit)
    }
}

impl<A> Limit<A> {
    pub(super) async fn resolve(&self, arguments: impl FnOnce() -> A + Send) -> Result<u64> {
        match self {
            Self::Fixed(limit) => Ok(*limit),
            Self::Dynamic(limit) => limit(arguments()).await,
        }
    }
}

/// Who may create organizations.
#[derive(Debug, Clone)]
pub enum OrganizationCreation {
    /// Everyone, or only server code.
    Fixed(bool),
    /// The users this returns true for.
    Dynamic(AsyncCallback<User, bool>),
}

impl Default for OrganizationCreation {
    fn default() -> Self {
        Self::Fixed(true)
    }
}

impl From<bool> for OrganizationCreation {
    fn from(is_allowed: bool) -> Self {
        Self::Fixed(is_allowed)
    }
}

/// How many organizations a user may be in when creating another.
#[derive(Debug, Clone)]
pub enum OrganizationLimit {
    /// Fewer than this.
    Max(u64),
    /// Any number until this returns true.
    Reached(AsyncCallback<User, bool>),
}

/// What a membership limit may depend on.
#[derive(Debug, Clone)]
pub struct MembershipLimitArgs {
    /// Who joins.
    pub user: User,
    /// The organization.
    pub organization: Organization,
}

/// What an invitation limit may depend on.
#[derive(Debug, Clone)]
pub struct InvitationLimitArgs {
    /// Who invites someone.
    pub user: User,
    /// The organization.
    pub organization: Organization,
    /// The membership of `user`.
    pub member: Member,
    /// The auth context.
    pub context: Arc<AuthContext>,
}

/// What a team limit may depend on.
#[derive(Debug, Clone)]
pub struct TeamLimitArgs {
    /// The organization.
    pub organization_id: String,
    /// The session of the caller, unless it is server code.
    pub session: Option<SessionWithUser>,
    /// The context of the call.
    pub context: Arc<AuthEndpointContext>,
}

/// What a team member limit may depend on.
#[derive(Debug, Clone)]
pub struct TeamMemberLimitArgs {
    /// The team.
    pub team_id: String,
    /// The session of the caller.
    pub session: SessionWithUser,
    /// The organization.
    pub organization_id: String,
}

/// Lets organizations create roles of their own.
#[derive(Debug, Clone, Default)]
pub struct DynamicAccessControlOptions {
    /// Turns the feature on. It also needs [`OrganizationOptions::ac`].
    pub enabled: bool,
    /// How many roles an organization may create. Receives its id. Unlimited
    /// by default.
    pub maximum_roles_per_organization: Option<Limit<String>>,
}

/// The team that new organizations start with.
#[derive(Debug, Clone)]
pub struct DefaultTeamOptions {
    /// Whether there is one. On by default.
    pub enabled: bool,
    /// Creates it. By default it has the name of the organization.
    pub custom_create_default_team:
        Option<AsyncCallback<(Organization, Arc<AuthEndpointContext>), Team>>,
}

impl Default for DefaultTeamOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            custom_create_default_team: None,
        }
    }
}

/// Lets organizations have teams.
#[derive(Debug, Clone, Default)]
pub struct TeamOptions {
    /// Turns the feature on.
    pub enabled: bool,
    /// The team that new organizations start with.
    pub default_team: DefaultTeamOptions,
    /// How many teams an organization may have. Zero and `None` mean no limit.
    pub maximum_teams: Option<Limit<TeamLimitArgs>>,
    /// How many members a team may have.
    pub maximum_members_per_team: Option<Limit<TeamMemberLimitArgs>>,
    /// Allows removing the last team of an organization.
    pub allow_removing_all_teams: bool,
}

/// Who sent an invitation.
#[derive(Debug, Clone)]
pub struct Inviter {
    /// The membership.
    pub member: Member,
    /// The user.
    pub user: User,
}

/// An invitation to send.
#[derive(Debug, Clone)]
pub struct InvitationEmail {
    /// The id of the invitation, for the link.
    pub id: String,
    /// The roles the invitee gets, separated by commas.
    pub role: String,
    /// The address to send it to.
    pub email: String,
    /// The organization.
    pub organization: Organization,
    /// The invitation.
    pub invitation: Invitation,
    /// Who invites them.
    pub inviter: Inviter,
    /// The request that caused it, unless it is a server call.
    pub request: Option<Arc<AuthRequest>>,
}

/// Options of the [organization plugin](super::OrganizationPlugin).
#[derive(Debug, Clone, Default)]
pub struct OrganizationOptions {
    /// Who may create organizations. Everyone by default.
    pub allow_user_to_create_organization: OrganizationCreation,
    /// How many organizations a user may be in. Unlimited by default.
    pub organization_limit: Option<OrganizationLimit>,
    /// The role of the creator, which only its holders can give to others and
    /// which every organization keeps at least one holder of. Defaults to
    /// `owner`.
    pub creator_role: Option<String>,
    /// How many members an organization may have. Defaults to 100.
    pub membership_limit: Option<Limit<MembershipLimitArgs>>,
    /// The access control that custom roles are declared with.
    pub ac: Option<AccessControl>,
    /// The roles and what they permit. Defaults to [`default_roles`].
    pub roles: Option<IndexMap<String, Role>>,
    /// Lets organizations create roles of their own.
    pub dynamic_access_control: DynamicAccessControlOptions,
    /// Lets organizations have teams.
    pub teams: TeamOptions,
    /// Seconds an invitation is valid. Defaults to 48 hours.
    pub invitation_expires_in: Option<i64>,
    /// How many pending invitations an organization may have. Defaults to 100.
    pub invitation_limit: Option<Limit<InvitationLimitArgs>>,
    /// Cancels the pending invitation when someone is invited again. That fails
    /// by default.
    pub cancel_pending_invitations_on_re_invite: bool,
    /// Whether invitees must have verified their email address before they can
    /// see, accept, or reject an invitation. By default only when the ids of
    /// invitations may be guessed.
    pub require_email_verification_on_invitation: Option<bool>,
    /// Sends an invitation.
    pub send_invitation_email: Option<AsyncCallback<InvitationEmail, ()>>,
    /// Renames tables and columns, and adds fields, by schema key.
    pub schema: IndexMap<String, ModelOptions>,
    /// Keeps users from deleting organizations.
    pub disable_organization_deletion: bool,
    /// Functions to call before and after changes.
    pub organization_hooks: OrganizationHooks,
}

const DEFAULT_LIMIT: u64 = 100;
const DEFAULT_INVITATION_EXPIRES_IN: i64 = 60 * 60 * 48;

impl OrganizationOptions {
    pub(super) fn creator_role(&self) -> &str {
        let role = self.creator_role.as_deref();
        role.filter(|role| !role.is_empty()).unwrap_or("owner")
    }

    /// The configured roles, which replace the default ones.
    pub(super) fn roles(&self) -> &IndexMap<String, Role> {
        self.roles.as_ref().unwrap_or_else(|| default_roles())
    }

    /// Whether a role is a default or configured one.
    pub(super) fn is_static_role(&self, role: &str) -> bool {
        default_roles().contains_key(role) || self.roles().contains_key(role)
    }

    /// The additional fields of a model.
    pub(super) fn additional_fields(&self, model: &str) -> &DBFields {
        static NONE: LazyLock<DBFields> = LazyLock::new(DBFields::new);
        let model = self.schema.get(model);
        model.map_or(&NONE, |model| &model.additional_fields)
    }

    /// How many members to load at once.
    pub(super) fn member_page_size(&self) -> u64 {
        match self.membership_limit {
            Some(Limit::Fixed(limit)) if limit > 0 => limit,
            _ => DEFAULT_LIMIT,
        }
    }

    pub(super) async fn membership_limit(
        &self,
        user: &User,
        organization: &Organization,
    ) -> Result<u64> {
        match &self.membership_limit {
            None | Some(Limit::Fixed(0)) => Ok(DEFAULT_LIMIT),
            Some(limit) => {
                let arguments = || MembershipLimitArgs {
                    user: user.clone(),
                    organization: organization.clone(),
                };
                limit.resolve(arguments).await
            }
        }
    }

    pub(super) async fn invitation_limit(
        &self,
        arguments: impl FnOnce() -> InvitationLimitArgs + Send,
    ) -> Result<u64> {
        match &self.invitation_limit {
            Some(limit) => limit.resolve(arguments).await,
            None => Ok(DEFAULT_LIMIT),
        }
    }

    pub(super) fn invitation_expires_in(&self) -> i64 {
        let seconds = self.invitation_expires_in.filter(|seconds| *seconds != 0);
        seconds.unwrap_or(DEFAULT_INVITATION_EXPIRES_IN)
    }
}

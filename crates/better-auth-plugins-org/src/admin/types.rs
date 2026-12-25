use better_auth_access::Role;
use better_auth_core::error::{BetterAuthError, Result};
use better_auth_core::types::{AsyncCallback, ModelOptions, User};
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::default_roles;

/// The message a banned user sees when signing in.
#[derive(Debug, Clone)]
pub enum BannedUserMessage {
    /// The same for everyone.
    Text(String),
    /// Depends on the user.
    Dynamic(AsyncCallback<User, String>),
}

impl From<&str> for BannedUserMessage {
    fn from(message: &str) -> Self {
        Self::Text(message.to_owned())
    }
}

impl From<String> for BannedUserMessage {
    fn from(message: String) -> Self {
        Self::Text(message)
    }
}

impl BannedUserMessage {
    pub(super) async fn resolve(&self, user: User) -> Result<String> {
        match self {
            Self::Text(message) => Ok(message.clone()),
            Self::Dynamic(message) => message(user).await,
        }
    }
}

/// Options of the [admin plugin](super::Admin).
#[derive(Debug, Clone, Default)]
pub struct AdminOptions {
    /// The role of new users. Defaults to `user`.
    pub default_role: Option<String>,
    /// The roles whose users cannot be impersonated without the
    /// `impersonate-admins` permission. Defaults to `admin`.
    pub admin_roles: Option<Vec<String>>,
    /// The reason of bans without one. Defaults to `No reason`.
    pub default_ban_reason: Option<String>,
    /// Seconds until bans without a duration expire. They never do by default.
    pub default_ban_expires_in: Option<i64>,
    /// Seconds an impersonation lasts. Defaults to an hour.
    pub impersonation_session_duration: Option<i64>,
    /// Renames tables and columns, by schema key.
    pub schema: IndexMap<String, ModelOptions>,
    /// The roles and what they permit. Defaults to [`default_roles`].
    pub roles: Option<IndexMap<String, Role>>,
    /// Users that may do everything, whatever their role is.
    pub admin_user_ids: Vec<String>,
    /// The message a banned user sees when signing in.
    pub banned_user_message: Option<BannedUserMessage>,
    /// Lets everyone who may impersonate users impersonate admins too. Prefer
    /// the `impersonate-admins` permission.
    pub allow_impersonating_admins: bool,
}

impl AdminOptions {
    /// The role of users without one.
    pub(super) fn default_role(&self) -> &str {
        let role = self.default_role.as_deref();
        role.filter(|role| !role.is_empty()).unwrap_or("user")
    }

    pub(super) fn is_admin_user_id(&self, id: &str) -> bool {
        self.admin_user_ids.iter().any(|admin| admin == id)
    }

    pub(super) fn is_admin_role(&self, role: &str) -> bool {
        match &self.admin_roles {
            Some(roles) => roles.iter().any(|admin| admin.trim() == role),
            None => role == "admin",
        }
    }

    /// The options that JSON can represent, without those that are not set.
    pub(super) fn to_json(&self) -> Value {
        let message = match &self.banned_user_message {
            Some(BannedUserMessage::Text(message)) => Some(message),
            Some(BannedUserMessage::Dynamic(_)) | None => None,
        };
        let mut options = json!({
            "defaultRole": self.default_role,
            "adminRoles": self.admin_roles,
            "defaultBanReason": self.default_ban_reason,
            "defaultBanExpiresIn": self.default_ban_expires_in,
            "impersonationSessionDuration": self.impersonation_session_duration,
            "adminUserIds": self.admin_user_ids,
            "bannedUserMessage": message,
            "allowImpersonatingAdmins": self.allow_impersonating_admins,
        });
        if let Value::Object(options) = &mut options {
            options.retain(|_, value| !value.is_null());
        }
        options
    }

    /// Fails when an admin role does not exist.
    pub(super) fn validate(&self) -> Result<(), BetterAuthError> {
        let roles = self.roles.as_ref().unwrap_or_else(|| default_roles());
        let is_known = |name: &&String| {
            let name = name.to_lowercase();
            roles.keys().any(|role| role.to_lowercase() == name)
        };
        let admin_roles = self.admin_roles.iter().flatten();
        let invalid: Vec<_> = admin_roles
            .filter(|name| !is_known(name))
            .map(String::as_str)
            .collect();
        if invalid.is_empty() {
            return Ok(());
        }
        Err(BetterAuthError::new(format!(
            "Invalid admin roles: {}. Admin roles must be defined in the 'roles' configuration.",
            invalid.join(", ")
        )))
    }
}

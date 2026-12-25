//! The default permissions and roles.

use std::sync::LazyLock;

use better_auth_access::{AccessControl, Role, Statements, statements};
use indexmap::IndexMap;

/// The actions the plugin checks, by resource.
pub fn default_statements() -> Statements {
    statements! {
        "user" => [
            "create", "list", "set-role", "ban", "impersonate", "impersonate-admins", "delete",
            "set-password", "set-email", "set-phone", "get", "update",
        ],
        "session" => ["list", "revoke", "delete"],
    }
}

/// The access control the default roles are declared with.
pub fn default_ac() -> AccessControl {
    AccessControl::new(default_statements())
}

/// May do everything except impersonating other admins.
pub fn admin_ac() -> Role {
    let mut statements = default_statements();
    if let Some(actions) = statements.get_mut("user") {
        actions.retain(|action| action != "impersonate-admins");
    }
    default_ac().new_role(statements)
}

/// May do nothing.
pub fn user_ac() -> Role {
    default_ac().new_role(statements! { "user" => [], "session" => [] })
}

static DEFAULT_ROLES: LazyLock<IndexMap<String, Role>> = LazyLock::new(|| {
    IndexMap::from([
        ("admin".to_owned(), admin_ac()),
        ("user".to_owned(), user_ac()),
    ])
});

/// The roles that exist when none are configured: `admin` and `user`.
pub fn default_roles() -> &'static IndexMap<String, Role> {
    &DEFAULT_ROLES
}

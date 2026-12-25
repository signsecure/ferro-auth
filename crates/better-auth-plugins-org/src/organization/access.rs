//! The default permissions and roles.

use std::sync::LazyLock;

use better_auth_access::{AccessControl, Role, Statements, statements};
use indexmap::IndexMap;

/// The actions the plugin checks, by resource.
pub fn default_statements() -> Statements {
    statements! {
        "organization" => ["update", "delete"],
        "member" => ["create", "update", "delete"],
        "invitation" => ["create", "cancel"],
        "team" => ["create", "update", "delete"],
        "ac" => ["create", "read", "update", "delete"],
    }
}

/// The access control the default roles are declared with.
pub fn default_ac() -> AccessControl {
    AccessControl::new(default_statements())
}

/// May do everything except deleting the organization.
pub fn admin_ac() -> Role {
    let mut statements = default_statements();
    statements.extend(statements! { "organization" => ["update"] });
    default_ac().new_role(statements)
}

/// May do everything.
pub fn owner_ac() -> Role {
    default_ac().new_role(default_statements())
}

/// May only see the roles of the organization.
pub fn member_ac() -> Role {
    default_ac().new_role(statements! {
        "organization" => [],
        "member" => [],
        "invitation" => [],
        "team" => [],
        "ac" => ["read"],
    })
}

static DEFAULT_ROLES: LazyLock<IndexMap<String, Role>> = LazyLock::new(|| {
    IndexMap::from([
        ("admin".to_owned(), admin_ac()),
        ("owner".to_owned(), owner_ac()),
        ("member".to_owned(), member_ac()),
    ])
});

/// The roles that exist when none are configured: `admin`, `owner`, and
/// `member`.
pub fn default_roles() -> &'static IndexMap<String, Role> {
    &DEFAULT_ROLES
}

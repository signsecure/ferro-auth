//! Reads and writes the roles of a member.
//!
//! They are stored as text such as `admin,owner`. Every comparison and every
//! write goes through these functions, so that a role name with spaces around
//! it means the same everywhere.

use better_auth_access::parse_organization_role_list;

/// The names in some role values, without the spaces around them. Each value
/// may hold several names separated by commas.
///
/// ```
/// use better_auth_plugins_org::organization::parse_role_list;
///
/// assert_eq!(parse_role_list(&["admin, owner", " member"]), ["admin", "owner", "member"]);
/// ```
pub fn parse_role_list<S: AsRef<str>>(roles: &[S]) -> Vec<&str> {
    let names = roles.iter().map(AsRef::as_ref);
    names.flat_map(parse_organization_role_list).collect()
}

/// The form in which roles are stored.
///
/// ```
/// use better_auth_plugins_org::organization::parse_roles;
///
/// assert_eq!(parse_roles(&["admin ", "owner"]), "admin,owner");
/// ```
pub fn parse_roles<S: AsRef<str>>(roles: &[S]) -> String {
    parse_role_list(roles).join(",")
}

/// Whether a stored value contains a role.
pub(super) fn has_role(roles: &str, role: &str) -> bool {
    parse_organization_role_list(roles).contains(&role)
}

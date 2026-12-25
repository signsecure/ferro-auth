//! Role-based access control (RBAC) statements, roles, and permission checking for Better Auth.
//!
//! Ported from `packages/better-auth/src/plugins/access/`.

pub mod access;
pub mod types;

pub use access::{
    AccessControl, Role, create_access_control, has_permission, has_permission_for_admin_role_list,
    has_permission_for_role_list, has_permission_for_role_names, has_permission_subset,
    merge_statements, parse_admin_role_list, parse_organization_role_list, parse_role_list, role,
    subset_to_permission_request,
};
pub use types::{
    AccessError, ActionRequest, AuthorizeResult, Connector, PermissionRequest,
    RoleAuthorizeRequest, Statements, Subset,
};

/// Macro to construct a [`Statements`] or [`Subset`] map cleanly.
///
/// ```
/// use better_auth_access::statements;
///
/// let s = statements! {
///     "project" => ["create", "update", "delete"],
///     "ui" => ["view", "edit"],
/// };
/// assert_eq!(s["project"], vec!["create", "update", "delete"]);
/// ```
#[macro_export]
macro_rules! statements {
    () => {
        $crate::Statements::new()
    };
    ($($resource:expr => [$($action:expr),* $(,)?]),* $(,)?) => {{
        let mut map = $crate::Statements::new();
        $(
            map.insert(
                ::std::string::String::from($resource),
                ::std::vec![$(::std::string::String::from($action)),*],
            );
        )*
        map
    }};
}

/// Macro to construct a [`PermissionRequest`] map cleanly.
///
/// ```
/// use better_auth_access::{ActionRequest, permission_request};
///
/// let req = permission_request! {
///     "project" => ["create", "update"],
///     "ui" => ActionRequest::or(["view", "hide"]),
/// };
/// assert_eq!(req.len(), 2);
/// ```
#[macro_export]
macro_rules! permission_request {
    () => {
        $crate::PermissionRequest::new()
    };
    ($($resource:expr => $actions:expr),* $(,)?) => {{
        let mut map = $crate::PermissionRequest::new();
        $(
            map.insert(
                ::std::string::String::from($resource),
                $crate::ActionRequest::from($actions),
            );
        )*
        map
    }};
}

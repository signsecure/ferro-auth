use better_auth_access::{
    Connector, Subset, has_permission_for_role_names, parse_admin_role_list,
    subset_to_permission_request,
};

use super::{AdminOptions, default_roles};

/// Whether a user may do all of `permissions`.
///
/// Users in [`admin_user_ids`](AdminOptions::admin_user_ids) may do anything.
/// For others, one of the roles in the comma-separated `role` must grant every
/// permission. Without a role, the default role counts.
pub fn has_permission(
    options: &AdminOptions,
    user_id: &str,
    role: Option<&str>,
    permissions: &Subset,
) -> bool {
    if !user_id.is_empty() && options.is_admin_user_id(user_id) {
        return true;
    }
    let role = role.filter(|role| !role.is_empty());
    let names = parse_admin_role_list(role.unwrap_or_else(|| options.default_role()));
    let roles = options.roles.as_ref().unwrap_or_else(|| default_roles());
    let request = subset_to_permission_request(permissions);
    has_permission_for_role_names(&names, roles, &request, Connector::And).is_success()
}

//! Decides what the members of an organization may do.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use better_auth_access::{
    Connector, Role, Statements, Subset, has_permission_for_role_names, merge_statements,
    parse_organization_role_list, subset_to_permission_request,
};
use better_auth_core::context::{
    AuthEndpointContext, RequestState, define_request_state, has_request_state,
};
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{DbAdapter, FindManyArgs, Where};
use better_auth_core::error::Result;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::roles::has_role;
use super::{Invitation, OrganizationOptions, OrganizationRole};
use crate::route::fail_with;

/// What to check with [`has_permission`].
#[derive(Debug, Clone)]
pub struct PermissionCheck<'a> {
    /// The organization.
    pub organization_id: &'a str,
    /// The roles of the member, separated by commas.
    pub role: &'a str,
    /// The options of the plugin.
    pub options: &'a Arc<OrganizationOptions>,
    /// The actions by resource. Nothing is permitted without any.
    pub permissions: Option<&'a Subset>,
    /// Permits everything to members with the creator role.
    pub allow_creator_all_permissions: bool,
    /// Reuses the roles this request has already loaded.
    pub use_memory_cache: bool,
}

type Roles = Arc<IndexMap<String, Role>>;

/// Roles that were loaded, with the adapter and options they belong to. Calls to
/// other auth instances may share the state of the request, and must not see
/// the roles of this one.
struct Loaded {
    adapter: Arc<dyn DbAdapter>,
    options: Arc<OrganizationOptions>,
    /// By organization.
    roles: HashMap<String, Roles>,
}

type Cache = Arc<Mutex<Vec<Loaded>>>;

static CACHE: LazyLock<RequestState<Cache>> =
    LazyLock::new(|| define_request_state(|| async { Ok(Cache::default()) }));

fn with_loaded<T>(
    cache: &Cache,
    adapter: &Arc<dyn DbAdapter>,
    options: &Arc<OrganizationOptions>,
    f: impl FnOnce(&mut HashMap<String, Roles>) -> T,
) -> T {
    let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let index = cache.iter().position(|loaded| {
        Arc::ptr_eq(&loaded.adapter, adapter) && Arc::ptr_eq(&loaded.options, options)
    });
    let index = index.unwrap_or_else(|| {
        cache.push(Loaded {
            adapter: adapter.clone(),
            options: options.clone(),
            roles: HashMap::new(),
        });
        cache.len() - 1
    });
    f(&mut cache[index].roles)
}

/// The configured roles together with those the organization created.
async fn load_roles(
    organization_id: &str,
    options: &OrganizationOptions,
    ctx: &AuthEndpointContext,
) -> Result<IndexMap<String, Role>> {
    let of_organization = [Where::eq("organizationId", organization_id)];
    let args = FindManyArgs::new("organizationRole", of_organization);
    let created: Vec<DbRecord> = ctx.context.adapter.find_many(args).await?;
    let mut roles = options.roles().clone();
    for created in created {
        let created = OrganizationRole(created);
        let name = created.role();
        let permissions: Value = serde_json::from_str(created.permission())?;
        let Ok(statements) = serde_json::from_value::<Statements>(permissions.clone()) else {
            let message = format!("Invalid permissions for role {name}");
            let details = json!({ "permissions": permissions });
            let log = format!("[hasPermission] {message}");
            ctx.context.logger.error(&log, &[details.into()]);
            return Err(fail_with(StatusCode::INTERNAL_SERVER_ERROR, &message));
        };
        let statements = match roles.get(name) {
            Some(role) => merge_statements(role.statements(), &statements),
            None => merge_statements(&Statements::new(), &statements),
        };
        roles.insert(name.to_owned(), Role::new(statements));
    }
    Ok(roles)
}

fn is_permitted(check: &PermissionCheck<'_>, roles: &IndexMap<String, Role>) -> bool {
    let Some(permissions) = check.permissions else {
        return false;
    };
    let is_creator = has_role(check.role, check.options.creator_role());
    if is_creator && check.allow_creator_all_permissions {
        return true;
    }
    let names = parse_organization_role_list(check.role);
    let request = subset_to_permission_request(permissions);
    has_permission_for_role_names(&names, roles, &request, Connector::And).is_success()
}

/// Whether a member may do something. One of their roles must permit all of it.
///
/// With [dynamic access control](super::DynamicAccessControlOptions) this
/// includes roles that the organization created.
///
/// # Errors
///
/// Fails when the database does, or when a stored role is malformed.
pub async fn has_permission(check: PermissionCheck<'_>, ctx: &AuthEndpointContext) -> Result<bool> {
    let options = check.options;
    let is_dynamic = options.dynamic_access_control.enabled && options.ac.is_some();
    if check.organization_id.is_empty() || !is_dynamic {
        return Ok(is_permitted(&check, options.roles()));
    }
    let cache = if has_request_state() {
        Some(CACHE.get().await?)
    } else {
        None
    };
    let adapter = &ctx.context.adapter;
    if check.use_memory_cache
        && let Some(cache) = &cache
        && let Some(roles) = with_loaded(cache, adapter, options, |roles| {
            roles.get(check.organization_id).cloned()
        })
    {
        return Ok(is_permitted(&check, &roles));
    }
    let roles = Arc::new(load_roles(check.organization_id, options, ctx).await?);
    if let Some(cache) = &cache {
        with_loaded(cache, adapter, options, |loaded| {
            loaded.insert(check.organization_id.to_owned(), roles.clone());
        });
    }
    Ok(is_permitted(&check, &roles))
}

/// Drops invitations that grant the creator role, unless the member has it.
/// Their ids work as invitation links, and only holders of the role can give it
/// to others.
pub(super) fn without_creator_role_invitations(
    mut invitations: Vec<Invitation>,
    role: &str,
    options: &OrganizationOptions,
) -> Vec<Invitation> {
    let creator_role = options.creator_role();
    if !has_role(role, creator_role) {
        invitations.retain(|invitation| !has_role(invitation.role(), creator_role));
    }
    invitations
}

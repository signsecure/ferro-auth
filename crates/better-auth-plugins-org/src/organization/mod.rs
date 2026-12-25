//! Lets users create organizations, invite others to them, and manage their
//! members, roles, and teams.

mod access;
mod adapter;
mod error_codes;
mod has_permission;
mod hooks;
mod roles;
mod routes;
mod schema;
mod types;

use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::error::RawError;
use better_auth_core::types::{EndpointDef, Plugin};
use indexmap::IndexMap;

pub(crate) use adapter::delete_organization_rows;

pub use access::{admin_ac, default_ac, default_roles, default_statements, member_ac, owner_ac};
pub use adapter::{FullOrganization, ListMembersQuery, OrganizationAdapter, get_org_adapter};
pub use error_codes::{ORGANIZATION_ERROR_CODES, OrganizationErrorCodes};
pub use has_permission::{PermissionCheck, has_permission};
pub use hooks::*;
pub use roles::{parse_role_list, parse_roles};
pub use schema::{Invitation, Member, Organization, OrganizationRole, Team, TeamMember};
pub use types::*;

/// The organization plugin. See the [module](self).
#[derive(Debug, Clone)]
pub struct OrganizationPlugin {
    options: Arc<OrganizationOptions>,
}

/// Creates the organization plugin.
///
/// ```
/// use better_auth_plugins_org::organization::{OrganizationOptions, TeamOptions, organization};
///
/// let plugin = organization(OrganizationOptions {
///     membership_limit: Some(20.into()),
///     teams: TeamOptions { enabled: true, ..Default::default() },
///     ..Default::default()
/// });
/// ```
pub fn organization(options: OrganizationOptions) -> Arc<OrganizationPlugin> {
    Arc::new(OrganizationPlugin {
        options: Arc::new(options),
    })
}

impl OrganizationPlugin {
    /// The options, for [`has_permission`] and [`get_org_adapter`].
    pub fn organization_options(&self) -> &Arc<OrganizationOptions> {
        &self.options
    }
}

#[async_trait]
impl Plugin for OrganizationPlugin {
    fn id(&self) -> &str {
        "organization"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        routes::all(&self.options)
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(schema::schema(&self.options))
    }

    fn error_codes(&self) -> &[RawError] {
        OrganizationErrorCodes::ALL
    }
}

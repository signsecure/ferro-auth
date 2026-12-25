//! Ported from `organization/has-permission.test.ts`.

use std::sync::Arc;

use better_auth_access::{AccessControl, Subset, statements};
use better_auth_core::context::{AuthEndpointContext, RequestStateStore, run_with_request_state};
use better_auth_core::record;
use better_auth_core::types::{Callback, GenerateId, GenerateIdParams};
use better_auth_plugins_org::organization::{
    DynamicAccessControlOptions, OrganizationOptions, PermissionCheck, admin_ac,
    default_statements, has_permission, member_ac, organization, owner_ac,
};
use chrono::Utc;
use indexmap::IndexMap;

use super::{Kit, extended, kit, kit_with};
use crate::common::text;

fn plugin_options() -> OrganizationOptions {
    let mut all = statements! { "project" => ["create", "read", "update", "delete"] };
    all.extend(default_statements());
    let ac = AccessControl::new(all);
    let project = |actions: &[&str]| {
        let actions = actions.iter().map(|action| (*action).to_owned());
        IndexMap::from([("project".to_owned(), actions.collect())])
    };
    let owner = project(&["create", "read", "update", "delete"]);
    let roles = [
        ("owner", extended(&ac, &owner_ac(), owner)),
        (
            "admin",
            extended(&ac, &admin_ac(), project(&["create", "read"])),
        ),
        ("member", extended(&ac, &member_ac(), project(&["read"]))),
    ];
    let roles = roles.map(|(name, role)| (name.to_owned(), role));
    OrganizationOptions {
        ac: Some(ac),
        roles: Some(IndexMap::from(roles)),
        dynamic_access_control: DynamicAccessControlOptions {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

struct Fixture {
    it: Kit,
    ctx: AuthEndpointContext,
    options: Arc<OrganizationOptions>,
}

impl Fixture {
    async fn new() -> Self {
        Self::of(kit(plugin_options()).await).await
    }

    async fn of(it: Kit) -> Self {
        let ctx = AuthEndpointContext::new(it.auth.context().await.unwrap());
        // The options of the instance are not public, but equal ones do.
        let plugin = organization(plugin_options());
        let options = plugin.organization_options().clone();
        Self { it, ctx, options }
    }

    /// Creates the role `editor` in an organization.
    async fn add_role(&self, organization: &str, permission: &str) -> String {
        let role = record! {
            "organizationId" => organization,
            "role" => "editor",
            "permission" => permission,
            "createdAt" => Utc::now(),
        };
        let role = self.it.insert("organizationRole", role).await;
        text(&role, "id").to_owned()
    }

    async fn organization_with_role(&self, permission: &str) -> (String, String) {
        let organization = self.it.organization("acme").await;
        let role = self.add_role(&organization, permission).await;
        (organization, role)
    }

    async fn change(&self, role: &str, permission: &str) {
        let update = record! { "permission" => permission };
        self.it.update("organizationRole", role, update).await;
    }

    async fn check(&self, organization: &str, action: &str) -> bool {
        self.check_role(organization, "editor", action, &self.options)
            .await
    }

    async fn check_role(
        &self,
        organization: &str,
        role: &str,
        action: &str,
        options: &Arc<OrganizationOptions>,
    ) -> bool {
        let permissions: Subset = statements! { "project" => [action] };
        let check = PermissionCheck {
            organization_id: organization,
            role,
            options,
            permissions: Some(&permissions),
            allow_creator_all_permissions: false,
            use_memory_cache: true,
        };
        has_permission(check, &self.ctx).await.unwrap()
    }
}

/// Runs something the way a request does.
async fn in_request<T>(f: impl Future<Output = T>) -> T {
    run_with_request_state(Arc::new(RequestStateStore::default()), f).await
}

const READ: &str = r#"{"project":["read"]}"#;
const UPDATE: &str = r#"{"project":["update"]}"#;

#[tokio::test]
async fn loads_dynamic_roles_on_the_first_cached_call_within_a_request() {
    let it = Fixture::new().await;
    let (organization, _) = it.organization_with_role(UPDATE).await;
    assert!(in_request(it.check(&organization, "update")).await);
}

#[tokio::test]
async fn reuses_resolved_roles_within_the_same_request() {
    let it = Fixture::new().await;
    let both = r#"{"project":["read","update"]}"#;
    let (organization, role) = it.organization_with_role(both).await;
    in_request(async {
        assert!(it.check(&organization, "update").await);
        it.change(&role, READ).await;
        assert!(it.check(&organization, "update").await);
        assert!(it.check(&organization, "read").await);
    })
    .await;
}

#[tokio::test]
async fn isolates_adapters_even_when_instances_share_the_same_options() {
    let it = Fixture::new().await;
    let (organization, _) = it.organization_with_role(UPDATE).await;
    let same_id = organization.clone();
    let other = kit_with(plugin_options(), |options| {
        let generate = move |params: GenerateIdParams<'_>| match params.model {
            "organization" => Some(same_id.clone()),
            _ => Some(uuid::Uuid::new_v4().to_string()),
        };
        let generate = GenerateId::Custom(Callback(Arc::new(generate)));
        options.advanced.database.generate_id = Some(generate);
    });
    let mut other = Fixture::of(other.await).await;
    other.options = it.options.clone();
    assert_eq!(other.it.organization("other").await, organization);
    other.add_role(&organization, READ).await;
    in_request(async {
        assert!(it.check(&organization, "update").await);
        assert!(!other.check(&organization, "update").await);
        assert!(it.check(&organization, "update").await);
    })
    .await;
}

#[tokio::test]
async fn isolates_organization_options_that_use_the_same_adapter() {
    let it = Fixture::new().await;
    let (organization, _) = it.organization_with_role(READ).await;
    let mut other = plugin_options();
    let ac = other.ac.clone().unwrap();
    let admin = extended(&ac, &admin_ac(), statements! { "project" => ["update"] });
    other.roles.as_mut().unwrap().insert("admin".into(), admin);
    let other = Arc::new(other);
    in_request(async {
        let check = async |options| {
            it.check_role(&organization, "admin", "update", options)
                .await
        };
        assert!(!check(&it.options).await);
        assert!(check(&other).await);
        assert!(!check(&it.options).await);
    })
    .await;
}

#[tokio::test]
async fn does_not_serve_roles_cached_by_a_previous_request() {
    let it = Fixture::new().await;
    let (organization, role) = it.organization_with_role(UPDATE).await;
    assert!(in_request(it.check(&organization, "update")).await);
    it.change(&role, READ).await;
    in_request(async {
        assert!(!it.check(&organization, "update").await);
        assert!(it.check(&organization, "read").await);
    })
    .await;
}

#[tokio::test]
async fn does_not_retain_roles_when_called_outside_of_a_request() {
    let it = Fixture::new().await;
    let (organization, role) = it.organization_with_role(UPDATE).await;
    assert!(it.check(&organization, "update").await);
    it.change(&role, READ).await;
    assert!(!it.check(&organization, "update").await);
}

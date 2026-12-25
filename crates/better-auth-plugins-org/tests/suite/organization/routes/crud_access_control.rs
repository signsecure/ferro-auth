//! Ported from `organization/routes/crud-access-control.test.ts`.

use better_auth_access::{AccessControl, statements};
use better_auth_core::db::schema::{DBFieldAttribute, DBFields};
use better_auth_core::error::Result;
use better_auth_core::types::ModelOptions;
use better_auth_plugins_org::organization::{
    DynamicAccessControlOptions, OrganizationOptions, admin_ac, default_statements, member_ac,
    owner_ac,
};
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::super::{Kit, extended, kit};
use crate::common::{Person, api_error, assert_error, count, field, id, ok, text};

/// An active organization that can create roles, with one member of each
/// default role.
struct Fixture {
    it: Kit,
    organization: String,
    admin: Person,
    member: Person,
    /// The membership of `member`.
    membership: String,
}

fn plugin_options() -> OrganizationOptions {
    let mut all = statements! {
        "project" => ["create", "read", "update", "delete"],
        "sales" => ["create", "read", "update", "delete"],
    };
    all.extend(default_statements());
    let ac = AccessControl::new(all);
    let owner = statements! {
        "project" => ["create", "delete", "update", "read"],
        "sales" => ["create", "read", "update", "delete"],
    };
    let admin = statements! {
        "project" => ["create", "read", "delete", "update"],
        "sales" => ["create", "read"],
    };
    let member = statements! { "project" => ["read"], "sales" => ["read"] };
    let roles = IndexMap::from([
        ("admin".to_owned(), extended(&ac, &admin_ac(), admin)),
        ("member".to_owned(), extended(&ac, &member_ac(), member)),
        ("owner".to_owned(), extended(&ac, &owner_ac(), owner)),
    ]);
    let color = DBFieldAttribute::string().default_value("#ffffff");
    let server_only = DBFieldAttribute::string().default_value("server-only-value");
    let model = ModelOptions {
        additional_fields: DBFields::from([
            ("color".into(), color),
            ("serverOnlyValue".into(), server_only.input(false)),
        ]),
        ..Default::default()
    };
    OrganizationOptions {
        ac: Some(ac),
        roles: Some(roles),
        dynamic_access_control: DynamicAccessControlOptions {
            enabled: true,
            ..Default::default()
        },
        schema: IndexMap::from([("organizationRole".into(), model)]),
        ..Default::default()
    }
}

impl Fixture {
    async fn new() -> Self {
        Self::with(plugin_options()).await
    }

    async fn with(options: OrganizationOptions) -> Self {
        let it = kit(options).await;
        let organization = it.organization("test").await;
        let admin = it.member(&organization, "admin@email.com", "admin").await;
        let member = it.person("member@email.com").await;
        let membership = it.add(&organization, &member, "member".into()).await;
        for who in [&admin, &member] {
            it.set_active(who, organization.as_str()).await;
        }
        Self {
            membership: id(&membership.unwrap()),
            it,
            organization,
            admin,
            member,
        }
    }

    /// Creates a role in the active organization.
    async fn try_create(&self, who: &Person, role: &str, permission: Value) -> Result<Value> {
        let body = json!({
            "role": role,
            "permission": permission,
            "additionalFields": { "color": "#000000" },
        });
        self.it.call(who, "createOrgRole", body).await
    }

    /// Creates a role as the owner, and returns it.
    async fn create(&self, role: &str, permission: Value) -> Value {
        let created = self.try_create(&self.it.owner, role, permission).await;
        let mut created = created.unwrap();
        assert_eq!(created["success"], true);
        created["roleData"].take()
    }

    /// Creates a role that can read projects.
    async fn reader(&self, role: &str) -> Value {
        self.create(role, json!({ "project": ["read"] })).await
    }

    async fn update(&self, who: &Person, role: &str, data: Value) -> Result<Value> {
        let body = json!({ "roleId": role, "data": data });
        self.it.call(who, "updateOrgRole", body).await
    }

    async fn get(&self, by: &str, value: &str) -> Result<Value> {
        let query = [(by, value), ("organizationId", &self.organization)];
        self.it.ask(&self.it.owner, "getOrgRole", &query).await
    }

    async fn delete(&self, who: &Person, by: &str, value: &str) -> Result<Value> {
        self.it
            .call(who, "deleteOrgRole", json!({ by: value }))
            .await
    }
}

/// Checks the status and code of a failure.
#[track_caller]
fn assert_fails(result: Result<Value>, status: u16, code: &str) {
    let error = api_error(result);
    assert_eq!((error.status_code(), error.code()), (status, Some(code)));
}

/// Upstream checks the types of these statements.
#[test]
fn has_the_exact_statements_of_the_default_roles() {
    let organization = |role: better_auth_access::Role| role.statements()["organization"].clone();
    assert_eq!(organization(admin_ac()), ["update"]);
    assert_eq!(organization(owner_ac()), ["update", "delete"]);
    assert!(organization(member_ac()).is_empty());
}

#[tokio::test]
async fn does_not_reveal_which_roles_exist_without_update_permission() {
    let it = Fixture::new().await;
    it.reader("hidden-role").await;
    let mut messages = vec![];
    for role in ["hidden-role", "missing-role"] {
        let body = json!({ "memberId": it.membership, "role": role });
        let response = it.it.post(&it.member, "update-member-role", body).await;
        assert_eq!(response.status(), 403);
        messages.push(field(&response.json(), "message"));
    }
    assert_eq!(messages[0], messages[1]);
}

#[tokio::test]
async fn creates_a_role() {
    let it = Fixture::new().await;
    let permission = json!({ "project": ["create"] });
    let body = json!({
        "role": "test",
        "permission": permission,
        "additionalFields": { "color": "#000000" },
    });
    let created = ok(it.it.post(&it.it.owner, "create-role", body).await);
    assert_eq!(created["success"], true);
    let role = &created["roleData"];
    assert_eq!(role["permission"], permission);
    assert_eq!(role["color"], "#000000");
    assert_eq!(role["serverOnlyValue"], "server-only-value");
    let body = json!({ "memberId": it.membership, "role": "test" });
    let updated = it.it.call(&it.it.owner, "updateMemberRole", body).await;
    assert_eq!(updated.unwrap()["role"], "test");
    let can = async |action: &str| {
        let permissions = json!({ "project": [action] });
        it.it
            .permits(&it.member, &it.organization, permissions)
            .await
    };
    assert!(!can("delete").await);
    assert!(can("create").await);
}

#[tokio::test]
async fn refuses_to_create_a_role_without_the_permission() {
    let it = Fixture::new().await;
    let result = it.try_create(&it.member, "test", json!({ "project": ["create"] }));
    assert_fails(result.await, 403, "YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE");
}

#[tokio::test]
async fn refuses_to_create_a_role_that_permits_more_than_the_own_one() {
    let it = Fixture::new().await;
    // An action that is listed twice is reported once.
    let permission = json!({ "sales": ["create", "delete", "create", "update", "read"] });
    let body = json!({ "role": "test", "permission": permission });
    let response = it.it.post(&it.admin, "create-role", body).await;
    assert_error(&response, 403, "YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE");
    let missing = &response.json()["missingPermissions"];
    assert_eq!(*missing, json!(["sales:delete", "sales:update"]));
}

#[tokio::test]
async fn refuses_to_create_a_role_that_exists() {
    let it = Fixture::new().await;
    it.reader("test").await;
    for role in ["admin", "test"] {
        let permission = json!({ "project": ["create"] });
        let result = it.try_create(&it.it.owner, role, permission).await;
        assert_fails(result, 400, "ROLE_NAME_IS_ALREADY_TAKEN");
    }
}

mod role_names_are_a_single_entry_of_a_role_list {
    use super::*;

    async fn assert_rejects(roles: &[&str], code: &str) {
        let it = Fixture::new().await;
        for role in roles {
            let permission = json!({ "project": ["read"] });
            let result = it.try_create(&it.it.owner, role, permission).await;
            assert_fails(result, 400, code);
        }
    }

    #[tokio::test]
    async fn rejects_names_that_are_lists_or_empty() {
        let names = ["auditor,owner", ",owner", "owner,", ",", " ", ""];
        assert_rejects(&names, "INVALID_ROLE_NAME").await;
    }

    #[tokio::test]
    async fn compares_padded_names_with_the_predefined_roles_after_trimming() {
        let names = [" owner", "owner ", "\tOwner\n"];
        assert_rejects(&names, "ROLE_NAME_IS_ALREADY_TAKEN").await;
    }

    #[tokio::test]
    async fn compares_a_padded_name_with_created_roles_after_trimming() {
        let it = Fixture::new().await;
        it.reader("dup").await;
        let permission = json!({ "project": ["read"] });
        let result = it.try_create(&it.it.owner, " dup ", permission).await;
        assert_fails(result, 400, "ROLE_NAME_IS_ALREADY_TAKEN");
    }

    #[tokio::test]
    async fn stores_a_padded_name_trimmed() {
        let it = Fixture::new().await;
        let created = it.reader("  padded ").await;
        assert_eq!(created["role"], "padded");
        let stored = it.get("roleName", "padded").await.unwrap();
        assert_eq!(stored["id"], created["id"]);
    }

    #[tokio::test]
    async fn applies_the_same_rule_to_renaming() {
        let it = Fixture::new().await;
        let role = id(&it.reader("rename").await);
        let cases = [
            ("rename,owner", "INVALID_ROLE_NAME"),
            (" owner ", "ROLE_NAME_IS_ALREADY_TAKEN"),
        ];
        for (name, code) in cases {
            let result = it.update(&it.it.owner, &role, json!({ "roleName": name }));
            assert_fails(result.await, 400, code);
        }
        let stored = it.get("roleId", &role).await.unwrap();
        assert_eq!(stored["role"], "rename");
    }
}

#[tokio::test]
async fn deletes_a_role_by_id() {
    let it = Fixture::new().await;
    let role = id(&it.reader("test").await);
    let deleted = it.delete(&it.it.owner, "roleId", &role).await.unwrap();
    assert_eq!(deleted["success"], true);
    assert_fails(it.get("roleId", &role).await, 400, "ROLE_NOT_FOUND");
}

#[tokio::test]
async fn deletes_a_role_by_name() {
    let it = Fixture::new().await;
    it.reader("test").await;
    let deleted = it.delete(&it.it.owner, "roleName", "test").await.unwrap();
    assert_eq!(deleted["success"], true);
    assert_fails(it.get("roleName", "test").await, 400, "ROLE_NOT_FOUND");
}

/// Checks that these roles can only be deleted once nobody has them.
async fn assert_keeps_assigned_roles(roles: &[&str]) {
    let it = Fixture::new().await;
    for role in roles {
        it.reader(role).await;
    }
    let person = it.it.person("assigned@email.com").await;
    let member = it.it.add(&it.organization, &person, json!(roles)).await;
    let member = id(&member.unwrap());
    let result = it.delete(&it.it.owner, "roleName", roles[0]).await;
    assert_fails(result, 400, "ROLE_IS_ASSIGNED_TO_MEMBERS");
    let body = json!({ "memberId": member, "role": "member" });
    let updated = it.it.call(&it.it.owner, "updateMemberRole", body).await;
    updated.unwrap();
    for role in roles {
        it.delete(&it.it.owner, "roleName", role).await.unwrap();
    }
}

#[tokio::test]
async fn refuses_to_delete_a_role_that_is_assigned_to_members() {
    assert_keeps_assigned_roles(&["assigned-role"]).await;
}

#[tokio::test]
async fn refuses_to_delete_one_of_several_roles_of_a_member() {
    assert_keeps_assigned_roles(&["multi-role-1", "multi-role-2"]).await;
}

#[tokio::test]
async fn refuses_to_delete_a_role_without_the_permission() {
    let it = Fixture::new().await;
    let created = it.try_create(&it.admin, "test", json!({ "project": ["create"] }));
    created.await.unwrap();
    let result = it.delete(&it.member, "roleName", "test").await;
    assert_fails(result, 403, "YOU_ARE_NOT_ALLOWED_TO_DELETE_A_ROLE");
}

#[tokio::test]
async fn refuses_to_delete_a_role_that_does_not_exist() {
    let it = Fixture::new().await;
    let result = it.delete(&it.it.owner, "roleName", "non-existent-role");
    assert_fails(result.await, 400, "ROLE_NOT_FOUND");
}

#[tokio::test]
async fn lists_roles() {
    let it = Fixture::new().await;
    let permission = json!({
        "project": ["create"],
        "ac": ["read", "update", "create", "delete"],
    });
    let body = json!({
        "role": "list-test-role",
        "permission": permission,
        "additionalFields": { "color": "#123" },
    });
    ok(it.it.post(&it.it.owner, "create-role", body).await);
    let roles = it.it.ask(&it.it.owner, "listOrgRoles", &[]).await.unwrap();
    assert_eq!(count(&roles), 1);
    assert_eq!(roles[0]["role"], "list-test-role");
    assert_eq!(roles[0]["permission"], permission);
    assert_eq!(roles[0]["color"], "#123");
    assert_eq!(roles[0]["serverOnlyValue"], "server-only-value");
}

#[tokio::test]
async fn refuses_to_list_roles_without_the_permission() {
    let it = Fixture::new().await;
    // Unlike a plain member, someone with only this role cannot read roles.
    it.create("test", json!({ "project": ["create"] })).await;
    let body = json!({ "memberId": it.membership, "role": "test" });
    let updated = it.it.call(&it.it.owner, "updateMemberRole", body).await;
    updated.unwrap();
    let result = it.it.ask(&it.member, "listOrgRoles", &[]).await;
    assert_fails(result, 403, "YOU_ARE_NOT_ALLOWED_TO_LIST_A_ROLE");
}

#[tokio::test]
async fn gets_a_role_by_id() {
    let it = Fixture::new().await;
    let created = it.reader("read-test-role").await;
    let by_id = it.get("roleId", &id(&created)).await.unwrap();
    assert_eq!(by_id["role"], "read-test-role");
    assert_eq!(by_id["permission"], created["permission"]);
    assert_eq!(by_id["color"], "#000000");
}

#[tokio::test]
async fn gets_a_role_by_name() {
    let it = Fixture::new().await;
    let created = it.reader("read-test-role").await;
    let by_name = it.get("roleName", "read-test-role").await.unwrap();
    assert_eq!(by_name["id"], created["id"]);
    assert_eq!(by_name["permission"], created["permission"]);
    assert_eq!(by_name["color"], "#000000");
}

#[tokio::test]
async fn updates_the_permission_of_a_role() {
    let it = Fixture::new().await;
    let role = id(&it.create("test", json!({ "project": ["create"] })).await);
    let permission = json!({ "project": ["create", "delete"] });
    let data = json!({ "permission": permission });
    let updated = it.update(&it.it.owner, &role, data).await.unwrap();
    assert_eq!(updated["roleData"]["role"], "test");
    assert_eq!(updated["roleData"]["permission"], permission);
}

#[tokio::test]
async fn updates_the_name_of_a_role() {
    let it = Fixture::new().await;
    let role = id(&it.reader("test").await);
    let body = json!({ "roleName": "test", "data": { "roleName": "updated-test" } });
    let updated = it.it.call(&it.it.owner, "updateOrgRole", body).await;
    assert_eq!(updated.unwrap()["roleData"]["role"], "updated-test");
    let stored = it.get("roleName", "updated-test").await.unwrap();
    assert_eq!(id(&stored), role);
}

#[tokio::test]
async fn refuses_to_update_a_role_without_the_permission() {
    let it = Fixture::new().await;
    let role = id(&it.reader("test").await);
    let result = it.update(&it.member, &role, json!({ "roleName": "updated" }));
    assert_fails(result.await, 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE");
}

#[tokio::test]
async fn updates_additional_fields() {
    let it = Fixture::new().await;
    let body = json!({
        "role": "test",
        "permission": { "project": ["create"] },
        "additionalFields": { "color": "#000000", "someInvalidKey": "ignored" },
    });
    let created = it.it.call(&it.it.owner, "createOrgRole", body).await;
    let role = id(&created.unwrap()["roleData"]);
    let data = json!({ "color": "#111111" });
    let updated = it.update(&it.it.owner, &role, data).await.unwrap();
    assert_eq!(updated["roleData"]["color"], "#111111");
    assert_eq!(updated["roleData"].get("someInvalidKey"), None);
}

/// The permissions checked are those of the caller, not of any member of the
/// organization.
mod checks_the_membership_of_the_caller {
    use super::*;

    #[tokio::test]
    async fn lists_roles_with_the_permissions_of_the_member() {
        let it = Fixture::new().await;
        it.create("admin-only", json!({ "project": ["delete"] }))
            .await;
        // Members can read roles.
        let query = [("organizationId", it.organization.as_str())];
        let roles = it.it.ask(&it.member, "listOrgRoles", &query).await;
        assert_eq!(count(&roles.unwrap()), 1);
    }

    #[tokio::test]
    async fn gets_a_role_with_the_permissions_of_the_member() {
        let it = Fixture::new().await;
        let role = id(&it.reader("test").await);
        let query = [
            ("organizationId", it.organization.as_str()),
            ("roleId", role.as_str()),
        ];
        let found = it.it.ask(&it.member, "getOrgRole", &query).await;
        assert_eq!(id(&found.unwrap()), role);
    }

    #[tokio::test]
    async fn does_not_let_a_member_give_a_role_more_permissions() {
        let it = Fixture::new().await;
        let role = id(&it.reader("vulnerable-role").await);
        let permission = json!({
            "ac": ["create", "update", "delete"],
            "organization": ["update", "delete"],
            "project": ["create", "read", "update", "delete"],
        });
        let result = it.update(&it.member, &role, json!({ "permission": permission }));
        assert_fails(result.await, 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE");
        let stored = it.get("roleId", &role).await.unwrap();
        assert_eq!(stored["permission"], json!({ "project": ["read"] }));
    }

    #[tokio::test]
    async fn identifies_the_member_by_organization_and_user() {
        let it = Fixture::new().await;
        let permission = json!({ "sales": ["delete"] });
        let role = id(&it.create("owner-only", permission).await);
        let result = it.update(&it.member, &role, json!({ "roleName": "hijacked-role" }));
        assert_fails(result.await, 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE");
        let data = json!({ "roleName": "admin-updated" });
        let updated = it.update(&it.admin, &role, data).await.unwrap();
        assert_eq!(updated["roleData"]["role"], "admin-updated");
    }

    #[tokio::test]
    async fn does_not_reach_into_another_organization() {
        let it = Fixture::new().await;
        let second = it.it.organization("second-org").await;
        let query = [("organizationId", second.as_str())];
        let result = it.it.ask(&it.member, "listOrgRoles", &query).await;
        assert_fails(result, 403, "YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION");
    }
}

#[tokio::test]
async fn leaves_out_fields_that_are_not_returned() {
    let mut options = plugin_options();
    let secret = DBFieldAttribute::string().default_value("top-secret");
    let secret = secret.input(false).returned(false);
    let model = &mut options.schema["organizationRole"];
    model.additional_fields.insert("secret".into(), secret);
    let it = Fixture::with(options).await;

    let created = it.reader("test").await;
    let role = id(&created);
    let found = it.get("roleId", &role).await.unwrap();
    let updated = it.update(&it.it.owner, &role, json!({ "color": "#111111" }));
    let updated = updated.await.unwrap()["roleData"].take();
    let list = ok(it.it.get(&it.it.owner, "list-roles", &[]).await);
    assert_eq!(count(&list), 1);
    for role in [&created, &found, &updated, &list[0]] {
        assert_eq!(role["serverOnlyValue"], "server-only-value");
        assert_eq!(role["permission"], json!({ "project": ["read"] }));
        assert_eq!(role.get("secret"), None);
    }
    let stored = it.it.row("organizationRole", &role).await.unwrap();
    assert_eq!(text(&stored, "secret"), "top-secret");
}

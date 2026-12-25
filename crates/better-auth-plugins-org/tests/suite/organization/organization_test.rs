//! Ported from `organization/organization.test.ts`.
//!
//! Tests of inferred types became tests of what the endpoints return.

use better_auth::test_utils::TestResponse;
use better_auth_access::{AccessControl, statements};
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::Where;
use better_auth_core::db::schema::{DBFieldAttribute, DBFields};
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, ModelOptions, Plugin};
use better_auth_plugins_org::organization::{
    DynamicAccessControlOptions, Limit, MembershipLimitArgs, OrganizationOptions, admin_ac,
    default_statements, member_ac, organization, owner_ac,
};
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::{Kit, extended, ids, ignore, kit, unverified, with_role, with_teams};
use crate::common::{
    Calls, Person, TestStorage, api_error, assert_error, assert_matches, count, field, id, memory,
    ok, pass, rows, text,
};

fn with_dynamic_access_control() -> OrganizationOptions {
    OrganizationOptions {
        dynamic_access_control: DynamicAccessControlOptions {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The position of a table in the schema.
fn position(plugin: &OrganizationOptions, table: &str) -> usize {
    let schema = organization(plugin.clone()).schema().unwrap();
    schema.get_index_of(table).expect("the table exists")
}

mod organization_type {
    use super::*;

    #[tokio::test]
    async fn accepts_empty_options() {
        let options = OrganizationOptions {
            schema: IndexMap::new(),
            ..Default::default()
        };
        let it = kit(options).await;
        assert_eq!(it.create(&it.owner, "test").await["name"], "test");
    }

    #[tokio::test]
    async fn accepts_dynamic_roles_in_an_invitation() {
        let ac = AccessControl::new(default_statements());
        let roles = [
            ("admin".to_owned(), admin_ac()),
            ("member".to_owned(), member_ac()),
        ];
        let it = kit(OrganizationOptions {
            ac: Some(ac),
            roles: Some(IndexMap::from(roles)),
            creator_role: Some("admin".into()),
            ..with_dynamic_access_control()
        })
        .await;
        let organization = it.organization("test").await;
        for role in ["contractor", "reviewer"] {
            let body = json!({ "role": role, "permission": { "ac": ["read"] } });
            ok(it.post(&it.owner, "create-role", body).await);
        }
        let cases = [
            ("a@example.com", json!("contractor"), "contractor"),
            (
                "b@example.com",
                json!(["contractor", "reviewer"]),
                "contractor,reviewer",
            ),
        ];
        for (email, role, expected) in cases {
            let invitation = ok(it.invite(&it.owner, &organization, email, role).await);
            assert_eq!(invitation["role"], expected);
        }
    }
}

mod main_flow {
    use super::*;

    /// The organization `test` of the owner, with renamed tables.
    struct Fixture {
        it: Kit,
        organization: String,
    }

    fn plugin_options() -> OrganizationOptions {
        let organization = ModelOptions {
            model_name: Some("team".into()),
            ..Default::default()
        };
        let member = ModelOptions {
            model_name: Some("teamMembers".into()),
            fields: IndexMap::from([("userId".into(), "user_id".into())]),
            ..Default::default()
        };
        OrganizationOptions {
            membership_limit: Some(6.into()),
            invitation_limit: Some(3.into()),
            send_invitation_email: ignore(),
            schema: IndexMap::from([
                ("organization".into(), organization),
                ("member".into(), member),
            ]),
            ..Default::default()
        }
    }

    impl Fixture {
        async fn new() -> Self {
            let it = super::super::kit_with(plugin_options(), |options| {
                super::super::verify_everyone(options);
                options.user.model.model_name = Some("users".into());
            })
            .await;
            let organization = it.organization("test").await;
            Self { it, organization }
        }

        fn owner(&self) -> &Person {
            &self.it.owner
        }

        async fn full(&self) -> Value {
            self.it.full(self.owner(), &self.organization).await
        }

        async fn member(&self, email: &str, role: &str) -> Person {
            self.it.member(&self.organization, email, role).await
        }

        async fn update(&self, data: Value) -> TestResponse {
            let body = json!({ "organizationId": self.organization, "data": data });
            self.it.post(self.owner(), "update", body).await
        }

        async fn update_role(&self, member: &str, role: Value) -> TestResponse {
            let (who, organization) = (self.owner(), &self.organization);
            self.it.update_role(who, organization, member, role).await
        }

        async fn invite(&self, who: &Person, email: &str, role: Value) -> TestResponse {
            self.it.invite(who, &self.organization, email, role).await
        }

        async fn remove(&self, member: &str) -> TestResponse {
            let body = json!({
                "organizationId": self.organization,
                "memberIdOrEmail": member,
            });
            self.it.post(self.owner(), "remove-member", body).await
        }

        /// The id of the membership of the owner.
        async fn own_membership(&self) -> String {
            id(with_role(&self.full().await, "owner"))
        }
    }

    #[test]
    fn defines_organizations_before_their_roles() {
        let options = with_dynamic_access_control();
        assert!(position(&options, "organization") < position(&options, "organizationRole"));
    }

    #[test]
    fn adds_the_active_team_with_dynamic_access_control_and_teams() {
        let options = OrganizationOptions {
            dynamic_access_control: with_dynamic_access_control().dynamic_access_control,
            ..with_teams()
        };
        let schema = organization(options).schema().unwrap();
        for table in ["team", "teamMember", "organizationRole"] {
            assert!(schema.contains_key(table), "{table}");
        }
        for column in ["activeOrganizationId", "activeTeamId"] {
            let field = &schema["session"].fields[column];
            assert_eq!(field.field_type, DBFieldAttribute::string().field_type);
            assert_eq!(field.required, Some(false));
            assert_eq!(field.input, Some(false));
        }
    }

    #[tokio::test]
    async fn creates_an_organization() {
        let it = Fixture::new().await;
        let body = json!({ "name": "new", "slug": "new", "metadata": { "test": "test" } });
        let created = ok(it.it.post(it.owner(), "create", body).await);
        assert_eq!(created["name"], "new");
        assert_eq!(created["metadata"], json!({ "test": "test" }));
        assert_eq!(count(&created["members"]), 1);
        assert_eq!(created["members"][0]["role"], "owner");
        let session = it.it.session(it.owner()).await;
        assert_eq!(session["activeOrganizationId"], created["id"]);
    }

    #[tokio::test]
    async fn checks_whether_a_slug_is_available() {
        let it = Fixture::new().await;
        let check = async |slug: &str| {
            let body = json!({ "slug": slug });
            it.it.post(it.owner(), "check-slug", body).await
        };
        assert_eq!(ok(check("unused-slug").await)["status"], true);
        let response = check("test").await;
        assert_error(&response, 400, "ORGANIZATION_SLUG_ALREADY_TAKEN");
    }

    /// Checks that an organization with this name and slug is refused.
    async fn assert_create_fails(name: &str, slug: &str) {
        let it = Fixture::new().await;
        let body = json!({ "name": name, "slug": slug });
        let response = it.it.post(it.owner(), "create", body).await;
        assert_error(&response, 400, "VALIDATION_ERROR");
    }

    #[tokio::test]
    async fn refuses_to_create_one_with_an_empty_slug() {
        assert_create_fails("test-empty-slug", "").await;
    }

    #[tokio::test]
    async fn refuses_to_create_one_with_an_empty_name() {
        assert_create_fails("", "test-empty-name").await;
    }

    #[tokio::test]
    async fn creates_an_organization_as_server_code_without_a_session() {
        let it = Fixture::new().await;
        let body = json!({ "name": "test2", "slug": "test2", "userId": it.owner().id });
        let created = it.it.server("createOrganization", body).await.unwrap();
        assert_eq!(created["name"], "test2");
        assert_eq!(count(&created["members"]), 1);
        assert_eq!(created["members"][0]["role"], "owner");
        assert_eq!(created["members"][0]["userId"], it.owner().id);
    }

    #[tokio::test]
    async fn lists_organizations() {
        let it = Fixture::new().await;
        it.it.organization("test2").await;
        let other = it.it.person("other@test.com").await;
        it.it.create(&other, "test3").await;
        let list = ok(it.it.get(it.owner(), "list", &[]).await);
        assert_eq!(count(&list), 2);
    }

    #[tokio::test]
    async fn updates_an_organization() {
        let it = Fixture::new().await;
        let updated = ok(it.update(json!({ "name": "test2" })).await);
        assert_eq!(updated["name"], "test2");
    }

    #[tokio::test]
    async fn refuses_to_update_to_a_slug_that_is_taken() {
        let it = Fixture::new().await;
        it.it.organization("test2").await;
        let response = it.update(json!({ "slug": "test2" })).await;
        assert_error(&response, 400, "ORGANIZATION_SLUG_ALREADY_TAKEN");
        // Its own slug is fine.
        ok(it.update(json!({ "slug": "test" })).await);
    }

    #[tokio::test]
    async fn updates_metadata() {
        let it = Fixture::new().await;
        let updated = it.update(json!({ "metadata": { "test": "test2" } })).await;
        assert_eq!(ok(updated)["metadata"]["test"], "test2");
    }

    #[tokio::test]
    async fn updates_metadata_with_a_constructor_key() {
        let it = Fixture::new().await;
        let metadata = json!({ "constructor": "acme" });
        let updated = it.update(json!({ "metadata": metadata })).await;
        assert_eq!(ok(updated)["metadata"], metadata);
    }

    #[tokio::test]
    async fn refuses_to_update_to_an_empty_slug() {
        let it = Fixture::new().await;
        assert_eq!(it.update(json!({ "slug": "" })).await.status(), 400);
    }

    #[tokio::test]
    async fn refuses_to_update_to_an_empty_name() {
        let it = Fixture::new().await;
        assert_eq!(it.update(json!({ "name": "" })).await.status(), 400);
    }

    #[tokio::test]
    async fn activates_an_organization() {
        let it = Fixture::new().await;
        it.it.organization("test2").await;
        let body = json!({ "organizationId": it.organization });
        let active = ok(it.it.post(it.owner(), "set-active", body).await);
        assert_eq!(id(&active), it.organization);
        let session = it.it.session(it.owner()).await;
        assert_eq!(session["activeOrganizationId"], it.organization);
    }

    #[tokio::test]
    async fn activates_an_organization_by_slug() {
        let it = Fixture::new().await;
        it.it.organization("test2").await;
        let body = json!({ "organizationSlug": "test" });
        ok(it.it.post(it.owner(), "set-active", body).await);
        let session = it.it.session(it.owner()).await;
        assert_eq!(session["activeOrganizationId"], it.organization);
    }

    #[tokio::test]
    async fn gets_the_full_active_organization_directly() {
        let it = Fixture::new().await;
        let full = it.it.ask(it.owner(), "getFullOrganization", &[]).await;
        let full = full.unwrap();
        assert_eq!(id(&full), it.organization);
        assert_eq!(count(&full["members"]), 1);
    }

    #[tokio::test]
    async fn gets_a_full_organization_by_slug_directly() {
        let it = Fixture::new().await;
        it.it.organization("test2").await;
        let query = [("organizationSlug", "test")];
        let full = it.it.ask(it.owner(), "getFullOrganization", &query).await;
        let full = full.unwrap();
        assert_eq!(id(&full), it.organization);
        assert_eq!(count(&full["members"]), 1);
    }

    #[tokio::test]
    async fn invites_users_with_each_role() {
        let it = Fixture::new().await;
        for role in ["owner", "admin", "member"] {
            let email = format!("{role}@test.com");
            let invitation = ok(it.invite(it.owner(), &email, role.into()).await);
            assert_eq!(invitation["email"], email);
            assert_eq!(invitation["role"], role);
            let person = it.it.person(&email).await;
            let missing = it.it.accept(&person, "123").await;
            assert_eq!(missing.status(), 400);
            // Someone else cannot accept it.
            let refused = it.it.accept(it.owner(), &id(&invitation)).await;
            assert_eq!(refused.status(), 403);
            let accepted = ok(it.it.accept(&person, &id(&invitation)).await);
            assert_eq!(accepted["invitation"]["status"], "accepted");
            let session = it.it.session(&person).await;
            assert_eq!(session["activeOrganizationId"], it.organization);
        }
    }

    #[tokio::test]
    async fn creates_an_invitation_with_several_roles() {
        let it = Fixture::new().await;
        let roles = json!(["admin", "member"]);
        let invitation = ok(it.invite(it.owner(), "test5@test.com", roles).await);
        assert_eq!(invitation["role"], "admin,member");
    }

    #[tokio::test]
    async fn does_not_invite_anyone_twice_whatever_the_case_of_the_email() {
        let it = Fixture::new().await;
        let email = "someone@email.com";
        let assert_refused = async |code: &str| {
            for email in [email.to_owned(), email.to_uppercase()] {
                let response = it.invite(it.owner(), &email, "member".into()).await;
                assert_error(&response, 400, code);
            }
        };
        let invitation = ok(it.invite(it.owner(), email, "member".into()).await);
        assert_eq!(invitation["email"], email);
        let created = field(&invitation, "createdAt");
        assert!(chrono::DateTime::parse_from_rfc3339(&created).is_ok());
        assert_refused("USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION").await;
        let person = it.it.person(email).await;
        ok(it.it.accept(&person, &id(&invitation)).await);
        assert_refused("USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION").await;
    }

    #[tokio::test]
    async fn accepts_an_invitation_whose_email_had_another_case() {
        let it = Fixture::new().await;
        let email = "Test.User@Example.COM";
        let lower = email.to_lowercase();
        let invitation = ok(it.invite(it.owner(), email, "member".into()).await);
        assert_eq!(invitation["email"], lower);
        let person = it.it.person(&lower).await;
        let list = ok(it.it.get(&person, "list-user-invitations", &[]).await);
        assert_eq!(ids(&list), [id(&invitation)]);
        let accepted = ok(it.it.accept(&person, &id(&invitation)).await);
        assert_eq!(accepted["invitation"]["status"], "accepted");
    }

    #[tokio::test]
    async fn gets_the_active_member() {
        let it = Fixture::new().await;
        let member = ok(it.it.get(it.owner(), "get-active-member", &[]).await);
        assert_eq!(member["role"], "owner");
        assert_eq!(member["userId"], it.owner().id);
    }

    #[tokio::test]
    async fn updates_the_role_of_a_member() {
        let it = Fixture::new().await;
        it.member("member@test.com", "member").await;
        let member = id(with_role(&it.full().await, "member"));
        let updated = ok(it.update_role(&member, "admin".into()).await);
        assert_eq!(updated["role"], "admin");
    }

    #[tokio::test]
    async fn sets_several_roles() {
        let it = Fixture::new().await;
        it.member("member@test.com", "member").await;
        let member = id(with_role(&it.full().await, "member"));
        let updated = ok(it.update_role(&member, json!(["member", "admin"])).await);
        assert_eq!(updated["role"], "member,admin");
    }

    #[tokio::test]
    async fn sets_several_roles_of_someone_with_several_roles() {
        let it = Fixture::new().await;
        it.member("second@test.com", "owner").await;
        let query = [("organizationId", it.organization.as_str())];
        let own = ok(it.it.get(it.owner(), "get-active-member", &query).await);
        let steps = [
            (json!(["owner", "admin"]), "owner,admin"),
            (json!(["owner"]), "owner"),
            (json!(["admin"]), "admin"),
        ];
        for (roles, expected) in steps {
            let updated = ok(it.update_role(&id(&own), roles).await);
            assert_eq!(updated["role"], expected);
        }
    }

    #[tokio::test]
    async fn does_not_let_others_invite_someone_with_the_creator_role() {
        let it = Fixture::new().await;
        let admin = it.member("test3@test.com", "admin").await;
        let response = it.invite(&admin, "new@test.com", "owner".into()).await;
        let code = "YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE";
        assert_error(&response, 403, code);
    }

    #[tokio::test]
    async fn lets_an_owner_with_several_roles_invite_owners() {
        let it = Fixture::new().await;
        let own = it.own_membership().await;
        let updated = ok(it.update_role(&own, json!(["owner", "admin"])).await);
        assert_eq!(updated["role"], "owner,admin");
        let invitation = it.invite(it.owner(), "new@test.com", "owner".into()).await;
        assert_eq!(ok(invitation)["role"], "owner");
    }

    #[tokio::test]
    async fn lets_members_leave() {
        let it = Fixture::new().await;
        let person = it.member("leave@org.com", "admin").await;
        let body = json!({ "organizationId": it.organization });
        let left = ok(it.it.post(&person, "leave", body).await);
        assert_eq!(left["userId"], person.id);
        assert_eq!(count(&it.full().await["members"]), 1);
    }

    #[tokio::test]
    async fn does_not_let_others_update_the_role_of_an_owner() {
        let it = Fixture::new().await;
        let admin = it.member("admin@test.com", "admin").await;
        let owner = it.own_membership().await;
        let response = it
            .it
            .update_role(&admin, &it.organization, &owner, "admin".into());
        assert_eq!(response.await.status(), 403);
    }

    #[tokio::test]
    async fn removes_a_member() {
        let it = Fixture::new().await;
        it.member("admin@test.com", "admin").await;
        it.member("member@test.com", "member").await;
        assert_eq!(count(&it.full().await["members"]), 3);
        ok(it.remove("admin@test.com").await);
        assert_eq!(count(&it.full().await["members"]), 2);
    }

    #[tokio::test]
    async fn does_not_remove_the_last_owner() {
        let it = Fixture::new().await;
        it.member("admin@test.com", "admin").await;
        let owner = it.own_membership().await;
        for role in [json!(["owner"]), json!(["owner", "admin"])] {
            ok(it.update_role(&owner, role).await);
            let response = it.remove(&owner).await;
            let code = "YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER";
            assert_error(&response, 400, code);
        }
    }

    #[tokio::test]
    async fn validates_permissions() {
        let it = Fixture::new().await;
        let permissions = [
            json!({ "member": ["update"] }),
            json!({ "member": ["update"], "invitation": ["create"] }),
        ];
        for permissions in permissions {
            let body = json!({ "permissions": permissions });
            let result = ok(it.it.post(it.owner(), "has-permission", body).await);
            assert_eq!(result["success"], true);
        }
    }

    #[tokio::test]
    async fn does_not_let_outsiders_delete_an_organization() {
        let it = Fixture::new().await;
        let outsider = it.it.person("nonmember@test.com").await;
        let body = json!({ "organizationId": it.organization });
        let response = it.it.post(&outsider, "delete", body).await;
        assert_error(&response, 400, "USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION");
    }

    #[tokio::test]
    async fn deletes_an_organization() {
        let it = Fixture::new().await;
        it.member("member@test.com", "member").await;
        ok(it.invite(it.owner(), "new@test.com", "member".into()).await);
        let body = json!({ "organizationId": it.organization });
        ok(it.it.post(it.owner(), "delete", body).await);
        for table in ["organization", "member", "invitation"] {
            assert!(rows(&it.it, table, []).await.is_empty(), "{table}");
        }
        let query = [("organizationId", it.organization.as_str())];
        let response = it.it.get(it.owner(), "get-full-organization", &query).await;
        assert_error(&response, 400, "ORGANIZATION_NOT_FOUND");
    }

    #[tokio::test]
    async fn has_server_side_methods() {
        let it = Fixture::new().await;
        for name in ["createOrganization", "getInvitation"] {
            let endpoints = it.it.auth.api().endpoints();
            assert!(endpoints.contains_key(name), "{name}");
        }
    }

    /// Adds someone with this role as server code, and checks what is stored.
    async fn assert_adds(role: Value, expected: &str) {
        let it = Fixture::new().await;
        let person = it.it.person("new-member@email.com").await;
        let member = it.it.add(&it.organization, &person, role).await.unwrap();
        assert_eq!(member["role"], expected);
        assert_eq!(member["userId"], person.id);
    }

    #[tokio::test]
    async fn adds_a_member_as_server_code() {
        assert_adds("admin".into(), "admin").await;
    }

    #[tokio::test]
    async fn adds_a_member_with_several_roles_as_server_code() {
        assert_adds(json!(["admin", "member"]), "admin,member").await;
    }

    #[tokio::test]
    async fn respects_the_membership_limit() {
        let it = Fixture::new().await;
        // Invitations do not count until they are accepted.
        let late = "late@email.com";
        let invitation = id(&ok(it.invite(it.owner(), late, "member".into()).await));
        for i in 1..=5 {
            it.member(&format!("user{i}@email.com"), "admin").await;
        }
        let code = "ORGANIZATION_MEMBERSHIP_LIMIT_REACHED";
        let person = it.it.person(late).await;
        let result = it.it.add(&it.organization, &person, "admin".into()).await;
        assert_eq!(api_error(result).code(), Some(code));
        let response = it.it.accept(&person, &invitation).await;
        assert_error(&response, 403, code);
        assert_eq!(count(&it.full().await["members"]), 6);
    }

    #[tokio::test]
    async fn respects_a_membership_limit_that_depends_on_the_organization() {
        let limit = AsyncCallback::from_async(|args: MembershipLimitArgs| async move {
            let is_limited = args.organization.name().contains("limit");
            Ok(if is_limited { 2 } else { 100 })
        });
        let it = kit(OrganizationOptions {
            membership_limit: Some(Limit::Dynamic(limit)),
            ..Default::default()
        })
        .await;
        let organization = it.organization("test-membership-limit-func").await;
        it.member(&organization, "user1@email.com", "admin").await;
        let person = it.person("user2@email.com").await;
        let error = api_error(it.add(&organization, &person, "admin".into()).await);
        let code = "ORGANIZATION_MEMBERSHIP_LIMIT_REACHED";
        assert_eq!(error.code(), Some(code));
        let full = it.full(&it.owner, &organization).await;
        assert_eq!(count(&full["members"]), 2);
    }

    #[tokio::test]
    async fn lists_the_invitations_of_an_organization() {
        let it = Fixture::new().await;
        let admin = it.member("admin@test.com", "admin").await;
        for (email, role) in [("a@test.com", "member"), ("b@test.com", "owner")] {
            ok(it.invite(it.owner(), email, role.into()).await);
        }
        let query = [("organizationId", it.organization.as_str())];
        // Only owners see the invitation of another owner.
        for (who, expected) in [(it.owner(), 2), (&admin, 1)] {
            let list = ok(it.it.get(who, "list-invitations", &query).await);
            assert_eq!(count(&list), expected);
        }
    }

    #[tokio::test]
    async fn lists_the_invitations_of_a_user() {
        let it = Fixture::new().await;
        let person = it.it.person("invited@email.com").await;
        let invitation = it.invite(it.owner(), &person.email, "member".into()).await;
        ok(it
            .invite(it.owner(), "other@email.com", "member".into())
            .await);
        let list = ok(it.it.get(&person, "list-user-invitations", &[]).await);
        assert_eq!(ids(&list), [id(&ok(invitation))]);
        assert_eq!(list[0]["organizationName"], "test");
    }

    #[tokio::test]
    async fn lists_the_invitations_of_a_user_as_server_code() {
        let it = Fixture::new().await;
        let email = "invited@email.com";
        ok(it.invite(it.owner(), email, "member".into()).await);
        ok(it
            .invite(it.owner(), "other@email.com", "member".into())
            .await);
        for email in [email.to_owned(), email.to_uppercase()] {
            let input = better_auth::api::ApiInput::new().query("email", email);
            let list = it.it.test.call("listUserInvitations", input).await;
            assert_eq!(count(&list.unwrap().into_json()), 1);
        }
    }
}

mod invitation_expiration_and_filtering {
    use super::*;

    async fn setup() -> (Kit, Person) {
        let it = kit(OrganizationOptions {
            invitation_expires_in: Some(60),
            send_invitation_email: ignore(),
            ..Default::default()
        })
        .await;
        let invited = it.person("invited@email.com").await;
        (it, invited)
    }

    /// Invites someone to a new organization.
    async fn invite(it: &Kit, slug: &str, who: &Person) -> String {
        let organization = it.organization(slug).await;
        let invitation = it.invite(&it.owner, &organization, &who.email, "member".into());
        id(&ok(invitation.await))
    }

    async fn reject(it: &Kit, who: &Person, invitation: &str) -> Value {
        let body = json!({ "invitationId": invitation });
        ok(it.post(who, "reject-invitation", body).await)
    }

    async fn list(it: &Kit, who: &Person) -> Value {
        ok(it.get(who, "list-user-invitations", &[]).await)
    }

    #[tokio::test]
    async fn rejects_an_expired_invitation() {
        let (it, invited) = setup().await;
        let invitation = invite(&it, "org", &invited).await;
        pass(&it, &["invitation"], 61).await;
        // It is too late to accept it.
        let response = it.accept(&invited, &invitation).await;
        assert_error(&response, 400, "INVITATION_NOT_FOUND");
        let rejected = reject(&it, &invited, &invitation).await;
        assert_eq!(rejected["invitation"]["status"], "rejected");
    }

    #[tokio::test]
    async fn only_lists_the_pending_invitations_of_a_user() {
        let (it, invited) = setup().await;
        let first = invite(&it, "org1", &invited).await;
        let second = invite(&it, "org2", &invited).await;
        ok(it.accept(&invited, &first).await);
        let list = list(&it, &invited).await;
        assert_eq!(ids(&list), [second]);
        assert_eq!(list[0]["status"], "pending");
    }

    #[tokio::test]
    async fn does_not_list_rejected_invitations() {
        let (it, invited) = setup().await;
        let invitation = invite(&it, "org", &invited).await;
        reject(&it, &invited, &invitation).await;
        assert_eq!(list(&it, &invited).await, json!([]));
    }
}

mod access_control {
    use std::sync::Arc;

    use better_auth_access::Subset;
    use better_auth_core::context::AuthEndpointContext;
    use better_auth_plugins_org::organization::{PermissionCheck, has_permission};

    use super::*;

    fn plugin_options() -> OrganizationOptions {
        let mut all = statements! {
            "project" => ["create", "read", "update", "delete"],
            "sales" => ["create", "read", "update", "delete"],
        };
        all.extend(default_statements());
        let ac = AccessControl::new(all.clone());
        let admin = statements! {
            "project" => ["create", "read"],
            "sales" => ["create", "read"],
        };
        let member = statements! { "project" => ["read"], "sales" => ["read"] };
        let roles = IndexMap::from([
            ("admin".to_owned(), extended(&ac, &admin_ac(), admin)),
            ("member".to_owned(), extended(&ac, &member_ac(), member)),
            ("owner".to_owned(), ac.new_role(all)),
        ]);
        OrganizationOptions {
            ac: Some(ac),
            roles: Some(roles),
            ..with_dynamic_access_control()
        }
    }

    /// `checkRolePermission` of the client, which knows only the options.
    async fn check(it: &Kit, role: &str, permissions: Subset) -> bool {
        let context = AuthEndpointContext::new(it.auth.context().await.unwrap());
        let check = PermissionCheck {
            organization_id: "",
            role,
            options: &Arc::new(plugin_options()),
            permissions: Some(&permissions),
            allow_creator_all_permissions: false,
            use_memory_cache: false,
        };
        has_permission(check, &context).await.unwrap()
    }

    #[tokio::test]
    async fn permits_what_a_role_has() {
        let it = kit(plugin_options()).await;
        let organization = it.organization("test").await;
        assert!(check(&it, "admin", statements! { "project" => ["create"] }).await);
        let create = json!({ "project": ["create"] });
        assert!(it.permits(&it.owner, &organization, create).await);
    }

    #[tokio::test]
    async fn refuses_what_a_role_does_not_have() {
        let it = kit(plugin_options()).await;
        assert!(!check(&it, "admin", statements! { "project" => ["delete"] }).await);
    }

    #[tokio::test]
    async fn refuses_a_request_of_which_a_role_only_has_a_part() {
        let it = kit(plugin_options()).await;
        let some = statements! { "project" => ["read"], "sales" => ["delete"] };
        assert!(!check(&it, "admin", some).await);
    }
}

/// Roles in the database add to the built-in role with the same name.
mod dynamic_access_control_with_built_in_roles {
    use super::*;

    /// An organization that gives owners these additional permissions.
    async fn setup(permission: Value) -> (Kit, String) {
        let mut all = default_statements();
        all.extend(statements! { "sales" => ["create", "read", "update", "delete"] });
        let roles = [
            ("owner".to_owned(), owner_ac()),
            ("admin".to_owned(), admin_ac()),
            ("member".to_owned(), member_ac()),
        ];
        let it = kit(OrganizationOptions {
            ac: Some(AccessControl::new(all)),
            roles: Some(IndexMap::from(roles)),
            ..with_dynamic_access_control()
        })
        .await;
        let organization = it.organization("test-dac").await;
        let role = record! {
            "organizationId" => organization.as_str(),
            "role" => "owner",
            "permission" => permission.to_string(),
            "createdAt" => chrono::Utc::now(),
        };
        it.insert("organizationRole", role).await;
        (it, organization)
    }

    async fn assert_permits(it: &Kit, organization: &str, resource: &str, action: &str) {
        let permissions = json!({ resource: [action] });
        assert!(it.permits(&it.owner, organization, permissions).await);
    }

    #[tokio::test]
    async fn merges_the_permissions() {
        let permission = json!({ "sales": ["create", "read", "delete"] });
        let (it, organization) = setup(permission).await;
        assert_permits(&it, &organization, "sales", "delete").await;
        assert_permits(&it, &organization, "organization", "delete").await;
        let update = json!({ "sales": ["update"] });
        assert!(!it.permits(&it.owner, &organization, update).await);
    }

    #[tokio::test]
    async fn keeps_the_other_built_in_actions_of_the_same_resource() {
        let permission = json!({ "organization": ["update"] });
        let (it, organization) = setup(permission).await;
        assert_permits(&it, &organization, "organization", "update").await;
        assert_permits(&it, &organization, "organization", "delete").await;
    }
}

mod inviting_again {
    use better_auth_plugins_org::organization::InvitationLimitArgs;

    use super::*;

    struct Fixture {
        it: Kit,
        organization: String,
    }

    impl Fixture {
        async fn new(options: OrganizationOptions) -> Self {
            let it = unverified(options).await;
            let organization = it.organization("test").await;
            Self { it, organization }
        }

        async fn invite(&self, email: &str, resend: bool) -> TestResponse {
            let body = json!({
                "organizationId": self.organization,
                "email": email,
                "role": "member",
                "resend": resend,
            });
            self.it.post(&self.it.owner, "invite-member", body).await
        }

        /// How many invitations have this status.
        async fn count(&self, status: &str) -> usize {
            let list = ok(self.it.get(&self.it.owner, "list-invitations", &[]).await);
            let mut list = list.as_array().unwrap().clone();
            list.retain(|invitation| invitation["status"] == status);
            list.len()
        }
    }

    fn with_limit(limit: Limit<InvitationLimitArgs>) -> OrganizationOptions {
        OrganizationOptions {
            invitation_limit: Some(limit),
            send_invitation_email: ignore(),
            ..Default::default()
        }
    }

    fn canceling() -> OrganizationOptions {
        OrganizationOptions {
            cancel_pending_invitations_on_re_invite: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn invites_a_member() {
        let it = Fixture::new(with_limit(1.into())).await;
        let invitation = ok(it.invite("test6@test.com", false).await);
        assert_eq!(invitation["status"], "pending");
    }

    #[tokio::test]
    async fn fails_when_the_invitation_limit_is_reached() {
        let it = Fixture::new(with_limit(1.into())).await;
        ok(it.invite("test6@test.com", false).await);
        let response = it.invite("test7@test.com", false).await;
        assert_error(&response, 403, "INVITATION_LIMIT_REACHED");
    }

    #[tokio::test]
    async fn fails_when_a_custom_invitation_limit_is_reached() {
        let none = AsyncCallback::from_async(|_| async { Ok(0) });
        let it = Fixture::new(with_limit(Limit::Dynamic(none))).await;
        let response = it.invite("test8@test.com", false).await;
        assert_error(&response, 403, "INVITATION_LIMIT_REACHED");
    }

    #[tokio::test]
    async fn cancels_the_pending_invitation() {
        let it = Fixture::new(canceling()).await;
        for resend in [false, true] {
            let invitation = ok(it.invite("test9@test.com", resend).await);
            assert_eq!(invitation["status"], "pending");
        }
        assert_eq!(it.count("pending").await, 1);
    }

    #[tokio::test]
    async fn replaces_the_pending_invitation_without_resend() {
        let it = Fixture::new(canceling()).await;
        let first = ok(it.invite("test9b@test.com", false).await);
        let second = ok(it.invite("test9b@test.com", false).await);
        assert_eq!(second["status"], "pending");
        assert_ne!(first["id"], second["id"]);
        assert_eq!(it.count("pending").await, 1);
        assert_eq!(it.count("canceled").await, 1);
    }

    #[tokio::test]
    async fn fails_unless_pending_invitations_are_canceled() {
        let it = Fixture::new(OrganizationOptions::default()).await;
        ok(it.invite("test9c@test.com", false).await);
        let response = it.invite("test9c@test.com", false).await;
        let code = "USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION";
        assert_error(&response, 400, code);
    }

    #[tokio::test]
    async fn reuses_the_pending_invitation_with_resend() {
        let it = Fixture::new(OrganizationOptions {
            send_invitation_email: ignore(),
            ..Default::default()
        })
        .await;
        let first = ok(it.invite("test10@test.com", false).await);
        let second = ok(it.invite("test10@test.com", true).await);
        assert_eq!(second["status"], "pending");
        assert_eq!(first["id"], second["id"]);
        assert_eq!(it.count("pending").await, 1);
    }
}

mod owners_update_roles {
    use better_auth_core::error::Result;

    use super::*;

    struct Fixture {
        it: Kit,
        organization: String,
        /// The membership of the owner.
        membership: String,
    }

    impl Fixture {
        async fn new() -> Self {
            let ac = AccessControl::new(statements! { "custom" => ["custom"] });
            let custom = ac.new_role(statements! { "custom" => ["custom"] });
            let roles = [
                ("custom".to_owned(), custom),
                ("owner".to_owned(), owner_ac()),
            ];
            let it = unverified(OrganizationOptions {
                ac: Some(ac),
                roles: Some(IndexMap::from(roles)),
                ..Default::default()
            })
            .await;
            let organization = it.create(&it.owner, "org").await;
            Self {
                it,
                membership: id(&organization["members"][0]),
                organization: id(&organization),
            }
        }

        async fn update(&self, member: &str, role: Value) -> Result<Value> {
            let body = json!({
                "organizationId": self.organization,
                "memberId": member,
                "role": role,
            });
            self.it.call(&self.it.owner, "updateMemberRole", body).await
        }

        async fn assert_has_custom_role(&self, who: &Person) {
            let custom = json!({ "custom": ["custom"] });
            assert!(self.it.permits(who, &self.organization, custom).await);
        }
    }

    #[tokio::test]
    async fn gives_a_custom_role_to_a_user() {
        let it = Fixture::new().await;
        let person = it.it.person("user@email.com").await;
        let member = it.it.add(&it.organization, &person, json!([])).await;
        let member = id(&member.unwrap());
        let updated = it.update(&member, json!(["custom", "owner"])).await;
        updated.unwrap();
        it.assert_has_custom_role(&person).await;
    }

    #[tokio::test]
    async fn gives_a_custom_role_to_the_owner() {
        let it = Fixture::new().await;
        let updated = it.update(&it.membership, json!(["owner", "custom"])).await;
        updated.unwrap();
        it.assert_has_custom_role(&it.it.owner).await;
    }

    #[tokio::test]
    async fn lets_one_of_several_owners_give_up_the_role() {
        let it = Fixture::new().await;
        it.it
            .member(&it.organization, "second-owner@email.com", "owner")
            .await;
        let updated = it.update(&it.membership, json!(["custom"])).await;
        assert_eq!(updated.unwrap()["role"], "custom");
    }

    #[tokio::test]
    async fn does_not_let_the_only_owner_give_up_the_role() {
        let it = Fixture::new().await;
        let updated = it.update(&it.membership, json!(["owner", "custom"])).await;
        assert_eq!(updated.unwrap()["role"], "owner,custom");
        let error = api_error(it.update(&it.membership, json!(["custom"])).await);
        assert_eq!(error.status_code(), 400);
        let code = "YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER";
        assert_eq!(error.code(), Some(code));
        let query = [("organizationId", it.organization.as_str())];
        let kept = it.it.ask(&it.it.owner, "getActiveMemberRole", &query).await;
        assert_eq!(kept.unwrap()["role"], "owner,custom");
    }
}

/// Upstream compares the types, which also promise the members and invitations.
/// Those are only there in the full organization.
#[tokio::test]
async fn returns_the_active_organization_as_part_of_the_full_one() {
    let it = unverified(OrganizationOptions::default()).await;
    let organization = it.organization("test").await;
    let body = json!({ "organizationId": organization });
    let active = ok(it.post(&it.owner, "set-active", body).await);
    assert_eq!(id(&active), organization);
    assert_matches(&it.full(&it.owner, &organization).await, &active);
}

/// Adds fields to some tables, by the name of the table.
fn with_fields(tables: impl IntoIterator<Item = (&'static str, DBFields)>) -> OrganizationOptions {
    let tables = tables.into_iter().map(|(table, fields)| {
        let model = ModelOptions {
            additional_fields: fields,
            ..Default::default()
        };
        (table.to_owned(), model)
    });
    OrganizationOptions {
        schema: tables.collect(),
        ..with_teams()
    }
}

/// Checks a field in the database.
async fn assert_stored(it: &Kit, model: &str, row: &str, column: &str, expected: &str) {
    let row: DbRecord = it.row(model, row).await.expect("the row exists");
    assert_eq!(text(&row, column), expected);
}

mod additional_fields {
    use super::super::browser::{Browser, wait_for};
    use super::*;

    /// A required field, an optional one, and one that is no input.
    fn fields(prefix: &str) -> DBFields {
        let name = |name: &str| format!("{prefix}{name}");
        let optional = DBFieldAttribute::string().required(false);
        DBFields::from([
            (name("RequiredField"), DBFieldAttribute::string()),
            (name("OptionalField"), optional.clone()),
            (name("HiddenField"), optional.input(false)),
        ])
    }

    struct Fixture {
        it: Kit,
        created: Value,
        organization: String,
    }

    const ORGANIZATION: &str = "someRequiredField";

    impl Fixture {
        async fn new() -> Self {
            let tables = [
                ("organization", "some"),
                ("member", "member"),
                ("team", "team"),
                ("invitation", "invitation"),
            ];
            let tables = tables.map(|(table, prefix)| (table, fields(prefix)));
            let it = super::super::kit_with(with_fields(tables), |options| {
                super::super::verify_everyone(options);
                // Creators get no required member fields, which only a database
                // without constraints accepts, like the one upstream.
                super::memory(options);
            })
            .await;
            let body = json!({
                "name": "test",
                "slug": "test",
                "someRequiredField": "hey",
                "someOptionalField": "hey",
            });
            let created = it.call(&it.owner, "createOrganization", body).await;
            let created = created.unwrap();
            Self {
                organization: id(&created),
                it,
                created,
            }
        }

        fn owner(&self) -> &Person {
            &self.it.owner
        }

        async fn update(&self) -> Value {
            let body = json!({
                "organizationId": self.organization,
                "data": { "someRequiredField": "hey2" },
            });
            let updated = self.it.call(self.owner(), "updateOrganization", body).await;
            updated.unwrap()
        }

        /// Adds a member with the member fields.
        async fn add_member(&self) -> (Person, Value) {
            let person = self.it.person("new-member-for-org@email.com").await;
            let body = json!({
                "organizationId": self.organization,
                "userId": person.id,
                "role": "member",
                "memberRequiredField": "hey",
                "memberOptionalField": "hey2",
            });
            let member = self.it.server("addMember", body).await.unwrap();
            (person, member)
        }

        /// Invites someone with the invitation fields.
        async fn invite(&self) -> (Person, Value) {
            let person = self.it.person("test-user-email-12333@test.com").await;
            let body = json!({
                "email": person.email,
                "role": "member",
                "organizationId": self.organization,
                "invitationRequiredField": "hey",
                "invitationOptionalField": "hey2",
            });
            let invitation = self.it.call(self.owner(), "createInvitation", body).await;
            (person, invitation.unwrap())
        }

        async fn create_team(&self) -> Value {
            let body = json!({
                "name": "test",
                "teamRequiredField": "hey",
                "teamOptionalField": "hey2",
                "organizationId": self.organization,
            });
            let team = self.it.call(self.owner(), "createTeam", body).await;
            team.unwrap()
        }
    }

    /// Checks that a hidden field has no value.
    #[track_caller]
    fn assert_unset(value: &Value, name: &str) {
        assert_eq!(value[name], Value::Null);
    }

    #[tokio::test]
    async fn keeps_the_team_endpoints() {
        let it = Fixture::new().await;
        assert!(it.it.auth.api().endpoints().contains_key("createTeam"));
    }

    #[tokio::test]
    async fn validates_the_fields_of_an_organization() {
        let it = Fixture::new().await;
        let mut body = json!({ "name": "test2", "slug": "test2" });
        for invalid in [Value::Null, json!(1)] {
            body[ORGANIZATION] = invalid;
            let response = it.it.post(it.owner(), "create", body.clone()).await;
            assert_error(&response, 400, "VALIDATION_ERROR");
        }
        body[ORGANIZATION] = "hey".into();
        ok(it.it.post(it.owner(), "create", body).await);
    }

    #[tokio::test]
    async fn creates_an_organization() {
        let it = Fixture::new().await;
        assert_eq!(it.created["someRequiredField"], "hey");
        assert_eq!(it.created["someOptionalField"], "hey");
        assert_unset(&it.created, "someHiddenField");
        assert_stored(
            &it.it,
            "organization",
            &it.organization,
            ORGANIZATION,
            "hey",
        )
        .await;
    }

    #[tokio::test]
    async fn updates_an_organization() {
        let it = Fixture::new().await;
        assert_eq!(it.update().await["someRequiredField"], "hey2");
        assert_stored(
            &it.it,
            "organization",
            &it.organization,
            ORGANIZATION,
            "hey2",
        )
        .await;
    }

    #[tokio::test]
    async fn lists_organizations() {
        let it = Fixture::new().await;
        let list = it.it.ask(it.owner(), "listOrganizations", &[]).await;
        let list = list.unwrap();
        assert_eq!(count(&list), 1);
        assert_eq!(list[0]["someRequiredField"], "hey");
        assert_eq!(list[0]["someOptionalField"], "hey");
        assert_unset(&list[0], "someHiddenField");
    }

    #[tokio::test]
    async fn lists_organizations_in_the_client() {
        let it = Fixture::new().await;
        it.update().await;
        let browser = Browser::new(&it.it, it.owner().headers.clone());
        let state = wait_for(&browser.atom("listOrganizations"), |_| true).await;
        assert!(state.error.is_none());
        let list = state.data.unwrap();
        assert_eq!(count(&list), 1);
        assert_eq!(list[0]["someRequiredField"], "hey2");
        assert_eq!(list[0]["someOptionalField"], "hey");
        assert_unset(&list[0], "someHiddenField");
    }

    #[tokio::test]
    async fn returns_the_fields_when_activating_an_organization() {
        let it = Fixture::new().await;
        let body = json!({ "organizationId": it.organization });
        let active = it.it.call(it.owner(), "setActiveOrganization", body).await;
        let active = active.unwrap();
        assert_eq!(active["someRequiredField"], "hey");
        assert_eq!(active["someOptionalField"], "hey");
        assert_unset(&active, "someHiddenField");
    }

    /// Checks which fields the schema has for a table besides the usual ones.
    #[track_caller]
    fn assert_schema(table: &'static str, prefix: &str) {
        let schema = organization(with_fields([(table, fields(prefix))])).schema();
        let table = &schema.unwrap()[table];
        let field = |name: &str| table.fields[&format!("{prefix}{name}")].clone();
        assert_ne!(field("RequiredField").required, Some(false));
        assert_eq!(field("OptionalField").required, Some(false));
        assert_eq!(field("HiddenField").input, Some(false));
    }

    #[test]
    fn are_part_of_the_team_schema() {
        assert_schema("team", "team");
    }

    #[test]
    fn are_part_of_the_organization_schema() {
        assert_schema("organization", "some");
    }

    #[test]
    fn are_part_of_the_member_schema() {
        assert_schema("member", "member");
    }

    #[tokio::test]
    async fn gets_the_active_organization_in_the_client() {
        let it = Fixture::new().await;
        it.update().await;
        let browser = Browser::new(&it.it, it.owner().headers.clone());
        let state = wait_for(&browser.atom("activeOrganization"), |_| true).await;
        assert!(state.error.is_none());
        let active = state.data.expect("an organization is active");
        assert_eq!(active["someRequiredField"], "hey2");
        assert_eq!(active["someOptionalField"], "hey");
        assert_unset(&active, "someHiddenField");
    }

    mod active_organization_refresh {
        use super::*;

        #[tokio::test]
        async fn updates_the_active_member_with_the_active_organization() {
            let it = Fixture::new().await;
            let body = json!({
                "name": "second",
                "slug": "second",
                "someRequiredField": "required",
                "keepCurrentActiveOrganization": true,
            });
            let second = it.it.call(it.owner(), "createOrganization", body).await;
            let second = id(&second.unwrap());
            let browser = Browser::new(&it.it, it.owner().headers.clone());
            let member = browser.atom("activeMember");
            let _in_use = member.subscribe(|_, _| {});
            let is_in = |organization: &str| {
                let organization = organization.to_owned();
                wait_for(&member, move |state| {
                    let member = state.data.as_ref();
                    member.is_some_and(|member| member["organizationId"] == organization)
                })
            };
            is_in(&it.organization).await;
            let switched = is_in(&second);
            let body = json!({ "organizationId": second });
            browser.post("/organization/set-active", body).await;
            assert_eq!(
                switched.await.data.unwrap()["userId"],
                it.owner().id.as_str()
            );
        }

        #[tokio::test]
        async fn updates_the_session_and_member_when_a_new_organization_becomes_active() {
            let it = Fixture::new().await;
            let browser = Browser::new(&it.it, it.owner().headers.clone());
            let member = browser.atom("activeMember");
            let session = browser.client.use_session();
            let _in_use = (member.subscribe(|_, _| {}), session.subscribe(|_, _| {}));
            let first = it.organization.clone();
            let member_in = move |organization: &str| {
                let organization = organization.to_owned();
                wait_for(&member, move |state| {
                    let member = state.data.as_ref();
                    member.is_some_and(|member| member["organizationId"] == organization)
                })
            };
            let active_in = |is_expected: fn(&Value, &str) -> bool| {
                let first = first.clone();
                wait_for(&session, move |state| {
                    let session = state.data.as_ref().and_then(|data| data.session_value());
                    let active = session.map(|session| &session["activeOrganizationId"]);
                    active.is_some_and(|active| is_expected(active, &first))
                })
            };
            tokio::join!(
                member_in(&first),
                active_in(|active, first| active == first)
            );
            let switched = active_in(|active, first| active.is_string() && active != first);
            let body = json!({
                "name": "new",
                "slug": "new",
                "someRequiredField": "required",
            });
            let created = browser.post("/organization/create", body).await;
            member_in(&id(&created)).await;
            let session = switched.await.data.unwrap();
            let session = session.session_value().unwrap();
            assert_eq!(session["activeOrganizationId"], created["id"]);
        }
    }

    #[tokio::test]
    async fn returns_the_fields_of_every_part_of_the_full_organization() {
        let it = Fixture::new().await;
        it.add_member().await;
        it.invite().await;
        it.create_team().await;
        let query = [("organizationId", it.organization.as_str())];
        let full = it.it.ask(it.owner(), "getFullOrganization", &query).await;
        let full = full.unwrap();
        assert_eq!(full["someRequiredField"], "hey");
        assert_eq!(with_role(&full, "member")["memberRequiredField"], "hey");
        assert_eq!(full["invitations"][0]["invitationRequiredField"], "hey");
        let mut teams = full["teams"].as_array().unwrap().iter();
        assert!(teams.any(|team| team["teamRequiredField"] == "hey"));
    }

    #[tokio::test]
    async fn adds_a_member() {
        let it = Fixture::new().await;
        let (_, member) = it.add_member().await;
        assert_eq!(member["memberRequiredField"], "hey");
        assert_eq!(member["memberOptionalField"], "hey2");
        assert_unset(&member, "memberHiddenField");
        let member = id(&member);
        assert_stored(&it.it, "member", &member, "memberRequiredField", "hey").await;
        assert_stored(&it.it, "member", &member, "memberOptionalField", "hey2").await;
    }

    #[tokio::test]
    async fn lists_members() {
        let it = Fixture::new().await;
        it.add_member().await;
        let query = [("organizationId", it.organization.as_str())];
        let list = it.it.ask(it.owner(), "listMembers", &query).await.unwrap();
        assert_eq!(list["members"][1]["memberRequiredField"], "hey");
        assert_eq!(list["members"][1]["memberOptionalField"], "hey2");
    }

    #[tokio::test]
    async fn gets_the_active_member() {
        let it = Fixture::new().await;
        let (person, _) = it.add_member().await;
        it.it.set_active(&person, it.organization.as_str()).await;
        let member = it.it.ask(&person, "getActiveMember", &[]).await.unwrap();
        assert_eq!(member["memberRequiredField"], "hey");
        assert_eq!(member["memberOptionalField"], "hey2");
        assert_unset(&member, "memberHiddenField");
        for name in ["email", "name", "image"] {
            assert_eq!(member["user"][name], person.body["user"][name], "{name}");
        }
    }

    #[tokio::test]
    async fn removes_a_member() {
        let it = Fixture::new().await;
        let (person, _) = it.add_member().await;
        let body = json!({
            "organizationId": it.organization,
            "memberIdOrEmail": person.email,
        });
        let removed = it.it.call(it.owner(), "removeMember", body).await.unwrap();
        let member = &removed["member"];
        assert_eq!(member["user"]["email"], person.email);
        assert_eq!(member["memberRequiredField"], "hey");
        assert_eq!(member["memberOptionalField"], "hey2");
        assert_unset(member, "memberHiddenField");
        assert!(it.it.row("member", &id(member)).await.is_none());
    }

    #[tokio::test]
    async fn creates_an_invitation() {
        let it = Fixture::new().await;
        let (_, invitation) = it.invite().await;
        assert_eq!(invitation["invitationRequiredField"], "hey");
        assert_eq!(invitation["invitationOptionalField"], "hey2");
        assert_unset(&invitation, "invitationHiddenField");
        let row = it.it.row("invitation", &id(&invitation)).await.unwrap();
        assert_eq!(text(&row, "invitationRequiredField"), "hey");
        assert_eq!(text(&row, "invitationOptionalField"), "hey2");
    }

    #[tokio::test]
    async fn gets_an_invitation() {
        let it = Fixture::new().await;
        let (person, invitation) = it.invite().await;
        let query = [("id", &*id(&invitation))];
        let found = it.it.ask(&person, "getInvitation", &query).await.unwrap();
        let expected = json!({
            "invitationRequiredField": "hey",
            "invitationOptionalField": "hey2",
            "organizationName": "test",
            "organizationSlug": "test",
            "inviterEmail": it.owner().email,
        });
        assert_matches(&found, &expected);
        assert_unset(&found, "invitationHiddenField");
    }

    #[tokio::test]
    async fn accepts_an_invitation() {
        let it = Fixture::new().await;
        let (person, invitation) = it.invite().await;
        let body = json!({ "invitationId": invitation["id"] });
        let accepted = it.it.call(&person, "acceptInvitation", body).await;
        let accepted = accepted.unwrap();
        // Nothing gave the member values for its fields. Upstream finds them
        // as `undefined`, which its responses leave out.
        assert_eq!(accepted["member"]["userId"], person.id);
        for name in fields("member").keys() {
            assert_unset(&accepted["member"], name);
        }
        assert_unset(&accepted["invitation"], "invitationHiddenField");
        assert_eq!(accepted["invitation"]["invitationOptionalField"], "hey2");
        assert_eq!(accepted["invitation"]["status"], "accepted");
    }

    #[tokio::test]
    async fn lists_invitations() {
        let it = Fixture::new().await;
        it.invite().await;
        let query = [("organizationId", it.organization.as_str())];
        let list = it.it.ask(it.owner(), "listInvitations", &query).await;
        let list = list.unwrap();
        assert_eq!(count(&list), 1);
        assert_eq!(list[0]["invitationRequiredField"], "hey");
        assert_eq!(list[0]["invitationOptionalField"], "hey2");
    }

    #[tokio::test]
    async fn creates_a_team() {
        let it = Fixture::new().await;
        let team = it.create_team().await;
        assert_eq!(team["teamRequiredField"], "hey");
        assert_eq!(team["teamOptionalField"], "hey2");
        let team = id(&team);
        assert_stored(&it.it, "team", &team, "teamRequiredField", "hey").await;
        assert_stored(&it.it, "team", &team, "teamOptionalField", "hey2").await;
    }

    #[tokio::test]
    async fn updates_a_team() {
        let it = Fixture::new().await;
        let team = id(&it.create_team().await);
        let data = json!({ "teamOptionalField": "hey3", "teamRequiredField": "hey4" });
        let body = json!({ "teamId": team, "data": data });
        let updated = it.it.call(it.owner(), "updateTeam", body).await.unwrap();
        assert_matches(&updated, &data);
        assert_stored(&it.it, "team", &team, "teamOptionalField", "hey3").await;
        assert_stored(&it.it, "team", &team, "teamRequiredField", "hey4").await;
    }
}

mod organization_hooks {
    use better_auth_core::error::ApiError;
    use better_auth_plugins_org::organization::{
        BeforeCreateOrganization, Hook, OrganizationDeletion, OrganizationHooks,
    };
    use http::StatusCode;

    use super::*;
    use crate::common::Calls;

    fn recording<A: Send + 'static>(calls: &Calls<&'static str>, name: &'static str) -> Hook<A> {
        let calls = calls.clone();
        Some(AsyncCallback::from_async(move |_| {
            calls.push(name);
            async { Ok(()) }
        }))
    }

    async fn setup() -> (Kit, Calls<&'static str>) {
        let calls = Calls::default();
        let created = calls.clone();
        let before_create = move |_: BeforeCreateOrganization| {
            created.push("beforeCreateOrganization");
            async {
                Ok(Some(
                    record! { "metadata" => json!({ "hookCalled": true }) },
                ))
            }
        };
        let invited = calls.clone();
        let before_invite = move |_| {
            invited.push("beforeCreateInvitation");
            async { Ok(None) }
        };
        let added = calls.clone();
        let before_add = move |_| {
            added.push("beforeAddMember");
            async { Ok(None) }
        };
        let organization_hooks = OrganizationHooks {
            before_create_organization: Some(AsyncCallback::from_async(before_create)),
            after_create_organization: recording(&calls, "afterCreateOrganization"),
            before_create_invitation: Some(AsyncCallback::from_async(before_invite)),
            after_create_invitation: recording(&calls, "afterCreateInvitation"),
            before_add_member: Some(AsyncCallback::from_async(before_add)),
            after_add_member: recording(&calls, "afterAddMember"),
            ..Default::default()
        };
        let it = unverified(OrganizationOptions {
            organization_hooks,
            send_invitation_email: ignore(),
            ..Default::default()
        });
        (it.await, calls)
    }

    #[tokio::test]
    async fn run_when_an_organization_is_created() {
        let (it, calls) = setup().await;
        let created = it.create(&it.owner, "test-org-hooks").await;
        let expected = [
            "beforeCreateOrganization",
            "beforeAddMember",
            "afterAddMember",
            "afterCreateOrganization",
        ];
        assert_eq!(calls.all(), expected);
        assert_eq!(created["metadata"], json!({ "hookCalled": true }));
    }

    #[tokio::test]
    async fn run_when_someone_is_invited() {
        let (it, calls) = setup().await;
        it.organization("test-org-hooks").await;
        calls.clear();
        let body = json!({ "email": "test@example.com", "role": "member" });
        ok(it.post(&it.owner, "invite-member", body).await);
        let expected = ["beforeCreateInvitation", "afterCreateInvitation"];
        assert_eq!(calls.all(), expected);
    }

    #[tokio::test]
    async fn receive_the_context_when_an_organization_is_deleted() {
        let calls = Calls::default();
        let hook = |name: &'static str| {
            let calls: Calls<(&str, bool)> = calls.clone();
            Some(AsyncCallback::from_async(
                move |event: OrganizationDeletion| {
                    calls.push((name, event.context.request.is_some()));
                    async { Ok(()) }
                },
            ))
        };
        let organization_hooks = OrganizationHooks {
            before_delete_organization: hook("before"),
            after_delete_organization: hook("after"),
            ..Default::default()
        };
        let it = unverified(OrganizationOptions {
            organization_hooks,
            ..Default::default()
        })
        .await;
        let organization = it.organization("org-for-delete-ctx").await;
        let body = json!({ "organizationId": organization });
        ok(it.post(&it.owner, "delete", body).await);
        assert_eq!(calls.all(), [("before", true), ("after", true)]);
    }

    #[tokio::test]
    async fn keep_the_active_organization_when_they_refuse_the_deletion() {
        let refuse = AsyncCallback::from_async(|_: OrganizationDeletion| async {
            let refused = "deletion refused";
            Err(ApiError::with_message(StatusCode::BAD_REQUEST, refused).into())
        });
        let it = unverified(OrganizationOptions {
            organization_hooks: OrganizationHooks {
                before_delete_organization: Some(refuse),
                ..Default::default()
            },
            ..Default::default()
        })
        .await;
        let organization = it.organization("kept-org").await;
        let body = json!({ "organizationId": organization });
        let error = api_error(it.call(&it.owner, "deleteOrganization", body).await);
        assert_eq!(error.to_string(), "deletion refused");
        let session = it.session(&it.owner).await;
        assert_eq!(session["activeOrganizationId"], organization);
    }
}

mod additional_fields_that_are_not_returned {
    use super::*;

    fn fields(prefix: &str) -> DBFields {
        let secret = DBFieldAttribute::string().required(false).returned(false);
        let public = DBFieldAttribute::string();
        match prefix {
            "" => DBFields::from([
                ("publicField".into(), public),
                ("secretField".into(), secret),
            ]),
            _ => DBFields::from([
                (format!("{prefix}PublicField"), public.required(false)),
                (format!("{prefix}SecretField"), secret),
            ]),
        }
    }

    async fn setup() -> Kit {
        let tables = [
            ("organization", ""),
            ("member", "member"),
            ("invitation", "invitation"),
        ];
        let tables = tables.map(|(table, prefix)| (table, fields(prefix)));
        unverified(with_fields(tables)).await
    }

    async fn create(it: &Kit, slug: &str) -> Value {
        let body = json!({
            "name": slug,
            "slug": slug,
            "publicField": "public-value",
            "secretField": "secret-value",
        });
        ok(it.post(&it.owner, "create", body).await)
    }

    /// Checks that only the public field is there.
    #[track_caller]
    fn assert_public(value: &Value, expected: &str) {
        assert_eq!(value["publicField"], expected);
        assert_eq!(value.get("secretField"), None);
    }

    /// Upstream checks that the inferred schema leaves out the session.
    #[tokio::test]
    async fn can_be_combined_with_a_renamed_session_column() {
        let logo = DBFieldAttribute::string().required(false);
        let mut options = with_fields([("organization", DBFields::from([("logo".into(), logo)]))]);
        let session = ModelOptions {
            fields: IndexMap::from([("activeOrganizationId".into(), "orgId".into())]),
            ..Default::default()
        };
        options.schema.insert("session".into(), session);
        let it = unverified(options).await;
        let organization = it.organization("test").await;
        let session = it.session(&it.owner).await;
        assert_eq!(session["activeOrganizationId"], organization);
    }

    #[tokio::test]
    async fn are_saved() {
        let it = setup().await;
        let created = create(&it, "test-org-secret").await;
        assert_public(&created, "public-value");
        let id = id(&created);
        assert_stored(&it, "organization", &id, "secretField", "secret-value").await;
    }

    #[tokio::test]
    async fn are_left_out_of_the_full_organization() {
        let it = setup().await;
        create(&it, "test-org-secret").await;
        let query = [("organizationSlug", "test-org-secret")];
        let full = ok(it.get(&it.owner, "get-full-organization", &query).await);
        assert_public(&full, "public-value");
    }

    #[tokio::test]
    async fn are_left_out_of_the_list_of_organizations() {
        let it = setup().await;
        create(&it, "first").await;
        create(&it, "second").await;
        let list = ok(it.get(&it.owner, "list", &[]).await);
        assert_eq!(count(&list), 2);
        for organization in list.as_array().unwrap() {
            assert_public(organization, "public-value");
        }
    }

    #[tokio::test]
    async fn are_left_out_of_members() {
        let it = setup().await;
        let organization = id(&create(&it, "member-test-org").await);
        let person = it.person("member-test@example.com").await;
        let body = json!({
            "userId": person.id,
            "role": "member",
            "organizationId": organization,
            "memberPublicField": "member-public",
            "memberSecretField": "member-secret",
        });
        it.server("addMember", body).await.unwrap();
        let full = it.full(&it.owner, &organization).await;
        let member = with_role(&full, "member");
        assert_eq!(member["memberPublicField"], "member-public");
        assert_eq!(member.get("memberSecretField"), None);
        let id = id(member);
        assert_stored(&it, "member", &id, "memberSecretField", "member-secret").await;
    }

    #[tokio::test]
    async fn are_left_out_of_invitations() {
        let it = setup().await;
        let organization = id(&create(&it, "invitation-test-org").await);
        let body = json!({
            "email": "invite-test@example.com",
            "role": "member",
            "organizationId": organization,
            "invitationPublicField": "invite-public",
            "invitationSecretField": "invite-secret",
        });
        ok(it.post(&it.owner, "invite-member", body).await);
        let full = it.full(&it.owner, &organization).await;
        let invitation = &full["invitations"][0];
        assert_eq!(invitation["invitationPublicField"], "invite-public");
        assert_eq!(invitation.get("invitationSecretField"), None);
        let id = id(invitation);
        assert_stored(
            &it,
            "invitation",
            &id,
            "invitationSecretField",
            "invite-secret",
        )
        .await;
    }

    #[tokio::test]
    async fn are_left_out_after_an_update() {
        let it = setup().await;
        let organization = id(&create(&it, "update-test-org").await);
        let data = json!({
            "name": "Updated Test Org",
            "publicField": "updated-public",
            "secretField": "updated-secret",
        });
        let body = json!({ "organizationId": organization, "data": data });
        let updated = ok(it.post(&it.owner, "update", body).await);
        assert_public(&updated, "updated-public");
        assert_stored(
            &it,
            "organization",
            &organization,
            "secretField",
            "updated-secret",
        )
        .await;
    }
}

/// Members and invitations, on the endpoints that return them directly.
mod hidden_fields_of_direct_endpoints {
    use better_auth_plugins_org::organization::{
        InvitationCreated, MemberEvent, OrganizationHooks,
    };

    use super::*;

    const SECRET: &str = "secretField";

    /// What the hooks saw in the secret field.
    type Seen = Calls<Option<String>>;

    fn secret_of(row: &DbRecord) -> Option<String> {
        row.get(SECRET)?.as_str().map(str::to_owned)
    }

    /// Every row has the secret field.
    async fn setup() -> (Kit, String, Seen) {
        let fields = || {
            let field = || DBFieldAttribute::string().input(false);
            DBFields::from([
                ("publicField".into(), field().default_value("public")),
                (
                    SECRET.into(),
                    field().default_value("secret").returned(false),
                ),
            ])
        };
        let seen = Seen::default();
        let (members, invitations) = (seen.clone(), seen.clone());
        let options = OrganizationOptions {
            organization_hooks: OrganizationHooks {
                after_add_member: Some(AsyncCallback::from_async(move |it: MemberEvent| {
                    members.push(secret_of(&it.member));
                    async { Ok(()) }
                })),
                after_create_invitation: Some(AsyncCallback::from_async(
                    move |it: InvitationCreated| {
                        invitations.push(secret_of(&it.invitation));
                        async { Ok(()) }
                    },
                )),
                ..Default::default()
            },
            ..with_fields([("member", fields()), ("invitation", fields())])
        };
        let it = kit(options).await;
        let organization = it.organization("test").await;
        it.set_active(&it.owner, organization.as_str()).await;
        (it, organization, seen)
    }

    /// Checks that a response has rows, but not their secret field.
    #[track_caller]
    fn assert_hidden(endpoint: &str, body: &Value) {
        let text = body.to_string();
        assert!(text.contains("publicField"), "{endpoint}: {body:#}");
        assert!(!text.contains(SECRET), "{endpoint}: {body:#}");
    }

    #[tokio::test]
    async fn are_left_out_of_members() {
        let (it, organization, seen) = setup().await;
        let created = it.create(&it.owner, "other").await;
        assert_hidden("create", &created["members"]);
        // That made the other organization the active one.
        it.set_active(&it.owner, organization.as_str()).await;
        let person = it.person("a@test.com").await;
        let added = it.add(&organization, &person, "member".into()).await;
        let added = added.unwrap();
        assert_hidden("addMember", &added);
        let member = id(&added);
        assert_stored(&it, "member", &member, SECRET, "secret").await;

        for path in ["list-members", "get-active-member"] {
            assert_hidden(path, &ok(it.get(&it.owner, path, &[]).await));
        }
        let filtered = it
            .get(
                &it.owner,
                "list-members",
                &[("filterField", SECRET), ("filterValue", "secret")],
            )
            .await;
        assert_eq!(filtered.status(), 400);
        let updated = it.update_role(&it.owner, &organization, &member, "admin".into());
        assert_hidden("update-member-role", &ok(updated.await));
        let body = json!({ "memberIdOrEmail": member });
        let removed = it.post(&it.owner, "remove-member", body).await;
        assert_hidden("remove-member", &ok(removed));

        let other = it.member(&organization, "b@test.com", "member").await;
        let body = json!({ "organizationId": organization });
        assert_hidden("leave", &ok(it.post(&other, "leave", body).await));

        // Hooks are server code, and see everything.
        assert_eq!(seen.len(), 4);
        assert!(seen.all().iter().all(|it| it.as_deref() == Some("secret")));
    }

    #[tokio::test]
    async fn are_left_out_of_invitations() {
        let (it, organization, seen) = setup().await;
        let person = it.person("a@test.com").await;
        let invite = async || {
            let role = "member".into();
            ok(it
                .invite(&it.owner, &organization, &person.email, role)
                .await)
        };
        let invitation = invite().await;
        assert_hidden("invite-member", &invitation);
        assert_eq!(seen.last().as_deref(), Some("secret"));
        assert_stored(&it, "invitation", &id(&invitation), SECRET, "secret").await;
        let body = json!({ "email": person.email, "role": "member", "resend": true });
        let resent = ok(it.post(&it.owner, "invite-member", body).await);
        assert_eq!(resent["id"], invitation["id"]);
        assert_hidden("resend", &resent);

        let list = ok(it.get(&it.owner, "list-invitations", &[]).await);
        assert_hidden("list-invitations", &list);
        let list = ok(it.get(&person, "list-user-invitations", &[]).await);
        assert_hidden("list-user-invitations", &list);
        assert_eq!(list[0]["organizationName"], "test");
        let query = [("id", invitation["id"].as_str().unwrap())];
        let found = ok(it.get(&person, "get-invitation", &query).await);
        assert_hidden("get-invitation", &found);
        assert_eq!(found["organizationSlug"], "test");

        let body = json!({ "invitationId": invitation["id"] });
        let canceled = it.post(&it.owner, "cancel-invitation", body).await;
        assert_hidden("cancel-invitation", &ok(canceled));
        let body = json!({ "invitationId": invite().await["id"] });
        let rejected = it.post(&person, "reject-invitation", body).await;
        assert_hidden("reject-invitation", &ok(rejected));
        let accepted = ok(it.accept(&person, &id(&invite().await)).await);
        for part in ["invitation", "member"] {
            assert_hidden("accept-invitation", &accepted[part]);
        }
    }
}

#[tokio::test]
async fn hides_the_member_count_of_teams_in_the_full_organization() {
    let it = kit(with_teams()).await;
    let organization = it.organization("test").await;
    let full = it.full(&it.owner, &organization).await;
    assert_eq!(count(&full["teams"]), 1);
    let team = &full["teams"][0];
    assert_eq!(team["name"], "test");
    assert_eq!(team.get("memberCount"), None);
    let stored = it.row("team", &id(team)).await.unwrap();
    assert_eq!(stored["memberCount"].as_f64(), Some(1.0));
}

#[tokio::test]
async fn deletes_everything_in_an_organization_without_foreign_keys() {
    const TABLES: [&str; 5] = [
        "team",
        "teamMember",
        "organizationRole",
        "member",
        "invitation",
    ];
    let options = OrganizationOptions {
        dynamic_access_control: with_dynamic_access_control().dynamic_access_control,
        ..with_teams()
    };
    let it = super::kit_with(options, |options| {
        super::verify_everyone(options);
        memory(options);
    })
    .await;
    let (deleted, kept) = (it.organization("a").await, it.organization("b").await);
    for organization in [&deleted, &kept] {
        ok(it
            .invite(&it.owner, organization, "a@test.com", "member".into())
            .await);
        let role = record! {
            "organizationId" => organization.as_str(),
            "role" => "custom",
            "permission" => "{}",
        };
        it.insert("organizationRole", role).await;
    }
    // More teams than a query returns by default.
    for i in 0..101 {
        let team = record! {
            "organizationId" => deleted.as_str(),
            "name" => format!("team-{i}"),
            "createdAt" => chrono::Utc::now(),
        };
        let team = it.insert("team", team).await;
        let member = record! { "teamId" => text(&team, "id"), "userId" => it.owner.id.as_str() };
        it.insert("teamMember", member).await;
    }
    assert_eq!(rows(&it, "teamMember", []).await.len(), 103);
    let body = json!({ "organizationId": deleted });
    ok(it.post(&it.owner, "delete", body).await);
    // Only those of the other organization are left.
    for table in TABLES {
        let left = rows(&it, table, []).await;
        assert_eq!(left.len(), 1, "{table}");
        if table != "teamMember" {
            assert_eq!(text(&left[0], "organizationId"), kept, "{table}");
        }
    }
}

mod large_organizations {
    use super::*;

    /// Adds members past the plugin, which would enforce the limit.
    async fn fill(it: &Kit, organization: &str, members: usize) {
        for i in 0..members {
            let user = record! { "email" => format!("{i}@large.com"), "name" => "x" };
            let user = it.insert("user", user).await;
            join(it, organization, text(&user, "id"), "member").await;
        }
    }

    async fn join(it: &Kit, organization: &str, user: &str, role: &str) {
        let member = record! {
            "organizationId" => organization,
            "userId" => user,
            "role" => role,
            "createdAt" => chrono::Utc::now(),
        };
        it.insert("member", member).await;
    }

    #[tokio::test]
    async fn return_as_many_members_as_asked_for() {
        let it = kit(OrganizationOptions::default()).await;
        let organization = it.organization("large").await;
        fill(&it, &organization, 104).await;
        let mut query = vec![("organizationId", organization.as_str())];
        let full = it.get(&it.owner, "get-full-organization", &query).await;
        assert_eq!(count(&ok(full)["members"]), 100);
        query.push(("membersLimit", "150"));
        let full = ok(it.get(&it.owner, "get-full-organization", &query).await);
        assert_eq!(count(&full["members"]), 105);
        for member in full["members"].as_array().unwrap() {
            assert_eq!(member["user"]["id"], member["userId"]);
        }
    }

    #[tokio::test]
    async fn may_have_more_members_than_the_limit() {
        let it = kit(OrganizationOptions {
            membership_limit: Some(2.into()),
            ..Default::default()
        })
        .await;
        let organization = it.organization("lowered-limit").await;
        fill(&it, &organization, 3).await;
        let full = it.full(&it.owner, &organization).await;
        assert_eq!(count(&full["members"]), 4);
    }

    /// An organization whose second owner comes after more than a hundred
    /// members, with the membership of the first one.
    async fn with_a_late_owner() -> (Kit, String, Person, String) {
        let it = kit(OrganizationOptions::default()).await;
        let created = it.create(&it.owner, "large").await;
        let (organization, first) = (id(&created), id(&created["members"][0]));
        fill(&it, &organization, 104).await;
        let second = it.person("second-owner@test.com").await;
        join(&it, &organization, &second.id, "owner").await;
        (it, organization, second, first)
    }

    #[tokio::test]
    async fn count_every_owner_when_removing_one() {
        let (it, organization, second, first) = with_a_late_owner().await;
        let body = json!({ "organizationId": organization, "memberIdOrEmail": first });
        ok(it.post(&second, "remove-member", body).await);
        assert!(it.row("member", &first).await.is_none());
        // Now there is only one.
        let body = json!({ "organizationId": organization, "memberIdOrEmail": second.email });
        let response = it.post(&second, "remove-member", body).await;
        let code = "YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER";
        assert_error(&response, 400, code);
    }

    #[tokio::test]
    async fn count_every_owner_when_demoting_one() {
        let (it, organization, _, first) = with_a_late_owner().await;
        let response = it.update_role(&it.owner, &organization, &first, "member".into());
        assert_eq!(ok(response.await)["role"], "member");
    }

    #[tokio::test]
    async fn count_every_owner_when_one_leaves() {
        let (it, organization, _, first) = with_a_late_owner().await;
        let body = json!({ "organizationId": organization });
        ok(it.post(&it.owner, "leave", body).await);
        assert!(it.row("member", &first).await.is_none());
    }
}

#[tokio::test]
async fn looks_the_session_up_once_to_remove_a_team() {
    let storage = TestStorage::default();
    let it = super::kit_with(with_teams(), |options| {
        options.secondary_storage = Some(std::sync::Arc::new(storage.clone()));
    })
    .await;
    let organization = it.organization("test").await;
    let token = field(&it.session(&it.owner).await, "token");
    let signed_out = it.test.post("/sign-out", json!({}));
    ok(signed_out.headers(&it.owner.headers).await);
    storage.reads.lock().unwrap().clear();
    let body = json!({ "organizationId": organization, "teamId": "any" });
    let response = it.post(&it.owner, "remove-team", body).await;
    assert_eq!(response.status(), 401);
    let reads = storage.reads.lock().unwrap().clone();
    assert_eq!(reads.iter().filter(|key| **key == token).count(), 1);
}

/// A trigger makes one of the deletions fail.
mod failing_deletions {
    use super::*;

    async fn setup() -> (Kit, String) {
        let it = unverified(OrganizationOptions {
            send_invitation_email: ignore(),
            ..with_teams()
        })
        .await;
        let organization = it.organization("cascade-org").await;
        (it, organization)
    }

    async fn fail_to_delete_from(it: &Kit, table: &str) {
        let trigger = format!(
            r#"CREATE TRIGGER fail BEFORE DELETE ON "{table}"
            BEGIN SELECT RAISE(ABORT, 'simulated mid-cascade failure'); END"#
        );
        let database = it.sqlite.as_ref().unwrap();
        database.execute_batch(&trigger).await.unwrap();
    }

    #[tokio::test]
    async fn roll_back_deleting_an_organization() {
        let (it, organization) = setup().await;
        let invitation = it.invite(&it.owner, &organization, "a@email.com", "member".into());
        ok(invitation.await);
        fail_to_delete_from(&it, "invitation").await;
        let body = json!({ "organizationId": organization });
        let result = it.call(&it.owner, "deleteOrganization", body).await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("simulated"), "{error}");
        for table in ["member", "invitation"] {
            let of_organization = [Where::eq("organizationId", organization.as_str())];
            assert_eq!(rows(&it, table, of_organization).await.len(), 1);
        }
        assert!(it.row("organization", &organization).await.is_some());
    }

    #[tokio::test]
    async fn roll_back_removing_a_member() {
        let (it, organization) = setup().await;
        let team = it.team(&it.owner, &organization, "Cascade Team").await;
        let person = it.person("memberuser@email.com").await;
        let member = it.add(&organization, &person, "member".into()).await;
        let member = id(&member.unwrap());
        let body = json!({
            "userId": person.id,
            "teamId": team,
            "organizationId": organization,
        });
        it.call(&it.owner, "addTeamMember", body).await.unwrap();
        fail_to_delete_from(&it, "teamMember").await;
        let body = json!({ "organizationId": organization, "memberIdOrEmail": member });
        let result = it.call(&it.owner, "removeMember", body).await;
        let error = result.unwrap_err().to_string();
        assert!(error.contains("simulated"), "{error}");
        assert!(it.row("member", &member).await.is_some());
        let conditions = [
            Where::eq("teamId", team),
            Where::eq("userId", person.id.as_str()),
        ];
        assert_eq!(rows(&it, "teamMember", conditions).await.len(), 1);
    }
}

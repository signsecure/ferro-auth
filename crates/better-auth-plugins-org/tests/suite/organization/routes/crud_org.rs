//! Ported from `organization/routes/crud-org.test.ts`.

use better_auth_plugins_org::organization::OrganizationOptions;
use serde_json::{Value, json};

use super::super::{Kit, kit};
use crate::common::{Person, assert_error, count, id, ok};

const FULL: &str = "get-full-organization";
const PLAIN: &str = "get-organization";
const NOT_A_MEMBER: &str = "USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION";

/// Two organizations of the owner. The second one is active.
struct Fixture {
    it: Kit,
    first: String,
    second: String,
}

impl Fixture {
    async fn new() -> Self {
        let it = kit(OrganizationOptions::default()).await;
        let mut organizations = vec![];
        for (slug, plan) in [("first", "pro"), ("second", "free")] {
            let body = json!({ "name": slug, "slug": slug, "metadata": { "plan": plan } });
            organizations.push(id(&ok(it.post(&it.owner, "create", body).await)));
        }
        let second = organizations.pop().unwrap();
        let first = organizations.pop().unwrap();
        Self { it, first, second }
    }

    async fn found(&self, path: &str, query: &[(&str, &str)]) -> Value {
        ok(self.it.get(&self.it.owner, path, query).await)
    }

    async fn invite(&self, email: &str) {
        let body = json!({ "email": email, "role": "member" });
        ok(self.it.post(&self.it.owner, "invite-member", body).await);
    }

    async fn add_member(&self, email: &str) -> Person {
        self.it.member(&self.first, email, "member").await
    }
}

/// Checks that an organization comes without what belongs to it.
#[track_caller]
fn assert_plain(organization: &Value) {
    for part in ["members", "invitations", "teams"] {
        assert_eq!(organization.get(part), None, "{part}");
    }
}

mod get_full_organization {
    use super::*;

    #[tokio::test]
    async fn gets_an_organization_by_id() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, it.second.as_str()).await;
        let found = it.found(FULL, &[("organizationId", &it.first)]).await;
        assert_eq!(found["name"], "first");
    }

    #[tokio::test]
    async fn gets_an_organization_by_slug() {
        let it = Fixture::new().await;
        let found = it.found(FULL, &[("organizationSlug", "first")]).await;
        assert_eq!(found["name"], "first");
    }

    #[tokio::test]
    async fn returns_null_without_an_active_organization_and_query() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, Value::Null).await;
        assert_eq!(it.found(FULL, &[]).await, Value::Null);
    }

    #[tokio::test]
    async fn refuses_users_who_are_not_members() {
        let it = Fixture::new().await;
        let outsider = it.it.person("test3@test.com").await;
        let query = [("organizationId", it.first.as_str())];
        let response = it.it.get(&outsider, FULL, &query).await;
        assert_error(&response, 403, NOT_A_MEMBER);
    }

    #[tokio::test]
    async fn fails_when_the_organization_does_not_exist() {
        let it = Fixture::new().await;
        let query = [("organizationId", "non-existent-org-id")];
        let response = it.it.get(&it.it.owner, FULL, &query).await;
        assert_error(&response, 400, "ORGANIZATION_NOT_FOUND");
    }

    #[tokio::test]
    async fn includes_invitations() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, it.first.as_str()).await;
        it.invite("invited@test.com").await;
        let found = it.found(FULL, &[]).await;
        assert_eq!(count(&found["invitations"]), 1);
        assert_eq!(found["invitations"][0]["email"], "invited@test.com");
        assert_eq!(found["invitations"][0]["role"], "member");
    }

    #[tokio::test]
    async fn prefers_the_slug_to_the_id() {
        let it = Fixture::new().await;
        let query = [
            ("organizationId", it.first.as_str()),
            ("organizationSlug", "second"),
        ];
        assert_eq!(it.found(FULL, &query).await["name"], "second");
    }

    #[tokio::test]
    async fn limits_the_members_it_lists() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, it.first.as_str()).await;
        it.add_member("test2@test.com").await;
        assert_eq!(count(&it.found(FULL, &[]).await["members"]), 2);
        let limited = it.found(FULL, &[("membersLimit", "1")]).await;
        assert_eq!(count(&limited["members"]), 1);
    }

    #[tokio::test]
    async fn lists_as_many_members_as_there_may_be_by_default() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, it.first.as_str()).await;
        for i in 2..=5 {
            it.add_member(&format!("test-{i}@test.com")).await;
        }
        assert_eq!(count(&it.found(FULL, &[]).await["members"]), 5);
    }
}

mod get_organization {
    use super::*;

    #[tokio::test]
    async fn gets_the_organization_by_id() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, it.second.as_str()).await;
        let found = it.found(PLAIN, &[("organizationId", &it.first)]).await;
        assert_eq!(id(&found), it.first);
        assert_eq!(found["name"], "first");
        assert_eq!(found["slug"], "first");
        // Like upstream, this endpoint returns the text that is stored.
        assert_eq!(found["metadata"], r#"{"plan":"pro"}"#);
        assert_plain(&found);
    }

    #[tokio::test]
    async fn gets_the_organization_by_slug() {
        let it = Fixture::new().await;
        let found = it.found(PLAIN, &[("organizationSlug", "first")]).await;
        assert_eq!(found["name"], "first");
        assert_eq!(found["slug"], "first");
        assert_plain(&found);
    }

    #[tokio::test]
    async fn falls_back_to_the_active_organization() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, it.second.as_str()).await;
        let found = it.found(PLAIN, &[]).await;
        assert_eq!(id(&found), it.second);
        assert_eq!(found["name"], "second");
        assert_plain(&found);
    }

    #[tokio::test]
    async fn returns_null_without_an_active_organization_and_query() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, Value::Null).await;
        assert_eq!(it.found(PLAIN, &[]).await, Value::Null);
    }

    #[tokio::test]
    async fn refuses_users_who_are_not_members() {
        let it = Fixture::new().await;
        let outsider = it.it.person("get-org-outsider@test.com").await;
        let query = [("organizationId", it.first.as_str())];
        let response = it.it.get(&outsider, PLAIN, &query).await;
        assert_error(&response, 403, NOT_A_MEMBER);
    }

    #[tokio::test]
    async fn fails_when_the_organization_does_not_exist() {
        let it = Fixture::new().await;
        let query = [("organizationId", "non-existent-org-id")];
        let response = it.it.get(&it.it.owner, PLAIN, &query).await;
        assert_error(&response, 400, "ORGANIZATION_NOT_FOUND");
    }

    #[tokio::test]
    async fn leaves_out_members_and_invitations_unlike_the_full_organization() {
        let it = Fixture::new().await;
        it.it.set_active(&it.it.owner, it.first.as_str()).await;
        it.invite("get-org-invited@test.com").await;
        let plain = it.found(PLAIN, &[]).await;
        let full = it.found(FULL, &[]).await;
        assert_plain(&plain);
        assert_eq!(count(&full["members"]), 1);
        assert_eq!(count(&full["invitations"]), 1);
        assert_eq!(plain["id"], full["id"]);
        assert_eq!(plain["name"], full["name"]);
    }
}

mod organization_hooks {
    use better_auth_core::db::DbRecord;
    use better_auth_core::record;
    use better_auth_core::types::AsyncCallback;
    use better_auth_plugins_org::organization::{
        DataHook, Hook, OrganizationCreation, OrganizationHooks,
    };

    use super::super::super::{ignore, with_teams};
    use super::*;
    use crate::common::Calls;

    /// A hook that returns this data.
    fn returning<A: Send + 'static>(calls: &Calls<()>, data: DbRecord) -> DataHook<A> {
        let calls = calls.clone();
        Some(AsyncCallback::from_async(move |_| {
            calls.push(());
            let data = data.clone();
            async { Ok(Some(data)) }
        }))
    }

    fn counting<A: Send + 'static>(calls: &Calls<()>) -> Hook<A> {
        let calls = calls.clone();
        Some(AsyncCallback::from_async(move |_| {
            calls.push(());
            async { Ok(()) }
        }))
    }

    /// Creates an organization with these hooks, and with teams.
    async fn create(organization_hooks: OrganizationHooks) -> (Kit, Value) {
        let options = OrganizationOptions {
            organization_hooks,
            send_invitation_email: ignore(),
            ..with_teams()
        };
        let it = kit(options).await;
        let body = json!({ "name": "test", "slug": "test" });
        let created = it.call(&it.owner, "createOrganization", body).await;
        (it, created.unwrap())
    }

    async fn teams((it, organization): (Kit, Value)) -> Value {
        let query = [("organizationId", organization["id"].as_str().unwrap())];
        let teams = it.ask(&it.owner, "listOrganizationTeams", &query).await;
        teams.unwrap()
    }

    #[tokio::test]
    async fn applies_before_create_organization() {
        let calls = Calls::default();
        let changes = record! {
            "name" => "changed-name",
            "metadata" => json!({ "hookCalled": true }),
        };
        let (_, created) = create(OrganizationHooks {
            before_create_organization: returning(&calls, changes),
            ..Default::default()
        })
        .await;
        assert_eq!(calls.len(), 1);
        assert_eq!(created["name"], "changed-name");
        assert_eq!(created["metadata"], json!({ "hookCalled": true }));
    }

    #[tokio::test]
    async fn applies_after_create_organization() {
        let calls = Calls::default();
        create(OrganizationHooks {
            after_create_organization: counting(&calls),
            ..Default::default()
        })
        .await;
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn applies_before_add_member() {
        let calls = Calls::default();
        let role = record! { "role" => "changed-role" };
        let (it, _) = create(OrganizationHooks {
            before_add_member: returning(&calls, role),
            ..Default::default()
        })
        .await;
        assert_eq!(calls.len(), 1);
        let member = it.ask(&it.owner, "getActiveMember", &[]).await.unwrap();
        assert_eq!(member["role"], "changed-role");
    }

    #[tokio::test]
    async fn applies_after_add_member() {
        let calls = Calls::default();
        create(OrganizationHooks {
            after_add_member: counting(&calls),
            ..Default::default()
        })
        .await;
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn applies_before_create_team() {
        let calls = Calls::default();
        let name = record! { "name" => "changed-name" };
        let created = create(OrganizationHooks {
            before_create_team: returning(&calls, name),
            ..Default::default()
        });
        let teams = teams(created.await).await;
        assert_eq!(calls.len(), 1);
        assert_eq!(teams[0]["name"], "changed-name");
    }

    #[tokio::test]
    async fn applies_after_create_team() {
        let calls = Calls::default();
        create(OrganizationHooks {
            after_create_team: counting(&calls),
            ..Default::default()
        })
        .await;
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn uses_the_id_that_before_create_team_returns() {
        let custom = record! { "id" => "custom-team-id" };
        let created = create(OrganizationHooks {
            before_create_team: returning(&Calls::default(), custom),
            ..Default::default()
        });
        assert_eq!(id(&teams(created.await).await[0]), "custom-team-id");
    }

    #[tokio::test]
    async fn uses_the_id_that_before_create_invitation_returns() {
        let custom = record! { "id" => "custom-invitation-id" };
        let (it, organization) = create(OrganizationHooks {
            before_create_invitation: returning(&Calls::default(), custom),
            ..Default::default()
        })
        .await;
        let organization = id(&organization);
        let invitation = it.invite(
            &it.owner,
            &organization,
            "invited@test.com",
            "member".into(),
        );
        assert_eq!(id(&ok(invitation.await)), "custom-invitation-id");
    }

    #[tokio::test]
    async fn lets_server_code_create_organizations_when_users_may_not() {
        let it = kit(OrganizationOptions {
            allow_user_to_create_organization: OrganizationCreation::Fixed(false),
            ..Default::default()
        })
        .await;
        let user = it.person("internal@test.com").await;
        let mut body = json!({ "name": "Internal Org", "slug": "internal-org" });
        let refused = it.post(&user, "create", body.clone()).await;
        assert_eq!(refused.status(), 403);
        body["userId"] = user.id.into();
        let created = it.server("createOrganization", body).await.unwrap();
        assert_eq!(created["name"], "Internal Org");
    }
}

mod update_organization {
    use super::*;

    #[tokio::test]
    async fn clears_the_logo_with_null() {
        let it = kit(OrganizationOptions::default()).await;
        let logo = "https://example.com/logo.png";
        let body = json!({ "name": "Logo Org", "slug": "logo-org", "logo": logo });
        let created = it.call(&it.owner, "createOrganization", body).await;
        let created = created.unwrap();
        assert_eq!(created["logo"], logo);
        let body = json!({ "organizationId": created["id"], "data": { "logo": null } });
        let updated = it.call(&it.owner, "updateOrganization", body).await;
        assert_eq!(updated.unwrap()["logo"], Value::Null);
    }

    #[tokio::test]
    async fn accepts_a_null_logo_on_create() {
        let it = kit(OrganizationOptions::default()).await;
        let body = json!({ "name": "Null Logo Org", "slug": "null-logo-org", "logo": null });
        let created = it.call(&it.owner, "createOrganization", body).await;
        assert_eq!(created.unwrap()["logo"], Value::Null);
    }
}

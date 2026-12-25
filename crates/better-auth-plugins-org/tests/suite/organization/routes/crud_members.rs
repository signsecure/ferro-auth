//! Ported from `organization/routes/crud-members.test.ts`.

use better_auth::test_utils::TestResponse;
use better_auth_core::record;
use better_auth_plugins_org::organization::OrganizationOptions;
use chrono::{Duration, Utc};
use serde_json::{Value, json};

use super::super::{Kit, ids, kit};
use crate::common::{Person, assert_error, assert_matches, count, id, ok, text};

/// Creates a user without a password, and adds them to an organization.
async fn add_user(it: &Kit, organization: &str, name: &str) -> String {
    let user = record! { "email" => format!("{name}@test.com"), "name" => name };
    let user = it.insert("user", user).await;
    let user = text(&user, "id").to_owned();
    let body = json!({ "organizationId": organization, "userId": user, "role": "member" });
    it.server("addMember", body).await.unwrap();
    user
}

mod list_members {
    use super::*;

    /// An active organization with the owner and ten members, and another one
    /// of only the owner.
    struct Fixture {
        it: Kit,
        organization: String,
    }

    impl Fixture {
        async fn new() -> Self {
            let it = kit(OrganizationOptions::default()).await;
            let organization = it.organization("test").await;
            it.organization("test-second").await;
            for i in 0..10 {
                add_user(&it, &organization, &format!("test{i}")).await;
            }
            it.set_active(&it.owner, organization.as_str()).await;
            Self { it, organization }
        }

        async fn list(&self, query: &[(&str, &str)]) -> Value {
            ok(self.it.get(&self.it.owner, "list-members", query).await)
        }

        /// Checks how many members a filter matches.
        async fn assert_filter(&self, field: &str, operator: &str, values: &[&str], expected: u64) {
            let mut query = vec![("filterField", field), ("filterOperator", operator)];
            query.extend(values.iter().map(|value| ("filterValue", *value)));
            assert_counts(&self.list(&query).await, expected as usize, expected);
        }
    }

    #[track_caller]
    fn assert_counts(page: &Value, members: usize, total: u64) {
        assert_eq!(count(&page["members"]), members);
        assert_eq!(page["total"], total);
    }

    #[tokio::test]
    async fn returns_all_members() {
        let it = Fixture::new().await;
        assert_counts(&it.list(&[]).await, 11, 11);
    }

    #[tokio::test]
    async fn returns_all_members_by_slug() {
        let it = Fixture::new().await;
        let query = [("organizationSlug", "test-second")];
        assert_counts(&it.list(&query).await, 1, 1);
    }

    #[tokio::test]
    async fn limits_the_members() {
        let it = Fixture::new().await;
        assert_counts(&it.list(&[("limit", "5")]).await, 5, 11);
    }

    #[tokio::test]
    async fn offsets_the_members() {
        let it = Fixture::new().await;
        assert_counts(&it.list(&[("offset", "5")]).await, 6, 11);
    }

    #[tokio::test]
    async fn filters_the_members() {
        let it = Fixture::new().await;
        let month_ago = (Utc::now() - Duration::days(30)).to_rfc3339();
        it.assert_filter("createdAt", "gt", &[&month_ago], 11).await;
        it.assert_filter("createdAt", "lt", &[&month_ago], 0).await;
    }

    #[tokio::test]
    async fn applies_the_operator_of_the_filter() {
        let it = Fixture::new().await;
        it.assert_filter("role", "ne", &["owner"], 10).await;
    }

    #[tokio::test]
    async fn filters_with_the_in_operator() {
        let it = Fixture::new().await;
        it.assert_filter("role", "in", &["member", "owner"], 11)
            .await;
    }

    #[tokio::test]
    async fn filters_with_the_not_in_operator() {
        let it = Fixture::new().await;
        // One value in a query string is not a list, but server code can pass
        // one.
        let input = crate::common::signed_in(&it.it.owner.headers)
            .query("filterField", "role")
            .query("filterOperator", "not_in")
            .query("filterValue", json!(["owner"]));
        let page = it.it.test.call("listMembers", input).await.unwrap();
        assert_counts(&page.into_json(), 10, 10);
    }

    #[tokio::test]
    async fn filters_with_the_starts_with_operator() {
        let it = Fixture::new().await;
        it.assert_filter("role", "starts_with", &["mem"], 10).await;
    }

    #[tokio::test]
    async fn sorts_the_members() {
        let it = Fixture::new().await;
        let default = ids(&it.list(&[]).await["members"]);
        let (oldest, newest) = (&default[1], &default[9]);
        for (member, days) in [(oldest, -30), (newest, 30)] {
            let at = Utc::now() + Duration::days(days);
            it.it
                .update("member", member, record! { "createdAt" => at })
                .await;
        }
        let query = [("sortBy", "createdAt"), ("sortDirection", "asc")];
        let sorted = ids(&it.list(&query).await["members"]);
        assert_eq!(sorted.len(), 11);
        assert_eq!(sorted.first(), Some(oldest));
        assert_eq!(sorted.last(), Some(newest));
    }

    #[tokio::test]
    async fn lists_members_by_organization_id() {
        let it = Fixture::new().await;
        let other = it.it.organization("third").await;
        let query = [("organizationId", other.as_str())];
        assert_counts(&it.list(&query).await, 1, 1);
    }

    #[tokio::test]
    async fn refuses_users_who_are_not_members() {
        let it = Fixture::new().await;
        let outsider = it.it.person("test21@test.com").await;
        let query = [("organizationId", it.organization.as_str())];
        let response = it.it.get(&outsider, "list-members", &query).await;
        assert_error(&response, 403, "YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION");
    }

    /// Upstream runs this on Postgres, which rejects an empty `IN ()`.
    #[tokio::test]
    async fn returns_an_empty_page_when_the_filter_matches_nobody() {
        let it = kit(OrganizationOptions::default()).await;
        let organization = it.organization("empty-filter").await;
        let query = [
            ("organizationId", organization.as_str()),
            ("filterField", "role"),
            ("filterValue", "admin"),
        ];
        let page = it.ask(&it.owner, "listMembers", &query).await.unwrap();
        assert_matches(&page, &json!({ "members": [], "total": 0 }));
    }

    #[tokio::test]
    async fn lists_more_members_than_the_default_limit_of_the_adapter() {
        let it = kit(OrganizationOptions {
            membership_limit: Some(500.into()),
            ..Default::default()
        })
        .await;
        let organization = it.organization("large-org").await;
        for i in 0..110 {
            add_user(&it, &organization, &format!("large-org-{i}")).await;
        }
        let query = [("organizationId", organization.as_str())];
        let page = ok(it.get(&it.owner, "list-members", &query).await);
        assert_counts(&page, 111, 111);
        for member in page["members"].as_array().unwrap() {
            assert!(member["user"]["id"].is_string());
            assert!(member["user"]["email"].is_string());
        }
    }
}

mod update_member_role {
    use super::*;

    /// An organization with another member.
    struct Fixture {
        it: Kit,
        organization: String,
        person: Person,
        member: String,
    }

    impl Fixture {
        async fn new(role: &str) -> Self {
            let it = kit(OrganizationOptions::default()).await;
            let organization = it.organization("test").await;
            let person = it.person("test2@test.com").await;
            let member = it.add(&organization, &person, role.into()).await.unwrap();
            Self {
                it,
                organization,
                person,
                member: id(&member),
            }
        }

        async fn update(&self, who: &Person, role: Value) -> TestResponse {
            let (organization, member) = (&self.organization, &self.member);
            self.it.update_role(who, organization, member, role).await
        }
    }

    #[tokio::test]
    async fn updates_the_role() {
        let it = Fixture::new("member").await;
        let updated = ok(it.update(&it.it.owner, "admin".into()).await);
        assert_eq!(updated["role"], "admin");
    }

    #[tokio::test]
    async fn refuses_to_update_a_member_with_the_creator_role() {
        let it = kit(OrganizationOptions::default()).await;
        it.organization("test").await;
        let creator = it.person("test3@test.com").await;
        let organization = it.create(&creator, "test2").await;
        let owner = id(&organization["members"][0]);
        let organization = id(&organization);
        it.add(&organization, &it.owner, "admin".into())
            .await
            .unwrap();
        let response = it.update_role(&it.owner, &organization, &owner, "admin".into());
        assert_error(
            &response.await,
            403,
            "YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER",
        );
    }

    #[tokio::test]
    async fn sees_the_creator_role_in_a_comma_delimited_text() {
        let it = Fixture::new("admin").await;
        let response = it.update(&it.person, "admin,owner".into()).await;
        assert_eq!(response.status(), 403);
        let stored = it.it.row("member", &it.member).await.unwrap();
        assert_eq!(text(&stored, "role"), "admin");
    }

    #[tokio::test]
    async fn rejects_an_unknown_role() {
        let it = Fixture::new("member").await;
        let response = it.update(&it.it.owner, "superadmin".into()).await;
        assert_eq!(response.status(), 400);
        let message = response.json()["message"].as_str().unwrap().to_owned();
        assert!(message.contains("ROLE_NOT_FOUND"), "{message}");
    }

    #[tokio::test]
    async fn rejects_an_empty_role_list() {
        let it = Fixture::new("member").await;
        for role in [json!([]), json!(",")] {
            assert_eq!(it.update(&it.it.owner, role).await.status(), 400);
        }
    }
}

mod active_member_role {
    use super::super::super::browser::{Browser, wait_for};
    use super::*;

    async fn setup() -> (Kit, String) {
        let it = kit(OrganizationOptions::default()).await;
        let organization = it.organization("test").await;
        it.organization("test-second").await;
        let member = add_user(&it, &organization, "test0").await;
        for i in 1..3 {
            add_user(&it, &organization, &format!("test{i}")).await;
        }
        it.set_active(&it.owner, organization).await;
        (it, member)
    }

    #[tokio::test]
    async fn returns_the_own_role_in_the_active_organization() {
        let (it, _) = setup().await;
        let role = ok(it.get(&it.owner, "get-active-member-role", &[]).await);
        assert_eq!(role["role"], "owner");
    }

    #[tokio::test]
    async fn returns_the_role_of_another_member() {
        let (it, member) = setup().await;
        let query = [("userId", member.as_str())];
        let role = ok(it.get(&it.owner, "get-active-member-role", &query).await);
        assert_eq!(role["role"], "member");
    }

    #[tokio::test]
    async fn clears_the_role_in_the_client_after_sign_out() {
        let it = kit(OrganizationOptions::default()).await;
        let browser = Browser::new(&it, it.owner.headers.clone());
        let body = json!({ "name": "sign-out-role-test", "slug": "sign-out-role-test" });
        let organization = browser.post("/organization/create", body).await;
        let body = json!({ "organizationId": organization["id"] });
        browser.post("/organization/set-active", body).await;
        let role = browser.atom("activeMemberRole");
        // The hook stays in use the whole time.
        let _in_use = role.subscribe(|_, _| {});
        let state = wait_for(&role, |state| {
            state.data.as_ref().is_some_and(|it| it["role"] == "owner")
        });
        assert_eq!(state.await.data.unwrap()["role"], "owner");
        browser.post("/sign-out", json!({})).await;
        let state = wait_for(&role, |state| state.data.is_none()).await;
        assert_eq!(state.data, None);
    }
}

mod invite_member_role_validation {
    use super::*;

    #[tokio::test]
    async fn fails_with_a_role_that_does_not_exist() {
        let it = kit(OrganizationOptions::default()).await;
        let organization = it.organization("test-org-validation").await;
        let role = "super-invalid-role-123".into();
        let response = it.invite(&it.owner, &organization, "fake-role@test.com", role);
        let response = response.await;
        assert_eq!(response.status(), 400);
        let message = response.json()["message"].as_str().unwrap().to_owned();
        assert!(message.contains("ROLE_NOT_FOUND"), "{message}");
    }

    #[tokio::test]
    async fn succeeds_with_a_default_role() {
        let it = kit(OrganizationOptions::default()).await;
        let organization = it.organization("test-org-validation").await;
        let response = it.invite(&it.owner, &organization, "valid@test.com", "admin".into());
        assert_eq!(ok(response.await)["role"], "admin");
    }
}

/// Members of one organization must not learn about those of another.
#[tokio::test]
async fn does_not_reveal_members_of_other_organizations_when_removing_one() {
    let it = kit(OrganizationOptions::default()).await;
    let organization = it.organization("a").await;
    let member = it.member(&organization, "member@test.com", "member").await;
    let stranger = it.person("stranger@test.com").await;
    let other = it.create(&stranger, "b").await;
    let other_owner = id(&other["members"][0]);
    let other_member = it.person("other-member@test.com").await;
    let other_member = it.add(&id(&other), &other_member, "member".into()).await;
    let other_member = id(&other_member.unwrap());

    for caller in [&member, &it.owner] {
        let mut responses = vec![];
        for target in ["missing", &other_member, &other_owner] {
            let body = json!({ "organizationId": organization, "memberIdOrEmail": target });
            let response = it.post(caller, "remove-member", body).await;
            assert_error(&response, 400, "MEMBER_NOT_FOUND");
            responses.push(response.json());
        }
        assert_eq!(responses[0], responses[1]);
        assert_eq!(responses[0], responses[2]);
    }
    for kept in [&other_member, &other_owner] {
        assert!(it.row("member", kept).await.is_some());
    }
}

#[tokio::test]
async fn does_not_reveal_members_of_other_organizations_when_updating_role() {
    let it = kit(OrganizationOptions::default()).await;
    let organization = it.organization("a").await;
    let member = it.member(&organization, "member@test.com", "member").await;
    let stranger = it.person("stranger@test.com").await;
    let other = it.create(&stranger, "b").await;
    let other_owner = id(&other["members"][0]);
    let other_member = it.person("other-member@test.com").await;
    let other_member = it.add(&id(&other), &other_member, "member".into()).await;
    let other_member = id(&other_member.unwrap());

    for caller in [&member, &it.owner] {
        let mut responses = vec![];
        for target in ["missing", &other_member, &other_owner] {
            let response = it
                .update_role(caller, &organization, target, "admin".into())
                .await;
            assert_error(&response, 400, "MEMBER_NOT_FOUND");
            responses.push(response.json());
        }
        assert_eq!(responses[0], responses[1]);
        assert_eq!(responses[0], responses[2]);
    }
}

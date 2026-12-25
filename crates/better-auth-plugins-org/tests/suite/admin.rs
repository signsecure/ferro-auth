//! Ported from `admin/admin.test.ts`.
//!
//! The tests upstream share an instance. Here each one sets up what it needs.

use std::sync::Arc;

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::{
    TestConfig, TestInstance, TestResponse, TestUser, cookie_setter, get_test_instance_with,
};
use better_auth_core::db::adapter::{UpdateArgs, Where};
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, HookDecision, User};
use better_auth_plugins_org::admin::{AdminOptions, BannedUserMessage, admin};
use http::HeaderMap;
use serde_json::{Value, json};

use crate::common::{
    FakeProvider, Person, TestStorage, api_error, assert_error, assert_matches, count, field, id,
    instance, ok, options, pass, roles_by_name, rows, session, sign_up, signed_in, text,
};

const ROLES: &[(&str, &str)] = &[("Admin", "admin")];

/// An instance whose test user is an admin.
struct Fixture {
    test: TestInstance,
    admin: HeaderMap,
}

/// What signing up or creating a user returned.
struct Created {
    id: String,
    email: String,
}

impl Fixture {
    async fn with(plugin: AdminOptions, change: impl FnOnce(&mut BetterAuthOptions)) -> Self {
        let options = options(|options| {
            options.plugins = vec![admin(plugin).unwrap()];
            options.database_hooks.user.create.before = roles_by_name(ROLES);
            change(options);
        });
        let config = TestConfig {
            test_user: TestUser {
                name: "Admin".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let test = get_test_instance_with(options, config).await;
        let admin = test.sign_in_with_test_user().await.headers;
        Self { test, admin }
    }

    /// The instance most tests use.
    async fn new() -> Self {
        let message = AsyncCallback::from_async(|user: User| async move {
            let reason = user.additional_fields.get("banReason");
            Ok(match reason.and_then(Value::as_str) {
                Some(reason) => format!("Banned: {reason}"),
                None => "Custom banned user message".into(),
            })
        });
        let plugin = AdminOptions {
            banned_user_message: Some(BannedUserMessage::Dynamic(message)),
            ..Default::default()
        };
        Self::with(plugin, |options| {
            options.trusted_origins = Some(better_auth_core::types::TrustedOrigins::Static(vec![
                "https://frontend.example.com".into(),
            ]));
            options.social_providers = vec![Arc::new(FakeProvider("user@email.com"))];
            options.database_hooks.user.create.before = crate::common::before(|user| {
                let mut data = record! { "emailVerified" => true };
                if user["name"].as_str() == Some("Admin") {
                    data.insert("role".into(), "admin".into());
                }
                Ok(HookDecision::Replace(data))
            });
        })
        .await
    }

    async fn post_as(&self, headers: &HeaderMap, path: &str, body: Value) -> TestResponse {
        let path = format!("/admin/{path}");
        self.test.post(&path, body).headers(headers).await
    }

    async fn post(&self, path: &str, body: Value) -> TestResponse {
        self.post_as(&self.admin, path, body).await
    }

    async fn get_as(
        &self,
        headers: &HeaderMap,
        path: &str,
        query: &[(&str, &str)],
    ) -> TestResponse {
        let mut request = self.test.get(&format!("/admin/{path}")).headers(headers);
        for (name, value) in query {
            request = request.query(name, value);
        }
        request.await
    }

    async fn list(&self, query: &[(&str, &str)]) -> Value {
        ok(self.get_as(&self.admin, "list-users", query).await)
    }

    async fn sign_up(&self, email: &str, name: &str) -> Person {
        sign_up(&self.test, email, name).await
    }

    /// The user without a role that signed up in the shared instance.
    async fn user(&self) -> Person {
        self.sign_up("user@test.com", "Test User").await
    }

    async fn create(&self, body: Value) -> Created {
        let body = ok(self.post("create-user", body).await);
        Created {
            id: id(&body["user"]),
            email: field(&body["user"], "email"),
        }
    }

    /// The user the admin creates in the shared instance.
    async fn new_user(&self) -> Created {
        let body = json!({
            "name": "Test User",
            "email": "user@email.com",
            "password": "test",
            "role": "user",
        });
        self.create(body).await
    }

    async fn ban(&self, body: Value) -> Value {
        ok(self.post("ban-user", body).await)["user"].take()
    }

    async fn sign_in(&self, email: &str, password: &str) -> TestResponse {
        let body = json!({ "email": email, "password": password });
        self.test.post("/sign-in/email", body).await
    }

    async fn sessions(&self, user_id: &str) -> Vec<Value> {
        let body = ok(self
            .post("list-user-sessions", json!({ "userId": user_id }))
            .await);
        body["sessions"].as_array().unwrap().clone()
    }

    /// Signs in with Google, and returns where the callback redirects to.
    async fn google_redirect(&self, body: Value) -> url::Url {
        let response = self.test.post("/sign-in/social", body).await;
        let mut headers = HeaderMap::new();
        cookie_setter(&mut headers, &response);
        let url = url::Url::parse(&field(&ok(response), "url")).unwrap();
        let state = url.query_pairs().find(|(name, _)| name == "state");
        let request = self.test.get("/callback/google").query("code", "test");
        let request = request.query("state", &state.unwrap().1);
        let response = request.headers(&headers).await;
        assert_eq!(response.status(), 302);
        url::Url::parse(response.location()).unwrap()
    }
}

fn param(url: &url::Url, name: &str) -> String {
    let pair = url.query_pairs().find(|(key, _)| key == name);
    pair.expect("the parameter is present").1.into_owned()
}

fn users(list: &Value) -> &Vec<Value> {
    list["users"].as_array().unwrap()
}

mod admin_plugin {
    use super::*;

    #[tokio::test]
    async fn allows_admin_to_get_user() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let found = it.get_as(&it.admin, "get-user", &[("id", &user.id)]).await;
        assert_eq!(ok(found)["email"], user.email);
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_get_user() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let query = [("id", user.id.as_str())];
        let response = it.get_as(&user.headers, "get-user", &query).await;
        assert_error(&response, 403, "YOU_ARE_NOT_ALLOWED_TO_GET_USER");
    }

    #[tokio::test]
    async fn allows_admin_to_create_users() {
        let it = Fixture::new().await;
        let body = json!({ "name": "Test User", "email": "user@email.com", "password": "test", "role": "user" });
        let body = ok(it.post("create-user", body).await);
        assert_eq!(body["user"]["role"], "user");
    }

    #[tokio::test]
    async fn allows_admin_to_create_users_without_password() {
        let it = Fixture::new().await;
        let body = json!({ "name": "Passwordless User", "email": "passwordless@email.com", "role": "user" });
        let body = ok(it.post("create-user", body).await);
        let expected = json!({ "name": "Passwordless User", "email": "passwordless@email.com", "role": "user" });
        assert_matches(&body["user"], &expected);
        let response = it.sign_in("passwordless@email.com", "anypassword").await;
        assert!(!response.is_ok());
    }

    #[tokio::test]
    async fn allows_admin_to_create_user_with_multiple_roles() {
        let it = Fixture::new().await;
        let body = json!({
            "name": "Test User mr",
            "email": "testmr@test.com",
            "password": "test",
            "role": ["user", "admin"],
        });
        let created = ok(it.post("create-user", body).await);
        assert_eq!(created["user"]["role"], "user,admin");
        let query = [
            ("filterField", "role"),
            ("filterOperator", "contains"),
            ("filterValue", "admin"),
        ];
        assert_eq!(users(&it.list(&query).await).len(), 2);
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_create_users() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let body = json!({ "name": "Test User", "email": "test2@test.com", "password": "test", "role": "user" });
        let response = it.post_as(&user.headers, "create-user", body).await;
        assert_eq!(response.status(), 403);
    }

    /// An admin and two users.
    async fn with_users() -> Fixture {
        let it = Fixture::new().await;
        it.user().await;
        it.new_user().await;
        it
    }

    #[tokio::test]
    async fn allows_admin_to_list_users() {
        let it = with_users().await;
        assert_eq!(users(&it.list(&[("limit", "2")]).await).len(), 2);
    }

    #[tokio::test]
    async fn lists_users_with_search_query() {
        let it = with_users().await;
        let query = [
            ("filterField", "role"),
            ("filterOperator", "eq"),
            ("filterValue", "admin"),
        ];
        assert_eq!(it.list(&query).await["total"], 1);
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_list_users() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let response = it.get_as(&user.headers, "list-users", &[("limit", "2")]);
        assert_eq!(response.await.status(), 403);
    }

    #[tokio::test]
    async fn allows_admin_to_count_users() {
        let it = with_users().await;
        let list = it.list(&[("limit", "2")]).await;
        assert_eq!(users(&list).len(), 2);
        assert_eq!(list["total"], 3);
        assert_eq!(list["limit"], 2);
    }

    #[tokio::test]
    async fn sorts_users_by_name() {
        let it = with_users().await;
        let list = it.list(&[("sortBy", "name"), ("sortDirection", "desc")]);
        assert_eq!(list.await["users"][0]["name"], "Test User");
        let list = it.list(&[("sortBy", "name"), ("sortDirection", "asc")]);
        assert_eq!(list.await["users"][0]["name"], "Admin");
    }

    #[tokio::test]
    async fn allows_offset_and_limit() {
        let it = with_users().await;
        let list = it.list(&[("limit", "1"), ("offset", "1")]).await;
        assert_eq!(users(&list).len(), 1);
        assert_eq!(list["users"][0]["name"], "Test User");
    }

    #[tokio::test]
    async fn searches_users_by_name() {
        let it = with_users().await;
        let query = [
            ("searchValue", "Admin"),
            ("searchField", "name"),
            ("searchOperator", "contains"),
        ];
        assert_eq!(users(&it.list(&query).await).len(), 1);
    }

    #[tokio::test]
    async fn filters_users_by_role() {
        let it = with_users().await;
        let query = [
            ("filterValue", "admin"),
            ("filterField", "role"),
            ("filterOperator", "eq"),
        ];
        let list = it.list(&query).await;
        assert_eq!(users(&list).len(), 1);
        assert_eq!(list["users"][0]["role"], "admin");
        assert_eq!(list["total"], 1);
    }

    #[tokio::test]
    async fn applies_a_falsy_filter_value() {
        let it = with_users().await;
        let banned = it.sign_up("falsy-filter-test@test.com", "Falsy").await;
        let total = it.list(&[]).await["total"].as_u64().unwrap();
        it.ban(json!({ "userId": banned.id })).await;
        // Server code can pass a real boolean, and clients its text.
        let input = signed_in(&it.admin)
            .query("filterField", "banned")
            .query("filterOperator", "eq")
            .query("filterValue", false);
        let direct = it.test.call("listUsers", input).await.unwrap().into_json();
        let query = [
            ("filterField", "banned"),
            ("filterOperator", "eq"),
            ("filterValue", "false"),
        ];
        for list in [direct, it.list(&query).await] {
            assert_eq!(users(&list).len() as u64, total - 1);
            assert!(users(&list).iter().all(|user| user["banned"] == false));
            assert!(users(&list).iter().all(|user| user["id"] != banned.id));
        }
    }

    async fn excludes_by(field: &str) {
        let it = with_users().await;
        let all = it.list(&[]).await;
        let first = id(&all["users"][0]);
        let query = [
            ("filterValue", first.as_str()),
            ("filterField", field),
            ("filterOperator", "ne"),
        ];
        let rest = it.list(&query).await;
        assert_eq!(users(&rest).len(), users(&all).len() - 1);
        assert!(users(&rest).iter().all(|user| user["id"] != first));
    }

    #[tokio::test]
    async fn filters_users_by_id_with_ne() {
        excludes_by("id").await;
    }

    #[tokio::test]
    async fn filters_users_by_underscore_id_with_ne() {
        excludes_by("_id").await;
    }

    #[tokio::test]
    async fn combines_search_and_filter() {
        let it = with_users().await;
        let query = [
            ("filterValue", "admin"),
            ("filterField", "role"),
            ("filterOperator", "eq"),
            ("searchValue", "test"),
            ("searchField", "email"),
            ("searchOperator", "contains"),
        ];
        let list = it.list(&query).await;
        assert_eq!(users(&list).len(), 1);
        assert_eq!(list["users"][0]["email"], "test@test.com");
    }

    #[tokio::test]
    async fn sets_user_role() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        let body = json!({ "userId": user.id, "role": "admin" });
        let body = ok(it.post("set-role", body).await);
        assert_eq!(body["user"]["role"], "admin");
    }

    #[tokio::test]
    async fn sets_multiple_user_roles() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        let body = json!({ "userId": user.id, "role": ["user", "admin"] });
        let body = ok(it.post("set-role", body).await);
        assert_eq!(body["user"]["role"], "user,admin");
    }

    /// Whether everyone but admins is refused.
    async fn forbids(path: &str, body: impl FnOnce(&str) -> Value) {
        let it = Fixture::new().await;
        let user = it.user().await;
        let target = it.new_user().await;
        let response = it.post_as(&user.headers, path, body(&target.id)).await;
        assert_eq!(response.status(), 403);
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_set_user_role() {
        forbids("set-role", |id| json!({ "userId": id, "role": "admin" })).await;
    }

    #[tokio::test]
    async fn bans_user() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        let banned = it.ban(json!({ "userId": user.id })).await;
        assert_eq!(banned["banned"], true);
        assert_eq!(banned["banReason"], "No reason");
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_ban_user() {
        forbids("ban-user", |id| json!({ "userId": id })).await;
    }

    const DAY: i64 = 60 * 60 * 24;

    async fn with_banned_user() -> (Fixture, Created) {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        let body = json!({ "userId": user.id, "banReason": "Test reason", "banExpiresIn": DAY });
        let banned = it.ban(body).await;
        assert_eq!(banned["banned"], true);
        assert_eq!(banned["banReason"], "Test reason");
        assert!(banned["banExpires"].is_string());
        (it, user)
    }

    #[tokio::test]
    async fn bans_user_with_reason_and_expiration() {
        with_banned_user().await;
    }

    #[tokio::test]
    async fn does_not_allow_banned_user_to_sign_in() {
        let (it, user) = with_banned_user().await;
        assert_error(&it.sign_in(&user.email, "test").await, 403, "BANNED_USER");
    }

    #[tokio::test]
    async fn does_not_allow_banned_user_to_sign_in_with_social_provider() {
        let (it, _) = with_banned_user().await;
        let url = it.google_redirect(json!({ "provider": "google" })).await;
        assert_eq!(param(&url, "error"), "BANNED_USER");
    }

    #[tokio::test]
    async fn redirects_banned_social_sign_in_to_a_cross_origin_url() {
        let (it, _) = with_banned_user().await;
        let to = "https://frontend.example.com/auth-error";
        let body = json!({ "provider": "google", "errorCallbackURL": to });
        let url = it.google_redirect(body).await;
        assert_eq!(url.as_str().split('?').next(), Some(to));
        assert_eq!(param(&url, "error"), "BANNED_USER");
        assert_eq!(param(&url, "error_description"), "Banned: Test reason");
    }

    #[tokio::test]
    async fn resolves_async_banned_user_message() {
        let (it, user) = with_banned_user().await;
        let body = it.sign_in(&user.email, "test").await.json();
        assert_eq!(body["message"], "Banned: Test reason");
    }

    #[tokio::test]
    async fn allows_banned_user_to_sign_in_if_ban_expired() {
        let (it, user) = with_banned_user().await;
        pass(&it.test, &["user"], DAY + 1).await;
        let body = ok(it.sign_in(&user.email, "test").await);
        assert_eq!(body["user"]["id"], user.id);
        // The ban is lifted for good.
        let user = it.get_as(&it.admin, "get-user", &[("id", &user.id)]).await;
        let expected = json!({ "banned": false, "banReason": null, "banExpires": null });
        assert_matches(&ok(user), &expected);
    }

    #[tokio::test]
    async fn clears_the_expired_expiration_when_banning_again() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        it.ban(json!({ "userId": user.id, "banExpiresIn": 3600 }))
            .await;
        pass(&it.test, &["user"], 7200).await;
        let banned = it.ban(json!({ "userId": user.id })).await;
        assert_matches(&banned, &json!({ "banned": true, "banExpires": null }));
        assert_eq!(it.sign_in(&user.email, "test").await.status(), 403);
    }

    #[tokio::test]
    async fn does_not_create_a_session_for_a_banned_user_outside_an_endpoint() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        it.ban(json!({ "userId": user.id })).await;
        let context = it.test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let session = adapter.create_session(&user.id, Default::default()).await;
        assert_eq!(api_error(session).code(), Some("BANNED_USER"));
    }

    #[tokio::test]
    async fn unbans_user() {
        let (it, user) = with_banned_user().await;
        let body = ok(it.post("unban-user", json!({ "userId": user.id })).await);
        let expected = json!({ "banned": false, "banExpires": null, "banReason": null });
        assert_matches(&body["user"], &expected);
        ok(it.sign_in(&user.email, "test").await);
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_unban_user() {
        forbids("unban-user", |id| json!({ "userId": id })).await;
    }

    #[tokio::test]
    async fn lists_user_sessions() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        ok(it.sign_in(&user.email, "test").await);
        assert_eq!(it.sessions(&user.id).await.len(), 1);
    }

    async fn misses(path: &str, body: Value) {
        let it = Fixture::new().await;
        let response = it.post(path, body).await;
        assert_error(&response, 404, "USER_NOT_FOUND");
    }

    #[tokio::test]
    async fn returns_404_from_unban_user_for_unknown_users() {
        misses("unban-user", json!({ "userId": "nonexistent-user-id" })).await;
    }

    #[tokio::test]
    async fn returns_404_from_ban_user_for_unknown_users() {
        misses("ban-user", json!({ "userId": "nonexistent-user-id" })).await;
    }

    #[tokio::test]
    async fn returns_404_from_set_role_for_unknown_users() {
        let body = json!({ "userId": "nonexistent-user-id", "role": "admin" });
        misses("set-role", body).await;
    }

    #[tokio::test]
    async fn returns_404_from_update_user_for_unknown_users() {
        let body = json!({ "userId": "nonexistent-user-id", "data": { "name": "John Doe" } });
        misses("update-user", body).await;
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_list_user_sessions() {
        forbids("list-user-sessions", |id| json!({ "userId": id })).await;
    }

    /// Someone, and the headers of the admin who impersonates them.
    pub(super) async fn impersonated(it: &Fixture) -> (Person, HeaderMap) {
        let user = it.sign_up("impersonate@mail.com", "Impersonate User").await;
        let body = json!({ "userId": user.id });
        let response = it.post("impersonate-user", body).await;
        let mut headers = HeaderMap::new();
        cookie_setter(&mut headers, &response);
        let body = ok(response);
        assert!(body["session"]["token"].is_string());
        assert_eq!(body["user"]["id"], user.id);
        (user, headers)
    }

    #[tokio::test]
    async fn allows_admins_to_impersonate_user() {
        let it = Fixture::new().await;
        let (user, headers) = impersonated(&it).await;
        let found = session(&it.test, &headers).await;
        assert_eq!(found["user"]["id"], user.id);
        let admin = session(&it.test, &it.admin).await["user"]["id"].clone();
        assert_eq!(found["session"]["impersonatedBy"], admin);
    }

    #[tokio::test]
    async fn revalidates_the_client_session_after_impersonation() {
        use better_auth_client::{
            AuthClient, BetterAuthClientPlugin, ClientAtomListener, ClientError, ClientOptions,
            FnTransport,
        };
        use std::sync::Mutex;
        use std::time::Duration;

        /// The part of the admin client that matters here.
        struct AdminClient;
        impl BetterAuthClientPlugin for AdminClient {
            fn id(&self) -> &str {
                "admin-client"
            }
            fn atom_listeners(&self) -> Vec<ClientAtomListener> {
                vec![ClientAtomListener::new("$sessionSignal", |path| {
                    path == "/admin/impersonate-user" || path == "/admin/stop-impersonating"
                })]
            }
        }

        async fn wait_for(client: &AuthClient, id: &str) {
            let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
            let subscription = client.use_session().subscribe(move |state, _| {
                let is_settled = !state.is_pending && !state.is_refetching;
                if let Some(data) = state.data.as_ref().filter(|_| is_settled) {
                    let _ = send.send(data.user_value().unwrap()["id"].clone());
                }
            });
            let found = async { while receive.recv().await.unwrap() != id {} };
            let found = tokio::time::timeout(Duration::from_secs(5), found).await;
            found.expect("the client learns who is signed in");
            subscription.unsubscribe();
        }

        let it = Fixture::new().await;
        let target = it.sign_up("impersonate-reactive@mail.com", "Target").await;
        // The cookies of the browser.
        let cookies = Arc::new(Mutex::new(it.admin.clone()));
        let test = it.test.clone();
        let transport = FnTransport::new(move |mut request| {
            let (test, cookies) = (test.clone(), cookies.clone());
            async move {
                request
                    .headers_mut()
                    .extend(cookies.lock().unwrap().clone());
                let response = TestResponse(test.auth.handler(request).await);
                cookie_setter(&mut cookies.lock().unwrap(), &response);
                Ok::<_, ClientError>(response.0)
            }
        });
        let options = ClientOptions::new()
            .base_url("http://localhost:3000")
            .transport(transport)
            .plugin(AdminClient);
        let client = AuthClient::new(options).unwrap();

        let admin = id(&session(&it.test, &it.admin).await["user"]);
        wait_for(&client, &admin).await;
        let body = json!({ "userId": target.id });
        let path = "/admin/impersonate-user";
        let response = client.proxy().call_route(path, Some(body), None).await;
        assert_eq!(response.unwrap().data.unwrap()["user"]["id"], target.id);
        let fresh = client.get_session(None, None).await.unwrap();
        assert_eq!(fresh.data.unwrap().user_value().unwrap()["id"], target.id);
        wait_for(&client, &target.id).await;
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_impersonate_user() {
        forbids("impersonate-user", |id| json!({ "userId": id })).await;
    }

    #[tokio::test]
    async fn does_not_impersonate_admins_without_permission() {
        let it = Fixture::new().await;
        let user = it.sign_up("impersonate-admin@mail.com", "Other").await;
        let body = json!({ "userId": user.id, "role": "admin" });
        ok(it.post("set-role", body).await);
        let body = json!({ "userId": user.id });
        let response = it.post("impersonate-user", body).await;
        assert_error(&response, 403, "YOU_CANNOT_IMPERSONATE_ADMINS");
    }

    #[tokio::test]
    async fn impersonates_admins_with_permission() {
        use better_auth_access::{AccessControl, statements};
        let regular = statements! {
            "user" => ["create", "list", "set-role", "ban", "impersonate", "delete",
                "set-password", "get", "update"],
            "session" => ["list", "revoke", "delete"],
        };
        let mut all = regular.clone();
        all["user"].push("impersonate-admins".into());
        let ac = AccessControl::new(all.clone());
        let nothing = statements! { "user" => [], "session" => [] };
        let roles = [("super-admin", all), ("admin", regular), ("user", nothing)];
        let roles = roles.map(|(name, statements)| (name.to_owned(), ac.new_role(statements)));
        let plugin = AdminOptions {
            roles: Some(roles.into()),
            ..Default::default()
        };
        let it = Fixture::with(plugin, |options| {
            options.database_hooks.user.create.before = roles_by_name(&[("Admin", "super-admin")]);
        })
        .await;
        let target = it.sign_up("target-admin-perm@test.com", "Target").await;
        let other = it.sign_up("regular-admin-perm@test.com", "Regular").await;
        for user in [&target, &other] {
            let body = json!({ "userId": user.id, "role": "admin" });
            ok(it.post("set-role", body).await);
        }
        let body = json!({ "userId": target.id });
        let found = ok(it.post("impersonate-user", body.clone()).await);
        assert_eq!(found["user"]["id"], target.id);
        let response = it.post_as(&other.headers, "impersonate-user", body).await;
        assert_eq!(response.status(), 403);
    }

    #[tokio::test]
    async fn impersonates_admins_with_the_legacy_option() {
        let plugin = AdminOptions {
            allow_impersonating_admins: true,
            ..Default::default()
        };
        let it = Fixture::with(plugin, |_| {}).await;
        let target = it.sign_up("target-admin-legacy@test.com", "Target").await;
        let body = json!({ "userId": target.id, "role": "admin" });
        ok(it.post("set-role", body).await);
        let body = json!({ "userId": target.id });
        let found = ok(it.post("impersonate-user", body).await);
        assert_eq!(found["user"]["id"], target.id);
    }

    #[tokio::test]
    async fn filters_impersonated_sessions() {
        let it = Fixture::new().await;
        let (user, _) = impersonated(&it).await;
        let signed_in = it.test.sign_in_with_user(&user.email, "password123").await;
        let list = it.test.get("/list-sessions").headers(&signed_in.headers);
        assert_eq!(count(&ok(list.await)), 2);
        assert_eq!(it.sessions(&user.id).await.len(), 3);
    }

    #[tokio::test]
    async fn stops_impersonating() {
        let it = Fixture::new().await;
        let (user, mut headers) = impersonated(&it).await;
        let response = it.post_as(&headers, "stop-impersonating", json!({})).await;
        cookie_setter(&mut headers, &response);
        assert!(ok(response)["session"]["token"].is_string());
        let query = [
            ("filterField", "role"),
            ("filterOperator", "eq"),
            ("filterValue", "admin"),
        ];
        let list = ok(it.get_as(&headers, "list-users", &query).await);
        assert_eq!(users(&list).len(), 1);
        // The session of the impersonation is gone.
        assert_eq!(it.sessions(&user.id).await.len(), 1);
        let response = it.post_as(&headers, "stop-impersonating", json!({})).await;
        assert_error(&response, 400, "YOU_ARE_NOT_IMPERSONATING_ANYONE");
    }

    #[tokio::test]
    async fn revokes_user_session() {
        let it = Fixture::new().await;
        let user = it.user().await;
        for _ in 0..2 {
            ok(it.sign_in(&user.email, "password123").await);
        }
        let sessions = it.sessions(&user.id).await;
        assert_eq!(sessions.len(), 3);
        let body = json!({ "sessionToken": sessions[0]["token"] });
        let body = ok(it.post("revoke-user-session", body).await);
        assert_eq!(body["success"], true);
        assert_eq!(it.sessions(&user.id).await.len(), 2);
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_revoke_user_sessions() {
        forbids("revoke-user-sessions", |id| json!({ "userId": id })).await;
    }

    #[tokio::test]
    async fn revokes_user_sessions() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let body = json!({ "userId": user.id });
        let body = ok(it.post("revoke-user-sessions", body).await);
        assert_eq!(body["success"], true);
        assert!(it.sessions(&user.id).await.is_empty());
    }

    #[tokio::test]
    async fn lists_everyone_without_the_user_role() {
        let it = with_users().await;
        let body = json!({ "name": "Two", "email": "two@test.com", "role": "admin" });
        it.create(body).await;
        let query = [
            ("sortBy", "createdAt"),
            ("sortDirection", "desc"),
            ("filterField", "role"),
            ("filterOperator", "ne"),
            ("filterValue", "user"),
        ];
        let list = it.list(&query).await;
        assert!(users(&list).len() >= 2);
        assert!(users(&list).iter().all(|user| user["role"] != "user"));
    }

    #[tokio::test]
    async fn sets_user_password() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        let body = json!({ "userId": user.id, "newPassword": "newPassword" });
        let body = ok(it.post("set-user-password", body).await);
        assert_eq!(body["status"], true);
        ok(it.sign_in(&user.email, "newPassword").await);
    }

    async fn rejects_password(user_id: Option<&str>, password: &str, code: &str, message: &str) {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        let user_id = user_id.unwrap_or(&user.id);
        let body = json!({ "userId": user_id, "newPassword": password });
        let response = it.post("set-user-password", body).await;
        assert_error(&response, 400, code);
        let body = response.json();
        assert!(body["message"].as_str().unwrap().contains(message));
    }

    #[tokio::test]
    async fn does_not_set_password_with_empty_user_id() {
        let message = "userId cannot be empty";
        rejects_password(Some(""), "newPassword", "VALIDATION_ERROR", message).await;
    }

    #[tokio::test]
    async fn does_not_set_an_empty_password() {
        let message = "newPassword cannot be empty";
        rejects_password(None, "", "VALIDATION_ERROR", message).await;
    }

    #[tokio::test]
    async fn does_not_set_a_short_password() {
        rejects_password(None, "1234567", "PASSWORD_TOO_SHORT", "Password too short").await;
    }

    #[tokio::test]
    async fn does_not_set_a_long_password() {
        let password = "a".repeat(129);
        rejects_password(None, &password, "PASSWORD_TOO_LONG", "Password too long").await;
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_set_user_password() {
        let body = |id: &str| json!({ "userId": id, "newPassword": "newPassword" });
        forbids("set-user-password", body).await;
    }

    #[tokio::test]
    async fn creates_a_credential_account_when_setting_a_first_password() {
        let it = Fixture::new().await;
        let body = json!({ "name": "None", "email": "no-credential@email.com", "role": "user" });
        let user = it.create(body).await;
        assert!(!it.sign_in(&user.email, "newPassword").await.is_ok());
        let body = json!({ "userId": user.id, "newPassword": "newPassword" });
        ok(it.post("set-user-password", body).await);
        let body = ok(it.sign_in(&user.email, "newPassword").await);
        assert_eq!(body["user"]["id"], user.id);
        let context = it.test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let account = adapter.find_credential_account(&user.id).await;
        let account = account.unwrap().unwrap();
        assert_eq!(account.user_id, user.id);
        assert_eq!(account.provider_id, "credential");
        assert_eq!(account.account_id, user.id);
    }

    #[tokio::test]
    async fn returns_404_when_setting_the_password_of_unknown_users() {
        let body = json!({ "userId": "non-existent-user-id", "newPassword": "newPassword" });
        misses("set-user-password", body).await;
    }

    #[tokio::test]
    async fn deletes_user() {
        let it = Fixture::new().await;
        let user = it.new_user().await;
        let body = ok(it.post("remove-user", json!({ "userId": user.id })).await);
        assert_eq!(body["success"], true);
        assert_eq!(it.list(&[]).await["total"], 1);
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_delete_user() {
        forbids("remove-user", |id| json!({ "userId": id })).await;
    }

    #[tokio::test]
    async fn creates_users_from_the_server() {
        let it = Fixture::new().await;
        let body =
            json!({ "email": "test2@test.com", "password": "password", "name": "Test User" });
        let created = it
            .test
            .call("createUser", ApiInput::new().body(body.clone()));
        let created = created.await.unwrap().into_json();
        let expected = json!({ "email": "test2@test.com", "name": "Test User", "role": "user" });
        assert_matches(&created["user"], &expected);
        // Empty headers mean that a client is asking.
        let input = ApiInput::new().headers(HeaderMap::new()).body(body);
        let error = api_error(it.test.call("createUser", input).await);
        assert_eq!(error.status_code(), 401);
    }

    #[tokio::test]
    async fn updates_user() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let data = json!({
            "name": "Updated Name",
            "customField": "custom value",
            "role": ["member", "user"],
        });
        let body = json!({ "userId": user.id, "data": data });
        let body = ok(it.post("update-user", body).await);
        assert_eq!(body["name"], "Updated Name");
        assert_eq!(body["role"], "member,user");
    }

    #[tokio::test]
    async fn does_not_allow_non_admin_to_update_user() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let body = json!({ "userId": user.id, "data": { "name": "Unauthorized Update" } });
        let response = it.post_as(&user.headers, "update-user", body).await;
        assert_error(&response, 403, "YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS");
    }

    #[tokio::test]
    async fn does_not_update_password_through_update_user() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let body = json!({ "userId": user.id, "data": { "password": "new-password" } });
        let response = it.post("update-user", body).await;
        assert_error(&response, 400, "PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER");
    }

    #[tokio::test]
    async fn does_not_update_the_user_id() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let body = json!({ "userId": user.id, "data": { "id": "new-user-id" } });
        let response = it.post("update-user", body).await;
        assert_error(&response, 400, "USER_ID_CANNOT_BE_UPDATED");
        let found = it.get_as(&it.admin, "get-user", &[("id", &user.id)]).await;
        assert_eq!(ok(found)["id"], user.id);
    }

    #[tokio::test]
    async fn revokes_sessions_when_banning_through_update_user() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let data = json!({ "banned": true, "banReason": "Violation" });
        let body = json!({ "userId": user.id, "data": data });
        let body = ok(it.post("update-user", body).await);
        assert_eq!(body["banned"], true);
        assert!(it.sessions(&user.id).await.is_empty());
    }

    #[tokio::test]
    async fn does_not_allow_admins_to_ban_themselves_through_update_user() {
        let it = Fixture::new().await;
        let admin = id(&session(&it.test, &it.admin).await["user"]);
        let body = json!({ "userId": admin, "data": { "banned": true } });
        let response = it.post("update-user", body).await;
        assert_error(&response, 400, "YOU_CANNOT_BAN_YOURSELF");
    }

    #[tokio::test]
    async fn rejects_email_updates_that_collide_with_another_user() {
        let it = with_users().await;
        let user = it.sign_up("other@test.com", "Other").await;
        let body = json!({ "userId": user.id, "data": { "email": "user@test.com" } });
        let response = it.post("update-user", body).await;
        assert_error(&response, 400, "USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL");
    }

    #[tokio::test]
    async fn updates_and_normalizes_user_email() {
        let it = Fixture::new().await;
        let user = it.user().await;
        let data = json!({ "email": "Updated-Email@Test.com", "emailVerified": false });
        let body = json!({ "userId": user.id, "data": data });
        let body = ok(it.post("update-user", body).await);
        assert_eq!(body["email"], "updated-email@test.com");
        assert_eq!(body["emailVerified"], false);
    }
}

mod access_control {
    use better_auth_access::{AccessControl, Subset, statements};
    use better_auth_plugins_org::admin::has_permission;

    use super::*;

    fn plugin() -> AdminOptions {
        let ac = AccessControl::new(statements! {
            "user" => ["create", "read", "update", "delete", "list", "bulk-delete", "set-role"],
            "order" => ["create", "read", "update", "delete", "update-many"],
        });
        let admin = ac.new_role(statements! {
            "user" => ["create", "read", "update", "delete", "list", "set-role"],
            "order" => ["create", "read", "update", "delete"],
        });
        let user = ac.new_role(statements! { "user" => ["read"], "order" => ["read"] });
        let support = ac.new_role(statements! { "user" => ["update"], "order" => ["update"] });
        let creator = ac.new_role(statements! { "user" => ["create"], "order" => [] });
        let roles = [
            ("admin", admin),
            ("user", user),
            ("support", support),
            ("creator", creator),
        ];
        AdminOptions {
            roles: Some(roles.map(|(name, role)| (name.to_owned(), role)).into()),
            ..Default::default()
        }
    }

    async fn fixture() -> Fixture {
        Fixture::with(plugin(), |options| {
            options.database_hooks.user.create.before = roles_by_name(&[
                ("Admin", "admin"),
                ("Support", "support"),
                ("Creator", "creator"),
            ]);
        })
        .await
    }

    #[tokio::test]
    async fn does_not_update_roles_without_set_role() {
        let it = fixture().await;
        let support = it.sign_up("support@test.com", "Support").await;
        let update = |data| {
            let body = json!({ "userId": support.id, "data": data });
            it.post_as(&support.headers, "update-user", body)
        };
        let body = ok(update(json!({ "name": "Support Updated" })).await);
        assert_eq!(body["name"], "Support Updated");
        let response = update(json!({ "role": "admin" })).await;
        assert_eq!(response.status(), 403);
    }

    async fn update_role(role: &str) -> TestResponse {
        let it = fixture().await;
        let user = it.sign_up("role-target@test.com", "Role Target").await;
        let body = json!({ "userId": user.id, "data": { "role": role } });
        it.post("update-user", body).await
    }

    #[tokio::test]
    async fn rejects_unknown_roles_in_update_user() {
        assert_eq!(update_role("non-existent-role").await.status(), 400);
    }

    #[tokio::test]
    async fn updates_roles_with_set_role() {
        assert_eq!(ok(update_role("support").await)["role"], "support");
    }

    #[tokio::test]
    async fn requires_set_role_to_assign_roles_in_create_user() {
        let it = fixture().await;
        let creator = it.sign_up("creator@test.com", "Creator").await;
        let create = |email: &str, extra: Value| {
            let mut body = json!({ "name": "Created", "email": email, "password": "password" });
            let extra = extra.as_object().unwrap().clone();
            body.as_object_mut().unwrap().extend(extra);
            it.post_as(&creator.headers, "create-user", body)
        };
        let body = ok(create("created-by-creator@test.com", json!({})).await);
        assert_eq!(body["user"]["role"], "user");
        for role in [
            json!({ "role": "admin" }),
            json!({ "data": { "role": "admin" } }),
        ] {
            let response = create("role-requested@test.com", role).await;
            assert_error(&response, 403, "YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE");
        }
    }

    async fn create_with_data_role(role: &str) -> TestResponse {
        let it = fixture().await;
        let body = json!({
            "name": "Data Role User",
            "email": "data-role@test.com",
            "password": "password",
            "data": { "role": role },
        });
        it.post("create-user", body).await
    }

    #[tokio::test]
    async fn rejects_unknown_roles_in_create_user() {
        let response = create_with_data_role("non-existent-role").await;
        assert_eq!(response.status(), 400);
    }

    #[tokio::test]
    async fn applies_a_role_in_the_data() {
        let body = ok(create_with_data_role("support").await);
        assert_eq!(body["user"]["role"], "support");
    }

    async fn support_cannot_update(data: Value, code: &str) {
        let it = fixture().await;
        let support = it.sign_up("support@test.com", "Support").await;
        let body = json!({ "userId": support.id, "data": data });
        let response = it.post_as(&support.headers, "update-user", body).await;
        assert_error(&response, 403, code);
    }

    #[tokio::test]
    async fn requires_ban_to_update_ban_fields() {
        let data = json!({ "banned": true, "banReason": "self-served ban" });
        support_cannot_update(data, "YOU_ARE_NOT_ALLOWED_TO_BAN_USERS").await;
    }

    #[tokio::test]
    async fn requires_set_email_to_update_email_fields() {
        let data = json!({ "email": "new-address@example.com", "emailVerified": true });
        support_cannot_update(data, "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_EMAIL").await;
    }

    const NO_PHONE: &str = "YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PHONE_NUMBER";

    #[tokio::test]
    async fn requires_set_phone_to_update_the_phone_number() {
        support_cannot_update(json!({ "phoneNumber": "+15550000001" }), NO_PHONE).await;
    }

    #[tokio::test]
    async fn requires_set_phone_to_update_whether_the_phone_number_is_verified() {
        support_cannot_update(json!({ "phoneNumberVerified": true }), NO_PHONE).await;
    }

    /// `checkRolePermission` of the client only calls this function.
    #[test]
    fn validates_without_a_server() {
        let options = plugin();
        let check = |role: &str, permissions: Subset| {
            has_permission(&options, "", Some(role), &permissions)
        };
        assert!(check("admin", statements! { "order" => ["create"] }));
        let both = statements! { "order" => ["create"], "user" => ["read"] };
        assert!(check("admin", both));
        assert!(!check("user", statements! { "user" => ["create"] }));
        let both = statements! { "order" => ["create"], "user" => ["create"] };
        assert!(!check("user", both));
    }

    async fn can(it: &Fixture, mut who: Value, permissions: Value) -> bool {
        who["permissions"] = permissions;
        let result = it.test.call("userHasPermission", ApiInput::new().body(who));
        let result = result.await.unwrap().into_json();
        result["success"].as_bool().unwrap()
    }

    #[tokio::test]
    async fn validates_using_user_id() {
        let it = fixture().await;
        let who = json!({ "userId": id(&session(&it.test, &it.admin).await["user"]) });
        for (permissions, expected) in [
            (json!({ "user": ["create"] }), true),
            (json!({ "user": ["create"], "order": ["create"] }), true),
            (json!({ "order": ["update-many"] }), false),
            (
                json!({ "user": ["bulk-delete"], "order": ["update-many"] }),
                false,
            ),
        ] {
            assert_eq!(can(&it, who.clone(), permissions).await, expected);
        }
    }

    #[tokio::test]
    async fn validates_using_role() {
        let it = fixture().await;
        for (role, permissions, expected) in [
            ("admin", json!({ "user": ["create"] }), true),
            (
                "admin",
                json!({ "user": ["create"], "order": ["create"] }),
                true,
            ),
            ("user", json!({ "order": ["update"] }), false),
            (
                "user",
                json!({ "order": ["update"], "user": ["update"] }),
                false,
            ),
        ] {
            let who = json!({ "role": role });
            assert_eq!(can(&it, who, permissions).await, expected);
        }
    }

    #[tokio::test]
    async fn prefers_role_over_user_id() {
        let it = fixture().await;
        let user = it.sign_up("rolepriority@test.com", "Role Priority").await;
        let create = json!({ "user": ["create"] });
        let who = |role| json!({ "userId": user.id, "role": role });
        assert!(can(&it, who("admin"), create.clone()).await);
        assert!(!can(&it, who("user"), create).await);
    }

    #[tokio::test]
    async fn checks_permissions_for_a_banned_user_with_a_role() {
        let it = fixture().await;
        let user = it.sign_up("bannedwithrole@test.com", "Banned Role").await;
        let database = it.test.db().await;
        let banned = record! { "banned" => true, "banReason" => "Testing role priority" };
        let update = UpdateArgs::new("user", [Where::eq("id", user.id.as_str())], banned);
        database.update(update).await.unwrap();
        let create = json!({ "user": ["create"] });
        let with_role = json!({ "userId": user.id, "role": "admin" });
        assert!(can(&it, with_role, create.clone()).await);
        assert!(!can(&it, json!({ "userId": user.id }), create).await);
    }

    #[tokio::test]
    async fn does_not_allow_users_to_list_users() {
        let it = fixture().await;
        assert!(!users(&it.list(&[("limit", "10")]).await).is_empty());
        let user = it.user().await;
        let response = it.get_as(&user.headers, "list-users", &[("limit", "2")]);
        assert_eq!(response.await.status(), 403);
    }

    async fn rejects_role(role: Value) {
        let it = fixture().await;
        let user = it.new_user().await;
        let body = json!({ "userId": user.id, "role": role });
        let response = it.post("set-role", body).await;
        let code = "YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE";
        assert_error(&response, 400, code);
    }

    #[tokio::test]
    async fn does_not_set_multiple_unknown_roles() {
        rejects_role(json!(["user", "non-user"])).await;
    }

    #[tokio::test]
    async fn does_not_set_an_unknown_role() {
        rejects_role(json!("non-user")).await;
    }

    #[test]
    fn rejects_unknown_admin_roles() {
        let error = admin(AdminOptions {
            admin_roles: Some(vec!["non-existent-role".into()]),
            ..Default::default()
        });
        assert_eq!(
            error.unwrap_err().message,
            "Invalid admin roles: non-existent-role. Admin roles must be defined in the \
             'roles' configuration."
        );
    }

    #[tokio::test]
    async fn creates_a_user_with_a_custom_role() {
        let it = fixture().await;
        let body = json!({
            "name": "Test User with Support Role",
            "email": "support-role@test.com",
            "password": "test",
            "role": "support",
        });
        let body = ok(it.post("create-user", body).await);
        assert_eq!(body["user"]["role"], "support");
    }
}

mod user_id_validation {
    use better_auth_core::types::GenerateId;

    use super::*;

    async fn fixture() -> Fixture {
        let plugin = AdminOptions {
            banned_user_message: Some("Custom banned user message".into()),
            ..Default::default()
        };
        Fixture::with(plugin, |options| {
            options.advanced.database.generate_id = Some(GenerateId::Serial);
        })
        .await
    }

    #[tokio::test]
    async fn checks_permissions_with_number_ids() {
        let it = fixture().await;
        let body = json!({ "role": "admin", "permissions": { "user": ["create"] } });
        let body = ok(it.post("has-permission", body).await);
        assert_eq!(body["success"], true);
    }

    async fn rejects(mut body: Value, message: &str) {
        let it = fixture().await;
        body["permissions"] = json!({ "user": ["list"] });
        let result = it
            .test
            .call("userHasPermission", ApiInput::new().body(body));
        let error = api_error(result.await);
        assert_eq!((error.status_code(), error.message()), (400, message));
    }

    #[tokio::test]
    async fn requires_a_user_id_or_role() {
        rejects(json!({}), "user id or role is required").await;
    }

    #[tokio::test]
    async fn treats_an_empty_user_id_as_missing() {
        rejects(json!({ "userId": "" }), "user id or role is required").await;
    }

    #[tokio::test]
    async fn does_not_crash_if_the_user_id_is_not_a_number() {
        rejects(json!({ "userId": "NaN" }), "user not found").await;
    }
}

#[tokio::test]
async fn returns_banned_user_for_id_token_sign_in() {
    let plugin = AdminOptions {
        banned_user_message: Some("Custom banned user message".into()),
        ..Default::default()
    };
    let test = crate::common::empty_instance(|options| {
        options.plugins = vec![admin(plugin).unwrap()];
        options.social_providers = vec![Arc::new(FakeProvider("banned-idtoken@test.com"))];
        options.database_hooks.user.create.before = crate::common::before(|_| {
            let data = record! { "emailVerified" => true, "banned" => true };
            Ok(HookDecision::Replace(data))
        });
    })
    .await;
    let body = json!({ "provider": "google", "idToken": { "token": "id-token" } });
    let response = test.post("/sign-in/social", body).await;
    assert_error(&response, 403, "BANNED_USER");
    assert_eq!(response.json()["message"], "Custom banned user message");
}

mod provisioning_gate {
    use better_auth_core::types::{
        ValidateUserInfoAction, ValidateUserInfoMethod, ValidateUserInfoParams,
        ValidateUserInfoRejection,
    };

    use super::*;

    async fn create(email: &str) -> TestResponse {
        let it = Fixture::with(AdminOptions::default(), |options| {
            let validate = |params: ValidateUserInfoParams| async move {
                if params.source.method != ValidateUserInfoMethod::Admin {
                    return Ok(None);
                }
                assert_eq!(params.action, ValidateUserInfoAction::CreateUser);
                let email = params.user["email"].as_str().unwrap();
                let is_blocked = email.ends_with("@blocked.com");
                Ok(is_blocked.then(|| ValidateUserInfoRejection {
                    error: "admin_create_blocked".into(),
                    error_description: Some("This email domain is not allowed".into()),
                }))
            };
            options.user.validate_user_info = Some(AsyncCallback::from_async(validate));
        })
        .await;
        let body =
            json!({ "name": "User", "email": email, "password": "password", "role": "user" });
        it.post("create-user", body).await
    }

    #[tokio::test]
    async fn rejects_a_user_that_fails_validation() {
        let response = create("new@blocked.com").await;
        assert_error(&response, 403, "admin_create_blocked");
    }

    #[tokio::test]
    async fn allows_a_user_that_passes_validation() {
        let body = ok(create("ok@allowed.com").await);
        assert_eq!(body["user"]["email"], "ok@allowed.com");
    }
}

mod cookie_cache {
    use better_auth::api::routes::session::{GetSessionOptions, get_session_from_ctx};
    use better_auth_core::types::{HookEndpointContext, MiddlewareOutcome};

    use super::*;
    use crate::common::TestPlugin;

    async fn fixture() -> Fixture {
        let preload = |ctx: HookEndpointContext| async move {
            get_session_from_ctx(&ctx, GetSessionOptions::default()).await;
            Ok(MiddlewareOutcome::Continue)
        };
        let preload = AsyncCallback::from_async(preload);
        Fixture::with(AdminOptions::default(), |options| {
            let is_admin = |ctx: &HookEndpointContext| ctx.path.starts_with("/admin/");
            let plugin = TestPlugin::new("preload-cached-session").before(is_admin, preload);
            options.plugins.insert(0, plugin.build());
            options.session.cookie_cache.enabled = Some(true);
            options.session.cookie_cache.max_age = Some(300);
        })
        .await
    }

    /// Another admin, whose cookies include the cached session.
    async fn attacker(it: &Fixture) -> (String, HeaderMap) {
        let user = it.sign_up("attacker@test.com", "Admin").await;
        let response = it.sign_in(&user.email, "password123").await;
        let mut headers = HeaderMap::new();
        cookie_setter(&mut headers, &response);
        (user.id, headers)
    }

    #[tokio::test]
    async fn rejects_a_demoted_admin_with_a_cached_session() {
        let it = fixture().await;
        let victim = it.sign_up("victim@test.com", "Victim").await;
        let (id, headers) = attacker(&it).await;
        let body = json!({ "userId": id, "role": "user" });
        let body = ok(it.post("set-role", body).await);
        assert_eq!(body["user"]["role"], "user");
        // The cache still says otherwise.
        let cached = ok(it.test.get("/get-session").headers(&headers).await);
        assert_eq!(cached["user"]["role"], "admin");

        let body = json!({ "userId": id, "role": "admin" });
        let response = it.post_as(&headers, "set-role", body).await;
        assert_eq!(response.status(), 403);
        let body = json!({ "permissions": { "user": ["set-role"] } });
        let body = ok(it.post_as(&headers, "has-permission", body).await);
        assert_eq!(body["success"], false);
        let body = json!({ "userId": victim.id });
        let response = it.post_as(&headers, "impersonate-user", body).await;
        assert_eq!(response.status(), 403);

        let live = it
            .test
            .get("/get-session")
            .query("disableCookieCache", "true");
        let live = ok(live.headers(&headers).await);
        assert_eq!(live["user"]["role"], "user");
    }

    #[tokio::test]
    async fn rejects_a_banned_admin_with_a_cached_session() {
        let it = fixture().await;
        let (id, headers) = attacker(&it).await;
        assert_eq!(it.ban(json!({ "userId": id })).await["banned"], true);
        let response = it.get_as(&headers, "list-users", &[("limit", "10")]);
        assert_eq!(response.await.status(), 401);
    }
}

mod failures {
    use better_auth_core::error::Error;
    use better_auth_core::types::{PasswordOptions, PasswordVerification};

    use super::*;
    use crate::common::{Calls, before};

    /// Hashes by adding a prefix, and records what it hashes.
    fn password(hashed: Calls<String>) -> PasswordOptions {
        let hash = move |password: String| {
            hashed.push(password.clone());
            async move {
                if password == "rejected-password" {
                    return Err(Error::msg("rejected by hasher"));
                }
                Ok(format!("hashed:{password}"))
            }
        };
        let verify = |it: PasswordVerification| async move {
            Ok(it.hash == format!("hashed:{}", it.password))
        };
        PasswordOptions {
            hash: Some(AsyncCallback::from_async(hash)),
            verify: Some(AsyncCallback::from_async(verify)),
        }
    }

    async fn with_hasher(hashed: Calls<String>) -> TestInstance {
        instance(|options| {
            options.email_and_password.password = password(hashed);
            options.plugins = vec![admin(AdminOptions::default()).unwrap()];
            options.database_hooks.account.create.before = before(|account| {
                if account["password"].as_str() == Some("hashed:rejected-account") {
                    return Err(Error::msg("rejected by account hook"));
                }
                Ok(HookDecision::Continue)
            });
        })
        .await
    }

    async fn create(
        test: &TestInstance,
        password: &str,
    ) -> better_auth_core::Result<better_auth::api::ApiOutput> {
        let body = json!({ "email": "new@test.com", "name": "New", "password": password });
        test.call("createUser", ApiInput::new().body(body)).await
    }

    #[tokio::test]
    async fn rejects_a_long_password_before_hashing() {
        let hashed = Calls::default();
        let test = with_hasher(hashed.clone()).await;
        hashed.clear();
        let error = api_error(create(&test, &"x".repeat(129)).await);
        assert_eq!(error.status_code(), 400);
        assert_eq!(error.code(), Some("PASSWORD_TOO_LONG"));
        assert_eq!(hashed.len(), 0);
    }

    async fn leaves_no_user_behind(password: &str, message: &str) {
        let test = with_hasher(Calls::default()).await;
        let error = create(&test, password).await.unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        let created = create(&test, "accepted-password").await.unwrap();
        assert_eq!(created.json()["user"]["email"], "new@test.com");
    }

    #[tokio::test]
    async fn leaves_no_user_behind_when_hashing_fails() {
        leaves_no_user_behind("rejected-password", "rejected by hasher").await;
    }

    #[tokio::test]
    async fn leaves_no_user_behind_when_creating_the_account_fails() {
        leaves_no_user_behind("rejected-account", "rejected by account hook").await;
    }

    async fn revokes(vetoes: bool) -> (Value, bool) {
        let it = Fixture::with(AdminOptions::default(), |options| {
            if vetoes {
                let veto = before(|_| Ok(HookDecision::Cancel));
                options.database_hooks.session.delete.before = veto;
            }
        })
        .await;
        let target = it.sign_up("revoke-target@test.com", "Revoke Target").await;
        let token = field(&target.body, "token");
        let body = json!({ "sessionToken": token });
        let body = ok(it.post("revoke-user-session", body).await);
        let context = it.test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let remaining = adapter.find_session(&token).await.unwrap();
        (body, remaining.is_some())
    }

    #[tokio::test]
    async fn does_not_report_success_when_a_hook_keeps_the_session() {
        let (body, remains) = revokes(true).await;
        assert!(remains);
        assert_eq!(body["success"], false);
    }

    #[tokio::test]
    async fn reports_success_when_the_session_is_deleted() {
        let (body, remains) = revokes(false).await;
        assert!(!remains);
        assert_eq!(body["success"], true);
    }

    #[tokio::test]
    async fn keeps_the_user_and_sessions_when_a_hook_keeps_the_user() {
        let it = Fixture::with(AdminOptions::default(), |options| {
            let veto = before(|_| Ok(HookDecision::Cancel));
            options.database_hooks.user.delete.before = veto;
        })
        .await;
        let target = it.sign_up("remove-target@test.com", "Remove Target").await;
        let response = it.post("remove-user", json!({ "userId": target.id })).await;
        assert_error(&response, 400, "FAILED_TO_DELETE_USER");
        let context = it.test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let user = adapter.find_user_by_id(&target.id).await.unwrap();
        assert!(user.is_some());
        let token = field(&target.body, "token");
        assert!(adapter.find_session(&token).await.unwrap().is_some());
    }
}

/// The phone number plugin is in another crate, so its fields stand in for it.
#[tokio::test]
async fn lets_the_default_admin_role_change_a_phone_number() {
    use better_auth_core::db::schema::DBFieldAttribute;
    let it = Fixture::with(AdminOptions::default(), |options| {
        let phone = DBFieldAttribute::string().required(false).unique();
        let plugin = crate::common::TestPlugin::new("phone-number");
        let plugin = plugin.field("user", "phoneNumber", phone.sortable());
        options.plugins.push(plugin.build());
    })
    .await;
    let target = it.sign_up("phone-target@test.com", "Target").await;
    let body = json!({ "userId": target.id, "data": { "phoneNumber": "+15550000003" } });
    let body = ok(it.post("update-user", body).await);
    assert_eq!(body["phoneNumber"], "+15550000003");
}

/// Whoever has an id in `admin_user_ids` may do everything, so nobody may choose
/// the id of a new user.
#[tokio::test]
async fn does_not_create_users_with_a_chosen_id() {
    use better_auth_access::{AccessControl, statements};
    use better_auth_plugins_org::admin::{default_roles, default_statements};

    let ac = AccessControl::new(default_statements());
    let creator = ac.new_role(statements! { "user" => ["create"], "session" => [] });
    let mut roles = default_roles().clone();
    roles.insert("creator".into(), creator);
    let plugin = AdminOptions {
        roles: Some(roles),
        admin_user_ids: vec!["reserved-admin".into()],
        ..Default::default()
    };
    let it = Fixture::with(plugin, |options| {
        let roles = &[("Admin", "admin"), ("Creator", "creator")];
        options.database_hooks.user.create.before = roles_by_name(roles);
    })
    .await;
    let creator = it.sign_up("creator@test.com", "Creator").await;
    let mut body = json!({
        "email": "new@test.com",
        "name": "New",
        "password": "password123",
        "data": { "id": "reserved-admin" },
    });
    // Neither those with one permission, nor admins, nor server code.
    for headers in [&creator.headers, &it.admin] {
        let response = it.post_as(headers, "create-user", body.clone()).await;
        assert_error(&response, 400, "USER_ID_CANNOT_BE_UPDATED");
    }
    let input = ApiInput::new().body(body.clone());
    let error = api_error(it.test.call("createUser", input).await);
    assert_eq!(error.code(), Some("USER_ID_CANNOT_BE_UPDATED"));
    let chosen = [Where::eq("id", "reserved-admin")];
    assert!(rows(&it.test, "user", chosen).await.is_empty());
    assert!(!it.sign_in("new@test.com", "password123").await.is_ok());

    body["data"] = json!({});
    let response = it.post_as(&creator.headers, "create-user", body).await;
    assert_ne!(id(&ok(response)["user"]), "reserved-admin");
    let signed_in = it
        .test
        .sign_in_with_user("new@test.com", "password123")
        .await;
    let response = it.get_as(&signed_in.headers, "list-users", &[]).await;
    assert_eq!(response.status(), 403);
}

mod plugin_options {
    use better_auth_core::types::Plugin;

    use super::*;

    const MONTH: i64 = 60 * 60 * 24 * 30;

    #[test]
    fn are_exposed() {
        let plugin = AdminOptions {
            default_role: Some("member".into()),
            impersonation_session_duration: Some(MONTH),
            admin_user_ids: vec!["a".into()],
            banned_user_message: Some("Banned".into()),
            ..Default::default()
        };
        let expected = json!({
            "defaultRole": "member",
            "impersonationSessionDuration": MONTH,
            "adminUserIds": ["a"],
            "bannedUserMessage": "Banned",
            "allowImpersonatingAdmins": false,
        });
        assert_eq!(admin(plugin).unwrap().options(), Some(expected));
    }

    /// A revocation must be remembered for as long as a session that it ends
    /// could last.
    async fn keeps_the_cutoff(path: &str) {
        let storage = TestStorage::default();
        let plugin = AdminOptions {
            impersonation_session_duration: Some(MONTH),
            ..Default::default()
        };
        let it = Fixture::with(plugin, |options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
        })
        .await;
        let (user, _) = super::admin_plugin::impersonated(&it).await;
        ok(it.post(path, json!({ "userId": user.id })).await);
        let key = format!("revoked-sessions-before-{}", user.id);
        let ttls = storage.ttls.lock().unwrap();
        let ttl = ttls.get(&key).copied().expect("the cutoff is stored");
        assert!(ttl.is_none_or(|ttl| ttl >= MONTH as u64), "{ttl:?}");
    }

    #[tokio::test]
    async fn keep_the_cutoff_of_a_ban_for_an_impersonation() {
        keeps_the_cutoff("ban-user").await;
    }

    #[tokio::test]
    async fn keep_the_cutoff_of_a_revocation_for_an_impersonation() {
        keeps_the_cutoff("revoke-user-sessions").await;
    }
}

mod impersonation_sessions {
    use better_auth_core::db::adapter::WhereArgs;
    use better_auth_core::db::schema::DBFieldAttribute;
    use chrono::{Duration, Utc};

    use super::admin_plugin::impersonated;
    use super::*;

    #[tokio::test]
    async fn do_not_restore_an_expired_session() {
        let it = Fixture::new().await;
        let token = field(&session(&it.test, &it.admin).await["session"], "token");
        let (_, headers) = impersonated(&it).await;
        let of_admin = [Where::eq("token", token)];
        let expired = record! { "expiresAt" => Utc::now() - Duration::minutes(1) };
        let expire = UpdateArgs::new("session", of_admin.clone(), expired);
        assert!(it.test.db().await.update(expire).await.unwrap().is_some());

        let response = it.post_as(&headers, "stop-impersonating", json!({})).await;
        assert_error(&response, 500, "FAILED_TO_FIND_ADMIN_SESSION");
        assert!(!response.cookies().contains_key("better-auth.session_token"));
        assert!(rows(&it.test, "session", of_admin).await.is_empty());
    }

    #[tokio::test]
    async fn do_not_restore_the_admin_after_they_were_revoked() {
        let it = Fixture::with(AdminOptions::default(), |options| {
            options.session.cookie_cache.enabled = Some(true);
            options.session.cookie_cache.max_age = Some(300);
        })
        .await;
        let (user, headers) = impersonated(&it).await;
        let revoked = [Where::eq("userId", user.id.as_str())];
        let revoked = WhereArgs::new("session", revoked);
        it.test.db().await.delete_many(revoked).await.unwrap();
        // The cache does not know yet.
        let cached = ok(it.test.get("/get-session").headers(&headers).await);
        assert_eq!(cached["user"]["id"], user.id);

        let response = it.post_as(&headers, "stop-impersonating", json!({})).await;
        assert_eq!(response.status(), 401);
        let cookies = response.cookies();
        let restored = cookies.get("better-auth.session_token");
        assert!(restored.is_none_or(|cookie| cookie.value.is_empty()));
    }

    #[tokio::test]
    async fn leave_out_fields_that_are_not_returned() {
        let it = Fixture::with(AdminOptions::default(), |options| {
            let fields = &mut options.session.model.additional_fields;
            let field = |value: &str| DBFieldAttribute::string().default_value(value);
            fields.insert("note".into(), field("visible"));
            fields.insert("secret".into(), field("hidden").returned(false));
        })
        .await;
        let user = it.user().await;
        let body = json!({ "userId": user.id });
        let session = ok(it.post("impersonate-user", body).await)["session"].take();
        assert_eq!(session["note"], "visible");
        assert_eq!(session.get("secret"), None);
        let stored = [Where::eq("id", id(&session))];
        let stored = rows(&it.test, "session", stored).await;
        assert_eq!(text(&stored[0], "secret"), "hidden");
    }
}

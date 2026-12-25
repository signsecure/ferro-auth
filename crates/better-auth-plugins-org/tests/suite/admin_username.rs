//! Ported from `admin/admin-username.test.ts`.
//!
//! The username plugin is in another crate. A small one with the same database
//! hooks stands in for it, which only works if the admin endpoints give the
//! hooks their context and body.

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::TestInstance;
use better_auth_core::context::current_adapter;
use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{FindOneArgs, Where};
use better_auth_core::db::schema::DBFieldAttribute;
use better_auth_core::error::{ApiError, Result};
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, DatabaseHooks, HookData, HookDecision, Plugin};
use better_auth_plugins_org::admin::{AdminOptions, admin};
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use crate::common::{
    TestPlugin, api_error, assert_error, assert_matches, empty_instance, id, signed_in,
};

fn reject(code: &str) -> better_auth_core::Error {
    ApiError::from_status(StatusCode::BAD_REQUEST, Some(json!({ "code": code }))).into()
}

async fn check(hook: HookData, is_new: bool) -> Result<HookDecision> {
    let Some(name) = hook.data.get("username").and_then(DbValue::as_str) else {
        return Ok(HookDecision::Continue);
    };
    if name.len() < 3 {
        return Err(reject("USERNAME_TOO_SHORT"));
    }
    if !name
        .chars()
        .all(|it| it.is_ascii_alphanumeric() || "_.".contains(it))
    {
        return Err(reject("INVALID_USERNAME"));
    }
    let ctx = hook.context.as_ref().expect("the endpoint has a context");
    let target = match ctx.path.as_str() {
        "/admin/update-user" if !is_new => ctx.body["userId"].as_str(),
        _ => None,
    };
    let username = name.to_lowercase();
    let same = FindOneArgs::new("user", [Where::eq("username", username.as_str())]);
    let owner = current_adapter(&ctx.context.adapter).find_one(same).await?;
    if owner.is_some_and(|owner| owner["id"].as_str() != target) {
        return Err(reject("USERNAME_IS_ALREADY_TAKEN"));
    }
    let mut data = record! { "username" => username };
    if is_new && !hook.data.contains_key("displayUsername") {
        data.insert("displayUsername".into(), name.into());
    }
    Ok(HookDecision::Replace(data))
}

fn username() -> Arc<dyn Plugin> {
    let mut hooks = DatabaseHooks::default();
    hooks.user.create.before = Some(AsyncCallback::from_async(|hook| check(hook, true)));
    hooks.user.update.before = Some(AsyncCallback::from_async(|hook| check(hook, false)));
    let field = || DBFieldAttribute::string().required(false);
    TestPlugin::new("username")
        .field("user", "username", field().unique().sortable())
        .field("user", "displayUsername", field())
        .database_hooks(hooks)
        .build()
}

struct Fixture {
    test: TestInstance,
    admin_id: String,
    target_id: String,
    headers: HeaderMap,
}

impl Fixture {
    async fn new() -> Self {
        let test = empty_instance(|options| {
            options.plugins = vec![username(), admin(AdminOptions::default()).unwrap()];
        })
        .await;
        let body = json!({
            "email": "admin@example.com",
            "password": "password1234",
            "name": "Admin",
            "role": "admin",
            "data": { "username": "admin_user" },
        });
        let created = test.call("createUser", ApiInput::new().body(body)).await;
        let body = json!({
            "email": "target@example.com",
            "password": "password1234",
            "name": "Target",
            "username": "target_user",
        });
        let target = test.post("/sign-up/email", body).await.json();
        let signed_in = test.sign_in_with_user("admin@example.com", "password1234");
        Self {
            headers: signed_in.await.headers,
            admin_id: id(&created.unwrap().json()["user"]),
            target_id: id(&target["user"]),
            test,
        }
    }

    fn body(username: &str) -> Value {
        json!({
            "email": "testuser@example.com",
            "password": "some-secure-password",
            "name": "James Smith",
            "role": "user",
            "data": { "username": username },
        })
    }

    /// Creates a user as the server.
    async fn create(&self, username: &str) -> Value {
        let input = ApiInput::new().body(Self::body(username));
        let created = self.test.call("createUser", input).await.unwrap();
        created.into_json()["user"].take()
    }

    /// Creating a user as an admin fails.
    async fn rejects(&self, username: &str, code: &str) {
        let request = self.test.post("/admin/create-user", Self::body(username));
        assert_error(&request.headers(&self.headers).await, 400, code);
    }

    async fn update(&self, user_id: &str, data: Value) -> Result<Value> {
        let input = signed_in(&self.headers).body(json!({ "userId": user_id, "data": data }));
        let updated = self.test.call("adminUpdateUser", input).await?;
        Ok(updated.into_json())
    }
}

#[tokio::test]
async fn normalizes_the_username() {
    let it = Fixture::new().await;
    assert_eq!(it.create("JamesSmith").await["username"], "jamessmith");
}

#[tokio::test]
async fn rejects_a_duplicate_username() {
    let it = Fixture::new().await;
    it.rejects("Target_User", "USERNAME_IS_ALREADY_TAKEN").await;
}

#[tokio::test]
async fn populates_the_display_username() {
    let it = Fixture::new().await;
    let expected = json!({ "username": "testuser3", "displayUsername": "TestUser3" });
    assert_matches(&it.create("TestUser3").await, &expected);
}

#[tokio::test]
async fn validates_the_username_format() {
    let it = Fixture::new().await;
    it.rejects("Invalid Username!", "INVALID_USERNAME").await;
}

#[tokio::test]
async fn validates_the_username_length() {
    let it = Fixture::new().await;
    it.rejects("ab", "USERNAME_TOO_SHORT").await;
}

#[tokio::test]
async fn keeps_the_unchanged_username_of_another_user() {
    let it = Fixture::new().await;
    let data = json!({ "username": "target_user", "name": "Renamed" });
    let user = it.update(&it.target_id, data.clone()).await.unwrap();
    assert_eq!(user["id"], it.target_id);
    assert_matches(&user, &data);
}

#[tokio::test]
async fn does_not_give_another_user_the_username_of_the_admin() {
    let it = Fixture::new().await;
    let data = json!({ "username": "admin_user" });
    let error = api_error(it.update(&it.target_id, data).await);
    assert_eq!(error.status_code(), 400);
    assert_eq!(error.code(), Some("USERNAME_IS_ALREADY_TAKEN"));
}

#[tokio::test]
async fn keeps_the_unchanged_username_of_the_admin() {
    let it = Fixture::new().await;
    let data = json!({ "username": "admin_user", "name": "Renamed Admin" });
    let user = it.update(&it.admin_id, data.clone()).await.unwrap();
    assert_eq!(user["id"], it.admin_id);
    assert_matches(&user, &data);
}

#[tokio::test]
async fn updates_another_user_without_a_username() {
    let it = Fixture::new().await;
    let data = json!({ "name": "Renamed" });
    let user = it.update(&it.target_id, data).await.unwrap();
    let expected = json!({ "id": it.target_id, "name": "Renamed", "username": "target_user" });
    assert_matches(&user, &expected);
}

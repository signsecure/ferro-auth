//! Ported from `instrumentation.db.test.ts`.

use better_auth::test_utils::TestInstance;
use better_auth_core::db::adapter::{Where, WhereArgs};
use better_auth_core::instrumentation::{
    ATTR_CONTEXT, ATTR_DB_COLLECTION_NAME, ATTR_DB_OPERATION_NAME, ATTR_HOOK_TYPE,
};
use better_auth_core::types::{
    AsyncCallback, DatabaseHooks, HookDecision, ModelHooks, OperationHooks,
    PartialBetterAuthOptions, PluginInit,
};
use serde_json::json;

use crate::common::{Spans, TestPlugin, instance, traced};

const EMAIL: &str = "user@test.com";
const PASSWORD: &str = "test123456";

fn operation() -> OperationHooks {
    OperationHooks {
        before: Some(AsyncCallback::from_async(|_| async {
            Ok(HookDecision::Continue)
        })),
        after: Some(AsyncCallback::from_async(|_| async { Ok(()) })),
    }
}

fn hooks() -> ModelHooks {
    ModelHooks {
        create: operation(),
        update: operation(),
        delete: operation(),
    }
}

async fn sign_up(test: &TestInstance) {
    let user = json!({ "email": EMAIL, "password": PASSWORD, "name": "Test user" });
    assert_eq!(test.post("/sign-up/email", user).await.status(), 200);
}

/// An instance with hooks, and the test user signed up.
async fn signed_up() -> TestInstance {
    let test = instance(|options| {
        options.database_hooks = DatabaseHooks {
            user: hooks(),
            session: hooks(),
            ..Default::default()
        };
    })
    .await;
    sign_up(&test).await;
    test
}

fn assert_query(spans: &Spans, operation: &str, model: &str) {
    let attributes = [
        (ATTR_DB_OPERATION_NAME, operation),
        (ATTR_DB_COLLECTION_NAME, model),
    ];
    spans.assert(&format!("db {operation} {model}"), &attributes);
}

fn assert_hooks(spans: &Spans, operation: &str, model: &str, context: &str) {
    for hook in [format!("{operation}.before"), format!("{operation}.after")] {
        let attributes = [
            (ATTR_HOOK_TYPE, hook.as_str()),
            (ATTR_DB_COLLECTION_NAME, model),
            (ATTR_CONTEXT, context),
        ];
        spans.assert(&format!("db {hook} {model}"), &attributes);
    }
}

#[tokio::test]
async fn emits_db_create_span() {
    let (_, spans) = traced(signed_up()).await;
    assert_query(&spans, "create", "user");
    assert_hooks(&spans, "create", "user", "user");
}

/// Upstream looks for the session, which is read with `findMany` here. The
/// user is read with `findOne` in both.
#[tokio::test]
async fn emits_db_find_one_span() {
    let test = signed_up().await;
    let (_, spans) = traced(test.sign_in_with_user(EMAIL, PASSWORD)).await;
    assert_query(&spans, "findOne", "user");
}

#[tokio::test]
async fn emits_db_find_many_span() {
    let test = signed_up().await;
    let signed_in = test.sign_in_with_user(EMAIL, PASSWORD).await;
    let request = test.get("/list-sessions").headers(&signed_in.headers);
    let (response, spans) = traced(async { request.await }).await;
    assert_eq!(response.status(), 200);
    assert_query(&spans, "findMany", "session");
}

#[tokio::test]
async fn emits_db_update_span() {
    let test = signed_up().await;
    let signed_in = test.sign_in_with_user(EMAIL, PASSWORD).await;
    let request = test
        .post("/update-user", json!({ "name": "Updated Name" }))
        .headers(&signed_in.headers);
    let (response, spans) = traced(async { request.await }).await;
    assert_eq!(response.status(), 200);
    assert_query(&spans, "update", "user");
    assert_hooks(&spans, "update", "user", "user");
}

/// Sessions end with `deleteMany` here, so the query itself runs on the adapter.
#[tokio::test]
async fn emits_db_delete_span() {
    let test = signed_up().await;
    let revoked = test.sign_in_with_user(EMAIL, PASSWORD).await;
    let signed_in = test.sign_in_with_user(EMAIL, PASSWORD).await;
    let request = test
        .post("/revoke-session", json!({ "token": revoked.token() }))
        .headers(&signed_in.headers);
    let (response, spans) = traced(async { request.await }).await;
    assert_eq!(response.status(), 200);
    assert_hooks(&spans, "delete", "session", "user");

    let context = test.auth.context().await.unwrap();
    let session = WhereArgs::new("session", vec![Where::eq("token", signed_in.token())]);
    let (deleted, spans) = traced(context.adapter.delete(session)).await;
    deleted.unwrap();
    assert_query(&spans, "delete", "session");
}

#[tokio::test]
async fn emits_db_delete_many_span() {
    let test = signed_up().await;
    let signed_in = test.sign_in_with_user(EMAIL, PASSWORD).await;
    let request = test
        .post("/revoke-sessions", json!({}))
        .headers(&signed_in.headers);
    let (response, spans) = traced(async { request.await }).await;
    assert_eq!(response.status(), 200);
    assert_query(&spans, "deleteMany", "session");
    assert_hooks(&spans, "delete", "session", "user");
}

#[tokio::test]
async fn emits_plugin_id_on_db_hook_spans_when_hooks_come_from_a_plugin() {
    let plugin = TestPlugin::new("db-hooks-plugin").init(|_| {
        let mut hooks = DatabaseHooks::default();
        hooks.user.create = operation();
        let options = PartialBetterAuthOptions {
            database_hooks: Some(hooks),
            ..Default::default()
        };
        Ok(PluginInit {
            context: None,
            options: Some(options),
        })
    });
    let test = instance(|options| options.plugins = vec![plugin.build()]).await;
    let (_, spans) = traced(sign_up(&test)).await;
    assert_hooks(&spans, "create", "user", "plugin:db-hooks-plugin");
}

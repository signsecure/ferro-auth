//! Ported from `organization/organization-hook.test.ts`.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use better_auth::BetterAuth;
use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::{Operator, Where};
use better_auth_core::error::Result;
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, HookData, HookDecision};
use better_auth_plugins_org::organization::OrganizationOptions;
use serde_json::{Value, json};

use super::{Kit, kit_with};
use crate::common::{Calls, assert_error, assert_matches, before, id, ok, rows, text};

type Auth = Arc<OnceLock<BetterAuth>>;

/// Creates an organization the way server code does.
async fn create(auth: &Auth, name: String, slug: String, user: &DbRecord) -> Result<Value> {
    let body = json!({ "name": name, "slug": slug, "userId": user["id"].as_str() });
    let auth = auth.get().expect("the instance exists");
    let api = auth.api();
    let organization = api.call("createOrganization", ApiInput::new().body(body));
    Ok(organization.await?.into_json())
}

/// The start of the id of a user.
fn prefix(user: &DbRecord) -> &str {
    &text(user, "id")[..8]
}

/// An instance that runs a function after it created a user, except for the
/// test user.
async fn with_hook<Fut>(
    hook: impl Fn(Auth, HookData) -> Fut + Send + Sync + 'static,
    change: impl FnOnce(&mut BetterAuthOptions),
) -> Kit
where
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let auth = Auth::default();
    let used = auth.clone();
    let it = kit_with(OrganizationOptions::default(), move |options| {
        let hook = Arc::new(hook);
        options.database_hooks.user.create.after =
            Some(AsyncCallback::from_async(move |data: HookData| {
                let is_test_user = text(&data.data, "email") == "test@test.com";
                let (auth, hook) = (used.clone(), hook.clone());
                async move {
                    match is_test_user {
                        true => Ok(()),
                        false => hook(auth, data).await,
                    }
                }
            }));
        change(options);
    })
    .await;
    assert!(auth.set(it.auth.clone()).is_ok());
    it
}

async fn sign_up(it: &Kit, email: &str, name: &str) -> better_auth::test_utils::TestResponse {
    let body = json!({ "email": email, "password": "password123", "name": name });
    it.test.post("/sign-up/email", body).await
}

#[tokio::test]
async fn creates_an_organization_after_a_user_was_created() {
    let created = Calls::default();
    let calls = created.clone();
    let hook = move |auth, hook: HookData| {
        let calls: Calls<Value> = calls.clone();
        async move {
            let user = &hook.data;
            let name = format!("{}'s Organization", text(user, "email"));
            let slug = format!("org-{}", prefix(user));
            calls.push(create(&auth, name, slug, user).await?);
            Ok(())
        }
    };
    let it = with_hook(hook, |_| {}).await;
    let email = "test-hook@example.com";
    let user = ok(sign_up(&it, email, "Test Hook User").await)["user"].take();
    assert_eq!(user["email"], email);
    assert_eq!(created.len(), 1);
    let organization = created.last();
    assert_eq!(organization["name"], "test-hook@example.com's Organization");
    assert!(organization["slug"].as_str().unwrap().starts_with("org-"));
    let stored = it.row("organization", &id(&organization)).await.unwrap();
    assert_eq!(
        text(&stored, "name"),
        "test-hook@example.com's Organization"
    );
    let of_organization = [Where::eq("organizationId", id(&organization))];
    let members = rows(&it, "member", of_organization).await;
    assert_eq!(members.len(), 1);
    let member = Value::from(better_auth_core::db::DbValue::from(members[0].clone()));
    let expected = json!({
        "userId": user["id"],
        "organizationId": organization["id"],
        "role": "owner",
    });
    assert_matches(&member, &expected);
}

#[tokio::test]
async fn keeps_the_committed_user_when_the_hook_fails_after_the_commit() {
    let hook = |auth, hook: HookData| async move {
        let slug = "duplicate-test-org".to_owned();
        create(&auth, "Test Org".into(), slug, &hook.data).await?;
        Ok(())
    };
    let it = with_hook(hook, |_| {}).await;
    let first = ok(sign_up(&it, "user1-hook@example.com", "User 1").await);
    assert_eq!(first["user"]["email"], "user1-hook@example.com");
    // The hook runs after the user was committed, so its failure becomes the
    // response, but takes nothing back.
    let second = sign_up(&it, "user2-hook@example.com", "User 2").await;
    assert_error(&second, 400, "ORGANIZATION_ALREADY_EXISTS");
    let slug = Where::eq("slug", "duplicate-test-org");
    assert_eq!(rows(&it, "organization", [slug]).await.len(), 1);
    let email = Where::eq("email", "user2-hook@example.com");
    assert_eq!(rows(&it, "user", [email]).await.len(), 1);
}

#[tokio::test]
async fn works_with_multiple_async_operations_in_the_hook() {
    let steps = Calls::default();
    let calls = steps.clone();
    let hook = move |auth, hook: HookData| {
        let calls: Calls<&str> = calls.clone();
        async move {
            let user = &hook.data;
            tokio::time::sleep(Duration::from_millis(10)).await;
            calls.push("before");
            let context = &hook.context.as_ref().expect("a request caused it").context;
            let found = context.require_internal_adapter()?;
            let found = found.find_user_by_id(text(user, "id")).await?;
            assert!(found.is_some());
            calls.push("found");
            let name = format!("Async Org for {}", text(user, "name"));
            create(&auth, name, format!("async-{}", prefix(user)), user).await?;
            tokio::time::sleep(Duration::from_millis(10)).await;
            calls.push("after");
            Ok(())
        }
    };
    let it = with_hook(hook, |_| {}).await;
    let body = ok(sign_up(&it, "async-hook@example.com", "Async User").await);
    assert_eq!(body["user"]["email"], "async-hook@example.com");
    assert_eq!(steps.all(), ["before", "found", "after"]);
    let slug = Where::new("slug", Operator::Contains, "async-");
    let organizations = rows(&it, "organization", [slug]).await;
    assert_eq!(organizations.len(), 1);
    assert_eq!(text(&organizations[0], "name"), "Async Org for Async User");
}

#[tokio::test]
async fn works_together_with_a_hook_before_the_user_is_created() {
    let created = Calls::default();
    let calls = created.clone();
    let hook = move |auth, hook: HookData| {
        let calls: Calls<Value> = calls.clone();
        async move {
            let slug = format!("before-after-{}", prefix(&hook.data));
            calls.push(create(&auth, "Before-After Org".into(), slug, &hook.data).await?);
            Ok(())
        }
    };
    let it = with_hook(hook, |options| {
        options.database_hooks.user.create.before = before(|_| {
            let image = record! { "image" => "prepared-in-before-hook" };
            Ok(HookDecision::Replace(image))
        });
    })
    .await;
    let body = ok(sign_up(&it, "before-hook@example.com", "Before Hook User").await);
    assert_eq!(body["user"]["image"], "prepared-in-before-hook");
    let stored = it.row("organization", &id(&created.last())).await.unwrap();
    assert_eq!(text(&stored, "name"), "Before-After Org");
}

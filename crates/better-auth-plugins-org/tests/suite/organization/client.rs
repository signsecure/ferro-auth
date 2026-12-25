//! Ported from `organization/client.test.ts`.
//!
//! The client is not typed by the options of the server, so the tests of the
//! inferred types check what the endpoint makes of the same input.

use std::sync::{Arc, Mutex};

use better_auth_core::db::schema::{DBFieldAttribute, DBFields};
use better_auth_core::record;
use better_auth_core::types::{HookDecision, ModelOptions};
use better_auth_plugins_org::organization::OrganizationOptions;
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::browser::{Browser, wait_for};
use super::{Kit, kit, kit_with};
use crate::common::{assert_error, before, id, ok};

fn with_new_field() -> OrganizationOptions {
    let model = ModelOptions {
        additional_fields: DBFields::from([("newField".into(), DBFieldAttribute::string())]),
        ..Default::default()
    };
    OrganizationOptions {
        schema: IndexMap::from([("organization".into(), model)]),
        ..Default::default()
    }
}

#[tokio::test]
async fn accepts_additional_fields() {
    let it: Kit = kit(with_new_field()).await;
    let body = json!({
        "name": "Test",
        "slug": "test",
        "newField": "123",
        "unavailableField": "123",
    });
    let created = ok(it.post(&it.owner, "create", body).await);
    assert_eq!(created["newField"], "123");
    assert_eq!(created.get("unavailableField"), None);
}

#[tokio::test]
async fn requires_the_additional_fields_of_the_schema() {
    let it = kit(with_new_field()).await;
    let body = json!({ "name": "Test", "slug": "test" });
    let response = it.post(&it.owner, "create", body).await;
    assert_error(&response, 400, "VALIDATION_ERROR");
}

#[tokio::test]
async fn refreshes_the_active_organization_after_sign_in_sets_it_in_a_session_hook() {
    let initial = Arc::new(Mutex::new(None::<String>));
    let active = initial.clone();
    let it = kit_with(OrganizationOptions::default(), move |options| {
        options.database_hooks.session.create.before = before(move |_| {
            let active = active.lock().unwrap().clone();
            Ok(HookDecision::Replace(
                record! { "activeOrganizationId" => active },
            ))
        });
    })
    .await;
    let organization = id(&it.create(&it.owner, "test-workspace").await);
    *initial.lock().unwrap() = Some(organization.clone());

    let browser = Browser::new(&it, http::HeaderMap::new());
    let query = browser.atom("activeOrganization");
    // The hook stays in use the whole time.
    let _in_use = query.subscribe(|_, _| {});
    let signed_out = wait_for(&query, |_| true).await;
    assert_eq!(signed_out.data, None);

    let expected = organization.clone();
    let refreshed = wait_for(&query, move |state| {
        state
            .data
            .as_ref()
            .is_some_and(|data| data["id"] == expected)
    });
    let user = &it.test_user;
    let body = json!({ "email": user.email, "password": user.password });
    browser.post("/sign-in/email", body).await;
    let owner = browser.user(&it.owner);
    let full = it.ask(&owner, "getFullOrganization", &[]).await.unwrap();
    assert_eq!(full["id"], organization);
    let refreshed: Arc<Value> = refreshed.await.data.unwrap();
    assert_eq!(refreshed["id"], organization);
}

//! Ported from `.upstream/better-auth/packages/stripe/test/customer-id-input.test.ts`.

mod common;

use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{FindOneArgs, Where};
use better_auth_core::types::AsyncCallback;
use better_auth_stripe::{InMemoryStripeClient, OrganizationStripeOptions};
use serde_json::json;

#[tokio::test]
async fn rejects_user_supplied_stripe_customer_id_on_signup_and_update() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |_| {}).await;

    // Sign up attempting to inject attacker's stripeCustomerId -> rejected with FIELD_NOT_ALLOWED
    let rejected_signup = inst
        .post(
            "/sign-up/email",
            json!({
                "email": "input-guard@example.com",
                "password": "password123",
                "name": "Guard User",
                "stripeCustomerId": "cus_attacker_injected",
            }),
        )
        .await;
    assert_eq!(rejected_signup.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(rejected_signup.json()["code"], "FIELD_NOT_ALLOWED");

    // Clean sign-up succeeds and server assigns a legitimate Stripe customer ID
    let (user_id, headers) =
        common::sign_up_and_in(&inst, "input-guard@example.com", "Guard User").await;

    let ctx = inst.auth.context().await.unwrap();
    let user_rec = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "user",
            [Where::eq("id", user_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    let stored_cid = user_rec
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .unwrap();
    assert_ne!(stored_cid, "cus_attacker_injected");
    assert!(stored_cid.starts_with("cus_user_"));

    // Attempt to overwrite stripeCustomerId via /update-user -> rejected with FIELD_NOT_ALLOWED
    let rejected_upd = inst
        .post(
            "/update-user",
            json!({
                "name": "Updated Name",
                "stripeCustomerId": "cus_hijack_999",
            }),
        )
        .headers(&headers)
        .await;
    assert_eq!(rejected_upd.status(), http::StatusCode::BAD_REQUEST);
    assert_eq!(rejected_upd.json()["code"], "FIELD_NOT_ALLOWED");

    let user_after = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "user",
            [Where::eq("id", user_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        user_after.get("stripeCustomerId").and_then(DbValue::as_str),
        Some(stored_cid)
    );
}

#[tokio::test]
async fn list_endpoint_accepts_customer_type_and_reference_id_from_query() {
    let client = InMemoryStripeClient::new();
    let mut opts = common::default_stripe_options(client);
    opts.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    opts.subscription.as_mut().unwrap().authorize_reference =
        Some(AsyncCallback::from_async(|_| async { Ok(true) }));

    let inst = common::build_instance(opts, |o| {
        o.plugins
            .push(better_auth_plugins_org::organization::organization(
                Default::default(),
            ));
    })
    .await;
    let (_uid, headers) = common::sign_up_and_in(&inst, "query-ct@example.com", "Query CT").await;

    let res = inst
        .get("/subscription/list?customerType=organization&referenceId=org_query_1")
        .headers(&headers)
        .await;
    assert!(res.is_ok(), "unexpected error: {}", res.text());
    assert_eq!(res.json(), json!([]));
}

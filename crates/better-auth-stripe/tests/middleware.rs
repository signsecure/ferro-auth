//! Ported from `.upstream/better-auth/packages/stripe/test/middleware.test.ts`.

mod common;

use std::sync::{Arc, Mutex};

use better_auth_core::types::AsyncCallback;
use better_auth_stripe::{
    AuthorizeReferenceAction, AuthorizeReferenceArgs, InMemoryStripeClient,
    OrganizationStripeOptions, STRIPE_ERROR_CODES,
};
use http::StatusCode;
use serde_json::json;

#[tokio::test]
async fn rejects_unauthenticated_requests() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client);
    let inst = common::build_instance(opts, |_| {}).await;

    let res = inst.get("/subscription/list").await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn allows_user_default_reference_and_rejects_other_reference_without_authorizer() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client);
    let inst = common::build_instance(opts, |_| {}).await;

    let (user_id, headers) = common::sign_up_and_in(&inst, "mw-user@example.com", "MW User").await;

    // Default reference (self) succeeds
    let res = inst.get("/subscription/list").headers(&headers).await;
    assert!(res.is_ok(), "expected 200, got {}", res.text());

    // Explicit own user.id succeeds
    let res = inst
        .get(&format!("/subscription/list?referenceId={user_id}"))
        .headers(&headers)
        .await;
    assert!(res.is_ok());

    // Different referenceId without authorizeReference -> REFERENCE_ID_NOT_ALLOWED
    let res = inst
        .get("/subscription/list?referenceId=other_user_123")
        .headers(&headers)
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        res.json()["code"],
        STRIPE_ERROR_CODES.REFERENCE_ID_NOT_ALLOWED.code
    );
}

#[tokio::test]
async fn enforces_authorize_reference_for_custom_user_reference_id() {
    let client = InMemoryStripeClient::new();
    let seen = Arc::new(Mutex::new(Vec::<(String, AuthorizeReferenceAction)>::new()));
    let seen_cb = seen.clone();

    let mut opts = common::default_stripe_options(client);
    opts.subscription.as_mut().unwrap().authorize_reference = Some(AsyncCallback::from_async(
        move |args: AuthorizeReferenceArgs| {
            let seen_cb = seen_cb.clone();
            async move {
                seen_cb
                    .lock()
                    .unwrap()
                    .push((args.reference_id.clone(), args.action));
                Ok(args.reference_id == "allowed_ref")
            }
        },
    ));
    let inst = common::build_instance(opts, |_| {}).await;
    let (_uid, headers) = common::sign_up_and_in(&inst, "mw-authz@example.com", "Authz").await;

    let ok_res = inst
        .get("/subscription/list?referenceId=allowed_ref")
        .headers(&headers)
        .await;
    assert!(ok_res.is_ok());

    let denied_res = inst
        .get("/subscription/list?referenceId=denied_ref")
        .headers(&headers)
        .await;
    assert_eq!(denied_res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        denied_res.json()["code"],
        STRIPE_ERROR_CODES.UNAUTHORIZED.code
    );

    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(
        recorded[0],
        (
            "allowed_ref".to_owned(),
            AuthorizeReferenceAction::ListSubscription
        )
    );
    assert_eq!(
        recorded[1],
        (
            "denied_ref".to_owned(),
            AuthorizeReferenceAction::ListSubscription
        )
    );
}

#[tokio::test]
async fn validates_organization_customer_type_requirements() {
    // 1. organization not enabled -> ORGANIZATION_SUBSCRIPTION_NOT_ENABLED
    let client1 = InMemoryStripeClient::new();
    let opts1 = common::default_stripe_options(client1);
    let inst1 = common::build_instance(opts1, |_| {}).await;
    let (_u1, h1) = common::sign_up_and_in(&inst1, "mw-org1@example.com", "Org1").await;

    let res = inst1
        .post(
            "/subscription/upgrade",
            json!({
                "plan": "starter",
                "customerType": "organization",
                "referenceId": "org_1",
            }),
        )
        .headers(&h1)
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        res.json()["code"],
        STRIPE_ERROR_CODES
            .ORGANIZATION_SUBSCRIPTION_NOT_ENABLED
            .code
    );

    // 2. organization enabled, but authorizeReference missing -> AUTHORIZE_REFERENCE_REQUIRED
    let client2 = InMemoryStripeClient::new();
    let mut opts2 = common::default_stripe_options(client2);
    opts2.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    let inst2 = common::build_instance(opts2, |o| {
        o.plugins
            .push(better_auth_plugins_org::organization::organization(
                Default::default(),
            ));
    })
    .await;
    let (_u2, h2) = common::sign_up_and_in(&inst2, "mw-org2@example.com", "Org2").await;

    let res = inst2
        .get("/subscription/list?customerType=organization&referenceId=org_1")
        .headers(&h2)
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        res.json()["code"],
        STRIPE_ERROR_CODES.AUTHORIZE_REFERENCE_REQUIRED.code
    );

    // 3. organization enabled + authorizeReference, missing referenceId and activeOrganizationId -> ORGANIZATION_REFERENCE_ID_REQUIRED
    let client3 = InMemoryStripeClient::new();
    let mut opts3 = common::default_stripe_options(client3);
    opts3.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    opts3.subscription.as_mut().unwrap().authorize_reference =
        Some(AsyncCallback::from_async(|_| async { Ok(true) }));
    let inst3 = common::build_instance(opts3, |o| {
        o.plugins
            .push(better_auth_plugins_org::organization::organization(
                Default::default(),
            ));
    })
    .await;
    let (_u3, h3) = common::sign_up_and_in(&inst3, "mw-org3@example.com", "Org3").await;

    let res = inst3
        .get("/subscription/list?customerType=organization")
        .headers(&h3)
        .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        res.json()["code"],
        STRIPE_ERROR_CODES.ORGANIZATION_REFERENCE_ID_REQUIRED.code
    );
}

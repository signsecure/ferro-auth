//! Ported from `.upstream/better-auth/packages/stripe/test/customer.test.ts`.

mod common;

use std::sync::{Arc, Mutex};

use axum::{Router, extract::State, http::HeaderMap, routing::post};
use better_auth_core::context::run_with_endpoint_context;
use better_auth_core::db::adapter::{FindOneArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::{AsyncCallback, User};
use better_auth_stripe::{
    InMemoryStripeClient, OnUserCustomerCreateArgs, ReqwestStripeClient, StripeClient,
    StripeCustomer,
};
use indexmap::IndexMap;
use serde_json::{Value, json};

#[tokio::test]
async fn creates_customer_on_signup_and_only_once_across_upgrade() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |_| {}).await;

    let (user_id, headers) =
        common::sign_up_and_in(&inst, "single-create@email.com", "Single User").await;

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
    let cid = user_rec
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .expect("stripeCustomerId linked");
    assert!(cid.starts_with("cus_user_"));
    assert_eq!(client.calls_for("customers.create").len(), 1);

    // Upgrade reuses the customer ID without calling customers.create again
    let upg = inst
        .post("/subscription/upgrade", json!({ "plan": "starter" }))
        .headers(&headers)
        .await;
    assert!(upg.is_ok(), "upgrade failed: {}", upg.text());
    assert_eq!(client.calls_for("customers.create").len(), 1);
}

#[tokio::test]
async fn updates_stripe_customer_email_when_user_email_changes() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |_| {}).await;

    let (user_id, _headers) =
        common::sign_up_and_in(&inst, "sync-email@email.com", "Sync Email").await;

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
    let cid = user_rec
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    client.clear_calls();

    // Update email via internalAdapter inside an endpoint context (triggers user.update.after hook)
    let ep_ctx = Arc::new(better_auth_core::context::AuthEndpointContext::new(
        ctx.clone(),
    ));
    run_with_endpoint_context(ep_ctx, async {
        let mut upd = DbRecord::new();
        upd.insert(
            "email".to_owned(),
            DbValue::String("new-email@example.com".to_owned()),
        );
        ctx.require_internal_adapter()
            .unwrap()
            .update_user(&user_id, upd)
            .await
            .unwrap();
    })
    .await;

    let updates = client.calls_for("customers.update");
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].target.as_deref(), Some(cid.as_str()));
    assert_eq!(updates[0].params["email"], "new-email@example.com");
    assert_eq!(
        client.get_customer(&cid).unwrap().email.as_deref(),
        Some("new-email@example.com")
    );
}

#[tokio::test]
async fn merges_get_customer_create_params_with_defu_and_protects_internal_metadata() {
    let client = InMemoryStripeClient::new();
    let called = Arc::new(Mutex::new(false));
    let called_cb = called.clone();
    let on_create_seen = Arc::new(Mutex::new(None::<String>));
    let on_create_cb = on_create_seen.clone();

    let mut opts = common::default_stripe_options(client.clone());
    opts.get_customer_create_params =
        Some(AsyncCallback::from_async(move |(user, _ctx): (User, _)| {
            let called_cb = called_cb.clone();
            async move {
                *called_cb.lock().unwrap() = true;
                assert_eq!(user.email, "custom-params@email.com");
                Ok(json!({
                    "phone": "+1234567890",
                    "address": {
                        "line1": "123 Main St",
                        "city": "San Francisco",
                        "country": "US",
                    },
                    "metadata": {
                        "customField": "customValue",
                        "userId": "should_not_override",
                    },
                }))
            }
        }));
    opts.on_customer_create = Some(AsyncCallback::from_async(
        move |args: OnUserCustomerCreateArgs| {
            let on_create_cb = on_create_cb.clone();
            async move {
                *on_create_cb.lock().unwrap() = Some(args.stripe_customer.id.clone());
                Ok(())
            }
        },
    ));

    let inst = common::build_instance(opts, |_| {}).await;
    let (user_id, _headers) =
        common::sign_up_and_in(&inst, "custom-params@email.com", "Custom User").await;

    assert!(*called.lock().unwrap());
    let create_calls = client.calls_for("customers.create");
    assert_eq!(create_calls.len(), 1);
    let params = &create_calls[0].params;
    assert_eq!(params["email"], "custom-params@email.com");
    assert_eq!(params["name"], "Custom User");
    assert_eq!(params["phone"], "+1234567890");
    assert_eq!(params["address"]["city"], "San Francisco");
    assert_eq!(params["metadata"]["customField"], "customValue");
    assert_eq!(params["metadata"]["userId"], user_id);
    assert_eq!(params["metadata"]["customerType"], "user");
    assert!(on_create_seen.lock().unwrap().is_some());
}

#[tokio::test]
async fn duplicate_customer_prevention_requires_verified_email_and_falls_back_to_list() {
    // 1. Verified user reuses existing unowned customer from search
    let client = InMemoryStripeClient::new();
    client.seed_customer(StripeCustomer {
        id: "cus_existing_verified".to_owned(),
        email: Some("dup-verified@example.com".to_owned()),
        name: Some("Existing".to_owned()),
        deleted: false,
        metadata: IndexMap::new(),
    });
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |o| {
        o.database_hooks = common::auto_verify_user_hooks();
    })
    .await;

    let (uid, _) = common::sign_up_and_in(&inst, "dup-verified@example.com", "Verified").await;
    assert_eq!(client.calls_for("customers.create").len(), 0);
    let ctx = inst.auth.context().await.unwrap();
    let rec = ctx
        .adapter
        .find_one(FindOneArgs::new("user", [Where::eq("id", uid.as_str())]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rec.get("stripeCustomerId").and_then(DbValue::as_str),
        Some("cus_existing_verified")
    );

    // 2. Unverified user does NOT hijack an existing Stripe customer with the same email
    let client2 = InMemoryStripeClient::new();
    client2.seed_customer(StripeCustomer {
        id: "cus_victim_123".to_owned(),
        email: Some("unverified@example.com".to_owned()),
        name: Some("Victim".to_owned()),
        deleted: false,
        metadata: IndexMap::new(),
    });
    let opts2 = common::default_stripe_options(client2.clone());
    let inst2 = common::build_instance(opts2, |_| {}).await;
    let (uid2, _) = common::sign_up_and_in(&inst2, "unverified@example.com", "Attacker").await;
    assert_eq!(client2.calls_for("customers.create").len(), 1);
    let ctx2 = inst2.auth.context().await.unwrap();
    let rec2 = ctx2
        .adapter
        .find_one(FindOneArgs::new("user", [Where::eq("id", uid2.as_str())]))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        rec2.get("stripeCustomerId").and_then(DbValue::as_str),
        Some("cus_victim_123")
    );

    // 3. When customers.search fails, falls back to customers.list and skips organization customers
    let client3 = InMemoryStripeClient::new();
    client3.set_fail_customer_search(true);
    client3.seed_customer(StripeCustomer {
        id: "cus_org_same_email".to_owned(),
        email: Some("fallback@example.com".to_owned()),
        name: Some("Org".to_owned()),
        deleted: false,
        metadata: IndexMap::from([("customerType".to_owned(), "organization".to_owned())]),
    });
    client3.seed_customer(StripeCustomer {
        id: "cus_user_fallback".to_owned(),
        email: Some("fallback@example.com".to_owned()),
        name: Some("Personal".to_owned()),
        deleted: false,
        metadata: IndexMap::new(),
    });
    let opts3 = common::default_stripe_options(client3.clone());
    let inst3 = common::build_instance(opts3, |o| {
        o.database_hooks = common::auto_verify_user_hooks();
    })
    .await;
    let (uid3, _) = common::sign_up_and_in(&inst3, "fallback@example.com", "Fallback").await;
    assert!(!client3.calls_for("customers.list").is_empty());
    assert_eq!(client3.calls_for("customers.create").len(), 0);
    let ctx3 = inst3.auth.context().await.unwrap();
    let rec3 = ctx3
        .adapter
        .find_one(FindOneArgs::new("user", [Where::eq("id", uid3.as_str())]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rec3.get("stripeCustomerId").and_then(DbValue::as_str),
        Some("cus_user_fallback")
    );

    // 4. Verified user does NOT reuse customer owned by a different userId
    let client4 = InMemoryStripeClient::new();
    client4.seed_customer(StripeCustomer {
        id: "cus_other_owner".to_owned(),
        email: Some("shared@example.com".to_owned()),
        name: Some("Other".to_owned()),
        deleted: false,
        metadata: IndexMap::from([("userId".to_owned(), "other_user_id".to_owned())]),
    });
    let opts4 = common::default_stripe_options(client4.clone());
    let inst4 = common::build_instance(opts4, |o| {
        o.database_hooks = common::auto_verify_user_hooks();
    })
    .await;
    let (uid4, _) = common::sign_up_and_in(&inst4, "shared@example.com", "New Owner").await;
    assert_eq!(client4.calls_for("customers.create").len(), 1);
    let ctx4 = inst4.auth.context().await.unwrap();
    let rec4 = ctx4
        .adapter
        .find_one(FindOneArgs::new("user", [Where::eq("id", uid4.as_str())]))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        rec4.get("stripeCustomerId").and_then(DbValue::as_str),
        Some("cus_other_owner")
    );
}

#[tokio::test]
async fn reqwest_stripe_client_speaks_form_encoded_rest_api_against_local_axum() {
    #[derive(Clone, Default)]
    struct Captured {
        auth_header: Arc<Mutex<Option<String>>>,
        body: Arc<Mutex<Option<String>>>,
    }

    async fn create_customer_handler(
        State(cap): State<Captured>,
        headers: HeaderMap,
        body: String,
    ) -> axum::Json<Value> {
        *cap.auth_header.lock().unwrap() = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        *cap.body.lock().unwrap() = Some(body);
        axum::Json(json!({
            "id": "cus_http_live_1",
            "email": "live@example.com",
            "name": "Live HTTP",
            "metadata": { "userId": "u_http" },
        }))
    }

    let cap = Captured::default();
    let app = Router::new()
        .route("/v1/customers", post(create_customer_handler))
        .with_state(cap.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let live_client =
        ReqwestStripeClient::with_base_url("sk_test_live_123", format!("http://{addr}")).unwrap();
    let created = live_client
        .customers_create(json!({
            "email": "live@example.com",
            "name": "Live HTTP",
            "metadata": { "userId": "u_http" },
        }))
        .await
        .unwrap();

    assert_eq!(created.id, "cus_http_live_1");
    assert_eq!(
        cap.auth_header.lock().unwrap().as_deref(),
        Some("Bearer sk_test_live_123")
    );
    let sent_body = cap.body.lock().unwrap().clone().unwrap();
    assert!(sent_body.contains("email=live%40example.com"));
    assert!(sent_body.contains("metadata%5BuserId%5D=u_http"));
}

//! Ported from `.upstream/better-auth/packages/stripe/test/checkout.test.ts`.

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::HeaderMap as AxumHeaderMap;
use axum::routing::{get, post};
use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::AsyncCallback;
use better_auth_stripe::{
    CheckoutSessionLineItem, CheckoutSessionParamsOverride, GetCheckoutSessionParamsArgs,
    InMemoryStripeClient, PlansSource, ReqwestStripeClient, StripeCheckoutSession, StripeList,
    StripeOptions, StripePlan, StripeRequestOptions, StripeSchedulePhase, StripeSchedulePhaseItem,
    StripeSubscription, StripeSubscriptionSchedule, SubscriptionOptions,
};
use chrono::Utc;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};

fn build_line_item_options(client: Arc<InMemoryStripeClient>) -> StripeOptions {
    let mut opts = StripeOptions::new(client, common::TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = true;
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![
            StripePlan {
                name: "starter".to_owned(),
                price_id: Some("price_starter_base".to_owned()),
                line_items: vec![
                    CheckoutSessionLineItem {
                        price: "price_starter_events".to_owned(),
                        quantity: None,
                    },
                    CheckoutSessionLineItem {
                        price: "price_starter_security".to_owned(),
                        quantity: None,
                    },
                ],
                ..Default::default()
            },
            StripePlan {
                name: "pro".to_owned(),
                price_id: Some("price_pro_base".to_owned()),
                line_items: vec![
                    CheckoutSessionLineItem {
                        price: "price_pro_events".to_owned(),
                        quantity: None,
                    },
                    CheckoutSessionLineItem {
                        price: "price_pro_security".to_owned(),
                        quantity: None,
                    },
                ],
                ..Default::default()
            },
        ]),
        ..Default::default()
    });
    opts
}

#[tokio::test]
async fn swaps_line_item_prices_on_immediate_and_scheduled_plan_change() {
    let client = InMemoryStripeClient::new();
    let inst = common::build_instance(build_line_item_options(client.clone()), |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    let (user_id, headers) =
        common::sign_up_and_in(&inst, "lineitem-upgrade@email.com", "LineItem").await;

    let mut user_upd = DbRecord::new();
    user_upd.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_li_1".to_owned()),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "user",
            [Where::eq("id", user_id.as_str())],
            user_upd,
        ))
        .await
        .unwrap();

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert("referenceId".to_owned(), DbValue::String(user_id.clone()));
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_li_1".to_owned()),
    );
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_li_1".to_owned()),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();

    client.seed_subscription(StripeSubscription {
        id: "sub_li_1".to_owned(),
        customer: "cus_li_1".to_owned(),
        status: "active".to_owned(),
        items: StripeList {
            data: vec![
                common::make_sub_item("si_base", "price_starter_base", Some(1)),
                common::make_sub_item("si_events", "price_starter_events", None),
                common::make_sub_item("si_security", "price_starter_security", None),
            ],
            has_more: false,
        },
        ..Default::default()
    });

    // Immediate upgrade -> direct subscriptions.update with 5 items (1 swap + 2 deletes + 2 adds)
    let res = inst
        .post("/subscription/upgrade", json!({ "plan": "pro" }))
        .headers(&headers)
        .await;
    assert!(res.is_ok(), "upgrade failed: {}", res.text());
    assert!(client.calls_for("billingPortal.sessions.create").is_empty());
    let upd_calls = client.calls_for("subscriptions.update");
    assert_eq!(upd_calls.len(), 1);
    let items = upd_calls[0].params["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert!(
        items
            .iter()
            .any(|i| i["id"] == "si_base" && i["price"] == "price_pro_base")
    );
    assert!(
        items
            .iter()
            .any(|i| i["id"] == "si_events" && i["deleted"] == true)
    );
    assert!(
        items
            .iter()
            .any(|i| i["id"] == "si_security" && i["deleted"] == true)
    );
    assert!(items.iter().any(|i| i["price"] == "price_pro_events"));
    assert!(items.iter().any(|i| i["price"] == "price_pro_security"));

    // Now test scheduled downgrade back to starter
    let now = Utc::now().timestamp();
    let period_end = now + 30 * 86_400;
    client.seed_subscription(StripeSubscription {
        id: "sub_li_1".to_owned(),
        customer: "cus_li_1".to_owned(),
        status: "active".to_owned(),
        items: StripeList {
            data: vec![
                common::make_sub_item("si_base", "price_pro_base", Some(1)),
                common::make_sub_item("si_events2", "price_pro_events", None),
                common::make_sub_item("si_security2", "price_pro_security", None),
            ],
            has_more: false,
        },
        ..Default::default()
    });
    // InMemoryStripeClient creates schedule from active subscription's items
    let sched_res = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "starter", "scheduleAtPeriodEnd": true }),
        )
        .headers(&headers)
        .await;
    assert!(
        sched_res.is_ok(),
        "scheduled downgrade failed: {}",
        sched_res.text()
    );
    let sched_updates = client.calls_for("subscriptionSchedules.update");
    assert_eq!(sched_updates.len(), 1);
    let phase2_items = sched_updates[0].params["phases"][1]["items"]
        .as_array()
        .unwrap();
    assert_eq!(phase2_items.len(), 3);
    assert!(
        phase2_items
            .iter()
            .any(|i| i["price"] == "price_starter_base")
    );
    assert!(
        phase2_items
            .iter()
            .any(|i| i["price"] == "price_starter_events")
    );
    assert!(
        phase2_items
            .iter()
            .any(|i| i["price"] == "price_starter_security")
    );
    let _ = (
        now,
        period_end,
        StripeSchedulePhase::default(),
        StripeSchedulePhaseItem::default(),
        StripeSubscriptionSchedule::default(),
    );
}

#[tokio::test]
async fn subscription_success_activates_from_checkout_session_and_validates_origin() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |o| {
        o.advanced.disable_origin_check = Some(false);
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (user_id, headers) =
        common::sign_up_and_in(&inst, "checkout-success@email.com", "Success User").await;

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert("referenceId".to_owned(), DbValue::String(user_id.clone()));
    sub_rec.insert(
        "status".to_owned(),
        DbValue::String("incomplete".to_owned()),
    );
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_succ_1".to_owned()),
    );
    let created_sub = ctx
        .adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();
    let db_sub_id = created_sub
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    client.seed_subscription(common::make_subscription(
        "sub_stripe_succ_1",
        "cus_succ_1",
        "active",
        common::PRICE_STARTER,
    ));
    client.seed_checkout_session(StripeCheckoutSession {
        id: "cs_paid_1".to_owned(),
        mode: Some("subscription".to_owned()),
        payment_status: Some("paid".to_owned()),
        subscription: Some(json!("sub_stripe_succ_1")),
        metadata: IndexMap::from([("subscriptionId".to_owned(), db_sub_id.clone())]),
        ..Default::default()
    });

    // Reject untrusted callbackURL
    let bad = inst
        .get("/subscription/success?callbackURL=https://evil.example/phish&checkoutSessionId=cs_paid_1")
        .headers(&headers)
        .await;
    assert_eq!(bad.status(), StatusCode::FORBIDDEN);

    // Valid callbackURL with {CHECKOUT_SESSION_ID} template -> activates subscription & redirects 302
    let ok = inst
        .get("/subscription/success?callbackURL=/billing/done?sid={CHECKOUT_SESSION_ID}&checkoutSessionId=cs_paid_1")
        .headers(&headers)
        .await;
    assert_eq!(ok.status(), StatusCode::FOUND);
    let location = ok
        .headers()
        .get(http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(location, "http://localhost:3000/billing/done?sid=cs_paid_1");

    let updated = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.get("status").and_then(DbValue::as_str),
        Some("active")
    );
    assert_eq!(
        updated
            .get("stripeSubscriptionId")
            .and_then(DbValue::as_str),
        Some("sub_stripe_succ_1")
    );

    // Unpaid checkout session does NOT activate incomplete subscription
    let mut unpaid_rec = DbRecord::new();
    unpaid_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    unpaid_rec.insert("referenceId".to_owned(), DbValue::String(user_id));
    unpaid_rec.insert(
        "status".to_owned(),
        DbValue::String("incomplete".to_owned()),
    );
    let unpaid_sub = ctx
        .adapter
        .create(CreateArgs::new("subscription", unpaid_rec))
        .await
        .unwrap();
    let unpaid_id = unpaid_sub
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();
    client.seed_checkout_session(StripeCheckoutSession {
        id: "cs_unpaid_1".to_owned(),
        mode: Some("subscription".to_owned()),
        payment_status: Some("unpaid".to_owned()),
        subscription: Some(json!("sub_stripe_succ_1")),
        metadata: IndexMap::from([("subscriptionId".to_owned(), unpaid_id.clone())]),
        ..Default::default()
    });
    let r = inst
        .get("/subscription/success?callbackURL=/done&checkoutSessionId=cs_unpaid_1")
        .headers(&headers)
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let still_incomplete = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", unpaid_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        still_incomplete.get("status").and_then(DbValue::as_str),
        Some("incomplete")
    );
}

#[tokio::test]
async fn omits_quantity_for_metered_prices_and_merges_get_checkout_session_params() {
    let client = InMemoryStripeClient::new();
    client.seed_price(common::make_price("price_metered_1", "month", "metered"));

    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = true;
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![StripePlan {
            name: "usage".to_owned(),
            price_id: Some("price_metered_1".to_owned()),
            ..Default::default()
        }]),
        get_checkout_session_params: Some(AsyncCallback::from_async(
            |_args: GetCheckoutSessionParamsArgs| async move {
                Ok(CheckoutSessionParamsOverride {
                    params: Some(json!({
                        "allow_promotion_codes": true,
                        "mode": "payment", // plugin-owned: must be stripped
                        "customer": "cus_hijack", // plugin-owned: must be stripped
                        "metadata": {
                            "campaign": "launch",
                            "subscriptionId": "spoofed_sub_id", // internal: must not override
                        },
                        "subscription_data": {
                            "metadata": {
                                "subTag": "v1",
                                "referenceId": "spoofed_ref",
                            }
                        }
                    })),
                    options: None,
                })
            },
        )),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let (user_id, headers) =
        common::sign_up_and_in(&inst, "metered-params@email.com", "Metered").await;

    let res = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "usage", "seats": 5 }),
        )
        .headers(&headers)
        .await;
    assert!(res.is_ok(), "upgrade failed: {}", res.text());

    let calls = client.calls_for("checkout.sessions.create");
    assert_eq!(calls.len(), 1);
    let p = &calls[0].params;
    assert_eq!(p["mode"], "subscription");
    assert_ne!(p["customer"], "cus_hijack");
    assert_eq!(p["allow_promotion_codes"], true);
    assert_eq!(p["metadata"]["campaign"], "launch");
    assert_ne!(p["metadata"]["subscriptionId"], "spoofed_sub_id");
    assert_eq!(p["subscription_data"]["metadata"]["subTag"], "v1");
    assert_eq!(p["subscription_data"]["metadata"]["referenceId"], user_id);

    // Metered price must NOT include `quantity`
    let line_items: &Vec<Value> = p["line_items"].as_array().unwrap();
    assert_eq!(line_items.len(), 1);
    assert_eq!(line_items[0]["price"], "price_metered_1");
    assert!(line_items[0].get("quantity").is_none());
}

#[tokio::test]
async fn immediate_plan_upgrade_preserves_nonzero_seats_for_manual_subscription() {
    let client = InMemoryStripeClient::new();
    let inst = common::build_instance(build_line_item_options(client.clone()), |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    let (user_id, headers) =
        common::sign_up_and_in(&inst, "manual-seats-upgrade@email.com", "ManualSeats").await;

    let mut user_upd = DbRecord::new();
    user_upd.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_manual_seats_1".to_owned()),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "user",
            [Where::eq("id", user_id.as_str())],
            user_upd,
        ))
        .await
        .unwrap();

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert("referenceId".to_owned(), DbValue::String(user_id.clone()));
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_manual_seats_1".to_owned()),
    );
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_manual_seats_1".to_owned()),
    );
    sub_rec.insert("seats".to_owned(), DbValue::Integer(2));
    let created = ctx
        .adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();
    let db_sub_id = created
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    client.seed_subscription(StripeSubscription {
        id: "sub_manual_seats_1".to_owned(),
        customer: "cus_manual_seats_1".to_owned(),
        status: "active".to_owned(),
        items: StripeList {
            data: vec![
                common::make_sub_item("si_base", "price_starter_base", Some(2)),
                common::make_sub_item("si_events", "price_starter_events", None),
                common::make_sub_item("si_security", "price_starter_security", None),
            ],
            has_more: false,
        },
        ..Default::default()
    });

    // Immediate upgrade with explicit seats=5 (manual subscription, NOT auto-managed org seats)
    let res = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "pro", "seats": 5 }),
        )
        .headers(&headers)
        .await;
    assert!(res.is_ok(), "upgrade failed: {}", res.text());

    let updated = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.get("plan").and_then(DbValue::as_str), Some("pro"));
    assert_eq!(updated.get("seats"), Some(&DbValue::Integer(5)));

    // Immediate downgrade back to starter with default seats omitted -> persists 1, never 0
    let res2 = inst
        .post("/subscription/upgrade", json!({ "plan": "starter" }))
        .headers(&headers)
        .await;
    assert!(res2.is_ok(), "downgrade failed: {}", res2.text());

    let updated2 = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        updated2.get("plan").and_then(DbValue::as_str),
        Some("starter")
    );
    assert_eq!(updated2.get("seats"), Some(&DbValue::Integer(1)));
}

#[tokio::test]
async fn checkout_session_request_options_propagate_to_in_memory_and_reqwest_clients() {
    let expected_options = StripeRequestOptions {
        idempotency_key: Some("idem_checkout_42".to_owned()),
        stripe_account: Some("acct_connected_99".to_owned()),
        api_version: Some("2025-02-24.acacia".to_owned()),
        headers: IndexMap::from([("x-custom-stripe".to_owned(), "trace-abc".to_owned())]),
    };

    // 1. InMemoryStripeClient records forwarded request options
    let mem_client = InMemoryStripeClient::new();
    let expected_for_mem = expected_options.clone();
    let mut mem_opts = StripeOptions::new(mem_client.clone(), common::TEST_WEBHOOK_SECRET);
    mem_opts.create_customer_on_sign_up = true;
    mem_opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(common::default_plans()),
        get_checkout_session_params: Some(AsyncCallback::from_async(
            move |_args: GetCheckoutSessionParamsArgs| {
                let opts_clone = expected_for_mem.clone();
                async move {
                    Ok(CheckoutSessionParamsOverride {
                        params: Some(json!({ "allow_promotion_codes": true })),
                        options: Some(opts_clone),
                    })
                }
            },
        )),
        ..Default::default()
    });
    let mem_inst = common::build_instance(mem_opts, |_| {}).await;
    let (_u1, h1) = common::sign_up_and_in(&mem_inst, "opts-mem@email.com", "OptsMem").await;
    let r1 = mem_inst
        .post("/subscription/upgrade", json!({ "plan": "starter" }))
        .headers(&h1)
        .await;
    assert!(r1.is_ok(), "in-memory upgrade failed: {}", r1.text());
    let mem_calls = mem_client.calls_for("checkout.sessions.create");
    assert_eq!(mem_calls.len(), 1);
    assert_eq!(mem_calls[0].options.as_ref(), Some(&expected_options));

    // 2. Local HTTP server + ReqwestStripeClient verifies real HTTP header propagation
    let captured_headers: Arc<Mutex<Option<AxumHeaderMap>>> = Arc::new(Mutex::new(None));
    let cap_ref = captured_headers.clone();

    let app = Router::new()
        .route(
            "/v1/customers",
            post(|| async {
                axum::Json(json!({
                    "id": "cus_http_1",
                    "email": "opts-http@email.com",
                    "deleted": false,
                    "metadata": {}
                }))
            })
            .get(|| async { axum::Json(json!({ "data": [], "has_more": false })) }),
        )
        .route(
            "/v1/customers/search",
            get(|| async { axum::Json(json!({ "data": [], "has_more": false })) }),
        )
        .route(
            "/v1/subscriptions",
            get(|| async { axum::Json(json!({ "data": [], "has_more": false })) }),
        )
        .route(
            "/v1/prices/{id}",
            get(
                |axum::extract::Path(id): axum::extract::Path<String>| async move {
                    axum::Json(json!({
                        "id": id,
                        "recurring": { "interval": "month", "usage_type": "licensed" }
                    }))
                },
            ),
        )
        .route(
            "/v1/checkout/sessions",
            post(move |headers: AxumHeaderMap| {
                let cap_ref = cap_ref.clone();
                async move {
                    *cap_ref.lock().unwrap() = Some(headers);
                    axum::Json(json!({
                        "id": "cs_http_1",
                        "url": "https://checkout.stripe.com/pay/cs_http_1",
                        "mode": "subscription",
                        "status": "open"
                    }))
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http_client = Arc::new(
        ReqwestStripeClient::with_base_url("sk_test_local", format!("http://{addr}")).unwrap(),
    );
    let expected_for_http = expected_options.clone();
    let mut http_opts = StripeOptions::new(http_client, common::TEST_WEBHOOK_SECRET);
    http_opts.create_customer_on_sign_up = true;
    http_opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(common::default_plans()),
        get_checkout_session_params: Some(AsyncCallback::from_async(
            move |_args: GetCheckoutSessionParamsArgs| {
                let opts_clone = expected_for_http.clone();
                async move {
                    Ok(CheckoutSessionParamsOverride {
                        params: Some(json!({ "allow_promotion_codes": true })),
                        options: Some(opts_clone),
                    })
                }
            },
        )),
        ..Default::default()
    });

    let http_inst = common::build_instance(http_opts, |_| {}).await;
    let (_u2, h2) = common::sign_up_and_in(&http_inst, "opts-http@email.com", "OptsHttp").await;
    let r2 = http_inst
        .post("/subscription/upgrade", json!({ "plan": "starter" }))
        .headers(&h2)
        .await;
    assert!(r2.is_ok(), "http upgrade failed: {}", r2.text());

    let sent_headers = captured_headers
        .lock()
        .unwrap()
        .clone()
        .expect("checkout.sessions.create HTTP request received");
    assert_eq!(
        sent_headers.get("idempotency-key").unwrap(),
        "idem_checkout_42"
    );
    assert_eq!(
        sent_headers.get("stripe-account").unwrap(),
        "acct_connected_99"
    );
    assert_eq!(
        sent_headers.get("stripe-version").unwrap(),
        "2025-02-24.acacia"
    );
    assert_eq!(sent_headers.get("x-custom-stripe").unwrap(), "trace-abc");

    server.abort();
}

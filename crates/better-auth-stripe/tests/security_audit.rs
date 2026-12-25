//! Security audit regression tests for `better-auth-stripe` (H1, H2+M2+L8, H3, M1, M3, L1).

mod common;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::extract::OriginalUri;
use axum::http::Method;
use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue, SecondaryStorage};
use better_auth_core::error::Result;
use better_auth_core::types::AsyncCallback;
use better_auth_plugins_org::organization::organization;
use better_auth_stripe::{
    CheckoutSessionLineItem, FreeTrialOptions, InMemoryStripeClient, OrganizationStripeOptions,
    PlansSource, ReqwestStripeClient, STRIPE_ERROR_CODES, StripeApiError, StripeClient,
    StripeEvent, StripeList, StripeOptions, StripePlan, StripeSubscription, SubscriptionOptions,
    verify_stripe_signature,
};
use chrono::Utc;
use http::StatusCode;
use serde_json::{Value, json};

#[derive(Default)]
struct InMemorySecondaryStorage {
    store: Mutex<HashMap<String, String>>,
}

#[async_trait]
impl SecondaryStorage for InMemorySecondaryStorage {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        Ok(self.store.lock().unwrap().get(key).cloned())
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
        Ok(self.store.lock().unwrap().remove(key))
    }

    async fn increment(&self, key: &str, _ttl: u64) -> Result<u64> {
        let mut map = self.store.lock().unwrap();
        let next = map
            .get(key)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            + 1;
        map.insert(key.to_owned(), next.to_string());
        Ok(next)
    }

    async fn set(&self, key: &str, value: &str, _ttl: Option<u64>) -> Result<()> {
        self.store
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.store.lock().unwrap().remove(key);
        Ok(())
    }
}

/// H1: `seats: 0` must be coerced to `1` across checkout, direct update,
/// `scheduleAtPeriodEnd`, and billing portal confirm.
#[tokio::test]
async fn h1_seats_zero_coerced_to_one_across_all_four_upgrade_paths() {
    let client = InMemoryStripeClient::new();
    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = true;
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![
            StripePlan {
                name: "starter".to_owned(),
                price_id: Some("price_starter_base".to_owned()),
                ..Default::default()
            },
            StripePlan {
                name: "premium".to_owned(),
                price_id: Some("price_premium_base".to_owned()),
                ..Default::default()
            },
            StripePlan {
                name: "pro_addon".to_owned(),
                price_id: Some("price_pro_base".to_owned()),
                line_items: vec![CheckoutSessionLineItem {
                    price: "price_pro_addon".to_owned(),
                    quantity: None,
                }],
                ..Default::default()
            },
        ]),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();
    let (user_id, headers) = common::sign_up_and_in(&inst, "h1@email.com", "H1 User").await;

    // 1. New Checkout Session path with seats: 0
    let res_checkout = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "starter", "seats": 0 }),
        )
        .headers(&headers)
        .await;
    assert!(
        res_checkout.is_ok(),
        "checkout upgrade failed: {}",
        res_checkout.text()
    );
    let cs_calls = client.calls_for("checkout.sessions.create");
    assert_eq!(cs_calls.len(), 1);
    assert_eq!(cs_calls[0].params["line_items"][0]["quantity"], 1);
    let db_sub = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("referenceId", user_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    let db_sub_id = db_sub
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();
    let cid = db_sub
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(db_sub.get("seats"), Some(&DbValue::Integer(1)));

    // Activate subscription locally and in Stripe
    let mut upd = DbRecord::new();
    upd.insert("status".to_owned(), DbValue::String("active".to_owned()));
    upd.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_h1_1".to_owned()),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
            upd,
        ))
        .await
        .unwrap();

    client.seed_subscription(StripeSubscription {
        id: "sub_h1_1".to_owned(),
        customer: cid.clone(),
        status: "active".to_owned(),
        items: StripeList {
            data: vec![common::make_sub_item(
                "si_base",
                "price_starter_base",
                Some(2),
            )],
            has_more: false,
        },
        ..Default::default()
    });

    // 2. Billing portal confirm path with seats: 0 (starter -> premium, no line_item_delta)
    client.clear_calls();
    let res_portal = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "premium", "seats": 0 }),
        )
        .headers(&headers)
        .await;
    assert!(
        res_portal.is_ok(),
        "portal confirm upgrade failed: {}",
        res_portal.text()
    );
    let bp_calls = client.calls_for("billingPortal.sessions.create");
    assert_eq!(bp_calls.len(), 1);
    assert_eq!(
        bp_calls[0].params["flow_data"]["subscription_update_confirm"]["items"][0]["quantity"],
        1
    );

    // 3. scheduleAtPeriodEnd path with seats: 0
    client.clear_calls();
    let res_sched = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "premium", "seats": 0, "scheduleAtPeriodEnd": true }),
        )
        .headers(&headers)
        .await;
    assert!(
        res_sched.is_ok(),
        "scheduleAtPeriodEnd upgrade failed: {}",
        res_sched.text()
    );
    let sched_calls = client.calls_for("subscriptionSchedules.update");
    assert_eq!(sched_calls.len(), 1);
    assert_eq!(
        sched_calls[0].params["phases"][1]["items"][0]["quantity"],
        1
    );

    // 4. Direct subscriptions.update path with seats: 0 (starter -> pro_addon has line_item_delta)
    client.clear_calls();
    let res_direct = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "pro_addon", "seats": 0 }),
        )
        .headers(&headers)
        .await;
    assert!(
        res_direct.is_ok(),
        "direct upgrade failed: {}",
        res_direct.text()
    );
    let upd_calls = client.calls_for("subscriptions.update");
    assert_eq!(upd_calls.len(), 1);
    let base_item = upd_calls[0].params["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == "si_base")
        .expect("base item update");
    assert_eq!(base_item["quantity"], 1);
    let db_after_direct = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(db_after_direct.get("seats"), Some(&DbValue::Integer(1)));
}

/// H2 + M2 + L8 (a): Webhook deduplication and event handling succeed when
/// `secondaryStorage` is configured without `verification.store_in_database`.
#[tokio::test]
async fn h2_webhook_succeeds_with_secondary_storage_without_verification_table() {
    let client = InMemoryStripeClient::new();
    let on_event_hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = on_event_hits.clone();

    let mut opts = common::default_stripe_options(client.clone());
    opts.on_event = Some(AsyncCallback::from_async(move |_ev: StripeEvent| {
        let hits_cb = hits_cb.clone();
        async move {
            hits_cb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }));

    let storage = Arc::new(InMemorySecondaryStorage::default());
    let inst = common::build_instance(opts, move |o| {
        o.secondary_storage = Some(storage);
        // Deliberately leave verification.store_in_database unset (None) so the
        // `verification` DB table is NOT created.
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert(
        "referenceId".to_owned(),
        DbValue::String("u_sec_1".to_owned()),
    );
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_sec_1".to_owned()),
    );
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_sec_1".to_owned()),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();

    client.seed_subscription(common::make_subscription(
        "sub_sec_1",
        "cus_sec_1",
        "canceled",
        common::PRICE_STARTER,
    ));

    let now = Utc::now().timestamp();
    let del_ev = json!({
        "id": "evt_sec_storage_del_1",
        "type": "customer.subscription.deleted",
        "created": now,
        "data": {
            "object": {
                "id": "sub_sec_1",
                "customer": "cus_sec_1",
                "status": "canceled",
                "ended_at": now,
                "metadata": {}
            }
        }
    });

    let (status1, body1) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &del_ev).await;
    assert_eq!(status1, StatusCode::OK, "webhook failed: {body1}");

    let row = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("stripeSubscriptionId", "sub_sec_1")],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.get("status").and_then(DbValue::as_str),
        Some("canceled")
    );
    assert_eq!(on_event_hits.load(Ordering::SeqCst), 1);

    // Duplicate delivery is deduplicated cleanly
    let (status2, _) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &del_ev).await;
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(on_event_hits.load(Ordering::SeqCst), 1);
}

/// H2 + M2 + L8 (b): Concurrent deliveries of the same webhook event ID
/// invoke `on_event` exactly once.
#[tokio::test]
async fn h2_concurrent_webhook_deliveries_invoke_on_event_exactly_once() {
    let client = InMemoryStripeClient::new();
    let on_event_hits = Arc::new(AtomicUsize::new(0));
    let hits_cb = on_event_hits.clone();

    let mut opts = common::default_stripe_options(client);
    opts.on_event = Some(AsyncCallback::from_async(move |_ev: StripeEvent| {
        let hits_cb = hits_cb.clone();
        async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            hits_cb.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }));

    let inst = common::build_instance(opts, |_| {}).await;
    let ev = json!({
        "id": "evt_concurrent_race_1",
        "type": "ping",
        "created": Utc::now().timestamp(),
        "data": { "object": {} }
    });

    let ((s1, b1), (s2, b2)) = tokio::join!(
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev),
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev),
    );
    assert_eq!(s1, StatusCode::OK, "first failed: {b1}");
    assert_eq!(s2, StatusCode::OK, "second failed: {b2}");
    assert_eq!(
        on_event_hits.load(Ordering::SeqCst),
        1,
        "on_event must be called exactly once under concurrent delivery"
    );
}

/// H3: Calling `/subscription/cancel` on an ended/canceled (or past_due) trial
/// subscription must update status instead of deleting the row, preventing a
/// repeatable free trial on re-upgrade.
#[tokio::test]
async fn h3_cancel_preserves_trial_history_and_blocks_second_free_trial() {
    let client = InMemoryStripeClient::new();
    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = true;
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![StripePlan {
            name: "starter".to_owned(),
            price_id: Some(common::PRICE_STARTER.to_owned()),
            free_trial: Some(FreeTrialOptions {
                days: 14,
                on_trial_start: None,
                on_trial_end: None,
                on_trial_expired: None,
            }),
            ..Default::default()
        }]),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();
    let (user_id, headers) = common::sign_up_and_in(&inst, "h3-trial@email.com", "H3 Trial").await;

    // 1. Initial upgrade grants 14-day trial
    let res1 = inst
        .post("/subscription/upgrade", json!({ "plan": "starter" }))
        .headers(&headers)
        .await;
    assert!(res1.is_ok(), "initial upgrade failed: {}", res1.text());
    let cs1 = &client.calls_for("checkout.sessions.create")[0].params;
    assert_eq!(cs1["subscription_data"]["trial_period_days"], 14);

    // 2. Simulate trial started & recorded locally, then Stripe subscription ended/canceled
    let sub_rec = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("referenceId", user_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    let sub_id = sub_rec
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();
    let cid = sub_rec
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    let now = Utc::now();
    let mut upd = DbRecord::new();
    upd.insert("status".to_owned(), DbValue::String("trialing".to_owned()));
    upd.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_h3_trial_1".to_owned()),
    );
    upd.insert("trialStart".to_owned(), DbValue::Date(now));
    upd.insert(
        "trialEnd".to_owned(),
        DbValue::Date(now + chrono::Duration::days(14)),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "subscription",
            [Where::eq("id", sub_id.as_str())],
            upd,
        ))
        .await
        .unwrap();

    // Stripe marks the subscription canceled (e.g. trial ended without payment)
    let mut stripe_sub =
        common::make_subscription("sub_h3_trial_1", &cid, "canceled", common::PRICE_STARTER);
    stripe_sub.trial_start = Some(now.timestamp());
    stripe_sub.trial_end = Some((now + chrono::Duration::days(14)).timestamp());
    client.seed_subscription(stripe_sub);

    // 3. Attacker calls /subscription/cancel trying to delete the local row
    let cancel_res = inst
        .post(
            "/subscription/cancel",
            json!({ "subscriptionId": "sub_h3_trial_1", "returnUrl": "/account" }),
        )
        .headers(&headers)
        .await;
    assert_eq!(cancel_res.status(), StatusCode::BAD_REQUEST);

    // Row MUST still exist with status="canceled" and preserved trialStart/trialEnd
    let preserved = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", sub_id.as_str())],
        ))
        .await
        .unwrap()
        .expect("subscription row must not be deleted on cancel");
    assert_eq!(
        preserved.get("status").and_then(DbValue::as_str),
        Some("canceled")
    );
    assert!(preserved.get("trialStart").is_some_and(|v| !v.is_null()));
    assert!(preserved.get("trialEnd").is_some_and(|v| !v.is_null()));

    // 4. Re-upgrading must NOT grant a second free trial
    client.clear_calls();
    let res2 = inst
        .post("/subscription/upgrade", json!({ "plan": "starter" }))
        .headers(&headers)
        .await;
    assert!(res2.is_ok(), "re-upgrade failed: {}", res2.text());
    let cs2 = &client.calls_for("checkout.sessions.create")[0].params;
    assert!(
        cs2["subscription_data"].get("trial_period_days").is_none(),
        "must not grant second free trial after cancel: {cs2}"
    );
}

/// M1 (a): `/subscription/success` rejects path traversal and query injection
/// `checkoutSessionId` values with 400 before calling Stripe.
#[tokio::test]
async fn m1_subscription_success_rejects_malicious_checkout_session_ids() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |_| {}).await;
    let (_uid, headers) = common::sign_up_and_in(&inst, "m1@email.com", "M1 User").await;
    client.clear_calls();

    for bad_id in [
        "../../customers/cus_victim",
        "cs_test_123%3Fexpand%5B%5D%3Dx",
        "cs_123/../../customers/cus_victim",
        "cus_not_a_checkout_session",
        "cs_",
    ] {
        let res = inst
            .get(&format!(
                "/subscription/success?callbackURL=/done&checkoutSessionId={bad_id}"
            ))
            .headers(&headers)
            .await;
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "expected 400 for checkoutSessionId={bad_id}, got {} {}",
            res.status(),
            res.text()
        );
    }

    assert!(
        client.calls().is_empty(),
        "malicious checkoutSessionId must never trigger Stripe API calls, got: {:?}",
        client.calls()
    );
}

/// M1 (b): `ReqwestStripeClient` percent-encodes every interpolated path ID segment
/// so traversal (`../`) and query injection (`?expand[]=x`) cannot steer requests.
#[tokio::test]
async fn m1_reqwest_stripe_client_percent_encodes_all_path_segments() {
    let recorded_uris: Arc<Mutex<Vec<(Method, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let uris_ref = recorded_uris.clone();

    let app = Router::new().fallback(move |method: Method, OriginalUri(uri): OriginalUri| {
        let uris_ref = uris_ref.clone();
        async move {
            uris_ref.lock().unwrap().push((method, uri.to_string()));
            // Return minimal valid JSON accepted by Stripe models (ignored if decode fails)
            axum::Json(json!({
                "id": "mock_id",
                "deleted": false,
                "metadata": {},
                "status": "active",
                "customer": "cus_1",
                "items": { "data": [], "has_more": false },
                "phases": []
            }))
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http_client =
        ReqwestStripeClient::with_base_url("sk_test_local", format!("http://{addr}")).unwrap();

    let evil_id = "../../customers/cus_victim?expand[]=x#frag";
    let encoded = "%2E%2E%2F%2E%2E%2Fcustomers%2Fcus_victim%3Fexpand%5B%5D%3Dx%23frag";

    let _ = http_client.customers_retrieve(evil_id).await;
    let _ = http_client.customers_update(evil_id, json!({})).await;
    let _ = http_client.prices_retrieve(evil_id).await;
    let _ = http_client.checkout_sessions_retrieve(evil_id).await;
    let _ = http_client.subscriptions_retrieve(evil_id).await;
    let _ = http_client.subscriptions_update(evil_id, json!({})).await;
    let _ = http_client.subscription_schedules_retrieve(evil_id).await;
    let _ = http_client
        .subscription_schedules_update(evil_id, json!({}))
        .await;
    let _ = http_client.subscription_schedules_release(evil_id).await;

    let captured = recorded_uris.lock().unwrap().clone();
    assert_eq!(captured.len(), 9, "expected 9 Stripe HTTP calls");

    let expected = [
        (Method::GET, format!("/v1/customers/{encoded}")),
        (Method::POST, format!("/v1/customers/{encoded}")),
        (Method::GET, format!("/v1/prices/{encoded}")),
        (Method::GET, format!("/v1/checkout/sessions/{encoded}")),
        (Method::GET, format!("/v1/subscriptions/{encoded}")),
        (Method::POST, format!("/v1/subscriptions/{encoded}")),
        (Method::GET, format!("/v1/subscription_schedules/{encoded}")),
        (
            Method::POST,
            format!("/v1/subscription_schedules/{encoded}"),
        ),
        (
            Method::POST,
            format!("/v1/subscription_schedules/{encoded}/release"),
        ),
    ];

    for (actual, exp) in captured.iter().zip(expected.iter()) {
        assert_eq!(actual, exp, "path segment was not safely percent-encoded");
    }

    server.abort();
}

/// M3: Organization-delete guard must require authentication & authorization
/// before touching Stripe, and must not leak raw Stripe error text.
#[tokio::test]
async fn m3_org_delete_guard_requires_auth_and_sanitizes_stripe_errors() {
    let client = InMemoryStripeClient::new();
    let mut opts = common::default_stripe_options(client.clone());
    opts.create_customer_on_sign_up = false;
    opts.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    opts.subscription.as_mut().unwrap().authorize_reference =
        Some(AsyncCallback::from_async(|_| async { Ok(true) }));

    let inst = common::build_instance(opts, |o| {
        o.plugins.push(organization(Default::default()));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (_owner_id, owner_headers) =
        common::sign_up_and_in(&inst, "m3-owner@email.com", "Owner").await;
    let (_outsider_id, outsider_headers) =
        common::sign_up_and_in(&inst, "m3-outsider@email.com", "Outsider").await;

    let org_res = inst
        .post(
            "/organization/create",
            json!({ "name": "Secret Org", "slug": "secret-org" }),
        )
        .headers(&owner_headers)
        .await;
    assert!(org_res.is_ok(), "create org failed: {}", org_res.text());
    let org_id = org_res.json()["id"].as_str().unwrap().to_owned();

    // Attach Stripe customer and active subscription to org
    let mut org_upd = DbRecord::new();
    org_upd.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_m3_org_1".to_owned()),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "organization",
            [Where::eq("id", org_id.as_str())],
            org_upd,
        ))
        .await
        .unwrap();

    client.seed_subscription(common::make_subscription(
        "sub_m3_active_1",
        "cus_m3_org_1",
        "active",
        common::PRICE_STARTER,
    ));
    client.clear_calls();

    // 1. Unauthenticated POST /organization/delete -> 401 and 0 Stripe calls
    let unauth = inst
        .post("/organization/delete", json!({ "organizationId": org_id }))
        .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unauth.json()["code"], STRIPE_ERROR_CODES.UNAUTHORIZED.code);
    assert!(
        client.calls().is_empty(),
        "unauthenticated request must make 0 Stripe calls"
    );

    // 2. Authenticated non-member POST /organization/delete -> 400 (delegated to OrganizationPlugin) and 0 Stripe calls
    let non_member = inst
        .post("/organization/delete", json!({ "organizationId": org_id }))
        .headers(&outsider_headers)
        .await;
    assert_eq!(non_member.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        non_member.json()["code"],
        "USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION"
    );
    assert!(
        client.calls().is_empty(),
        "non-member request must make 0 Stripe calls"
    );

    // 3. Stripe failure returns sanitized 500 without leaking raw Stripe error details
    client.set_fail_subscriptions_list(Some(StripeApiError::new(
        "Stripe internal backend token sk_live_secret_999 failed on shard-42",
    )));
    let stripe_err = inst
        .post("/organization/delete", json!({ "organizationId": org_id }))
        .headers(&owner_headers)
        .await;
    assert_eq!(stripe_err.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let err_text = stripe_err.text();
    assert!(
        !err_text.contains("sk_live_secret_999") && !err_text.contains("shard-42"),
        "raw Stripe error text must not leak to client: {err_text}"
    );
    let _ = Value::Null;
}

/// L1: `verify_stripe_signature` must handle extreme `i64::MIN` / `i64::MAX`
/// timestamps without signed-subtraction overflow panics.
#[test]
fn l1_webhook_signature_handles_i64_min_and_max_without_overflow_panic() {
    let payload = br#"{"id":"evt_min","type":"ping","data":{"object":{}}}"#;

    let min_sig = "t=-9223372036854775808,v1=deadbeef";
    let res_min = verify_stripe_signature(
        payload,
        min_sig,
        common::TEST_WEBHOOK_SECRET,
        Some(300),
        Some(1_700_000_000),
    );
    assert!(res_min.is_err());

    let max_sig = "t=9223372036854775807,v1=deadbeef";
    let res_max = verify_stripe_signature(
        payload,
        max_sig,
        common::TEST_WEBHOOK_SECRET,
        Some(300),
        Some(-100),
    );
    assert!(res_max.is_err());
}

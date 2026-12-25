//! Ported from `.upstream/better-auth/packages/stripe/test/subscription.test.ts`.

mod common;

use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::AsyncCallback;
use better_auth_stripe::{
    FreeTrialOptions, InMemoryStripeClient, PlansSource, STRIPE_ERROR_CODES, StripeApiError,
    StripeOptions, StripePlan, StripePrice, StripeRecurring, StripeScheduleRef,
    StripeSubscriptionSchedule, SubscriptionOptions,
};
use chrono::{Duration, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::json;

#[tokio::test]
async fn creates_subscription_and_blocks_cross_user_subscription_id_operations() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    let (user_a_id, headers_a) = common::sign_up_and_in(&inst, "sub-a@email.com", "User A").await;
    let res_a = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "starter", "metadata": { "projectId": "proj_1" } }),
        )
        .headers(&headers_a)
        .await;
    assert!(res_a.is_ok(), "upgrade failed: {}", res_a.text());
    assert!(res_a.json()["url"].as_str().is_some());

    let sub_a = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("referenceId", user_a_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    let sub_a_id = sub_a
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();
    assert_eq!(
        sub_a.get("status").and_then(DbValue::as_str),
        Some("incomplete")
    );

    // Attach stripeSubscriptionId to User A's row
    let mut upd = DbRecord::new();
    upd.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_owned_by_a".to_owned()),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "subscription",
            [Where::eq("id", sub_a_id.as_str())],
            upd,
        ))
        .await
        .unwrap();

    // Verify metadata was forwarded to checkout session
    let cs_calls = client.calls_for("checkout.sessions.create");
    assert_eq!(cs_calls[0].params["metadata"]["projectId"], "proj_1");
    assert_eq!(
        cs_calls[0].params["subscription_data"]["metadata"]["projectId"],
        "proj_1"
    );

    // User B tries to upgrade/cancel/restore User A's subscriptionId -> rejected
    let (_user_b_id, headers_b) = common::sign_up_and_in(&inst, "sub-b@email.com", "User B").await;
    client.clear_calls();

    let upg_b = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "premium", "subscriptionId": "sub_owned_by_a" }),
        )
        .headers(&headers_b)
        .await;
    assert_eq!(upg_b.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        upg_b.json()["code"],
        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND.code
    );

    let cancel_b = inst
        .post(
            "/subscription/cancel",
            json!({ "subscriptionId": "sub_owned_by_a", "returnUrl": "/account" }),
        )
        .headers(&headers_b)
        .await;
    assert_eq!(cancel_b.status(), StatusCode::BAD_REQUEST);

    let restore_b = inst
        .post(
            "/subscription/restore",
            json!({ "subscriptionId": "sub_owned_by_a" }),
        )
        .headers(&headers_b)
        .await;
    assert_eq!(restore_b.status(), StatusCode::BAD_REQUEST);
    assert!(client.calls_for("checkout.sessions.create").is_empty());
    assert!(client.calls_for("billingPortal.sessions.create").is_empty());
}

#[tokio::test]
async fn lists_active_subscriptions_with_limits_and_annual_price_id() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client);
    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    let (user_id, headers) = common::sign_up_and_in(&inst, "list-sub@email.com", "List User").await;

    // Incomplete subscription is excluded
    let mut inc = DbRecord::new();
    inc.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    inc.insert("referenceId".to_owned(), DbValue::String(user_id.clone()));
    inc.insert(
        "status".to_owned(),
        DbValue::String("incomplete".to_owned()),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", inc))
        .await
        .unwrap();

    let empty = inst.get("/subscription/list").headers(&headers).await;
    assert_eq!(empty.json(), json!([]));

    // Active annual subscription is returned with limits and annualDiscountPriceId
    let mut active = DbRecord::new();
    active.insert("plan".to_owned(), DbValue::String("premium".to_owned()));
    active.insert("referenceId".to_owned(), DbValue::String(user_id));
    active.insert("status".to_owned(), DbValue::String("active".to_owned()));
    active.insert(
        "billingInterval".to_owned(),
        DbValue::String("year".to_owned()),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", active))
        .await
        .unwrap();

    let list = inst.get("/subscription/list").headers(&headers).await;
    let arr = list.json();
    let items = arr.as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["plan"], "premium");
    assert_eq!(items[0]["priceId"], common::PRICE_PREMIUM_ANNUAL);
    assert_eq!(items[0]["limits"]["projects"], 50);
}

#[tokio::test]
async fn supports_annual_dynamic_plans_lookup_keys_email_verification_and_trial_anti_abuse() {
    let client = InMemoryStripeClient::new();
    client.seed_price(StripePrice {
        id: "price_resolved_by_lk".to_owned(),
        lookup_key: Some("dynamic_lk".to_owned()),
        recurring: Some(StripeRecurring {
            interval: Some("month".to_owned()),
            usage_type: Some("licensed".to_owned()),
        }),
    });

    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = true;
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        require_email_verification: true,
        plans: PlansSource::Dynamic(AsyncCallback::from_async(|()| async {
            Ok(vec![
                StripePlan {
                    name: "dynamic".to_owned(),
                    lookup_key: Some("dynamic_lk".to_owned()),
                    free_trial: Some(FreeTrialOptions {
                        days: 14,
                        on_trial_start: None,
                        on_trial_end: None,
                        on_trial_expired: None,
                    }),
                    ..Default::default()
                },
                StripePlan {
                    name: "annualpro".to_owned(),
                    price_id: Some("price_ap_m".to_owned()),
                    annual_discount_price_id: Some("price_ap_y".to_owned()),
                    free_trial: Some(FreeTrialOptions {
                        days: 30,
                        on_trial_start: None,
                        on_trial_end: None,
                        on_trial_expired: None,
                    }),
                    ..Default::default()
                },
            ])
        })),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();
    let (user_id, headers) = common::sign_up_and_in(&inst, "trial@email.com", "Trial User").await;

    // Unverified user blocked when requireEmailVerification is true
    let blocked = inst
        .post("/subscription/upgrade", json!({ "plan": "dynamic" }))
        .headers(&headers)
        .await;
    assert_eq!(blocked.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        blocked.json()["code"],
        STRIPE_ERROR_CODES.EMAIL_VERIFICATION_REQUIRED.code
    );

    // Verify user email
    let mut vupd = DbRecord::new();
    vupd.insert("emailVerified".to_owned(), DbValue::Bool(true));
    ctx.adapter
        .update(UpdateArgs::new(
            "user",
            [Where::eq("id", user_id.as_str())],
            vupd,
        ))
        .await
        .unwrap();

    // First upgrade resolves lookupKey and grants 14-day trial
    let res1 = inst
        .post("/subscription/upgrade", json!({ "plan": "dynamic" }))
        .headers(&headers)
        .await;
    assert!(res1.is_ok(), "upgrade failed: {}", res1.text());
    let cs1 = &client.calls_for("checkout.sessions.create")[0].params;
    assert_eq!(cs1["line_items"][0]["price"], "price_resolved_by_lk");
    assert_eq!(cs1["subscription_data"]["trial_period_days"], 14);

    // Record that user already had a trial on a past canceled subscription
    let mut past = DbRecord::new();
    past.insert("plan".to_owned(), DbValue::String("dynamic".to_owned()));
    past.insert("referenceId".to_owned(), DbValue::String(user_id));
    past.insert("status".to_owned(), DbValue::String("canceled".to_owned()));
    past.insert(
        "trialStart".to_owned(),
        DbValue::Date(Utc::now() - Duration::days(20)),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", past))
        .await
        .unwrap();

    // Second upgrade to a different annual plan must NOT get another free trial
    client.clear_calls();
    let res2 = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "annualpro", "annual": true }),
        )
        .headers(&headers)
        .await;
    assert!(res2.is_ok(), "annual upgrade failed: {}", res2.text());
    let cs2 = &client.calls_for("checkout.sessions.create")[0].params;
    assert_eq!(cs2["line_items"][0]["price"], "price_ap_y");
    assert!(cs2["subscription_data"].get("trial_period_days").is_none());
}

#[tokio::test]
async fn cancel_stale_cleanup_already_canceled_sync_and_restore_cancel_and_schedule() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |o| {
        o.advanced.disable_origin_check = Some(false);
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (user_id, headers) =
        common::sign_up_and_in(&inst, "lifecycle@email.com", "Lifecycle").await;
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

    // 1. Stale subscription (not in Stripe -> resource_missing) deletes ONLY targeted row
    let mut stale = DbRecord::new();
    stale.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    stale.insert("referenceId".to_owned(), DbValue::String(user_id.clone()));
    stale.insert("status".to_owned(), DbValue::String("active".to_owned()));
    stale.insert("stripeCustomerId".to_owned(), DbValue::String(cid.clone()));
    stale.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_stale_missing".to_owned()),
    );
    let stale_row = ctx
        .adapter
        .create(CreateArgs::new("subscription", stale))
        .await
        .unwrap();
    let stale_id = stale_row
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    let mut live = DbRecord::new();
    live.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    live.insert("referenceId".to_owned(), DbValue::String(user_id.clone()));
    live.insert("status".to_owned(), DbValue::String("active".to_owned()));
    live.insert("stripeCustomerId".to_owned(), DbValue::String(cid.clone()));
    live.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_live_1".to_owned()),
    );
    live.insert("seats".to_owned(), DbValue::Integer(1));
    live.insert(
        "periodEnd".to_owned(),
        DbValue::Date(Utc::now() + Duration::days(30)),
    );
    let live_row = ctx
        .adapter
        .create(CreateArgs::new("subscription", live))
        .await
        .unwrap();
    let live_id = live_row
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    let stale_cancel = inst
        .post(
            "/subscription/cancel",
            json!({ "subscriptionId": "sub_stale_missing", "returnUrl": "/account" }),
        )
        .headers(&headers)
        .await;
    assert_eq!(stale_cancel.status(), StatusCode::BAD_REQUEST);
    // Stale row is marked canceled (preserving trial/audit history), live row stays active
    let stale_after = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", stale_id.as_str())],
        ))
        .await
        .unwrap()
        .expect("stale subscription row must be preserved");
    assert_eq!(
        stale_after.get("status").and_then(DbValue::as_str),
        Some("canceled")
    );
    let live_after = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", live_id.as_str())],
        ))
        .await
        .unwrap()
        .expect("live subscription row must be preserved");
    assert_eq!(
        live_after.get("status").and_then(DbValue::as_str),
        Some("active")
    );

    // 2. Active subscription: already subscribed error when upgrading to same plan/seats/price
    let mut stripe_sub =
        common::make_subscription("sub_live_1", &cid, "active", common::PRICE_STARTER);
    client.seed_subscription(stripe_sub.clone());

    let dup_upg = inst
        .post(
            "/subscription/upgrade",
            json!({ "plan": "starter", "seats": 1 }),
        )
        .headers(&headers)
        .await;
    assert_eq!(dup_upg.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        dup_upg.json()["code"],
        STRIPE_ERROR_CODES.ALREADY_SUBSCRIBED_PLAN.code
    );

    // 3. Cancel via billing portal succeeds; also test "already set to be canceled" DB sync
    let cancel_ok = inst
        .post("/subscription/cancel", json!({ "returnUrl": "/account" }))
        .headers(&headers)
        .await;
    assert!(cancel_ok.is_ok());
    assert!(cancel_ok.json()["url"].as_str().is_some());

    stripe_sub.cancel_at_period_end = true;
    client.seed_subscription(stripe_sub.clone());
    client.set_fail_billing_portal(Some(StripeApiError::new(
        "Subscription is already set to be canceled",
    )));
    let already_c = inst
        .post("/subscription/cancel", json!({ "returnUrl": "/account" }))
        .headers(&headers)
        .await;
    assert_eq!(already_c.status(), StatusCode::BAD_REQUEST);
    client.set_fail_billing_portal(None);

    // DB synced cancelAtPeriodEnd = true
    let synced = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", live_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(synced.get("cancelAtPeriodEnd"), Some(&DbValue::Bool(true)));

    // 4. Restore clears cancel_at_period_end in Stripe and DB
    let restored = inst
        .post("/subscription/restore", json!({}))
        .headers(&headers)
        .await;
    assert!(restored.is_ok(), "restore failed: {}", restored.text());
    assert!(
        !client
            .get_subscription("sub_live_1")
            .unwrap()
            .cancel_at_period_end
    );

    // Restoring again with no pending change -> SUBSCRIPTION_NOT_PENDING_CHANGE
    let not_pending = inst
        .post("/subscription/restore", json!({}))
        .headers(&headers)
        .await;
    assert_eq!(not_pending.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        not_pending.json()["code"],
        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_PENDING_CHANGE.code
    );

    // 5. External schedule is NOT released on upgrade; plugin schedule IS released on restore
    client.seed_schedule(StripeSubscriptionSchedule {
        id: "sched_ext_1".to_owned(),
        status: "active".to_owned(),
        subscription: Some(json!("sub_live_1")),
        metadata: IndexMap::from([("source".to_owned(), "external".to_owned())]),
        phases: Vec::new(),
    });
    let mut with_sched = client.get_subscription("sub_live_1").unwrap();
    with_sched.schedule = Some(StripeScheduleRef::Id("sched_ext_1".to_owned()));
    client.seed_subscription(with_sched);

    let upg_portal = inst
        .post("/subscription/upgrade", json!({ "plan": "premium" }))
        .headers(&headers)
        .await;
    assert!(upg_portal.is_ok());
    assert_eq!(client.get_schedule("sched_ext_1").unwrap().status, "active");

    // Now test restore releasing a tracked schedule
    client.seed_schedule(StripeSubscriptionSchedule {
        id: "sched_plugin_1".to_owned(),
        status: "active".to_owned(),
        subscription: Some(json!("sub_live_1")),
        metadata: IndexMap::from([("source".to_owned(), "@better-auth/stripe".to_owned())]),
        phases: Vec::new(),
    });
    let mut su = DbRecord::new();
    su.insert(
        "stripeScheduleId".to_owned(),
        DbValue::String("sched_plugin_1".to_owned()),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "subscription",
            [Where::eq("id", live_id.as_str())],
            su,
        ))
        .await
        .unwrap();

    let restore_sched = inst
        .post("/subscription/restore", json!({}))
        .headers(&headers)
        .await;
    assert!(restore_sched.is_ok());
    assert_eq!(
        client.get_schedule("sched_plugin_1").unwrap().status,
        "released"
    );

    // 6. Billing portal endpoint + untrusted returnUrl rejection
    let bp_ok = inst
        .post(
            "/subscription/billing-portal",
            json!({ "returnUrl": "/dashboard", "locale": "en" }),
        )
        .headers(&headers)
        .await;
    assert!(bp_ok.is_ok());
    assert!(bp_ok.json()["url"].as_str().is_some());

    let bp_bad = inst
        .post(
            "/subscription/billing-portal",
            json!({ "returnUrl": "https://evil.example/steal" }),
        )
        .headers(&headers)
        .await;
    assert_eq!(bp_bad.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn upgrade_propagates_schedule_list_and_release_failures_and_preserves_local_schedule_id() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client.clone());
    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    let (user_id, headers) =
        common::sign_up_and_in(&inst, "sched-fail@email.com", "SchedFail").await;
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

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert("referenceId".to_owned(), DbValue::String(user_id));
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert("stripeCustomerId".to_owned(), DbValue::String(cid.clone()));
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_sched_fail_1".to_owned()),
    );
    sub_rec.insert(
        "stripeScheduleId".to_owned(),
        DbValue::String("sched_plugin_fail_1".to_owned()),
    );
    sub_rec.insert("seats".to_owned(), DbValue::Integer(1));
    let db_row = ctx
        .adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();
    let db_sub_id = db_row
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    let mut stripe_sub =
        common::make_subscription("sub_sched_fail_1", &cid, "active", common::PRICE_STARTER);
    stripe_sub.schedule = Some(StripeScheduleRef::Id("sched_plugin_fail_1".to_owned()));
    client.seed_subscription(stripe_sub);
    client.seed_schedule(StripeSubscriptionSchedule {
        id: "sched_plugin_fail_1".to_owned(),
        status: "active".to_owned(),
        subscription: Some(json!("sub_sched_fail_1")),
        metadata: IndexMap::from([("source".to_owned(), "@better-auth/stripe".to_owned())]),
        phases: Vec::new(),
    });

    // 1. Schedule listing failure must propagate and preserve stripeScheduleId
    client.set_fail_schedule_list(Some(StripeApiError::new(
        "Stripe schedule list temporarily unavailable",
    )));
    let list_fail = inst
        .post("/subscription/upgrade", json!({ "plan": "premium" }))
        .headers(&headers)
        .await;
    assert_eq!(list_fail.status(), StatusCode::BAD_REQUEST);
    let after_list_fail = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_list_fail
            .get("stripeScheduleId")
            .and_then(DbValue::as_str),
        Some("sched_plugin_fail_1")
    );
    assert!(client.calls_for("billingPortal.sessions.create").is_empty());

    // 2. Schedule release failure must propagate and preserve stripeScheduleId locally
    client.set_fail_schedule_list(None);
    client.set_fail_schedule_release(Some(StripeApiError::new("Stripe schedule release failed")));
    let release_fail = inst
        .post("/subscription/upgrade", json!({ "plan": "premium" }))
        .headers(&headers)
        .await;
    assert_eq!(release_fail.status(), StatusCode::BAD_REQUEST);
    let after_release_fail = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        after_release_fail
            .get("stripeScheduleId")
            .and_then(DbValue::as_str),
        Some("sched_plugin_fail_1")
    );
    assert!(client.calls_for("billingPortal.sessions.create").is_empty());

    // 3. Once schedule release succeeds, stripeScheduleId is cleared locally and upgrade proceeds
    client.set_fail_schedule_release(None);
    let ok = inst
        .post("/subscription/upgrade", json!({ "plan": "premium" }))
        .headers(&headers)
        .await;
    assert!(
        ok.is_ok(),
        "upgrade should succeed once release works: {}",
        ok.text()
    );
    let after_ok = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(after_ok.get("stripeScheduleId"), None | Some(DbValue::Null)),
        "stripeScheduleId should be cleared after successful release"
    );
    assert_eq!(
        client.get_schedule("sched_plugin_fail_1").unwrap().status,
        "released"
    );
}

#[tokio::test]
async fn list_active_subscriptions_propagates_dynamic_plan_provider_errors() {
    let client = InMemoryStripeClient::new();
    let mut opts = StripeOptions::new(client, common::TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = true;
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Dynamic(AsyncCallback::from_async(|()| async {
            Err(better_auth_core::error::Error::msg(
                "dynamic plan provider outage",
            ))
        })),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();
    let (user_id, headers) =
        common::sign_up_and_in(&inst, "dyn-plan-fail@email.com", "DynFail").await;

    let mut active = DbRecord::new();
    active.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    active.insert("referenceId".to_owned(), DbValue::String(user_id));
    active.insert("status".to_owned(), DbValue::String("active".to_owned()));
    ctx.adapter
        .create(CreateArgs::new("subscription", active))
        .await
        .unwrap();

    let res = inst.get("/subscription/list").headers(&headers).await;
    assert_eq!(
        res.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "failing dynamic plans callback must not masquerade as 200 []"
    );
}

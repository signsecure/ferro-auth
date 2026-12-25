//! Ported from `.upstream/better-auth/packages/stripe/test/webhook.test.ts`.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::env::{LogLevel, Logger, LoggerOptions};
use better_auth_core::types::AsyncCallback;
use better_auth_stripe::{
    FreeTrialOptions, InMemoryStripeClient, OnSubscriptionCancelArgs, OnSubscriptionCompleteArgs,
    OnSubscriptionCreatedArgs, OnSubscriptionDeletedArgs, OnSubscriptionUpdateArgs,
    OrganizationStripeOptions, PlansSource, STRIPE_ERROR_CODES, StripeApiError, StripeCustomer,
    StripeEvent, StripeOptions, StripePlan, Subscription, SubscriptionOptions,
    sign_stripe_webhook_payload,
};
use chrono::Utc;
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::json;

#[tokio::test]
async fn rejects_missing_body_missing_signature_bad_signature_and_stale_timestamp() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client);
    let inst = common::build_instance(opts, |_| {}).await;

    // 1. Empty body -> INVALID_REQUEST_BODY
    let (s1, j1) =
        common::send_raw_webhook(&inst, Some("t=1,v1=deadbeef"), bytes::Bytes::new()).await;
    assert_eq!(s1, StatusCode::BAD_REQUEST);
    assert_eq!(j1["code"], STRIPE_ERROR_CODES.INVALID_REQUEST_BODY.code);

    // 2. Missing stripe-signature header -> STRIPE_SIGNATURE_NOT_FOUND
    let (s2, j2) = common::send_raw_webhook(&inst, None, bytes::Bytes::from_static(b"{}")).await;
    assert_eq!(s2, StatusCode::BAD_REQUEST);
    assert_eq!(
        j2["code"],
        STRIPE_ERROR_CODES.STRIPE_SIGNATURE_NOT_FOUND.code
    );

    // 3. Wrong HMAC signature -> FAILED_TO_CONSTRUCT_STRIPE_EVENT
    let payload = br#"{"id":"evt_1","type":"ping","data":{"object":{}}}"#;
    let bad_sig = sign_stripe_webhook_payload(payload, "whsec_wrong", Utc::now().timestamp());
    let (s3, j3) =
        common::send_raw_webhook(&inst, Some(&bad_sig), bytes::Bytes::from_static(payload)).await;
    assert_eq!(s3, StatusCode::BAD_REQUEST);
    assert_eq!(
        j3["code"],
        STRIPE_ERROR_CODES.FAILED_TO_CONSTRUCT_STRIPE_EVENT.code
    );

    // 4. Stale timestamp (> 300s old) -> FAILED_TO_CONSTRUCT_STRIPE_EVENT
    let stale_ts = Utc::now().timestamp() - 600;
    let stale_sig = sign_stripe_webhook_payload(payload, common::TEST_WEBHOOK_SECRET, stale_ts);
    let (s4, j4) =
        common::send_raw_webhook(&inst, Some(&stale_sig), bytes::Bytes::from_static(payload)).await;
    assert_eq!(s4, StatusCode::BAD_REQUEST);
    assert_eq!(
        j4["code"],
        STRIPE_ERROR_CODES.FAILED_TO_CONSTRUCT_STRIPE_EVENT.code
    );
}

#[tokio::test]
async fn handles_checkout_completed_with_trial_and_ignores_payment_mode() {
    let client = InMemoryStripeClient::new();
    let callbacks = Arc::new(Mutex::new(Vec::<String>::new()));

    let cb1 = callbacks.clone();
    let cb2 = callbacks.clone();
    let cb3 = callbacks.clone();

    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.on_event = Some(AsyncCallback::from_async(move |ev: StripeEvent| {
        let cb3 = cb3.clone();
        async move {
            cb3.lock().unwrap().push(format!("event:{}", ev.event_type));
            Ok(())
        }
    }));
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![StripePlan {
            name: "starter".to_owned(),
            price_id: Some(common::PRICE_STARTER.to_owned()),
            free_trial: Some(FreeTrialOptions {
                days: 14,
                on_trial_start: Some(AsyncCallback::from_async(move |sub: Subscription| {
                    let cb1 = cb1.clone();
                    async move {
                        cb1.lock().unwrap().push(format!("trial_start:{}", sub.id));
                        Ok(())
                    }
                })),
                on_trial_end: None,
                on_trial_expired: None,
            }),
            ..Default::default()
        }]),
        on_subscription_complete: Some(AsyncCallback::from_async(
            move |args: OnSubscriptionCompleteArgs| {
                let cb2 = cb2.clone();
                async move {
                    cb2.lock().unwrap().push(format!(
                        "complete:{}:{}",
                        args.subscription.id, args.plan.name
                    ));
                    Ok(())
                }
            },
        )),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    let mut user_rec = DbRecord::new();
    user_rec.insert(
        "email".to_owned(),
        DbValue::String("wh@email.com".to_owned()),
    );
    user_rec.insert("name".to_owned(), DbValue::String("WH User".to_owned()));
    let user = ctx
        .adapter
        .create(CreateArgs::new("user", user_rec))
        .await
        .unwrap();
    let user_id = user.get("id").and_then(DbValue::as_str).unwrap().to_owned();

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("referenceId".to_owned(), DbValue::String(user_id.clone()));
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_wh_1".to_owned()),
    );
    sub_rec.insert(
        "status".to_owned(),
        DbValue::String("incomplete".to_owned()),
    );
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    let sub = ctx
        .adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();
    let sub_id = sub.get("id").and_then(DbValue::as_str).unwrap().to_owned();

    let now = Utc::now().timestamp();
    let mut stripe_sub = common::make_subscription(
        "sub_wh_trial_1",
        "cus_wh_1",
        "trialing",
        common::PRICE_STARTER,
    );
    stripe_sub.trial_start = Some(now);
    stripe_sub.trial_end = Some(now + 14 * 86_400);
    client.seed_subscription(stripe_sub);

    // Non-subscription checkout mode is ignored gracefully
    let payment_ev = json!({
        "id": "evt_pay_1",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": "cs_pay_1",
                "mode": "payment",
                "metadata": {}
            }
        }
    });
    let (r_pay_status, _) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &payment_ev).await;
    assert_eq!(r_pay_status, StatusCode::OK);

    // Subscription checkout completed with trial
    let cs_ev = json!({
        "id": "evt_cs_1",
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "id": "cs_sub_1",
                "mode": "subscription",
                "subscription": "sub_wh_trial_1",
                "metadata": {
                    "referenceId": user_id,
                    "subscriptionId": sub_id,
                }
            }
        }
    });
    let (r_status, r_body) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &cs_ev).await;
    assert_eq!(r_status, StatusCode::OK, "webhook err: {r_body}");

    let updated = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.get("status").and_then(DbValue::as_str),
        Some("trialing")
    );
    assert_eq!(
        updated
            .get("stripeSubscriptionId")
            .and_then(DbValue::as_str),
        Some("sub_wh_trial_1")
    );
    assert!(updated.get("trialStart").is_some());
    assert!(updated.get("trialEnd").is_some());
    assert!(updated.get("periodStart").is_some());
    assert!(updated.get("periodEnd").is_some());

    let cbs = callbacks.lock().unwrap();
    assert!(cbs.iter().any(|c| c == &format!("trial_start:{sub_id}")));
    assert!(
        cbs.iter()
            .any(|c| c == &format!("complete:{sub_id}:starter"))
    );
    assert!(cbs.iter().any(|c| c == "event:checkout.session.completed"));
}

#[tokio::test]
async fn handles_subscription_created_disambiguating_shared_customer_id_and_update_and_delete() {
    let client = InMemoryStripeClient::new();
    let callbacks = Arc::new(Mutex::new(Vec::<String>::new()));

    let cb_created = callbacks.clone();
    let cb_updated = callbacks.clone();
    let cb_cancel = callbacks.clone();
    let cb_deleted = callbacks.clone();
    let cb_trial_end = callbacks.clone();

    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![
            StripePlan {
                name: "starter".to_owned(),
                price_id: Some(common::PRICE_STARTER.to_owned()),
                free_trial: Some(FreeTrialOptions {
                    days: 14,
                    on_trial_start: None,
                    on_trial_end: Some(AsyncCallback::from_async(
                        move |(sub, _ctx): (Subscription, _)| {
                            let cb_trial_end = cb_trial_end.clone();
                            async move {
                                cb_trial_end
                                    .lock()
                                    .unwrap()
                                    .push(format!("trial_end:{}", sub.id));
                                Ok(())
                            }
                        },
                    )),
                    on_trial_expired: None,
                }),
                ..Default::default()
            },
            StripePlan {
                name: "premium".to_owned(),
                price_id: Some(common::PRICE_PREMIUM.to_owned()),
                ..Default::default()
            },
        ]),
        on_subscription_created: Some(AsyncCallback::from_async(
            move |args: OnSubscriptionCreatedArgs| {
                let cb_created = cb_created.clone();
                async move {
                    cb_created.lock().unwrap().push(format!(
                        "created:{}:{}",
                        args.subscription.reference_id, args.plan.name
                    ));
                    Ok(())
                }
            },
        )),
        on_subscription_update: Some(AsyncCallback::from_async(
            move |args: OnSubscriptionUpdateArgs| {
                let cb_updated = cb_updated.clone();
                async move {
                    cb_updated
                        .lock()
                        .unwrap()
                        .push(format!("updated:{}", args.subscription.status));
                    Ok(())
                }
            },
        )),
        on_subscription_cancel: Some(AsyncCallback::from_async(
            move |args: OnSubscriptionCancelArgs| {
                let cb_cancel = cb_cancel.clone();
                async move {
                    cb_cancel
                        .lock()
                        .unwrap()
                        .push(format!("cancel:{}", args.subscription.id));
                    Ok(())
                }
            },
        )),
        on_subscription_deleted: Some(AsyncCallback::from_async(
            move |args: OnSubscriptionDeletedArgs| {
                let cb_deleted = cb_deleted.clone();
                async move {
                    cb_deleted
                        .lock()
                        .unwrap()
                        .push(format!("deleted:{}", args.subscription.id));
                    Ok(())
                }
            },
        )),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |o| {
        o.plugins
            .push(better_auth_plugins_org::organization::organization(
                Default::default(),
            ));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    // Both a user AND an organization share `cus_shared_1`; Stripe customer metadata points to the org
    let mut u_rec = DbRecord::new();
    u_rec.insert(
        "email".to_owned(),
        DbValue::String("shared@email.com".to_owned()),
    );
    u_rec.insert("name".to_owned(), DbValue::String("Shared User".to_owned()));
    u_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_shared_1".to_owned()),
    );
    let _u = ctx
        .adapter
        .create(CreateArgs::new("user", u_rec))
        .await
        .unwrap();

    let mut o_rec = DbRecord::new();
    o_rec.insert("name".to_owned(), DbValue::String("Shared Org".to_owned()));
    o_rec.insert("slug".to_owned(), DbValue::String("shared-org".to_owned()));
    o_rec.insert("createdAt".to_owned(), DbValue::Date(Utc::now()));
    o_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_shared_1".to_owned()),
    );
    let org = ctx
        .adapter
        .create(CreateArgs::new("organization", o_rec))
        .await
        .unwrap();
    let org_id = org.get("id").and_then(DbValue::as_str).unwrap().to_owned();

    client.seed_customer(StripeCustomer {
        id: "cus_shared_1".to_owned(),
        name: Some("Shared Org".to_owned()),
        email: None,
        deleted: false,
        metadata: IndexMap::from([
            ("customerType".to_owned(), "organization".to_owned()),
            ("organizationId".to_owned(), org_id.clone()),
        ]),
    });

    let now = Utc::now().timestamp();
    // 1. customer.subscription.created (trialing) -> creates DB row attached to org_id!
    let created_ev = json!({
        "id": "evt_sub_created_1",
        "type": "customer.subscription.created",
        "data": {
            "object": {
                "id": "sub_ext_created_1",
                "customer": "cus_shared_1",
                "status": "trialing",
                "trial_start": now,
                "trial_end": now + 14 * 86400,
                "items": {
                    "data": [{
                        "id": "si_ext_1",
                        "price": { "id": common::PRICE_STARTER, "recurring": { "interval": "month" } },
                        "quantity": 1,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });
    let (r1_status, r1_body) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &created_ev).await;
    assert_eq!(r1_status, StatusCode::OK, "created err: {r1_body}");

    let db_sub = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("stripeSubscriptionId", "sub_ext_created_1")],
        ))
        .await
        .unwrap()
        .expect("subscription created from webhook");
    assert_eq!(
        db_sub.get("referenceId").and_then(DbValue::as_str),
        Some(org_id.as_str())
    );
    assert_eq!(
        db_sub.get("status").and_then(DbValue::as_str),
        Some("trialing")
    );

    // 2a. customer.subscription.updated (trialing -> active on starter fires on_trial_end)
    let trial_end_ev = json!({
        "id": "evt_sub_trial_end_1",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_ext_created_1",
                "customer": "cus_shared_1",
                "status": "active",
                "items": {
                    "data": [{
                        "id": "si_ext_1",
                        "price": { "id": common::PRICE_STARTER, "recurring": { "interval": "month" } },
                        "quantity": 1,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });
    let (r2a_status, r2a_body) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &trial_end_ev).await;
    assert_eq!(r2a_status, StatusCode::OK, "trial_end err: {r2a_body}");

    // 2b. customer.subscription.updated (upgrade to premium + cancel_at_period_end: true + schedule)
    let updated_ev = json!({
        "id": "evt_sub_upd_1",
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_ext_created_1",
                "customer": "cus_shared_1",
                "status": "active",
                "cancel_at_period_end": true,
                "canceled_at": now,
                "schedule": "sub_sched_99",
                "items": {
                    "data": [{
                        "id": "si_ext_1",
                        "price": { "id": common::PRICE_PREMIUM, "recurring": { "interval": "month" } },
                        "quantity": 3,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });
    let (r2_status, r2_body) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &updated_ev).await;
    assert_eq!(r2_status, StatusCode::OK, "updated err: {r2_body}");

    let db_after_upd = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("stripeSubscriptionId", "sub_ext_created_1")],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        db_after_upd.get("plan").and_then(DbValue::as_str),
        Some("premium")
    );
    assert_eq!(
        db_after_upd.get("status").and_then(DbValue::as_str),
        Some("active")
    );
    assert_eq!(db_after_upd.get("seats"), Some(&DbValue::Integer(3)));
    assert_eq!(
        db_after_upd.get("cancelAtPeriodEnd"),
        Some(&DbValue::Bool(true))
    );
    assert_eq!(
        db_after_upd
            .get("stripeScheduleId")
            .and_then(DbValue::as_str),
        Some("sub_sched_99")
    );

    // 3. customer.subscription.deleted -> status: "canceled" + endedAt
    let deleted_ev = json!({
        "id": "evt_sub_del_1",
        "type": "customer.subscription.deleted",
        "data": {
            "object": {
                "id": "sub_ext_created_1",
                "customer": "cus_shared_1",
                "status": "canceled",
                "ended_at": now + 100,
                "metadata": {}
            }
        }
    });
    let (r3_status, r3_body) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &deleted_ev).await;
    assert_eq!(r3_status, StatusCode::OK, "deleted err: {r3_body}");

    let db_deleted = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("stripeSubscriptionId", "sub_ext_created_1")],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        db_deleted.get("status").and_then(DbValue::as_str),
        Some("canceled")
    );
    assert!(db_deleted.get("endedAt").is_some());

    let cbs = callbacks.lock().unwrap();
    assert!(
        cbs.iter()
            .any(|c| c == &format!("created:{org_id}:starter"))
    );
    assert!(cbs.iter().any(|c| c.starts_with("trial_end:")));
    assert!(cbs.iter().any(|c| c == "updated:active"));
    assert!(cbs.iter().any(|c| c.starts_with("cancel:")));
    assert!(cbs.iter().any(|c| c.starts_with("deleted:")));
}

#[tokio::test]
async fn rejects_future_timestamp_outside_tolerance_and_handles_multiple_v1_signatures() {
    let client = InMemoryStripeClient::new();
    let opts = common::default_stripe_options(client);
    let inst = common::build_instance(opts, |_| {}).await;

    let payload =
        br#"{"id":"evt_sig_multi_1","type":"ping","created":1700000000,"data":{"object":{}}}"#;

    // 1. Future timestamp (> 300s ahead) -> rejected
    let future_ts = Utc::now().timestamp() + 600;
    let future_sig = sign_stripe_webhook_payload(payload, common::TEST_WEBHOOK_SECRET, future_ts);
    let (s_future, j_future) =
        common::send_raw_webhook(&inst, Some(&future_sig), bytes::Bytes::from_static(payload))
            .await;
    assert_eq!(s_future, StatusCode::BAD_REQUEST);
    assert_eq!(
        j_future["code"],
        STRIPE_ERROR_CODES.FAILED_TO_CONSTRUCT_STRIPE_EVENT.code
    );

    // 2. Multiple v1= signatures where all are wrong -> rejected
    let now = Utc::now().timestamp();
    let bad_1 = sign_stripe_webhook_payload(payload, "whsec_wrong_1", now);
    let bad_2 = sign_stripe_webhook_payload(payload, "whsec_wrong_2", now);
    let bad_v1_2 = bad_2.split("v1=").nth(1).unwrap();
    let all_bad_header = format!("{bad_1},v1={bad_v1_2}");
    let (s_all_bad, j_all_bad) = common::send_raw_webhook(
        &inst,
        Some(&all_bad_header),
        bytes::Bytes::from_static(payload),
    )
    .await;
    assert_eq!(s_all_bad, StatusCode::BAD_REQUEST);
    assert_eq!(
        j_all_bad["code"],
        STRIPE_ERROR_CODES.FAILED_TO_CONSTRUCT_STRIPE_EVENT.code
    );

    // 3. Multiple v1= signatures where one is wrong and one is valid -> accepted
    let good = sign_stripe_webhook_payload(payload, common::TEST_WEBHOOK_SECRET, now);
    let good_v1 = good.split("v1=").nth(1).unwrap();
    let mixed_header = format!("{bad_1},v1={good_v1}");
    let (s_mixed, j_mixed) = common::send_raw_webhook(
        &inst,
        Some(&mixed_header),
        bytes::Bytes::from_static(payload),
    )
    .await;
    assert_eq!(s_mixed, StatusCode::OK, "mixed header rejected: {j_mixed}");
    assert_eq!(j_mixed["success"], true);
}

#[tokio::test]
async fn deduplicates_repeated_webhook_event_deliveries_durably() {
    let client = InMemoryStripeClient::new();
    let update_hits = Arc::new(AtomicUsize::new(0));
    let event_hits = Arc::new(AtomicUsize::new(0));
    let u_hits = update_hits.clone();
    let e_hits = event_hits.clone();

    let mut opts = StripeOptions::new(client, common::TEST_WEBHOOK_SECRET);
    opts.on_event = Some(AsyncCallback::from_async(move |_ev: StripeEvent| {
        let e_hits = e_hits.clone();
        async move {
            e_hits.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }));
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(common::default_plans()),
        on_subscription_update: Some(AsyncCallback::from_async(
            move |_args: OnSubscriptionUpdateArgs| {
                let u_hits = u_hits.clone();
                async move {
                    u_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert(
        "referenceId".to_owned(),
        DbValue::String("u_dup_1".to_owned()),
    );
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_dup_1".to_owned()),
    );
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_dup_1".to_owned()),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();

    let now = Utc::now().timestamp();
    let ev = json!({
        "id": "evt_dup_delivery_1",
        "type": "customer.subscription.updated",
        "created": now,
        "data": {
            "object": {
                "id": "sub_dup_1",
                "customer": "cus_dup_1",
                "status": "active",
                "items": {
                    "data": [{
                        "id": "si_dup_1",
                        "price": { "id": common::PRICE_PREMIUM, "recurring": { "interval": "month" } },
                        "quantity": 2,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });

    let (s1, b1) = common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev).await;
    assert_eq!(s1, StatusCode::OK, "first delivery failed: {b1}");
    let (s2, b2) = common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev).await;
    assert_eq!(s2, StatusCode::OK, "duplicate delivery failed: {b2}");

    assert_eq!(update_hits.load(Ordering::SeqCst), 1);
    assert_eq!(event_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reconciles_out_of_order_and_delayed_subscription_events() {
    let client = InMemoryStripeClient::new();
    let update_hits = Arc::new(AtomicUsize::new(0));
    let u_hits = update_hits.clone();

    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(common::default_plans()),
        on_subscription_update: Some(AsyncCallback::from_async(
            move |_args: OnSubscriptionUpdateArgs| {
                let u_hits = u_hits.clone();
                async move {
                    u_hits.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
        )),
        ..Default::default()
    });

    let inst = common::build_instance(opts, |_| {}).await;
    let ctx = inst.auth.context().await.unwrap();

    // Case 1: Timestamp-ordered out-of-order events (newer arrives first, older arrives later)
    let mut sub1 = DbRecord::new();
    sub1.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub1.insert(
        "referenceId".to_owned(),
        DbValue::String("u_ooo_1".to_owned()),
    );
    sub1.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub1.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_ooo_1".to_owned()),
    );
    sub1.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_ooo_1".to_owned()),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", sub1))
        .await
        .unwrap();

    let now = Utc::now().timestamp();
    let newer_ev = json!({
        "id": "evt_ooo_newer",
        "type": "customer.subscription.updated",
        "created": now + 100,
        "data": {
            "object": {
                "id": "sub_ooo_1",
                "customer": "cus_ooo_1",
                "status": "active",
                "items": {
                    "data": [{
                        "id": "si_ooo_1",
                        "price": { "id": common::PRICE_PREMIUM, "recurring": { "interval": "month" } },
                        "quantity": 5,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });
    let (s_new, b_new) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &newer_ev).await;
    assert_eq!(s_new, StatusCode::OK, "newer event failed: {b_new}");

    // Delayed older event arrives afterwards with stale starter/1-seat state
    let older_ev = json!({
        "id": "evt_ooo_older",
        "type": "customer.subscription.updated",
        "created": now,
        "data": {
            "object": {
                "id": "sub_ooo_1",
                "customer": "cus_ooo_1",
                "status": "trialing",
                "items": {
                    "data": [{
                        "id": "si_ooo_1",
                        "price": { "id": common::PRICE_STARTER, "recurring": { "interval": "month" } },
                        "quantity": 1,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });
    let (s_old, b_old) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &older_ev).await;
    assert_eq!(
        s_old,
        StatusCode::OK,
        "older event should be ignored with 200: {b_old}"
    );

    let row1 = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("stripeSubscriptionId", "sub_ooo_1")],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row1.get("plan").and_then(DbValue::as_str), Some("premium"));
    assert_eq!(row1.get("status").and_then(DbValue::as_str), Some("active"));
    assert_eq!(row1.get("seats"), Some(&DbValue::Integer(5)));
    assert_eq!(update_hits.load(Ordering::SeqCst), 1);

    // Case 2: Authoritative Stripe state reconciliation when delayed event arrives first
    let mut sub2 = DbRecord::new();
    sub2.insert("plan".to_owned(), DbValue::String("premium".to_owned()));
    sub2.insert(
        "referenceId".to_owned(),
        DbValue::String("u_ooo_2".to_owned()),
    );
    sub2.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub2.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_ooo_2".to_owned()),
    );
    sub2.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_ooo_2".to_owned()),
    );
    sub2.insert("seats".to_owned(), DbValue::Integer(7));
    ctx.adapter
        .create(CreateArgs::new("subscription", sub2))
        .await
        .unwrap();

    // Seed authoritative latest state in Stripe (premium, 7 seats)
    let mut auth_sub =
        common::make_subscription("sub_ooo_2", "cus_ooo_2", "active", common::PRICE_PREMIUM);
    auth_sub.items.data[0].quantity = Some(7);
    client.seed_subscription(auth_sub);

    // Send delayed webhook carrying stale starter/2-seat snapshot
    let delayed_ev = json!({
        "id": "evt_ooo_delayed_auth",
        "type": "customer.subscription.updated",
        "created": now + 50,
        "data": {
            "object": {
                "id": "sub_ooo_2",
                "customer": "cus_ooo_2",
                "status": "active",
                "items": {
                    "data": [{
                        "id": "si_ooo_2",
                        "price": { "id": common::PRICE_STARTER, "recurring": { "interval": "month" } },
                        "quantity": 2,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });
    let (s_del, b_del) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &delayed_ev).await;
    assert_eq!(s_del, StatusCode::OK, "reconciliation failed: {b_del}");

    let row2 = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("stripeSubscriptionId", "sub_ooo_2")],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row2.get("plan").and_then(DbValue::as_str), Some("premium"));
    assert_eq!(row2.get("seats"), Some(&DbValue::Integer(7)));
}

#[tokio::test]
async fn propagates_retryable_callback_and_stripe_failures_without_marking_processed() {
    let client = InMemoryStripeClient::new();
    let logged_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let logged_ref = logged_errors.clone();

    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_ref = attempt.clone();

    let mut opts = StripeOptions::new(client.clone(), common::TEST_WEBHOOK_SECRET);
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(common::default_plans()),
        on_subscription_update: Some(AsyncCallback::from_async(
            move |_args: OnSubscriptionUpdateArgs| {
                let attempt_ref = attempt_ref.clone();
                async move {
                    let n = attempt_ref.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        return Err(better_auth_core::error::Error::msg(
                            "downstream billing callback timeout",
                        ));
                    }
                    Ok(())
                }
            },
        )),
        ..Default::default()
    });

    let inst = common::build_instance(opts, move |o| {
        let logged_ref = logged_ref.clone();
        o.logger = Some(Logger::new(LoggerOptions {
            level: Some(LogLevel::Error),
            log: Some(Arc::new(move |level, message, _| {
                if level == LogLevel::Error {
                    logged_ref.lock().unwrap().push(message.to_owned());
                }
            })),
            ..Default::default()
        }));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert(
        "referenceId".to_owned(),
        DbValue::String("u_retry_1".to_owned()),
    );
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_retry_1".to_owned()),
    );
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_retry_1".to_owned()),
    );
    ctx.adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();

    let now = Utc::now().timestamp();
    let ev = json!({
        "id": "evt_retry_callback_1",
        "type": "customer.subscription.updated",
        "created": now,
        "data": {
            "object": {
                "id": "sub_retry_1",
                "customer": "cus_retry_1",
                "status": "active",
                "items": {
                    "data": [{
                        "id": "si_retry_1",
                        "price": { "id": common::PRICE_PREMIUM, "recurring": { "interval": "month" } },
                        "quantity": 1,
                        "current_period_start": now,
                        "current_period_end": now + 30 * 86400
                    }],
                    "has_more": false
                },
                "metadata": {}
            }
        }
    });

    // 1. Transient Stripe API failure during reconciliation -> 500, NOT marked processed
    client.set_fail_subscriptions_retrieve(Some(StripeApiError::new("Stripe 503 outage")));
    let (s_stripe_err, _) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev).await;
    assert_eq!(s_stripe_err, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(attempt.load(Ordering::SeqCst), 0);

    // 2. Stripe recovers, but lifecycle callback fails on attempt 1 -> 500, logged, NOT marked processed
    client.set_fail_subscriptions_retrieve(None);
    let (s_cb_err, b_cb_err) =
        common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev).await;
    assert_eq!(s_cb_err, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        b_cb_err["code"],
        STRIPE_ERROR_CODES.STRIPE_WEBHOOK_ERROR.code
    );
    assert_eq!(attempt.load(Ordering::SeqCst), 1);
    assert!(
        logged_errors
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("downstream billing callback timeout")),
        "callback error must be logged"
    );

    // 3. Stripe retries same event -> succeeds with 200 and marks processed
    let (s_ok, b_ok) = common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev).await;
    assert_eq!(s_ok, StatusCode::OK, "retry should succeed: {b_ok}");
    assert_eq!(attempt.load(Ordering::SeqCst), 2);

    // 4. Subsequent duplicate delivery after success is deduplicated -> 200, callback NOT called again
    let (s_dup, _) = common::send_signed_webhook(&inst, common::TEST_WEBHOOK_SECRET, &ev).await;
    assert_eq!(s_dup, StatusCode::OK);
    assert_eq!(attempt.load(Ordering::SeqCst), 2);
}

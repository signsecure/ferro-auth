//! Ported from `.upstream/better-auth/packages/stripe/test/plugin.test.ts`.

mod common;

use std::sync::{Arc, Mutex};

use better_auth_client::plugin::BetterAuthClientPlugin;
use better_auth_core::env::{LogArg, LogLevel, Logger, LoggerOptions};
use better_auth_core::types::Plugin;
use better_auth_stripe::{
    InMemoryStripeClient, OrganizationStripeOptions, PlansSource, ReqwestStripeClient,
    StripeOptions, StripePlan, SubscriptionOptions, stripe, stripe_client,
};
use http::StatusCode;

#[tokio::test]
async fn registers_only_webhook_when_subscriptions_disabled() {
    let client = InMemoryStripeClient::new();
    let opts = StripeOptions::new(client, common::TEST_WEBHOOK_SECRET);
    let plugin = stripe(opts.clone());

    let endpoints = plugin.endpoints();
    assert!(endpoints.contains_key("stripeWebhook"));
    assert!(!endpoints.contains_key("upgradeSubscription"));
    assert!(!endpoints.contains_key("cancelSubscription"));
    assert!(!endpoints.contains_key("restoreSubscription"));
    assert!(!endpoints.contains_key("listActiveSubscriptions"));
    assert!(!endpoints.contains_key("subscriptionSuccess"));
    assert!(!endpoints.contains_key("createBillingPortal"));

    let schema = plugin.schema().expect("schema");
    assert!(schema.contains_key("user"));
    assert!(!schema.contains_key("subscription"));
    assert!(!schema.contains_key("organization"));

    let inst = common::build_instance(opts, |_| {}).await;
    let res = inst.get("/subscription/list").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[test]
fn registers_all_endpoints_and_schema_when_subscriptions_and_org_enabled() {
    let client = InMemoryStripeClient::new();
    let mut opts = common::default_stripe_options(client);
    opts.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    let plugin = stripe(opts);

    let endpoints = plugin.endpoints();
    for key in [
        "stripeWebhook",
        "upgradeSubscription",
        "cancelSubscription",
        "restoreSubscription",
        "listActiveSubscriptions",
        "subscriptionSuccess",
        "createBillingPortal",
    ] {
        assert!(endpoints.contains_key(key), "missing endpoint {key}");
    }

    let schema = plugin.schema().expect("schema");
    assert!(schema.contains_key("user"));
    assert!(schema.contains_key("subscription"));
    assert!(schema.contains_key("organization"));
    assert_eq!(schema["user"].fields["stripeCustomerId"].input, Some(false));
    assert_eq!(
        schema["organization"].fields["stripeCustomerId"].input,
        Some(false)
    );
}

#[tokio::test]
async fn logs_error_when_seat_price_configured_without_organization_enabled() {
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_cb = logs.clone();

    let client = InMemoryStripeClient::new();
    let mut opts = StripeOptions::new(client, common::TEST_WEBHOOK_SECRET);
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![StripePlan {
            name: "team".to_owned(),
            price_id: Some("price_team".to_owned()),
            seat_price_id: Some("price_seat".to_owned()),
            ..Default::default()
        }]),
        ..Default::default()
    });

    let inst = common::build_instance(opts, move |o| {
        o.logger = Some(Logger::new(LoggerOptions {
            level: Some(LogLevel::Error),
            log: Some(Arc::new(move |_level, msg: &str, _args: &[LogArg]| {
                logs_cb.lock().unwrap().push(msg.to_owned());
            })),
            ..Default::default()
        }));
    })
    .await;
    let _ = inst.auth.context().await.unwrap();

    let recorded = logs.lock().unwrap();
    assert!(
        recorded.iter().any(|m| m.contains("seatPriceId")),
        "expected seatPriceId validation error log, got: {recorded:?}"
    );
}

#[test]
fn redacts_secrets_in_debug_and_exposes_client_plugin() {
    let client = InMemoryStripeClient::new();
    let opts = StripeOptions::new(client, "whsec_super_secret_do_not_leak");
    let dbg = format!("{opts:?}");
    assert!(!dbg.contains("whsec_super_secret_do_not_leak"));
    assert!(dbg.contains("[redacted]"));

    let http_client = ReqwestStripeClient::new("sk_live_super_secret_key").unwrap();
    let http_dbg = format!("{http_client:?}");
    assert!(!http_dbg.contains("sk_live_super_secret_key"));
    assert!(http_dbg.contains("[redacted]"));

    let cp = stripe_client(true);
    assert_eq!(cp.id(), "stripe-client");
    let methods = cp.path_methods();
    assert_eq!(
        methods.get("/subscription/billing-portal"),
        Some(&http::Method::POST)
    );
    assert_eq!(
        methods.get("/subscription/restore"),
        Some(&http::Method::POST)
    );
    assert!(!cp.error_codes().is_empty());
}

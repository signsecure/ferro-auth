//! Shared fixtures and factories for `better-auth-stripe` integration tests.
//! Ported from `.upstream/better-auth/packages/stripe/test/_fixtures.ts` and `_factories.ts`.

#![allow(dead_code)]

use std::sync::Arc;

use better_auth::test_utils::{TestConfig, TestInstance, cookie_setter, get_test_instance_with};
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, DatabaseHooks, HookData, HookDecision, ModelHooks,
    OperationHooks,
};
use better_auth_stripe::{
    InMemoryStripeClient, PlansSource, StripeList, StripeOptions, StripePlan, StripePrice,
    StripeRecurring, StripeSubscription, StripeSubscriptionItem, SubscriptionOptions,
    sign_stripe_webhook_payload, stripe,
};
use chrono::Utc;
use http::HeaderMap;
use indexmap::IndexMap;
use serde_json::{Value, json};

pub const TEST_WEBHOOK_SECRET: &str = "whsec_test_secret_12345";
pub const PRICE_STARTER: &str = "price_starter_monthly";
pub const PRICE_STARTER_ANNUAL: &str = "price_starter_annual";
pub const PRICE_PREMIUM: &str = "price_premium_monthly";
pub const PRICE_PREMIUM_ANNUAL: &str = "price_premium_annual";
pub const LOOKUP_STARTER: &str = "starter_monthly_key";
pub const LOOKUP_PREMIUM: &str = "premium_monthly_key";

pub fn default_plans() -> Vec<StripePlan> {
    vec![
        StripePlan {
            name: "starter".to_owned(),
            price_id: Some(PRICE_STARTER.to_owned()),
            lookup_key: Some(LOOKUP_STARTER.to_owned()),
            annual_discount_price_id: Some(PRICE_STARTER_ANNUAL.to_owned()),
            limits: Some(IndexMap::from([
                ("projects".to_owned(), json!(5)),
                ("storage".to_owned(), json!(10)),
            ])),
            ..Default::default()
        },
        StripePlan {
            name: "premium".to_owned(),
            price_id: Some(PRICE_PREMIUM.to_owned()),
            lookup_key: Some(LOOKUP_PREMIUM.to_owned()),
            annual_discount_price_id: Some(PRICE_PREMIUM_ANNUAL.to_owned()),
            limits: Some(IndexMap::from([
                ("projects".to_owned(), json!(50)),
                ("storage".to_owned(), json!(100)),
            ])),
            ..Default::default()
        },
    ]
}

pub fn default_stripe_options(client: Arc<InMemoryStripeClient>) -> StripeOptions {
    let mut opts = StripeOptions::new(client, TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = true;
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(default_plans()),
        ..Default::default()
    });
    opts
}

pub fn auto_verify_user_hooks() -> DatabaseHooks {
    DatabaseHooks {
        user: ModelHooks {
            create: OperationHooks {
                before: Some(AsyncCallback::from_async(|mut hook: HookData| async move {
                    hook.data.insert(
                        "emailVerified".to_owned(),
                        better_auth_core::db::DbValue::Bool(true),
                    );
                    Ok(HookDecision::Replace(hook.data))
                })),
                after: None,
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

pub async fn build_instance(
    stripe_opts: StripeOptions,
    extra_opts: impl FnOnce(&mut BetterAuthOptions),
) -> TestInstance {
    let mut opts = BetterAuthOptions::default();
    opts.plugins.push(stripe(stripe_opts));
    extra_opts(&mut opts);
    get_test_instance_with(
        opts,
        TestConfig {
            disable_test_user: true,
            ..Default::default()
        },
    )
    .await
}

pub async fn sign_up_and_in(inst: &TestInstance, email: &str, name: &str) -> (String, HeaderMap) {
    let res = inst
        .post(
            "/sign-up/email",
            json!({
                "email": email,
                "password": "password123",
                "name": name,
            }),
        )
        .await;
    assert!(
        res.is_ok(),
        "sign-up failed for {email}: status={} body={}",
        res.status(),
        res.text()
    );
    let user_id = res.json()["user"]["id"].as_str().unwrap().to_owned();
    let mut headers = HeaderMap::new();
    cookie_setter(&mut headers, &res);
    headers.insert(
        http::header::ORIGIN,
        "http://localhost:3000".parse().unwrap(),
    );
    (user_id, headers)
}

pub async fn get_with_headers(
    inst: &TestInstance,
    path: &str,
    headers: &HeaderMap,
) -> better_auth::test_utils::TestResponse {
    inst.get(path).headers(headers).await
}

pub async fn post_with_headers(
    inst: &TestInstance,
    path: &str,
    body: Value,
    headers: &HeaderMap,
) -> better_auth::test_utils::TestResponse {
    inst.post(path, body).headers(headers).await
}

pub fn make_price(id: &str, interval: &str, usage_type: &str) -> StripePrice {
    StripePrice {
        id: id.to_owned(),
        lookup_key: None,
        recurring: Some(StripeRecurring {
            interval: Some(interval.to_owned()),
            usage_type: Some(usage_type.to_owned()),
        }),
    }
}

pub fn make_sub_item(id: &str, price_id: &str, quantity: Option<u64>) -> StripeSubscriptionItem {
    let now = Utc::now().timestamp();
    StripeSubscriptionItem {
        id: id.to_owned(),
        price: make_price(price_id, "month", "licensed"),
        quantity,
        current_period_start: now,
        current_period_end: now + 30 * 86_400,
    }
}

pub fn make_subscription(
    id: &str,
    customer: &str,
    status: &str,
    price_id: &str,
) -> StripeSubscription {
    StripeSubscription {
        id: id.to_owned(),
        customer: customer.to_owned(),
        status: status.to_owned(),
        items: StripeList {
            data: vec![make_sub_item("si_1", price_id, Some(1))],
            has_more: false,
        },
        ..Default::default()
    }
}

pub async fn send_raw_webhook(
    inst: &TestInstance,
    sig: Option<&str>,
    body: bytes::Bytes,
) -> (http::StatusCode, Value) {
    let mut builder = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://localhost:3000/api/auth/stripe/webhook")
        .header(http::header::CONTENT_TYPE, "application/json");
    if let Some(s) = sig {
        builder = builder.header("stripe-signature", s);
    }
    let req = builder.body(body).unwrap();
    let resp = inst.auth.handler(req).await;
    let status = resp.status();
    let json = serde_json::from_slice(resp.body()).unwrap_or(Value::Null);
    (status, json)
}

pub async fn send_signed_webhook(
    inst: &TestInstance,
    secret: &str,
    event: &Value,
) -> (http::StatusCode, Value) {
    let payload = serde_json::to_vec(event).unwrap();
    let ts = Utc::now().timestamp();
    let sig = sign_stripe_webhook_payload(&payload, secret, ts);
    send_raw_webhook(inst, Some(&sig), bytes::Bytes::from(payload)).await
}

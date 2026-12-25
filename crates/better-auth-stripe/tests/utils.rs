//! Ported from `.upstream/better-auth/packages/stripe/test/utils.test.ts`.

mod common;

use better_auth_stripe::{
    InMemoryStripeClient, PlansSource, StripeOptions, StripePlan, StripePrice,
    StripeSubscriptionItem, SubscriptionOptions, escape_stripe_search_value, resolve_plan_item,
    resolve_quantity,
};

#[test]
fn escapes_stripe_search_query_values() {
    assert_eq!(
        escape_stripe_search_value("alice@example.com"),
        "alice@example.com"
    );
    assert_eq!(
        escape_stripe_search_value(r#"user"with"quotes@example.com"#),
        r#"user\"with\"quotes@example.com"#
    );
    assert_eq!(
        escape_stripe_search_value(r#"back\slash@example.com"#),
        r#"back\\slash@example.com"#
    );
    assert_eq!(
        escape_stripe_search_value(r#"mix\"both"@example.com"#),
        r#"mix\\\"both\"@example.com"#
    );
}

#[tokio::test]
async fn resolve_plan_item_matches_base_annual_lookup_and_seat_prices() {
    let client = InMemoryStripeClient::new();
    let mut opts = StripeOptions::new(client, common::TEST_WEBHOOK_SECRET);
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![
            StripePlan {
                name: "starter".to_owned(),
                price_id: Some("price_starter".to_owned()),
                annual_discount_price_id: Some("price_starter_yr".to_owned()),
                lookup_key: Some("lk_starter".to_owned()),
                annual_discount_lookup_key: Some("lk_starter_yr".to_owned()),
                ..Default::default()
            },
            StripePlan {
                name: "team".to_owned(),
                price_id: Some("price_team_base".to_owned()),
                seat_price_id: Some("price_team_seat".to_owned()),
                ..Default::default()
            },
        ]),
        ..Default::default()
    });

    // Empty items -> None
    assert!(resolve_plan_item(&opts, &[]).await.unwrap().is_none());

    // Base price match
    let item_base = common::make_sub_item("si_1", "price_starter", Some(1));
    let resolved = resolve_plan_item(&opts, &[item_base])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.plan.unwrap().name, "starter");

    // Annual price match
    let item_annual = common::make_sub_item("si_2", "price_starter_yr", Some(1));
    let resolved = resolve_plan_item(&opts, &[item_annual])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resolved.plan.unwrap().name, "starter");

    // Lookup key match
    let mut item_lk = common::make_sub_item("si_3", "price_dynamic_1", Some(1));
    item_lk.price = StripePrice {
        id: "price_dynamic_1".to_owned(),
        lookup_key: Some("lk_starter_yr".to_owned()),
        recurring: None,
    };
    let resolved = resolve_plan_item(&opts, &[item_lk]).await.unwrap().unwrap();
    assert_eq!(resolved.plan.unwrap().name, "starter");

    // Seat + base items: resolves base item and resolve_quantity picks seat item
    let seat_item = common::make_sub_item("si_seat", "price_team_seat", Some(7));
    let base_item = common::make_sub_item("si_base", "price_team_base", Some(1));
    let items = vec![seat_item.clone(), base_item.clone()];
    let resolved = resolve_plan_item(&opts, &items).await.unwrap().unwrap();
    assert_eq!(resolved.item.id, "si_base");
    let plan = resolved.plan.unwrap();
    assert_eq!(plan.name, "team");
    assert_eq!(
        resolve_quantity(&items, &resolved.item, plan.seat_price_id.as_deref()),
        7
    );

    // Unknown price falls back to first item with plan = None
    let unknown = StripeSubscriptionItem {
        id: "si_unknown".to_owned(),
        price: StripePrice {
            id: "price_unknown".to_owned(),
            lookup_key: None,
            recurring: None,
        },
        quantity: Some(2),
        current_period_start: 0,
        current_period_end: 0,
    };
    let resolved = resolve_plan_item(&opts, &[unknown]).await.unwrap().unwrap();
    assert_eq!(resolved.item.id, "si_unknown");
    assert!(resolved.plan.is_none());
}

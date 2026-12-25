//! Ported from `.upstream/better-auth/packages/stripe/test/seat-based-billing.test.ts`.

mod common;

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::AsyncCallback;
use better_auth_plugins_org::organization::organization;
use better_auth_stripe::{
    CheckoutSessionLineItem, InMemoryStripeClient, OrganizationStripeOptions, PlansSource,
    StripeList, StripeOptions, StripePlan, StripeSubscription, SubscriptionOptions,
};
use chrono::Utc;
use serde_json::json;

fn seat_plan_options(client: Arc<InMemoryStripeClient>) -> StripeOptions {
    let mut opts = StripeOptions::new(client, common::TEST_WEBHOOK_SECRET);
    opts.create_customer_on_sign_up = false;
    opts.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    opts.subscription = Some(SubscriptionOptions {
        enabled: true,
        plans: PlansSource::Static(vec![
            StripePlan {
                name: "team".to_owned(),
                price_id: Some("price_team_base".to_owned()),
                seat_price_id: Some("price_team_seat".to_owned()),
                line_items: vec![CheckoutSessionLineItem {
                    price: "price_meter_api".to_owned(),
                    quantity: None,
                }],
                ..Default::default()
            },
            StripePlan {
                name: "enterprise".to_owned(),
                price_id: Some("price_ent_base".to_owned()),
                seat_price_id: Some("price_ent_seat".to_owned()),
                ..Default::default()
            },
            StripePlan {
                name: "seatonly".to_owned(),
                price_id: Some("price_seat_only".to_owned()),
                seat_price_id: Some("price_seat_only".to_owned()),
                line_items: vec![CheckoutSessionLineItem {
                    price: "price_meter_api".to_owned(),
                    quantity: None,
                }],
                ..Default::default()
            },
        ]),
        authorize_reference: Some(AsyncCallback::from_async(|_| async { Ok(true) })),
        ..Default::default()
    });
    opts
}

#[tokio::test]
async fn checkout_uses_member_count_for_seats_and_deduplicates_seat_only_plans() {
    let client = InMemoryStripeClient::new();
    let opts = seat_plan_options(client.clone());
    let inst = common::build_instance(opts, |o| {
        o.plugins.push(organization(Default::default()));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (_uid, headers) = common::sign_up_and_in(&inst, "seat-owner@email.com", "Seat Owner").await;

    let org_res = inst
        .post(
            "/organization/create",
            json!({ "name": "Seat Org", "slug": "seat-org" }),
        )
        .headers(&headers)
        .await;
    let org_id = org_res.json()["id"].as_str().unwrap().to_owned();

    // Add 2 more members so total member count = 3 (owner + 2 members)
    for email in ["m2@seat.com", "m3@seat.com"] {
        let mut u = DbRecord::new();
        u.insert("email".to_owned(), DbValue::String(email.to_owned()));
        u.insert("name".to_owned(), DbValue::String("Member".to_owned()));
        let created_u = ctx
            .adapter
            .create(CreateArgs::new("user", u))
            .await
            .unwrap();
        let uid = created_u
            .get("id")
            .and_then(DbValue::as_str)
            .unwrap()
            .to_owned();

        let mut m = DbRecord::new();
        m.insert("userId".to_owned(), DbValue::String(uid));
        m.insert("organizationId".to_owned(), DbValue::String(org_id.clone()));
        m.insert("role".to_owned(), DbValue::String("member".to_owned()));
        m.insert("createdAt".to_owned(), DbValue::Date(Utc::now()));
        ctx.adapter
            .create(CreateArgs::new("member", m))
            .await
            .unwrap();
    }

    // 1. Base + seat + additional line item
    let res = inst
        .post(
            "/subscription/upgrade",
            json!({
                "plan": "team",
                "customerType": "organization",
                "referenceId": org_id,
            }),
        )
        .headers(&headers)
        .await;
    assert!(res.is_ok(), "team upgrade failed: {}", res.text());
    let cs = &client.calls_for("checkout.sessions.create")[0].params;
    let items = cs["line_items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(
        items[0],
        json!({ "price": "price_team_base", "quantity": 1 })
    );
    assert_eq!(
        items[1],
        json!({ "price": "price_team_seat", "quantity": 3 })
    );
    assert_eq!(items[2], json!({ "price": "price_meter_api" }));

    // 2. Seat-only plan (priceId == seatPriceId) must not duplicate base item
    client.clear_calls();
    let res2 = inst
        .post(
            "/subscription/upgrade",
            json!({
                "plan": "seatonly",
                "customerType": "organization",
                "referenceId": org_id,
            }),
        )
        .headers(&headers)
        .await;
    assert!(res2.is_ok(), "seatonly upgrade failed: {}", res2.text());
    let cs2 = &client.calls_for("checkout.sessions.create")[0].params;
    let items2 = cs2["line_items"].as_array().unwrap();
    assert_eq!(items2.len(), 2);
    assert_eq!(
        items2[0],
        json!({ "price": "price_seat_only", "quantity": 3 })
    );
    assert_eq!(items2[1], json!({ "price": "price_meter_api" }));
}

#[tokio::test]
async fn syncs_seat_quantity_on_member_add_remove_leave_and_swaps_seat_item_on_plan_upgrade() {
    let client = InMemoryStripeClient::new();
    let opts = seat_plan_options(client.clone());
    let inst = common::build_instance(opts, |o| {
        o.plugins.push(organization(Default::default()));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (_owner_id, owner_headers) =
        common::sign_up_and_in(&inst, "seat-sync-owner@email.com", "Owner").await;
    let (member2_id, member2_headers) =
        common::sign_up_and_in(&inst, "seat-sync-m2@email.com", "Member Two").await;
    let (member3_id, _member3_headers) =
        common::sign_up_and_in(&inst, "seat-sync-m3@email.com", "Member Three").await;

    let org_res = inst
        .post(
            "/organization/create",
            json!({ "name": "Sync Seat Org", "slug": "sync-seat-org" }),
        )
        .headers(&owner_headers)
        .await;
    let org_id = org_res.json()["id"].as_str().unwrap().to_owned();

    // Link org customer and active team subscription (initially 1 seat)
    let mut org_upd = DbRecord::new();
    org_upd.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_seat_sync_1".to_owned()),
    );
    ctx.adapter
        .update(UpdateArgs::new(
            "organization",
            [Where::eq("id", org_id.as_str())],
            org_upd,
        ))
        .await
        .unwrap();

    let mut sub_rec = DbRecord::new();
    sub_rec.insert("plan".to_owned(), DbValue::String("team".to_owned()));
    sub_rec.insert("referenceId".to_owned(), DbValue::String(org_id.clone()));
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_seat_sync_1".to_owned()),
    );
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_seat_sync_1".to_owned()),
    );
    sub_rec.insert("seats".to_owned(), DbValue::Integer(1));
    let sub_row = ctx
        .adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();
    let db_sub_id = sub_row
        .get("id")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    client.seed_subscription(StripeSubscription {
        id: "sub_seat_sync_1".to_owned(),
        customer: "cus_seat_sync_1".to_owned(),
        status: "active".to_owned(),
        items: StripeList {
            data: vec![
                common::make_sub_item("si_base", "price_team_base", Some(1)),
                common::make_sub_item("si_seat", "price_team_seat", Some(1)),
                common::make_sub_item("si_meter", "price_meter_api", None),
            ],
            has_more: false,
        },
        ..Default::default()
    });

    // 1. Server-only addMember adds member2 -> seat quantity updates to 2
    inst.auth
        .api()
        .call(
            "addMember",
            ApiInput::new().body(json!({
                "userId": member2_id,
                "organizationId": org_id,
                "role": "member",
            })),
        )
        .await
        .expect("addMember");

    let sub_after_add2 = client.get_subscription("sub_seat_sync_1").unwrap();
    assert_eq!(
        sub_after_add2
            .items
            .data
            .iter()
            .find(|i| i.price.id == "price_team_seat")
            .unwrap()
            .quantity,
        Some(2)
    );
    let db_sub_after = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "subscription",
            [Where::eq("id", db_sub_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(db_sub_after.get("seats"), Some(&DbValue::Integer(2)));

    // 2. Add member3 -> seat quantity updates to 3
    let m3_out = inst
        .auth
        .api()
        .call(
            "addMember",
            ApiInput::new().body(json!({
                "userId": member3_id,
                "organizationId": org_id,
                "role": "member",
            })),
        )
        .await
        .expect("addMember 3");
    let m3_member_id = m3_out.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        client
            .get_subscription("sub_seat_sync_1")
            .unwrap()
            .items
            .data
            .iter()
            .find(|i| i.price.id == "price_team_seat")
            .unwrap()
            .quantity,
        Some(3)
    );

    // 3. Remove member3 -> seat quantity drops back to 2
    let rem = inst
        .post(
            "/organization/remove-member",
            json!({
                "memberIdOrEmail": m3_member_id,
                "organizationId": org_id,
            }),
        )
        .headers(&owner_headers)
        .await;
    assert!(rem.is_ok(), "remove-member failed: {}", rem.text());
    assert_eq!(
        client
            .get_subscription("sub_seat_sync_1")
            .unwrap()
            .items
            .data
            .iter()
            .find(|i| i.price.id == "price_team_seat")
            .unwrap()
            .quantity,
        Some(2)
    );

    // 4. Member2 leaves org -> seat quantity drops back to 1
    let leave = inst
        .post("/organization/leave", json!({ "organizationId": org_id }))
        .headers(&member2_headers)
        .await;
    assert!(leave.is_ok(), "leave failed: {}", leave.text());
    assert_eq!(
        client
            .get_subscription("sub_seat_sync_1")
            .unwrap()
            .items
            .data
            .iter()
            .find(|i| i.price.id == "price_team_seat")
            .unwrap()
            .quantity,
        Some(1)
    );

    // 5. Upgrade from team -> enterprise swaps seatPriceId & base price via direct subscriptions.update
    client.clear_calls();
    let upg = inst
        .post(
            "/subscription/upgrade",
            json!({
                "plan": "enterprise",
                "customerType": "organization",
                "referenceId": org_id,
            }),
        )
        .headers(&owner_headers)
        .await;
    assert!(upg.is_ok(), "enterprise upgrade failed: {}", upg.text());
    let upd_calls = client.calls_for("subscriptions.update");
    assert_eq!(upd_calls.len(), 1);
    let upd_items = upd_calls[0].params["items"].as_array().unwrap();
    assert!(
        upd_items
            .iter()
            .any(|i| i["id"] == "si_base" && i["price"] == "price_ent_base")
    );
    assert!(
        upd_items
            .iter()
            .any(|i| i["id"] == "si_seat" && i["price"] == "price_ent_seat" && i["quantity"] == 1)
    );
    assert!(
        upd_items
            .iter()
            .any(|i| i["id"] == "si_meter" && i["deleted"] == true)
    );
}

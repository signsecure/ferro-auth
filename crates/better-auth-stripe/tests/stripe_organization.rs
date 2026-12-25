//! Ported from `.upstream/better-auth/packages/stripe/test/stripe-organization.test.ts`.

mod common;

use std::sync::{Arc, Mutex};

use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::AsyncCallback;
use better_auth_plugins_org::organization::organization;
use better_auth_stripe::{
    InMemoryStripeClient, OnOrgCustomerCreateArgs, OrganizationStripeOptions, STRIPE_ERROR_CODES,
    StripeOptions,
};
use http::StatusCode;
use serde_json::json;

fn org_stripe_options(client: Arc<InMemoryStripeClient>) -> StripeOptions {
    let mut opts = common::default_stripe_options(client);
    opts.create_customer_on_sign_up = false;
    opts.organization = Some(OrganizationStripeOptions {
        enabled: true,
        ..Default::default()
    });
    opts.subscription.as_mut().unwrap().authorize_reference =
        Some(AsyncCallback::from_async(|_| async { Ok(true) }));
    opts
}

#[tokio::test]
async fn creates_org_customer_on_upgrade_calls_callbacks_and_reuses_existing_customer() {
    let client = InMemoryStripeClient::new();
    let on_create_org_id = Arc::new(Mutex::new(None::<String>));
    let on_create_cb = on_create_org_id.clone();

    let mut opts = org_stripe_options(client.clone());
    opts.organization
        .as_mut()
        .unwrap()
        .get_customer_create_params = Some(AsyncCallback::from_async(|(_org, _ctx)| async {
        Ok(json!({
            "email": "billing@org.com",
            "description": "Custom org billing",
        }))
    }));
    opts.organization.as_mut().unwrap().on_customer_create = Some(AsyncCallback::from_async(
        move |args: OnOrgCustomerCreateArgs| {
            let on_create_cb = on_create_cb.clone();
            async move {
                *on_create_cb.lock().unwrap() = args
                    .organization
                    .get("id")
                    .and_then(DbValue::as_str)
                    .map(ToOwned::to_owned);
                Ok(())
            }
        },
    ));

    let inst = common::build_instance(opts, |o| {
        o.plugins.push(organization(Default::default()));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (_uid, headers) = common::sign_up_and_in(&inst, "org-owner@email.com", "Owner").await;

    let org_res = inst
        .post(
            "/organization/create",
            json!({ "name": "Acme Corp", "slug": "acme-corp" }),
        )
        .headers(&headers)
        .await;
    assert!(org_res.is_ok(), "create org failed: {}", org_res.text());
    let org_id = org_res.json()["id"].as_str().unwrap().to_owned();

    // Upgrade creates Stripe customer for org
    let upg = inst
        .post(
            "/subscription/upgrade",
            json!({
                "plan": "starter",
                "customerType": "organization",
                "referenceId": org_id,
            }),
        )
        .headers(&headers)
        .await;
    assert!(upg.is_ok(), "org upgrade failed: {}", upg.text());

    let create_calls = client.calls_for("customers.create");
    assert_eq!(create_calls.len(), 1);
    assert_eq!(create_calls[0].params["name"], "Acme Corp");
    assert_eq!(create_calls[0].params["email"], "billing@org.com");
    assert_eq!(create_calls[0].params["description"], "Custom org billing");
    assert_eq!(create_calls[0].params["metadata"]["organizationId"], org_id);
    assert_eq!(
        create_calls[0].params["metadata"]["customerType"],
        "organization"
    );
    assert_eq!(
        on_create_org_id.lock().unwrap().as_deref(),
        Some(org_id.as_str())
    );

    let org_rec = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "organization",
            [Where::eq("id", org_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    let org_cid = org_rec
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .expect("org stripeCustomerId")
        .to_owned();

    // Subsequent billing portal call reuses org's stripeCustomerId without creating another customer
    let bp = inst
        .post(
            "/subscription/billing-portal",
            json!({
                "customerType": "organization",
                "referenceId": org_id,
                "returnUrl": "/dashboard",
            }),
        )
        .headers(&headers)
        .await;
    assert!(bp.is_ok(), "billing portal failed: {}", bp.text());
    assert_eq!(client.calls_for("customers.create").len(), 1);
    assert_eq!(
        client.calls_for("billingPortal.sessions.create")[0].params["customer"],
        org_cid
    );
}

#[tokio::test]
async fn syncs_org_name_on_update_and_blocks_delete_with_active_subscription() {
    let client = InMemoryStripeClient::new();
    let opts = org_stripe_options(client.clone());
    let inst = common::build_instance(opts, |o| {
        o.plugins.push(organization(Default::default()));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (_uid, headers) = common::sign_up_and_in(&inst, "org-hooks@email.com", "Hooks").await;

    let org_res = inst
        .post(
            "/organization/create",
            json!({ "name": "Original Name", "slug": "orig-org" }),
        )
        .headers(&headers)
        .await;
    let org_id = org_res.json()["id"].as_str().unwrap().to_owned();

    // Trigger customer creation via upgrade
    let _ = inst
        .post(
            "/subscription/upgrade",
            json!({
                "plan": "starter",
                "customerType": "organization",
                "referenceId": org_id,
            }),
        )
        .headers(&headers)
        .await;

    let org_rec = ctx
        .adapter
        .find_one(FindOneArgs::new(
            "organization",
            [Where::eq("id", org_id.as_str())],
        ))
        .await
        .unwrap()
        .unwrap();
    let org_cid = org_rec
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .unwrap()
        .to_owned();

    // 1. Update organization name -> syncs to Stripe customer
    let upd = inst
        .post(
            "/organization/update",
            json!({
                "organizationId": org_id,
                "data": { "name": "Renamed Org" },
            }),
        )
        .headers(&headers)
        .await;
    assert!(upd.is_ok(), "org update failed: {}", upd.text());
    assert_eq!(
        client.get_customer(&org_cid).unwrap().name.as_deref(),
        Some("Renamed Org")
    );

    // 2. Active subscription blocks organization deletion
    client.seed_subscription(common::make_subscription(
        "sub_org_active_1",
        &org_cid,
        "active",
        common::PRICE_STARTER,
    ));

    let blocked_del = inst
        .post("/organization/delete", json!({ "organizationId": org_id }))
        .headers(&headers)
        .await;
    assert_eq!(blocked_del.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        blocked_del.json()["code"],
        STRIPE_ERROR_CODES.ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION.code
    );

    // 3. Once subscription is canceled, organization deletion succeeds
    client.seed_subscription(common::make_subscription(
        "sub_org_active_1",
        &org_cid,
        "canceled",
        common::PRICE_STARTER,
    ));

    let ok_del = inst
        .post("/organization/delete", json!({ "organizationId": org_id }))
        .headers(&headers)
        .await;
    assert!(
        ok_del.is_ok(),
        "org delete should succeed: {}",
        ok_del.text()
    );
}

#[tokio::test]
async fn org_cancel_restore_and_list_use_active_organization_id_when_reference_omitted() {
    let client = InMemoryStripeClient::new();
    let opts = org_stripe_options(client.clone());
    let inst = common::build_instance(opts, |o| {
        o.plugins.push(organization(Default::default()));
    })
    .await;
    let ctx = inst.auth.context().await.unwrap();

    let (_uid, headers) = common::sign_up_and_in(&inst, "org-active@email.com", "Active").await;

    let org_res = inst
        .post(
            "/organization/create",
            json!({ "name": "Active Org", "slug": "active-org" }),
        )
        .headers(&headers)
        .await;
    let org_id = org_res.json()["id"].as_str().unwrap().to_owned();

    // Set active organization on session
    let set_active = inst
        .post(
            "/organization/set-active",
            json!({ "organizationId": org_id }),
        )
        .headers(&headers)
        .await;
    assert!(
        set_active.is_ok(),
        "set-active failed: {}",
        set_active.text()
    );

    let mut org_upd = DbRecord::new();
    org_upd.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_active_org_1".to_owned()),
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
    sub_rec.insert("plan".to_owned(), DbValue::String("starter".to_owned()));
    sub_rec.insert("referenceId".to_owned(), DbValue::String(org_id.clone()));
    sub_rec.insert("status".to_owned(), DbValue::String("active".to_owned()));
    sub_rec.insert(
        "stripeCustomerId".to_owned(),
        DbValue::String("cus_active_org_1".to_owned()),
    );
    sub_rec.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::String("sub_active_org_1".to_owned()),
    );
    sub_rec.insert("cancelAtPeriodEnd".to_owned(), DbValue::Bool(true));
    ctx.adapter
        .create(CreateArgs::new("subscription", sub_rec))
        .await
        .unwrap();

    let mut stripe_sub = common::make_subscription(
        "sub_active_org_1",
        "cus_active_org_1",
        "active",
        common::PRICE_STARTER,
    );
    stripe_sub.cancel_at_period_end = true;
    client.seed_subscription(stripe_sub);

    // List using activeOrganizationId (referenceId omitted)
    let list = inst
        .get("/subscription/list?customerType=organization")
        .headers(&headers)
        .await;
    assert!(list.is_ok(), "list failed: {}", list.text());
    assert_eq!(list.json().as_array().unwrap().len(), 1);

    // Restore using activeOrganizationId
    let restore = inst
        .post(
            "/subscription/restore",
            json!({ "customerType": "organization" }),
        )
        .headers(&headers)
        .await;
    assert!(restore.is_ok(), "restore failed: {}", restore.text());
    assert!(
        !client
            .get_subscription("sub_active_org_1")
            .unwrap()
            .cancel_at_period_end
    );

    // Cancel using activeOrganizationId
    let cancel = inst
        .post(
            "/subscription/cancel",
            json!({ "customerType": "organization", "returnUrl": "/org" }),
        )
        .headers(&headers)
        .await;
    assert!(cancel.is_ok(), "cancel failed: {}", cancel.text());
}

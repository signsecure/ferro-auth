//! Stripe webhook event handlers (`checkout.session.completed`,
//! `customer.subscription.created`, `customer.subscription.updated`,
//! `customer.subscription.deleted`).

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{CreateArgs, FindManyArgs, FindOneArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue, is_unique_violation};
use better_auth_core::error::{Error, Result};
use chrono::{DateTime, Duration, Utc};

use crate::metadata::{customer_metadata, subscription_metadata};
use crate::schema::{STRIPE_WEBHOOK_EVENT_TABLE_NAME, SUBSCRIPTION_TABLE_NAME};
use crate::stripe_client::{StripeCheckoutSession, StripeEvent, StripeSubscription};
use crate::types::{
    CustomerType, OnSubscriptionCancelArgs, OnSubscriptionCompleteArgs, OnSubscriptionCreatedArgs,
    OnSubscriptionDeletedArgs, OnSubscriptionUpdateArgs, StripeOptions,
};
use crate::utils::{
    is_active_or_trialing, is_pending_cancel, is_stripe_pending_cancel, resolve_plan_item,
    resolve_quantity, subscription_from_record,
};

fn ts_to_dt(ts: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(ts, 0)
}

fn sub_event_ts_identifier(stripe_sub_id: &str) -> String {
    format!("sub-ts:{stripe_sub_id}")
}

async fn get_last_subscription_event_created(
    ctx: &AuthEndpointContext,
    stripe_sub_id: &str,
) -> Result<Option<i64>> {
    let identifier = sub_event_ts_identifier(stripe_sub_id);
    let rec = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            STRIPE_WEBHOOK_EVENT_TABLE_NAME,
            [Where::eq("eventId", identifier.as_str())],
        ))
        .await?;
    Ok(rec
        .and_then(|r| r.get("value").and_then(DbValue::as_str).map(str::to_owned))
        .and_then(|v| v.parse::<i64>().ok()))
}

async fn record_subscription_event_created(
    ctx: &AuthEndpointContext,
    stripe_sub_id: &str,
    created: i64,
) -> Result<()> {
    if created <= 0 || stripe_sub_id.is_empty() {
        return Ok(());
    }
    let identifier = sub_event_ts_identifier(stripe_sub_id);
    let expires_at = Utc::now() + Duration::days(30);

    for _ in 0..4 {
        let existing = ctx
            .context
            .adapter
            .find_one(FindOneArgs::new(
                STRIPE_WEBHOOK_EVENT_TABLE_NAME,
                [Where::eq("eventId", identifier.as_str())],
            ))
            .await?;

        if let Some(rec) = existing {
            let prev = rec
                .get("value")
                .and_then(DbValue::as_str)
                .and_then(|v| v.parse::<i64>().ok())
                .unwrap_or(0);
            if created <= prev {
                return Ok(());
            }
            if let Some(id) = rec.get("id").and_then(DbValue::as_str) {
                let mut upd = DbRecord::new();
                upd.insert("value".to_owned(), DbValue::String(created.to_string()));
                upd.insert("expiresAt".to_owned(), DbValue::Date(expires_at));
                ctx.context
                    .adapter
                    .update(UpdateArgs::new(
                        STRIPE_WEBHOOK_EVENT_TABLE_NAME,
                        [Where::eq("id", id)],
                        upd,
                    ))
                    .await?;
            }
            return Ok(());
        }

        let mut rec = DbRecord::new();
        rec.insert("eventId".to_owned(), DbValue::String(identifier.clone()));
        rec.insert("eventType".to_owned(), DbValue::String("sub-ts".to_owned()));
        rec.insert("value".to_owned(), DbValue::String(created.to_string()));
        rec.insert("expiresAt".to_owned(), DbValue::Date(expires_at));
        match ctx
            .context
            .adapter
            .create(CreateArgs::new(STRIPE_WEBHOOK_EVENT_TABLE_NAME, rec))
            .await
        {
            Ok(_) => return Ok(()),
            Err(err) if is_unique_violation(&err) => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn is_stale_subscription_event(
    ctx: &AuthEndpointContext,
    stripe_sub_id: &str,
    event_created: i64,
) -> Result<bool> {
    if event_created <= 0 || stripe_sub_id.is_empty() {
        return Ok(false);
    }
    Ok(get_last_subscription_event_created(ctx, stripe_sub_id)
        .await?
        .is_some_and(|prev| event_created < prev))
}

async fn reconcile_stripe_subscription(
    options: &StripeOptions,
    event_sub: StripeSubscription,
) -> Result<StripeSubscription> {
    if event_sub.id.is_empty() {
        return Ok(event_sub);
    }
    match options
        .stripe_client
        .subscriptions_retrieve(&event_sub.id)
        .await
    {
        Ok(mut authoritative) => {
            if authoritative.cancellation_details.is_none() {
                authoritative.cancellation_details = event_sub.cancellation_details;
            }
            Ok(authoritative)
        }
        Err(err) if err.code.as_deref() == Some("resource_missing") => Ok(event_sub),
        Err(err) => Err(Error::msg(format!(
            "Failed to reconcile Stripe subscription {}: {}",
            event_sub.id, err.message
        ))),
    }
}

async fn find_reference_by_stripe_customer_id(
    ctx: &AuthEndpointContext,
    options: &StripeOptions,
    stripe_customer_id: &str,
) -> Result<Option<(CustomerType, String)>> {
    let orgs = if options.organization_enabled() {
        let mut args = FindManyArgs::new(
            "organization",
            [Where::eq("stripeCustomerId", stripe_customer_id)],
        );
        args.limit = Some(2);
        ctx.context.adapter.find_many(args).await?
    } else {
        Vec::new()
    };

    let mut user_args =
        FindManyArgs::new("user", [Where::eq("stripeCustomerId", stripe_customer_id)]);
    user_args.limit = Some(2);
    let users = ctx.context.adapter.find_many(user_args).await?;

    if orgs.len() + users.len() < 2 {
        if let Some(org) = orgs.first()
            && let Some(id) = org.get("id").and_then(DbValue::as_str)
        {
            return Ok(Some((CustomerType::Organization, id.to_owned())));
        }
        if let Some(user) = users.first()
            && let Some(id) = user.get("id").and_then(DbValue::as_str)
        {
            return Ok(Some((CustomerType::User, id.to_owned())));
        }
        return Ok(None);
    }

    // Multiple local records share this stripeCustomerId: disambiguate using Stripe customer metadata.
    let customer = match options
        .stripe_client
        .customers_retrieve(stripe_customer_id)
        .await
    {
        Ok(c) => c,
        Err(err) if err.code.as_deref() == Some("resource_missing") => return Ok(None),
        Err(err) => {
            return Err(Error::msg(format!(
                "Failed to retrieve Stripe customer {stripe_customer_id}: {}",
                err.message
            )));
        }
    };
    let extracted = customer_metadata::get(if customer.deleted {
        None
    } else {
        Some(&customer.metadata)
    });

    let (customer_type, reference_id) = match extracted.customer_type.as_deref() {
        Some("organization") => (CustomerType::Organization, extracted.organization_id),
        Some("user") => (CustomerType::User, extracted.user_id),
        _ => {
            ctx.context.logger.warn(
                &format!(
                    "Stripe webhook warning: Multiple records share stripeCustomerId {stripe_customer_id} and the customer does not identify its owner"
                ),
                &[],
            );
            return Ok(None);
        }
    };
    let Some(reference_id) = reference_id.filter(|s| !s.is_empty()) else {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: Multiple records share stripeCustomerId {stripe_customer_id} and the customer does not identify its owner"
            ),
            &[],
        );
        return Ok(None);
    };

    if customer_type == CustomerType::Organization && !options.organization_enabled() {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: The owner recorded on Stripe customer {stripe_customer_id} does not hold that customer id"
            ),
            &[],
        );
        return Ok(None);
    }

    let model = match customer_type {
        CustomerType::Organization => "organization",
        CustomerType::User => "user",
    };
    let record = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            model,
            [
                Where::eq("stripeCustomerId", stripe_customer_id),
                Where::eq("id", reference_id.as_str()),
            ],
        ))
        .await?;

    let Some(record) = record else {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: The owner recorded on Stripe customer {stripe_customer_id} does not hold that customer id"
            ),
            &[],
        );
        return Ok(None);
    };

    Ok(record
        .get("id")
        .and_then(DbValue::as_str)
        .map(|id| (customer_type, id.to_owned())))
}

/// Handles `checkout.session.completed` webhook events.
pub async fn on_checkout_session_completed(
    ctx: Arc<AuthEndpointContext>,
    options: &StripeOptions,
    event: &StripeEvent,
) -> Result<()> {
    let Some(sub_opts) = options.subscription.as_ref().filter(|s| s.enabled) else {
        return Ok(());
    };

    let Ok(checkout_session) =
        serde_json::from_value::<StripeCheckoutSession>(event.data.object.clone())
    else {
        ctx.context.logger.error(
            "Stripe webhook failed: invalid checkout session payload",
            &[],
        );
        return Ok(());
    };

    if checkout_session.mode.as_deref() != Some("subscription") {
        return Ok(());
    }

    let Some(stripe_sub_id) = checkout_session.subscription_id() else {
        return Ok(());
    };

    if is_stale_subscription_event(&ctx, stripe_sub_id, event.created).await? {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: Ignoring stale checkout.session.completed event {} for subscription {}",
                event.id, stripe_sub_id
            ),
            &[],
        );
        return Ok(());
    }

    let stripe_sub = options
        .stripe_client
        .subscriptions_retrieve(stripe_sub_id)
        .await
        .map_err(|e| {
            Error::msg(format!(
                "Failed to retrieve Stripe subscription: {}",
                e.message
            ))
        })?;

    let resolved = match resolve_plan_item(options, &stripe_sub.items.data).await? {
        Some(r) => r,
        None => {
            ctx.context.logger.warn(
                &format!(
                    "Stripe webhook warning: Subscription {} has no items matching a configured plan",
                    stripe_sub.id
                ),
                &[],
            );
            return Ok(());
        }
    };

    let Some(plan) = resolved.plan else {
        return Ok(());
    };
    let sub_item = resolved.item;

    let checkout_meta = subscription_metadata::get(Some(&checkout_session.metadata));
    let reference_id = checkout_session
        .client_reference_id
        .clone()
        .or(checkout_meta.reference_id);
    let Some(subscription_id) = checkout_meta.subscription_id else {
        return Ok(());
    };
    if reference_id.is_none() {
        return Ok(());
    }

    let seats = resolve_quantity(
        &stripe_sub.items.data,
        &sub_item,
        plan.seat_price_id.as_deref(),
    );

    let mut update = DbRecord::new();
    let has_trial = stripe_sub.trial_start.is_some() && stripe_sub.trial_end.is_some();
    if let (Some(ts), Some(te)) = (stripe_sub.trial_start, stripe_sub.trial_end) {
        if let Some(d) = ts_to_dt(ts) {
            update.insert("trialStart".to_owned(), DbValue::from(d));
        }
        if let Some(d) = ts_to_dt(te) {
            update.insert("trialEnd".to_owned(), DbValue::from(d));
        }
    }
    update.insert(
        "plan".to_owned(),
        DbValue::from(plan.name.to_ascii_lowercase()),
    );
    update.insert(
        "status".to_owned(),
        DbValue::from(stripe_sub.status.clone()),
    );
    if let Some(ps) = ts_to_dt(sub_item.current_period_start) {
        update.insert("periodStart".to_owned(), DbValue::from(ps));
    }
    if let Some(pe) = ts_to_dt(sub_item.current_period_end) {
        update.insert("periodEnd".to_owned(), DbValue::from(pe));
    }
    update.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::from(stripe_sub_id),
    );
    update.insert(
        "cancelAtPeriodEnd".to_owned(),
        DbValue::from(stripe_sub.cancel_at_period_end),
    );
    update.insert(
        "cancelAt".to_owned(),
        stripe_sub
            .cancel_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert(
        "canceledAt".to_owned(),
        stripe_sub
            .canceled_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert(
        "endedAt".to_owned(),
        stripe_sub
            .ended_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert("seats".to_owned(), DbValue::from(seats));
    if let Some(interval) = sub_item
        .price
        .recurring
        .as_ref()
        .and_then(|r| r.interval.as_deref())
    {
        update.insert("billingInterval".to_owned(), DbValue::from(interval));
    }

    let db_sub_rec = match ctx
        .context
        .adapter
        .update(UpdateArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [Where::eq("id", subscription_id.as_str())],
            update,
        ))
        .await?
    {
        Some(rec) => Some(rec),
        None => {
            ctx.context
                .adapter
                .find_one(FindOneArgs::new(
                    SUBSCRIPTION_TABLE_NAME,
                    [Where::eq("id", subscription_id.as_str())],
                ))
                .await?
        }
    };

    let Some(db_sub) = db_sub_rec.map(subscription_from_record) else {
        return Ok(());
    };

    if has_trial
        && let Some(on_trial_start) = plan
            .free_trial
            .as_ref()
            .and_then(|ft| ft.on_trial_start.as_ref())
        && let Err(e) = on_trial_start(db_sub.clone()).await
    {
        ctx.context.logger.error(
            &format!("Stripe webhook on_trial_start callback failed. Error: {e}"),
            &[],
        );
        return Err(e);
    }

    if let Some(ref on_complete) = sub_opts.on_subscription_complete
        && let Err(e) = on_complete(OnSubscriptionCompleteArgs {
            event: event.clone(),
            stripe_subscription: stripe_sub,
            subscription: db_sub,
            plan,
            ctx: ctx.clone(),
        })
        .await
    {
        ctx.context.logger.error(
            &format!("Stripe webhook on_subscription_complete callback failed. Error: {e}"),
            &[],
        );
        return Err(e);
    }

    record_subscription_event_created(&ctx, stripe_sub_id, event.created).await?;
    Ok(())
}

/// Handles `customer.subscription.created` webhook events.
pub async fn on_subscription_created(
    ctx: Arc<AuthEndpointContext>,
    options: &StripeOptions,
    event: &StripeEvent,
) -> Result<()> {
    let Some(sub_opts) = options.subscription.as_ref().filter(|s| s.enabled) else {
        return Ok(());
    };

    let Ok(event_sub) = serde_json::from_value::<StripeSubscription>(event.data.object.clone())
    else {
        ctx.context
            .logger
            .error("Stripe webhook failed: invalid subscription payload", &[]);
        return Ok(());
    };

    if event_sub.customer.is_empty() {
        ctx.context.logger.warn(
            "Stripe webhook warning: customer.subscription.created event received without customer ID",
            &[],
        );
        return Ok(());
    }

    if is_stale_subscription_event(&ctx, &event_sub.id, event.created).await? {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: Ignoring stale customer.subscription.created event {} for subscription {}",
                event.id, event_sub.id
            ),
            &[],
        );
        return Ok(());
    }

    let stripe_sub = reconcile_stripe_subscription(options, event_sub).await?;

    let meta = subscription_metadata::get(Some(&stripe_sub.metadata));
    let existing = if let Some(ref sub_id) = meta.subscription_id {
        ctx.context
            .adapter
            .find_one(FindOneArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("id", sub_id.as_str())],
            ))
            .await?
    } else {
        ctx.context
            .adapter
            .find_one(FindOneArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("stripeSubscriptionId", stripe_sub.id.as_str())],
            ))
            .await?
    };

    if existing.is_some() {
        return Ok(());
    }

    let Some((customer_type, reference_id)) =
        find_reference_by_stripe_customer_id(&ctx, options, &stripe_sub.customer).await?
    else {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: No user or organization found with stripeCustomerId: {}",
                stripe_sub.customer
            ),
            &[],
        );
        return Ok(());
    };

    let resolved = match resolve_plan_item(options, &stripe_sub.items.data).await? {
        Some(r) => r,
        None => {
            ctx.context.logger.warn(
                &format!(
                    "Stripe webhook warning: Subscription {} has no items matching a configured plan",
                    stripe_sub.id
                ),
                &[],
            );
            return Ok(());
        }
    };

    let Some(plan) = resolved.plan else {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: No matching plan found for priceId: {}",
                resolved.item.price.id
            ),
            &[],
        );
        return Ok(());
    };
    let sub_item = resolved.item;

    let seats = resolve_quantity(
        &stripe_sub.items.data,
        &sub_item,
        plan.seat_price_id.as_deref(),
    );

    let mut data = DbRecord::new();
    if let (Some(ts), Some(te)) = (stripe_sub.trial_start, stripe_sub.trial_end) {
        if let Some(d) = ts_to_dt(ts) {
            data.insert("trialStart".to_owned(), DbValue::from(d));
        }
        if let Some(d) = ts_to_dt(te) {
            data.insert("trialEnd".to_owned(), DbValue::from(d));
        }
    }
    data.insert(
        "referenceId".to_owned(),
        DbValue::from(reference_id.clone()),
    );
    data.insert(
        "stripeCustomerId".to_owned(),
        DbValue::from(stripe_sub.customer.clone()),
    );
    data.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::from(stripe_sub.id.clone()),
    );
    data.insert(
        "status".to_owned(),
        DbValue::from(stripe_sub.status.clone()),
    );
    data.insert(
        "plan".to_owned(),
        DbValue::from(plan.name.to_ascii_lowercase()),
    );
    if let Some(ps) = ts_to_dt(sub_item.current_period_start) {
        data.insert("periodStart".to_owned(), DbValue::from(ps));
    }
    if let Some(pe) = ts_to_dt(sub_item.current_period_end) {
        data.insert("periodEnd".to_owned(), DbValue::from(pe));
    }
    data.insert("seats".to_owned(), DbValue::from(seats));
    if let Some(interval) = sub_item
        .price
        .recurring
        .as_ref()
        .and_then(|r| r.interval.as_deref())
    {
        data.insert("billingInterval".to_owned(), DbValue::from(interval));
    }

    let created_rec = ctx
        .context
        .adapter
        .create(CreateArgs::new(SUBSCRIPTION_TABLE_NAME, data))
        .await?;

    ctx.context.logger.info(
        &format!(
            "Stripe webhook: Created subscription {} for {} {} from dashboard",
            stripe_sub.id,
            customer_type.as_str(),
            reference_id
        ),
        &[],
    );

    let stripe_sub_id = stripe_sub.id.clone();
    let new_sub = subscription_from_record(created_rec);
    if let Some(ref on_created) = sub_opts.on_subscription_created
        && let Err(e) = on_created(OnSubscriptionCreatedArgs {
            event: event.clone(),
            stripe_subscription: stripe_sub,
            subscription: new_sub,
            plan,
        })
        .await
    {
        ctx.context.logger.error(
            &format!("Stripe webhook on_subscription_created callback failed. Error: {e}"),
            &[],
        );
        return Err(e);
    }

    record_subscription_event_created(&ctx, &stripe_sub_id, event.created).await?;
    Ok(())
}

/// Handles `customer.subscription.updated` webhook events.
pub async fn on_subscription_updated(
    ctx: Arc<AuthEndpointContext>,
    options: &StripeOptions,
    event: &StripeEvent,
) -> Result<()> {
    let Some(sub_opts) = options.subscription.as_ref().filter(|s| s.enabled) else {
        return Ok(());
    };

    let Ok(event_sub) = serde_json::from_value::<StripeSubscription>(event.data.object.clone())
    else {
        ctx.context
            .logger
            .error("Stripe webhook failed: invalid subscription payload", &[]);
        return Ok(());
    };

    if is_stale_subscription_event(&ctx, &event_sub.id, event.created).await? {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: Ignoring stale customer.subscription.updated event {} for subscription {}",
                event.id, event_sub.id
            ),
            &[],
        );
        return Ok(());
    }

    let stripe_sub = reconcile_stripe_subscription(options, event_sub).await?;

    let resolved = match resolve_plan_item(options, &stripe_sub.items.data).await? {
        Some(r) => r,
        None => {
            ctx.context.logger.warn(
                &format!(
                    "Stripe webhook warning: Subscription {} has no items matching a configured plan",
                    stripe_sub.id
                ),
                &[],
            );
            return Ok(());
        }
    };

    let sub_item = resolved.item;
    let plan = resolved.plan;

    let meta = subscription_metadata::get(Some(&stripe_sub.metadata));
    let mut existing_rec = if let Some(ref sub_id) = meta.subscription_id {
        ctx.context
            .adapter
            .find_one(FindOneArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("id", sub_id.as_str())],
            ))
            .await?
    } else {
        ctx.context
            .adapter
            .find_one(FindOneArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("stripeSubscriptionId", stripe_sub.id.as_str())],
            ))
            .await?
    };

    if existing_rec.is_none() && !stripe_sub.customer.is_empty() {
        let subs = ctx
            .context
            .adapter
            .find_many(FindManyArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("stripeCustomerId", stripe_sub.customer.as_str())],
            ))
            .await?;

        if subs.len() > 1 {
            existing_rec = subs
                .into_iter()
                .find(|r| is_active_or_trialing(&subscription_from_record(r.clone())));
            if existing_rec.is_none() {
                ctx.context.logger.warn(
                    &format!(
                        "Stripe webhook error: Multiple subscriptions found for customerId: {} and no active subscription is found",
                        stripe_sub.customer
                    ),
                    &[],
                );
                return Ok(());
            }
        } else {
            existing_rec = subs.into_iter().next();
            if existing_rec.is_none() {
                ctx.context.logger.warn(
                    &format!(
                        "Stripe webhook warning: No subscription found for customerId: {}",
                        stripe_sub.customer
                    ),
                    &[],
                );
                return Ok(());
            }
        }
    }

    let Some(prev_sub) = existing_rec.map(subscription_from_record) else {
        return Ok(());
    };

    let seats = match &plan {
        Some(p) => resolve_quantity(
            &stripe_sub.items.data,
            &sub_item,
            p.seat_price_id.as_deref(),
        ),
        None => sub_item.quantity.unwrap_or(1) as i64,
    };

    let mut update = DbRecord::new();
    if let (Some(ts), Some(te)) = (stripe_sub.trial_start, stripe_sub.trial_end) {
        if let Some(d) = ts_to_dt(ts) {
            update.insert("trialStart".to_owned(), DbValue::from(d));
        }
        if let Some(d) = ts_to_dt(te) {
            update.insert("trialEnd".to_owned(), DbValue::from(d));
        }
    }
    if let Some(ref p) = plan {
        update.insert(
            "plan".to_owned(),
            DbValue::from(p.name.to_ascii_lowercase()),
        );
    }
    update.insert(
        "status".to_owned(),
        DbValue::from(stripe_sub.status.clone()),
    );
    if let Some(ps) = ts_to_dt(sub_item.current_period_start) {
        update.insert("periodStart".to_owned(), DbValue::from(ps));
    }
    if let Some(pe) = ts_to_dt(sub_item.current_period_end) {
        update.insert("periodEnd".to_owned(), DbValue::from(pe));
    }
    update.insert(
        "cancelAtPeriodEnd".to_owned(),
        DbValue::from(stripe_sub.cancel_at_period_end),
    );
    update.insert(
        "cancelAt".to_owned(),
        stripe_sub
            .cancel_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert(
        "canceledAt".to_owned(),
        stripe_sub
            .canceled_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert(
        "endedAt".to_owned(),
        stripe_sub
            .ended_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert("seats".to_owned(), DbValue::from(seats));
    update.insert(
        "stripeSubscriptionId".to_owned(),
        DbValue::from(stripe_sub.id.clone()),
    );
    if let Some(interval) = sub_item
        .price
        .recurring
        .as_ref()
        .and_then(|r| r.interval.as_deref())
    {
        update.insert("billingInterval".to_owned(), DbValue::from(interval));
    }
    update.insert(
        "stripeScheduleId".to_owned(),
        stripe_sub
            .schedule
            .as_ref()
            .map_or(DbValue::Null, |s| DbValue::from(s.id())),
    );

    let Some(updated_rec) = ctx
        .context
        .adapter
        .update(UpdateArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [Where::eq("id", prev_sub.id.as_str())],
            update,
        ))
        .await?
    else {
        return Ok(());
    };

    let updated_sub = subscription_from_record(updated_rec);

    let is_new_cancellation = stripe_sub.status == "active"
        && is_stripe_pending_cancel(&stripe_sub)
        && !is_pending_cancel(&prev_sub);
    if is_new_cancellation
        && let Some(ref on_cancel) = sub_opts.on_subscription_cancel
        && let Err(e) = on_cancel(OnSubscriptionCancelArgs {
            event: event.clone(),
            stripe_subscription: stripe_sub.clone(),
            subscription: updated_sub.clone(),
            cancellation_details: stripe_sub.cancellation_details.clone(),
        })
        .await
    {
        ctx.context.logger.error(
            &format!("Stripe webhook on_subscription_cancel callback failed. Error: {e}"),
            &[],
        );
        return Err(e);
    }

    if let Some(ref on_update) = sub_opts.on_subscription_update
        && let Err(e) = on_update(OnSubscriptionUpdateArgs {
            event: event.clone(),
            stripe_subscription: stripe_sub.clone(),
            subscription: updated_sub.clone(),
        })
        .await
    {
        ctx.context.logger.error(
            &format!("Stripe webhook on_subscription_update callback failed. Error: {e}"),
            &[],
        );
        return Err(e);
    }

    if let Some(ref p) = plan {
        if stripe_sub.status == "active"
            && prev_sub.status == "trialing"
            && let Some(on_trial_end) = p
                .free_trial
                .as_ref()
                .and_then(|ft| ft.on_trial_end.as_ref())
            && let Err(e) = on_trial_end((updated_sub.clone(), ctx.clone())).await
        {
            ctx.context.logger.error(
                &format!("Stripe webhook on_trial_end callback failed. Error: {e}"),
                &[],
            );
            return Err(e);
        }
        if stripe_sub.status == "incomplete_expired"
            && prev_sub.status == "trialing"
            && let Some(on_trial_expired) = p
                .free_trial
                .as_ref()
                .and_then(|ft| ft.on_trial_expired.as_ref())
            && let Err(e) = on_trial_expired((updated_sub.clone(), ctx.clone())).await
        {
            ctx.context.logger.error(
                &format!("Stripe webhook on_trial_expired callback failed. Error: {e}"),
                &[],
            );
            return Err(e);
        }
    }

    record_subscription_event_created(&ctx, &stripe_sub.id, event.created).await?;
    Ok(())
}

/// Handles `customer.subscription.deleted` webhook events.
pub async fn on_subscription_deleted(
    ctx: Arc<AuthEndpointContext>,
    options: &StripeOptions,
    event: &StripeEvent,
) -> Result<()> {
    let Some(sub_opts) = options.subscription.as_ref().filter(|s| s.enabled) else {
        return Ok(());
    };

    let Ok(event_sub) = serde_json::from_value::<StripeSubscription>(event.data.object.clone())
    else {
        ctx.context
            .logger
            .error("Stripe webhook failed: invalid subscription payload", &[]);
        return Ok(());
    };

    if is_stale_subscription_event(&ctx, &event_sub.id, event.created).await? {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: Ignoring stale customer.subscription.deleted event {} for subscription {}",
                event.id, event_sub.id
            ),
            &[],
        );
        return Ok(());
    }

    let stripe_sub = reconcile_stripe_subscription(options, event_sub).await?;
    if !stripe_sub.status.is_empty() && stripe_sub.status != "canceled" {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook warning: Authoritative Stripe subscription {} has status '{}', skipping deletion",
                stripe_sub.id, stripe_sub.status
            ),
            &[],
        );
        return Ok(());
    }

    let existing = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [Where::eq("stripeSubscriptionId", stripe_sub.id.as_str())],
        ))
        .await?;

    let Some(existing_sub) = existing.map(subscription_from_record) else {
        ctx.context.logger.warn(
            &format!(
                "Stripe webhook error: Subscription not found for subscriptionId: {}",
                stripe_sub.id
            ),
            &[],
        );
        return Ok(());
    };

    let mut update = DbRecord::new();
    if let (Some(ts), Some(te)) = (stripe_sub.trial_start, stripe_sub.trial_end) {
        if let Some(d) = ts_to_dt(ts) {
            update.insert("trialStart".to_owned(), DbValue::from(d));
        }
        if let Some(d) = ts_to_dt(te) {
            update.insert("trialEnd".to_owned(), DbValue::from(d));
        }
    }
    update.insert("status".to_owned(), DbValue::from("canceled"));
    update.insert(
        "cancelAtPeriodEnd".to_owned(),
        DbValue::from(stripe_sub.cancel_at_period_end),
    );
    update.insert(
        "cancelAt".to_owned(),
        stripe_sub
            .cancel_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert(
        "canceledAt".to_owned(),
        stripe_sub
            .canceled_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert(
        "endedAt".to_owned(),
        stripe_sub
            .ended_at
            .and_then(ts_to_dt)
            .map_or(DbValue::Null, DbValue::from),
    );
    update.insert("stripeScheduleId".to_owned(), DbValue::Null);

    let Some(updated_rec) = ctx
        .context
        .adapter
        .update(UpdateArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [Where::eq("id", existing_sub.id.as_str())],
            update,
        ))
        .await?
    else {
        return Ok(());
    };

    let stripe_sub_id = stripe_sub.id.clone();
    let updated_sub = subscription_from_record(updated_rec);
    if let Some(ref on_deleted) = sub_opts.on_subscription_deleted
        && let Err(e) = on_deleted(OnSubscriptionDeletedArgs {
            event: event.clone(),
            stripe_subscription: stripe_sub,
            subscription: updated_sub,
        })
        .await
    {
        ctx.context.logger.error(
            &format!("Stripe webhook on_subscription_deleted callback failed. Error: {e}"),
            &[],
        );
        return Err(e);
    }

    record_subscription_event_created(&ctx, &stripe_sub_id, event.created).await?;
    Ok(())
}

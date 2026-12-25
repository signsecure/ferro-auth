//! Utility helpers for Stripe plan matching, active subscription lookup,
//! trial abuse prevention, search query escaping, and seat quantity resolution.

use std::sync::Arc;

use better_auth_core::db::adapter::{DbAdapter, FindOneArgs, Operator, Where, WhereArgs};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{Error, Result};
use chrono::{DateTime, Utc};

use crate::schema::SUBSCRIPTION_TABLE_NAME;
use crate::stripe_client::{StripeSubscription, StripeSubscriptionItem};
use crate::types::{PlansSource, StripeOptions, StripePlan, Subscription, SubscriptionOptions};

/// Adapter `Where` clause matching active or trialing subscriptions.
#[must_use]
pub fn active_or_trialing_status_where() -> Where {
    Where::new(
        "status",
        Operator::In,
        DbValue::Array(vec![
            DbValue::String("active".to_owned()),
            DbValue::String("trialing".to_owned()),
        ]),
    )
}

/// Resolves the configured plans (static or dynamic async callback).
pub async fn get_plans(
    subscription_options: Option<&SubscriptionOptions>,
) -> Result<Vec<StripePlan>> {
    let Some(sub_opts) = subscription_options.filter(|s| s.enabled) else {
        return Err(Error::msg(
            "Subscriptions are not enabled in the Stripe options.",
        ));
    };
    match &sub_opts.plans {
        PlansSource::Static(plans) => Ok(plans.clone()),
        PlansSource::Dynamic(f) => f(()).await,
    }
}

/// Finds a configured plan by case-insensitive name.
pub async fn get_plan_by_name(options: &StripeOptions, name: &str) -> Result<Option<StripePlan>> {
    let plans = get_plans(options.subscription.as_ref()).await?;
    let target = name.to_ascii_lowercase();
    Ok(plans
        .into_iter()
        .find(|p| p.name.to_ascii_lowercase() == target))
}

/// Returns `true` if a local [`Subscription`] is `active` or `trialing`.
#[must_use]
pub fn is_active_or_trialing(sub: &Subscription) -> bool {
    sub.status == "active" || sub.status == "trialing"
}

/// Returns `true` if a [`StripeSubscription`] is `active` or `trialing`.
#[must_use]
pub fn is_stripe_active_or_trialing(sub: &StripeSubscription) -> bool {
    sub.status == "active" || sub.status == "trialing"
}

/// Converts a database row into a [`Subscription`].
pub fn subscription_from_record(record: DbRecord) -> Subscription {
    let get_str = |k: &str| -> Option<String> {
        match record.get(k) {
            Some(DbValue::String(s)) => Some(s.clone()),
            Some(DbValue::Integer(i)) => Some(i.to_string()),
            _ => None,
        }
    };
    let get_i64 = |k: &str| -> Option<i64> {
        match record.get(k) {
            Some(DbValue::Integer(i)) => Some(*i),
            Some(DbValue::Float(f)) => Some(*f as i64),
            _ => None,
        }
    };
    let get_bool = |k: &str| -> bool {
        match record.get(k) {
            Some(DbValue::Bool(b)) => *b,
            Some(DbValue::Integer(i)) => *i != 0,
            _ => false,
        }
    };
    let get_date = |k: &str| -> Option<DateTime<Utc>> {
        match record.get(k) {
            Some(DbValue::Date(d)) => Some(*d),
            Some(DbValue::String(s)) => DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&Utc)),
            Some(DbValue::Integer(ms)) => DateTime::from_timestamp_millis(*ms),
            _ => None,
        }
    };

    Subscription {
        id: get_str("id").unwrap_or_default(),
        plan: get_str("plan").unwrap_or_default(),
        reference_id: get_str("referenceId").unwrap_or_default(),
        stripe_customer_id: get_str("stripeCustomerId"),
        stripe_subscription_id: get_str("stripeSubscriptionId"),
        status: get_str("status").unwrap_or_else(|| "incomplete".to_owned()),
        period_start: get_date("periodStart"),
        period_end: get_date("periodEnd"),
        trial_start: get_date("trialStart"),
        trial_end: get_date("trialEnd"),
        cancel_at_period_end: get_bool("cancelAtPeriodEnd"),
        cancel_at: get_date("cancelAt"),
        canceled_at: get_date("canceledAt"),
        ended_at: get_date("endedAt"),
        seats: get_i64("seats"),
        billing_interval: get_str("billingInterval"),
        stripe_schedule_id: get_str("stripeScheduleId"),
        limits: None,
        price_id: None,
    }
}

/// Loads the current active or trialing subscription for `reference_id`.
pub async fn find_active_or_trialing_subscription(
    adapter: &Arc<dyn DbAdapter>,
    reference_id: &str,
) -> Result<Option<Subscription>> {
    let rec = adapter
        .find_one(FindOneArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [
                Where::eq("referenceId", reference_id),
                active_or_trialing_status_where(),
            ],
        ))
        .await?;
    Ok(rec.map(subscription_from_record))
}

/// Returns `true` if `reference_id` has ever used a free trial across any plan.
pub async fn has_reference_ever_trialed(
    adapter: &Arc<dyn DbAdapter>,
    reference_id: &str,
) -> Result<bool> {
    let trial_start = adapter
        .count(WhereArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [
                Where::eq("referenceId", reference_id),
                Where::new("trialStart", Operator::Ne, DbValue::Null),
            ],
        ))
        .await?;
    if trial_start > 0 {
        return Ok(true);
    }

    let trial_end = adapter
        .count(WhereArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [
                Where::eq("referenceId", reference_id),
                Where::new("trialEnd", Operator::Ne, DbValue::Null),
            ],
        ))
        .await?;
    if trial_end > 0 {
        return Ok(true);
    }

    let trialing = adapter
        .count(WhereArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [
                Where::eq("referenceId", reference_id),
                Where::eq("status", "trialing"),
            ],
        ))
        .await?;
    Ok(trialing > 0)
}

/// Returns `true` if a local subscription is scheduled to cancel.
#[must_use]
pub fn is_pending_cancel(sub: &Subscription) -> bool {
    sub.cancel_at_period_end || sub.cancel_at.is_some()
}

/// Returns `true` if a Stripe subscription is scheduled to cancel.
#[must_use]
pub fn is_stripe_pending_cancel(sub: &StripeSubscription) -> bool {
    sub.cancel_at_period_end || sub.cancel_at.is_some()
}

/// Escapes backslashes and double quotes for Stripe Search Query Language.
#[must_use]
pub fn escape_stripe_search_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Resolves seat quantity by checking `seat_price_id` item first, falling back to `plan_item`.
#[must_use]
pub fn resolve_quantity(
    items: &[StripeSubscriptionItem],
    plan_item: &StripeSubscriptionItem,
    seat_price_id: Option<&str>,
) -> i64 {
    if let Some(seat_pid) = seat_price_id
        && let Some(seat_item) = items.iter().find(|i| i.price.id == seat_pid)
    {
        return seat_item.quantity.unwrap_or(1) as i64;
    }
    plan_item.quantity.unwrap_or(1) as i64
}

/// Result of [`resolve_plan_item`].
#[derive(Debug, Clone)]
pub struct ResolvedPlanItem {
    pub item: StripeSubscriptionItem,
    pub plan: Option<StripePlan>,
}

/// Resolves the plan-matching item from a (possibly multi-item) Stripe subscription.
pub async fn resolve_plan_item(
    options: &StripeOptions,
    items: &[StripeSubscriptionItem],
) -> Result<Option<ResolvedPlanItem>> {
    let Some(first) = items.first() else {
        return Ok(None);
    };
    let plans = get_plans(options.subscription.as_ref()).await?;
    for item in items {
        let matched = plans.iter().find(|p| {
            p.price_id.as_deref() == Some(item.price.id.as_str())
                || p.annual_discount_price_id.as_deref() == Some(item.price.id.as_str())
                || item.price.lookup_key.as_deref().is_some_and(|lk| {
                    p.lookup_key.as_deref() == Some(lk)
                        || p.annual_discount_lookup_key.as_deref() == Some(lk)
                })
        });
        if let Some(plan) = matched {
            return Ok(Some(ResolvedPlanItem {
                item: item.clone(),
                plan: Some(plan.clone()),
            }));
        }
    }
    if items.len() == 1 {
        Ok(Some(ResolvedPlanItem {
            item: first.clone(),
            plan: None,
        }))
    } else {
        Ok(None)
    }
}

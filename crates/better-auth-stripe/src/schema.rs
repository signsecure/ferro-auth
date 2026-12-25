//! Database schema definitions for the Stripe plugin (`user`, `organization`, `subscription`).

use better_auth_adapters::field_validator::merge_schema;
use better_auth_core::db::schema::{BetterAuthPluginDBSchema, DBFieldAttribute, PluginTableSchema};
use indexmap::IndexMap;

use crate::types::StripeOptions;

/// Table name for subscriptions (`"subscription"`).
pub const SUBSCRIPTION_TABLE_NAME: &str = "subscription";

/// Plugin-owned table name for Stripe webhook event deduplication and
/// per-subscription event ordering timestamps (`"stripeWebhookEvent"`).
pub const STRIPE_WEBHOOK_EVENT_TABLE_NAME: &str = "stripeWebhookEvent";

/// Dedicated Stripe webhook event tracking table schema.
#[must_use]
pub fn webhook_event_schema() -> BetterAuthPluginDBSchema {
    let fields = [
        (
            "eventId",
            DBFieldAttribute::string()
                .required(true)
                .unique()
                .input(false),
        ),
        (
            "eventType",
            DBFieldAttribute::string().required(true).input(false),
        ),
        (
            "value",
            DBFieldAttribute::string().required(true).input(false),
        ),
        (
            "expiresAt",
            DBFieldAttribute::date().required(true).input(false),
        ),
    ];

    let mut map = IndexMap::new();
    map.insert(
        STRIPE_WEBHOOK_EVENT_TABLE_NAME.to_owned(),
        PluginTableSchema::new(fields),
    );
    map
}

/// Subscription table schema.
#[must_use]
pub fn subscriptions_schema() -> BetterAuthPluginDBSchema {
    let fields = [
        ("plan", DBFieldAttribute::string().required(true)),
        (
            "referenceId",
            DBFieldAttribute::string().required(true).input(false),
        ),
        (
            "stripeCustomerId",
            DBFieldAttribute::string().required(false).input(false),
        ),
        (
            "stripeSubscriptionId",
            DBFieldAttribute::string().required(false).input(false),
        ),
        (
            "status",
            DBFieldAttribute::string()
                .required(false)
                .default_value("incomplete")
                .input(false),
        ),
        ("periodStart", DBFieldAttribute::date().required(false)),
        ("periodEnd", DBFieldAttribute::date().required(false)),
        ("trialStart", DBFieldAttribute::date().required(false)),
        ("trialEnd", DBFieldAttribute::date().required(false)),
        (
            "cancelAtPeriodEnd",
            DBFieldAttribute::boolean()
                .required(false)
                .default_value(false),
        ),
        ("cancelAt", DBFieldAttribute::date().required(false)),
        ("canceledAt", DBFieldAttribute::date().required(false)),
        ("endedAt", DBFieldAttribute::date().required(false)),
        ("seats", DBFieldAttribute::number().required(false)),
        (
            "billingInterval",
            DBFieldAttribute::string().required(false),
        ),
        (
            "stripeScheduleId",
            DBFieldAttribute::string().required(false).input(false),
        ),
    ];

    let mut map = IndexMap::new();
    map.insert(
        SUBSCRIPTION_TABLE_NAME.to_owned(),
        PluginTableSchema::new(fields),
    );
    map
}

/// Additional `user` table fields (`stripeCustomerId` is server-owned: `input: false`).
#[must_use]
pub fn user_schema() -> BetterAuthPluginDBSchema {
    let mut map = IndexMap::new();
    map.insert(
        "user".to_owned(),
        PluginTableSchema::new([(
            "stripeCustomerId",
            DBFieldAttribute::string().required(false).input(false),
        )]),
    );
    map
}

/// Additional `organization` table fields (`stripeCustomerId` is server-owned: `input: false`).
#[must_use]
pub fn organization_schema() -> BetterAuthPluginDBSchema {
    let mut map = IndexMap::new();
    map.insert(
        "organization".to_owned(),
        PluginTableSchema::new([(
            "stripeCustomerId",
            DBFieldAttribute::string().required(false).input(false),
        )]),
    );
    map
}

/// Builds the combined plugin schema according to enabled features and overrides.
#[must_use]
pub fn get_schema(options: &StripeOptions) -> BetterAuthPluginDBSchema {
    let mut base = BetterAuthPluginDBSchema::new();

    if options.subscriptions_enabled() {
        base.extend(subscriptions_schema());
    }
    base.extend(webhook_event_schema());
    base.extend(user_schema());

    if options.organization_enabled() {
        base.extend(organization_schema());
    }

    if !options.subscriptions_enabled() && options.schema.contains_key(SUBSCRIPTION_TABLE_NAME) {
        let mut filtered = options.schema.clone();
        filtered.shift_remove(SUBSCRIPTION_TABLE_NAME);
        return merge_schema(&base, &filtered);
    }

    merge_schema(&base, &options.schema)
}

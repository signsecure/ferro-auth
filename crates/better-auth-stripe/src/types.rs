//! Configuration options, plan definitions, and subscription model for the Stripe plugin.

use std::fmt;
use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbRecord;
use better_auth_core::types::{AsyncCallback, ModelOptions, Session, User};
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::stripe_client::{
    StripeClient, StripeCustomer, StripeEvent, StripeRequestOptions, StripeSubscription,
};

/// Subscription action passed to `authorizeReference`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthorizeReferenceAction {
    UpgradeSubscription,
    ListSubscription,
    CancelSubscription,
    RestoreSubscription,
    BillingPortal,
}

impl AuthorizeReferenceAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpgradeSubscription => "upgrade-subscription",
            Self::ListSubscription => "list-subscription",
            Self::CancelSubscription => "cancel-subscription",
            Self::RestoreSubscription => "restore-subscription",
            Self::BillingPortal => "billing-portal",
        }
    }
}

/// Who owns a Stripe customer / subscription (`"user"` or `"organization"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CustomerType {
    #[default]
    User,
    Organization,
}

impl CustomerType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Organization => "organization",
        }
    }
}

/// Additional checkout session line item attached to a [`StripePlan`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CheckoutSessionLineItem {
    pub price: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quantity: Option<u64>,
}

/// Free trial configuration on a [`StripePlan`].
#[derive(Clone)]
pub struct FreeTrialOptions {
    pub days: u64,
    pub on_trial_start: Option<AsyncCallback<Subscription, ()>>,
    pub on_trial_end: Option<AsyncCallback<(Subscription, Arc<AuthEndpointContext>), ()>>,
    pub on_trial_expired: Option<AsyncCallback<(Subscription, Arc<AuthEndpointContext>), ()>>,
}

impl fmt::Debug for FreeTrialOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreeTrialOptions")
            .field("days", &self.days)
            .finish_non_exhaustive()
    }
}

/// A subscription plan definition.
#[derive(Clone, Default)]
pub struct StripePlan {
    pub name: String,
    pub price_id: Option<String>,
    pub lookup_key: Option<String>,
    pub annual_discount_price_id: Option<String>,
    pub annual_discount_lookup_key: Option<String>,
    pub limits: Option<IndexMap<String, Value>>,
    pub group: Option<String>,
    pub seat_price_id: Option<String>,
    pub proration_behavior: Option<String>,
    pub line_items: Vec<CheckoutSessionLineItem>,
    pub free_trial: Option<FreeTrialOptions>,
}

impl fmt::Debug for StripePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripePlan")
            .field("name", &self.name)
            .field("price_id", &self.price_id)
            .field("lookup_key", &self.lookup_key)
            .field("annual_discount_price_id", &self.annual_discount_price_id)
            .field("seat_price_id", &self.seat_price_id)
            .finish_non_exhaustive()
    }
}

/// Static or async dynamic source of [`StripePlan`]s.
#[derive(Clone)]
pub enum PlansSource {
    Static(Vec<StripePlan>),
    Dynamic(AsyncCallback<(), Vec<StripePlan>>),
}

impl Default for PlansSource {
    fn default() -> Self {
        Self::Static(Vec::new())
    }
}

impl fmt::Debug for PlansSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(p) => f.debug_tuple("Static").field(p).finish(),
            Self::Dynamic(_) => f.write_str("Dynamic(<fn>)"),
        }
    }
}

/// Stored subscription row.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    pub id: String,
    pub plan: String,
    pub reference_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_customer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_subscription_id: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period_start: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period_end: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trial_start: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trial_end: Option<DateTime<Utc>>,
    #[serde(default)]
    pub cancel_at_period_end: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canceled_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seats: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub billing_interval: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripe_schedule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<IndexMap<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub price_id: Option<String>,
}

/// Arguments passed to `subscription.authorize_reference`.
#[derive(Clone)]
pub struct AuthorizeReferenceArgs {
    pub user: User,
    pub session: Session,
    pub reference_id: String,
    pub action: AuthorizeReferenceAction,
    pub ctx: Arc<AuthEndpointContext>,
}

/// Arguments passed to `on_subscription_complete`.
#[derive(Clone)]
pub struct OnSubscriptionCompleteArgs {
    pub event: StripeEvent,
    pub stripe_subscription: StripeSubscription,
    pub subscription: Subscription,
    pub plan: StripePlan,
    pub ctx: Arc<AuthEndpointContext>,
}

/// Arguments passed to `on_subscription_created`.
#[derive(Clone)]
pub struct OnSubscriptionCreatedArgs {
    pub event: StripeEvent,
    pub stripe_subscription: StripeSubscription,
    pub subscription: Subscription,
    pub plan: StripePlan,
}

/// Arguments passed to `on_subscription_update`.
#[derive(Clone)]
pub struct OnSubscriptionUpdateArgs {
    pub event: StripeEvent,
    pub stripe_subscription: StripeSubscription,
    pub subscription: Subscription,
}

/// Arguments passed to `on_subscription_cancel`.
#[derive(Clone)]
pub struct OnSubscriptionCancelArgs {
    pub event: StripeEvent,
    pub stripe_subscription: StripeSubscription,
    pub subscription: Subscription,
    pub cancellation_details: Option<Value>,
}

/// Arguments passed to `on_subscription_deleted`.
#[derive(Clone)]
pub struct OnSubscriptionDeletedArgs {
    pub event: StripeEvent,
    pub stripe_subscription: StripeSubscription,
    pub subscription: Subscription,
}

/// Arguments passed to `get_checkout_session_params`.
#[derive(Clone)]
pub struct GetCheckoutSessionParamsArgs {
    pub user: User,
    pub session: Session,
    pub plan: StripePlan,
    pub subscription: Subscription,
    pub ctx: Arc<AuthEndpointContext>,
}

/// Extra params and request options returned by `get_checkout_session_params`.
#[derive(Debug, Clone, Default)]
pub struct CheckoutSessionParamsOverride {
    pub params: Option<Value>,
    pub options: Option<StripeRequestOptions>,
}

/// Subscription feature options.
#[derive(Clone, Default)]
pub struct SubscriptionOptions {
    pub enabled: bool,
    pub plans: PlansSource,
    pub require_email_verification: bool,
    pub authorize_reference: Option<AsyncCallback<AuthorizeReferenceArgs, bool>>,
    pub on_subscription_complete: Option<AsyncCallback<OnSubscriptionCompleteArgs, ()>>,
    pub on_subscription_created: Option<AsyncCallback<OnSubscriptionCreatedArgs, ()>>,
    pub on_subscription_update: Option<AsyncCallback<OnSubscriptionUpdateArgs, ()>>,
    pub on_subscription_cancel: Option<AsyncCallback<OnSubscriptionCancelArgs, ()>>,
    pub on_subscription_deleted: Option<AsyncCallback<OnSubscriptionDeletedArgs, ()>>,
    pub get_checkout_session_params:
        Option<AsyncCallback<GetCheckoutSessionParamsArgs, CheckoutSessionParamsOverride>>,
}

impl fmt::Debug for SubscriptionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionOptions")
            .field("enabled", &self.enabled)
            .field("plans", &self.plans)
            .field(
                "require_email_verification",
                &self.require_email_verification,
            )
            .finish_non_exhaustive()
    }
}

/// Arguments passed to `organization.on_customer_create`.
#[derive(Clone)]
pub struct OnOrgCustomerCreateArgs {
    pub stripe_customer: StripeCustomer,
    pub organization: DbRecord,
    pub ctx: Arc<AuthEndpointContext>,
}

/// Organization billing integration options.
#[derive(Clone, Default)]
pub struct OrganizationStripeOptions {
    pub enabled: bool,
    pub get_customer_create_params:
        Option<AsyncCallback<(DbRecord, Arc<AuthEndpointContext>), Value>>,
    pub on_customer_create: Option<AsyncCallback<OnOrgCustomerCreateArgs, ()>>,
}

impl fmt::Debug for OrganizationStripeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrganizationStripeOptions")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

/// Arguments passed to `on_customer_create` (user).
#[derive(Clone)]
pub struct OnUserCustomerCreateArgs {
    pub stripe_customer: StripeCustomer,
    pub user: User,
    pub ctx: Arc<AuthEndpointContext>,
}

/// Top-level options for the Stripe plugin.
///
/// Redacts `stripe_webhook_secret` in [`Debug`] output.
#[derive(Clone)]
pub struct StripeOptions {
    pub stripe_client: Arc<dyn StripeClient>,
    pub stripe_webhook_secret: String,
    pub create_customer_on_sign_up: bool,
    pub on_customer_create: Option<AsyncCallback<OnUserCustomerCreateArgs, ()>>,
    pub get_customer_create_params: Option<AsyncCallback<(User, Arc<AuthEndpointContext>), Value>>,
    pub subscription: Option<SubscriptionOptions>,
    pub organization: Option<OrganizationStripeOptions>,
    pub on_event: Option<AsyncCallback<StripeEvent, ()>>,
    pub schema: IndexMap<String, ModelOptions>,
}

impl fmt::Debug for StripeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripeOptions")
            .field("stripe_client", &self.stripe_client)
            .field("stripe_webhook_secret", &"[redacted]")
            .field(
                "create_customer_on_sign_up",
                &self.create_customer_on_sign_up,
            )
            .field("subscription", &self.subscription)
            .field("organization", &self.organization)
            .finish_non_exhaustive()
    }
}

impl StripeOptions {
    /// Creates options with required Stripe client and webhook secret.
    pub fn new(
        stripe_client: Arc<dyn StripeClient>,
        stripe_webhook_secret: impl Into<String>,
    ) -> Self {
        Self {
            stripe_client,
            stripe_webhook_secret: stripe_webhook_secret.into(),
            create_customer_on_sign_up: false,
            on_customer_create: None,
            get_customer_create_params: None,
            subscription: None,
            organization: None,
            on_event: None,
            schema: IndexMap::new(),
        }
    }

    #[must_use]
    pub fn subscriptions_enabled(&self) -> bool {
        self.subscription.as_ref().is_some_and(|s| s.enabled)
    }

    #[must_use]
    pub fn organization_enabled(&self) -> bool {
        self.organization.as_ref().is_some_and(|o| o.enabled)
    }
}

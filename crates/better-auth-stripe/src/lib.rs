//! Stripe Subscriptions & Billing plugin for Better Auth.
//!
//! Ported from `.upstream/better-auth/packages/stripe/src/`.

pub mod client;
pub mod error_codes;
pub mod hooks;
pub mod metadata;
pub mod middleware;
pub mod routes;
pub mod schema;
pub mod stripe_client;
pub mod types;
pub mod utils;
pub mod webhook_signature;

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use better_auth::api::routes::session::get_authoritative_session_from_ctx;
use better_auth_core::db::adapter::{FindOneArgs, UpdateArgs, Where, WhereArgs};
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, Callback, DatabaseHooks, EndpointDef, EndpointResponse, HookData,
    HookEndpointContext, MiddlewareOutcome, ModelHooks, OperationHooks, PartialBetterAuthOptions,
    Plugin, PluginHook, PluginHooks, PluginInit, User,
};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};

pub use client::{StripeClientPlugin, stripe_client};
pub use error_codes::{STRIPE_ERROR_CODES, StripeErrorCodes};
pub use metadata::customer_metadata::{CustomerInternalMetadata, ExtractedCustomerMetadata};
pub use metadata::subscription_metadata::ExtractedSubscriptionMetadata;
pub use metadata::{StripeMetadata, customer_metadata, subscription_metadata};
pub use middleware::{
    ResolvedReference, current_resolved_reference, reference_middleware, stripe_session_middleware,
};
pub use schema::{
    STRIPE_WEBHOOK_EVENT_TABLE_NAME, SUBSCRIPTION_TABLE_NAME, get_schema, organization_schema,
    subscriptions_schema, user_schema, webhook_event_schema,
};
pub use stripe_client::{
    InMemoryStripeClient, MAX_STRIPE_RESPONSE_BYTES, ReqwestStripeClient, StripeApiError,
    StripeBillingPortalSession, StripeCheckoutSession, StripeClient, StripeCustomer, StripeEvent,
    StripeEventData, StripeList, StripePrice, StripeRecurring, StripeRequestOptions, StripeResult,
    StripeSchedulePhase, StripeSchedulePhaseItem, StripeScheduleRef, StripeSubscription,
    StripeSubscriptionItem, StripeSubscriptionSchedule, encode_stripe_form,
};
pub use types::{
    AuthorizeReferenceAction, AuthorizeReferenceArgs, CheckoutSessionLineItem,
    CheckoutSessionParamsOverride, CustomerType, FreeTrialOptions, GetCheckoutSessionParamsArgs,
    OnOrgCustomerCreateArgs, OnSubscriptionCancelArgs, OnSubscriptionCompleteArgs,
    OnSubscriptionCreatedArgs, OnSubscriptionDeletedArgs, OnSubscriptionUpdateArgs,
    OnUserCustomerCreateArgs, OrganizationStripeOptions, PlansSource, StripeOptions, StripePlan,
    Subscription, SubscriptionOptions,
};
pub use utils::{
    ResolvedPlanItem, active_or_trialing_status_where, escape_stripe_search_value,
    find_active_or_trialing_subscription, get_plan_by_name, get_plans, has_reference_ever_trialed,
    is_active_or_trialing, is_pending_cancel, is_stripe_active_or_trialing,
    is_stripe_pending_cancel, resolve_plan_item, resolve_quantity, subscription_from_record,
};
pub use webhook_signature::{
    DEFAULT_WEBHOOK_TOLERANCE_SECS, sign_stripe_webhook_payload, verify_stripe_signature,
};

use crate::routes::{
    cancel_subscription, create_billing_portal, defu_merge, list_active_subscriptions,
    restore_subscription, stripe_webhook, subscription_success, upgrade_subscription,
};

/// The Stripe Subscriptions & Billing plugin.
#[derive(Debug, Clone)]
pub struct StripePlugin {
    options: Arc<StripeOptions>,
}

impl StripePlugin {
    /// Creates a new [`StripePlugin`].
    #[must_use]
    pub fn new(options: StripeOptions) -> Self {
        Self {
            options: Arc::new(options),
        }
    }

    /// Returns a reference to the configured [`StripeOptions`].
    #[must_use]
    pub fn options(&self) -> &StripeOptions {
        &self.options
    }
}

/// Constructs a Stripe plugin wrapped in `Arc` for registration in `BetterAuthOptions::plugins`.
#[must_use]
pub fn stripe(options: StripeOptions) -> Arc<StripePlugin> {
    Arc::new(StripePlugin::new(options))
}

fn user_from_hook_record(rec: &DbRecord) -> User {
    let get_str = |k: &str| {
        rec.get(k)
            .and_then(DbValue::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let get_opt_str = |k: &str| rec.get(k).and_then(DbValue::as_str).map(ToOwned::to_owned);
    let get_dt = |k: &str| match rec.get(k) {
        Some(DbValue::Date(d)) => *d,
        Some(DbValue::String(s)) => chrono::DateTime::parse_from_rfc3339(s)
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_else(|_| chrono::Utc::now()),
        _ => chrono::Utc::now(),
    };
    let mut additional_fields = IndexMap::new();
    for (k, v) in rec {
        if !matches!(
            k.as_str(),
            "id" | "email" | "name" | "image" | "emailVerified" | "createdAt" | "updatedAt"
        ) {
            additional_fields.insert(k.clone(), serde_json::to_value(v).unwrap_or(Value::Null));
        }
    }
    User {
        id: get_str("id"),
        email: get_str("email"),
        name: get_str("name"),
        image: get_opt_str("image"),
        email_verified: matches!(rec.get("emailVerified"), Some(DbValue::Bool(true))),
        created_at: get_dt("createdAt"),
        updated_at: get_dt("updatedAt"),
        additional_fields,
    }
}

fn value_as_meta_map(v: Option<&Value>) -> Option<IndexMap<String, Value>> {
    let obj = v?.as_object()?;
    let mut map = IndexMap::new();
    for (k, val) in obj {
        map.insert(k.clone(), val.clone());
    }
    Some(map)
}

async fn sync_seats_for_organization(
    ctx: &HookEndpointContext,
    options: &StripeOptions,
    org_id: &str,
) {
    let Some(sub_opts) = options.subscription.as_ref().filter(|s| s.enabled) else {
        return;
    };
    let Ok(Some(org)) = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new("organization", [Where::eq("id", org_id)]))
        .await
    else {
        return;
    };
    let Some(stripe_customer_id) = org
        .get("stripeCustomerId")
        .and_then(DbValue::as_str)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    let _ = stripe_customer_id;

    let member_count = match ctx
        .context
        .adapter
        .count(WhereArgs::new(
            "member",
            [Where::eq("organizationId", org_id)],
        ))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            ctx.context
                .logger
                .error(&format!("Failed to count organization members: {e}"), &[]);
            return;
        }
    };

    let plans = match get_plans(Some(sub_opts)).await {
        Ok(p) => p,
        Err(_) => return,
    };
    let seat_plans: Vec<_> = plans
        .into_iter()
        .filter(|p| p.seat_price_id.is_some())
        .collect();
    if seat_plans.is_empty() {
        return;
    }
    let seat_plan_names: HashSet<String> = seat_plans
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .collect();

    let Ok(Some(db_sub)) = find_active_or_trialing_subscription(&ctx.context.adapter, org_id).await
    else {
        return;
    };
    let Some(stripe_sub_id) = db_sub.stripe_subscription_id.as_deref() else {
        return;
    };
    if !is_active_or_trialing(&db_sub) || !seat_plan_names.contains(&db_sub.plan) {
        return;
    }

    let Some(plan) = seat_plans
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(&db_sub.plan))
    else {
        return;
    };
    let Some(seat_price_id) = plan.seat_price_id.as_deref() else {
        return;
    };

    let stripe_sub = match options
        .stripe_client
        .subscriptions_retrieve(stripe_sub_id)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            ctx.context
                .logger
                .error(&format!("Failed to sync seats to Stripe: {e}"), &[]);
            return;
        }
    };
    if !is_stripe_active_or_trialing(&stripe_sub) {
        return;
    }

    let seat_item = stripe_sub
        .items
        .data
        .iter()
        .find(|item| item.price.id == seat_price_id);

    if seat_item.and_then(|i| i.quantity) == Some(member_count) {
        return;
    }

    let items = if let Some(item) = seat_item {
        json!([{ "id": item.id, "quantity": member_count }])
    } else {
        json!([{ "price": seat_price_id, "quantity": member_count }])
    };

    if let Err(e) = options
        .stripe_client
        .subscriptions_update(
            &stripe_sub.id,
            json!({
                "items": items,
                "proration_behavior": plan.proration_behavior.as_deref().unwrap_or("create_prorations"),
            }),
        )
        .await
    {
        ctx.context
            .logger
            .error(&format!("Failed to sync seats to Stripe: {e}"), &[]);
        return;
    }

    let mut upd = DbRecord::new();
    upd.insert("seats".to_owned(), DbValue::Integer(member_count as i64));
    let _ = ctx
        .context
        .adapter
        .update(UpdateArgs::new(
            SUBSCRIPTION_TABLE_NAME,
            [Where::eq("id", db_sub.id.as_str())],
            upd,
        ))
        .await;
}

fn extract_org_id_from_member_response(ctx: &HookEndpointContext) -> Option<String> {
    let val = match ctx.returned.as_ref()? {
        Ok(EndpointResponse::Json(v)) => v,
        _ => return None,
    };

    // /organization/leave passes organizationId in body
    if ctx.path == "/organization/leave" {
        return ctx
            .body
            .get("organizationId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
    }

    // /organization/accept-invitation returns { invitation, member }
    if ctx.path == "/organization/accept-invitation" {
        return val
            .get("member")
            .and_then(|m| m.get("organizationId"))
            .and_then(Value::as_str)
            .or_else(|| {
                val.get("invitation")
                    .and_then(|i| i.get("organizationId"))
                    .and_then(Value::as_str)
            })
            .map(ToOwned::to_owned);
    }

    // /organization/remove-member returns { member }
    if ctx.path == "/organization/remove-member" {
        return val
            .get("member")
            .and_then(|m| m.get("organizationId"))
            .and_then(Value::as_str)
            .or_else(|| ctx.body.get("organizationId").and_then(Value::as_str))
            .map(ToOwned::to_owned);
    }

    // Server-only addMember (ctx.path == "") returns a Member object with organizationId + userId + role
    if ctx.path.is_empty()
        && val.get("userId").and_then(Value::as_str).is_some()
        && val.get("role").and_then(Value::as_str).is_some()
    {
        return val
            .get("organizationId")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
    }

    None
}

#[async_trait]
impl Plugin for StripePlugin {
    fn id(&self) -> &str {
        "stripe"
    }

    async fn init(&self, ctx: &AuthContext) -> Result<PluginInit> {
        // Validate: seatPriceId requires organization to be enabled
        if let Some(sub_opts) = self.options.subscription.as_ref().filter(|s| s.enabled)
            && !self.options.organization_enabled()
        {
            match &sub_opts.plans {
                PlansSource::Static(plans) => {
                    if plans.iter().any(|p| p.seat_price_id.is_some()) {
                        ctx.logger.error(
                            "seatPriceId is configured on a plan but stripe organization option is not enabled. Seat-based billing requires `organization: { enabled: true }` in stripe plugin options.",
                            &[],
                        );
                    }
                }
                PlansSource::Dynamic(f) => match f(()).await {
                    Ok(plans) => {
                        if plans.iter().any(|p| p.seat_price_id.is_some()) {
                            ctx.logger.error(
                                "seatPriceId is configured on a plan but stripe organization option is not enabled. Seat-based billing requires `organization: { enabled: true }` in stripe plugin options.",
                                &[],
                            );
                        }
                    }
                    Err(e) => {
                        ctx.logger.error(
                            &format!("Failed to resolve plans for seat pricing validation: {e}"),
                            &[],
                        );
                    }
                },
            }
        }

        if self.options.organization_enabled()
            && !ctx.options.plugins.iter().any(|p| p.id() == "organization")
        {
            ctx.logger.error("Organization plugin not found", &[]);
            return Ok(PluginInit::default());
        }

        let opts_create = self.options.clone();
        let user_create_after = AsyncCallback::from_async(move |hook: HookData| {
            let options = opts_create.clone();
            Box::pin(async move {
                let Some(ctx) = hook.context else {
                    return Ok(());
                };
                if !options.create_customer_on_sign_up {
                    return Ok(());
                }
                if hook
                    .data
                    .get("stripeCustomerId")
                    .and_then(DbValue::as_str)
                    .is_some_and(|s| !s.is_empty())
                {
                    return Ok(());
                }

                let user = user_from_hook_record(&hook.data);
                let client = &options.stripe_client;

                let mut stripe_customer = match client
                    .customers_search(
                        &format!(
                            "email:\"{}\" AND -metadata[\"{}\"]:\"organization\"",
                            escape_stripe_search_value(&user.email),
                            customer_metadata::CUSTOMER_TYPE
                        ),
                        1,
                    )
                    .await
                {
                    Ok(list) => list.into_iter().next(),
                    Err(_) => {
                        ctx.context.logger.warn(
                            "Stripe customers.search failed, falling back to customers.list",
                            &[],
                        );
                        match client.customers_list(Some(&user.email), 100).await {
                            Ok(list) => list.into_iter().find(|c| {
                                c.metadata
                                    .get(customer_metadata::CUSTOMER_TYPE)
                                    .map(String::as_str)
                                    != Some("organization")
                            }),
                            Err(e) => {
                                ctx.context.logger.error(
                                    &format!("Failed to create or link Stripe customer: {e}"),
                                    &[],
                                );
                                return Ok(());
                            }
                        }
                    }
                };

                if let Some(ref c) = stripe_customer {
                    let owner_id = customer_metadata::get(Some(&c.metadata)).user_id;
                    let owned_by_other = owner_id.as_deref().is_some_and(|oid| oid != user.id);
                    if owned_by_other || !user.email_verified {
                        stripe_customer = None;
                    }
                }

                if let Some(existing) = stripe_customer {
                    if let Ok(ia) = ctx.context.require_internal_adapter() {
                        let mut upd = DbRecord::new();
                        upd.insert(
                            "stripeCustomerId".to_owned(),
                            DbValue::String(existing.id.clone()),
                        );
                        let _ = ia.update_user(&user.id, upd).await;
                    }
                    if let Some(ref on_create) = options.on_customer_create {
                        let mut updated_user = user.clone();
                        updated_user.additional_fields.insert(
                            "stripeCustomerId".to_owned(),
                            Value::String(existing.id.clone()),
                        );
                        let _ = on_create(OnUserCustomerCreateArgs {
                            stripe_customer: existing.clone(),
                            user: updated_user,
                            ctx: ctx.clone(),
                        })
                        .await;
                    }
                    ctx.context.logger.info(
                        &format!(
                            "Linked existing Stripe customer {} to user {}",
                            existing.id, user.id
                        ),
                        &[],
                    );
                    return Ok(());
                }

                let extra_params = if let Some(ref get_params) = options.get_customer_create_params
                {
                    match get_params((user.clone(), ctx.clone())).await {
                        Ok(v) => v,
                        Err(e) => {
                            ctx.context.logger.error(
                                &format!("Failed to create or link Stripe customer: {e}"),
                                &[],
                            );
                            return Ok(());
                        }
                    }
                } else {
                    json!({})
                };

                let extra_meta = value_as_meta_map(extra_params.get("metadata"));
                let metadata = customer_metadata::set(
                    CustomerInternalMetadata::User { user_id: &user.id },
                    &[extra_meta.as_ref()],
                );
                let primary = json!({
                    "email": user.email,
                    "name": user.name,
                    "metadata": metadata,
                });
                let create_params = defu_merge(primary, extra_params);

                match client.customers_create(create_params).await {
                    Ok(created) => {
                        if let Ok(ia) = ctx.context.require_internal_adapter() {
                            let mut upd = DbRecord::new();
                            upd.insert(
                                "stripeCustomerId".to_owned(),
                                DbValue::String(created.id.clone()),
                            );
                            let _ = ia.update_user(&user.id, upd).await;
                        }
                        if let Some(ref on_create) = options.on_customer_create {
                            let mut updated_user = user.clone();
                            updated_user.additional_fields.insert(
                                "stripeCustomerId".to_owned(),
                                Value::String(created.id.clone()),
                            );
                            let _ = on_create(OnUserCustomerCreateArgs {
                                stripe_customer: created.clone(),
                                user: updated_user,
                                ctx: ctx.clone(),
                            })
                            .await;
                        }
                        ctx.context.logger.info(
                            &format!(
                                "Created new Stripe customer {} for user {}",
                                created.id, user.id
                            ),
                            &[],
                        );
                    }
                    Err(e) => {
                        ctx.context.logger.error(
                            &format!("Failed to create or link Stripe customer: {e}"),
                            &[],
                        );
                    }
                }
                Ok(())
            })
        });

        let opts_update = self.options.clone();
        let user_update_after = AsyncCallback::from_async(move |hook: HookData| {
            let options = opts_update.clone();
            Box::pin(async move {
                let Some(ctx) = hook.context else {
                    return Ok(());
                };
                let Some(stripe_customer_id) = hook
                    .data
                    .get("stripeCustomerId")
                    .and_then(DbValue::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return Ok(());
                };
                let Some(user_email) = hook.data.get("email").and_then(DbValue::as_str) else {
                    return Ok(());
                };

                match options
                    .stripe_client
                    .customers_retrieve(stripe_customer_id)
                    .await
                {
                    Ok(customer) => {
                        if customer.deleted {
                            ctx.context.logger.warn(
                                &format!(
                                    "Stripe customer {stripe_customer_id} was deleted, cannot update email"
                                ),
                                &[],
                            );
                            return Ok(());
                        }
                        if customer.email.as_deref() != Some(user_email) {
                            match options
                                .stripe_client
                                .customers_update(
                                    stripe_customer_id,
                                    json!({ "email": user_email }),
                                )
                                .await
                            {
                                Ok(_) => {
                                    ctx.context.logger.info(
                                        &format!(
                                            "Updated Stripe customer email from {:?} to {user_email}",
                                            customer.email
                                        ),
                                        &[],
                                    );
                                }
                                Err(e) => {
                                    ctx.context.logger.error(
                                        &format!("Failed to sync email to Stripe customer: {e}"),
                                        &[],
                                    );
                                }
                            }
                        }
                    }
                    Err(e) => {
                        ctx.context.logger.error(
                            &format!("Failed to sync email to Stripe customer: {e}"),
                            &[],
                        );
                    }
                }
                Ok(())
            })
        });

        Ok(PluginInit {
            context: None,
            options: Some(PartialBetterAuthOptions {
                database_hooks: Some(DatabaseHooks {
                    user: ModelHooks {
                        create: OperationHooks {
                            before: None,
                            after: Some(user_create_after),
                        },
                        update: OperationHooks {
                            before: None,
                            after: Some(user_update_after),
                        },
                        delete: OperationHooks::default(),
                    },
                    ..Default::default()
                }),
                ..Default::default()
            }),
        })
    }

    fn hooks(&self) -> PluginHooks {
        if !self.options.organization_enabled() {
            return PluginHooks::default();
        }

        // Before hook: block /organization/delete if org has active Stripe subscriptions
        let opts_del = self.options.clone();
        let before_delete_org = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path == "/organization/delete"
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let options = opts_del.clone();
                Box::pin(async move {
                    // Authenticate the caller before touching the DB or Stripe.
                    let Some(session) = get_authoritative_session_from_ctx(&ctx.endpoint).await
                    else {
                        return Err(ApiError::from(
                            StatusCode::UNAUTHORIZED,
                            STRIPE_ERROR_CODES.UNAUTHORIZED,
                        )
                        .into());
                    };

                    let Some(org_id) = ctx
                        .body
                        .get("organizationId")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    // Authorize caller membership and delete eligibility before querying org/Stripe.
                    let member = ctx
                        .context
                        .adapter
                        .find_one(FindOneArgs::new(
                            "member",
                            [
                                Where::eq("organizationId", org_id),
                                Where::eq("userId", session.user.id.as_str()),
                            ],
                        ))
                        .await?;
                    let Some(member) = member else {
                        return Err(ApiError::from(
                            StatusCode::FORBIDDEN,
                            STRIPE_ERROR_CODES.UNAUTHORIZED,
                        )
                        .into());
                    };
                    let roles = member
                        .get("role")
                        .and_then(DbValue::as_str)
                        .unwrap_or_default();
                    let can_delete_role = roles
                        .split(',')
                        .map(str::trim)
                        .any(|r| !r.is_empty() && !matches!(r, "member" | "admin"));
                    if !can_delete_role {
                        return Err(ApiError::from(
                            StatusCode::FORBIDDEN,
                            STRIPE_ERROR_CODES.UNAUTHORIZED,
                        )
                        .into());
                    }

                    // Propagate DB errors (fail closed instead of skipping the guard).
                    let Some(org) = ctx
                        .context
                        .adapter
                        .find_one(FindOneArgs::new("organization", [Where::eq("id", org_id)]))
                        .await?
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let Some(stripe_customer_id) = org
                        .get("stripeCustomerId")
                        .and_then(DbValue::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let subs = options
                        .stripe_client
                        .subscriptions_list(stripe_customer_id, Some("all"), 100)
                        .await
                        .map_err(|e| {
                            ctx.context.logger.error(
                                &format!("Failed to check organization subscriptions: {e}"),
                                &[],
                            );
                            ApiError::with_message(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "Failed to check organization subscriptions",
                            )
                        })?;

                    for sub in subs {
                        if sub.status != "canceled"
                            && sub.status != "incomplete"
                            && sub.status != "incomplete_expired"
                        {
                            return Err(ApiError::from(
                                StatusCode::BAD_REQUEST,
                                STRIPE_ERROR_CODES.ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION,
                            )
                            .into());
                        }
                    }

                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        // After hook: sync organization name to Stripe customer on /organization/update
        let opts_upd = self.options.clone();
        let after_update_org = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path == "/organization/update"
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let options = opts_upd.clone();
                Box::pin(async move {
                    let Some(Ok(EndpointResponse::Json(org_val))) = ctx.returned.as_ref() else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(stripe_customer_id) = org_val
                        .get("stripeCustomerId")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Some(org_name) = org_val.get("name").and_then(Value::as_str) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    match options
                        .stripe_client
                        .customers_retrieve(stripe_customer_id)
                        .await
                    {
                        Ok(customer) => {
                            if customer.deleted {
                                ctx.context.logger.warn(
                                    &format!("Stripe customer {stripe_customer_id} was deleted"),
                                    &[],
                                );
                                return Ok(MiddlewareOutcome::Continue);
                            }
                            if customer.name.as_deref() != Some(org_name) {
                                if let Err(e) = options
                                    .stripe_client
                                    .customers_update(
                                        stripe_customer_id,
                                        json!({ "name": org_name }),
                                    )
                                    .await
                                {
                                    ctx.context.logger.error(
                                        &format!("Failed to sync organization to Stripe: {e}"),
                                        &[],
                                    );
                                } else {
                                    ctx.context.logger.info(
                                        &format!(
                                            "Synced organization name to Stripe: {:?} -> \"{org_name}\"",
                                            customer.name
                                        ),
                                        &[],
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            ctx.context
                                .logger
                                .error(&format!("Failed to sync organization to Stripe: {e}"), &[]);
                        }
                    }
                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        // After hook: sync seat quantity when organization members change
        let opts_seats = self.options.clone();
        let after_member_change = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                matches!(
                    ctx.path.as_str(),
                    "/organization/remove-member"
                        | "/organization/accept-invitation"
                        | "/organization/leave"
                        | ""
                )
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| {
                let options = opts_seats.clone();
                Box::pin(async move {
                    if let Some(org_id) = extract_org_id_from_member_response(&ctx) {
                        sync_seats_for_organization(&ctx, &options, &org_id).await;
                    }
                    Ok(MiddlewareOutcome::Continue)
                })
            }),
        };

        PluginHooks {
            before: vec![before_delete_org],
            after: vec![after_update_org, after_member_change],
        }
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();
        endpoints.insert(
            "stripeWebhook".to_owned(),
            stripe_webhook(self.options.clone()),
        );
        if self.options.subscriptions_enabled() {
            endpoints.insert(
                "upgradeSubscription".to_owned(),
                upgrade_subscription(self.options.clone()),
            );
            endpoints.insert(
                "cancelSubscription".to_owned(),
                cancel_subscription(self.options.clone()),
            );
            endpoints.insert(
                "restoreSubscription".to_owned(),
                restore_subscription(self.options.clone()),
            );
            endpoints.insert(
                "listActiveSubscriptions".to_owned(),
                list_active_subscriptions(self.options.clone()),
            );
            endpoints.insert(
                "subscriptionSuccess".to_owned(),
                subscription_success(self.options.clone()),
            );
            endpoints.insert(
                "createBillingPortal".to_owned(),
                create_billing_portal(self.options.clone()),
            );
        }
        endpoints
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(get_schema(&self.options))
    }

    fn error_codes(&self) -> &[RawError] {
        StripeErrorCodes::ALL
    }
}

//! HTTP endpoints for the Stripe Subscriptions & Billing plugin.

use std::collections::HashMap;
use std::sync::Arc;

use better_auth::api::middlewares::origin_check::origin_check;
use better_auth::api::routes::session::{GetSessionOptions, get_session_from_ctx};
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{
    CreateArgs, FindManyArgs, FindOneArgs, UpdateArgs, Where, WhereArgs,
};
use better_auth_core::db::{DbRecord, DbValue, is_unique_violation};
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{
    BaseUrlConfig, EndpointDef, EndpointMetadata, EndpointResponse, EndpointScope, HttpMethod,
};
use chrono::{DateTime, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::error_codes::STRIPE_ERROR_CODES;
use crate::hooks::{
    on_checkout_session_completed, on_subscription_created, on_subscription_deleted,
    on_subscription_updated,
};
use crate::metadata::customer_metadata::CustomerInternalMetadata;
use crate::metadata::{customer_metadata, subscription_metadata};
use crate::middleware::{
    current_resolved_reference, reference_middleware, stripe_session_middleware,
};
use crate::schema::{STRIPE_WEBHOOK_EVENT_TABLE_NAME, SUBSCRIPTION_TABLE_NAME};
use crate::stripe_client::{StripeApiError, StripeClient, StripePrice, StripeSubscription};
use crate::types::{
    AuthorizeReferenceAction, CustomerType, GetCheckoutSessionParamsArgs, OnOrgCustomerCreateArgs,
    StripeOptions, Subscription,
};
use crate::utils::{
    active_or_trialing_status_where, escape_stripe_search_value,
    find_active_or_trialing_subscription, get_plan_by_name, get_plans, has_reference_ever_trialed,
    is_active_or_trialing, is_pending_cancel, is_stripe_active_or_trialing, resolve_plan_item,
    resolve_quantity, subscription_from_record,
};

/// Recursive deep merge matching JS `defu(primary, defaults)`:
/// keys in `primary` win; nested JSON objects are merged recursively.
pub(crate) fn defu_merge(primary: Value, defaults: Value) -> Value {
    match (primary, defaults) {
        (Value::Object(mut p), Value::Object(d)) => {
            for (k, dv) in d {
                match p.remove(&k) {
                    Some(pv) if !pv.is_null() => {
                        p.insert(k, defu_merge(pv, dv));
                    }
                    _ => {
                        p.insert(k, dv);
                    }
                }
            }
            Value::Object(p)
        }
        (Value::Null, d) => d,
        (p, _) => p,
    }
}

fn has_url_scheme(url: &str) -> bool {
    let Some((scheme, _)) = url.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn options_base_url(ctx: &AuthEndpointContext) -> String {
    if let Some(BaseUrlConfig::Static(url)) = &ctx.context.options.base_url {
        return url.trim_end_matches('/').to_owned();
    }
    let base_path = ctx
        .context
        .options
        .base_path
        .as_deref()
        .unwrap_or("/api/auth");
    ctx.context
        .base_url
        .strip_suffix(base_path)
        .unwrap_or(&ctx.context.base_url)
        .trim_end_matches('/')
        .to_owned()
}

fn get_url(ctx: &AuthEndpointContext, url: &str) -> String {
    if has_url_scheme(url) {
        return url.to_owned();
    }
    let base = options_base_url(ctx);
    if url.starts_with('/') {
        format!("{base}{url}")
    } else {
        format!("{base}/{url}")
    }
}

fn redirect_error(ctx: &AuthEndpointContext, url: &str) -> Error {
    match http::HeaderValue::try_from(url) {
        Ok(val) => {
            ctx.set_header(http::header::LOCATION, val.clone());
            let headers = [(http::header::LOCATION, val)].into_iter().collect();
            ApiError::from_status(StatusCode::FOUND, None)
                .with_headers(headers)
                .into()
        }
        Err(_) => ApiError::with_message(StatusCode::BAD_REQUEST, "Invalid callback URL").into(),
    }
}

fn stripe_err_to_bad_request(e: StripeApiError) -> Error {
    let body = json!({
        "code": e.code,
        "message": e.message,
    });
    ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into()
}

async fn resolve_stripe_price(
    client: &dyn StripeClient,
    price_id: Option<&str>,
    lookup_key: Option<&str>,
) -> Option<StripePrice> {
    if let Some(lk) = lookup_key
        && let Ok(prices) = client.prices_list(&[lk.to_owned()], true, 1).await
        && let Some(price) = prices.into_iter().next()
    {
        return Some(price);
    }
    if let Some(pid) = price_id
        && let Ok(price) = client.prices_retrieve(pid).await
    {
        return Some(price);
    }
    None
}

fn is_metered_price(price: Option<&StripePrice>) -> bool {
    price
        .and_then(|p| p.recurring.as_ref())
        .and_then(|r| r.usage_type.as_deref())
        == Some("metered")
}

async fn retrieve_stripe_subscription(
    client: &dyn StripeClient,
    stripe_subscription_id: &str,
) -> Result<Option<StripeSubscription>> {
    match client.subscriptions_retrieve(stripe_subscription_id).await {
        Ok(sub) => Ok(Some(sub)),
        Err(e) if e.code.as_deref() == Some("resource_missing") => Ok(None),
        Err(e) => Err(stripe_err_to_bad_request(e)),
    }
}

fn fill_checkout_session_id(callback_url: &str, checkout_session_id: &str) -> String {
    callback_url.replace("{CHECKOUT_SESSION_ID}", checkout_session_id)
}

/// Validates a Stripe Checkout Session ID (`^cs_[A-Za-z0-9_]+$`).
fn is_valid_checkout_session_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("cs_") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn ts_to_dt(ts: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(ts, 0)
}

fn value_as_meta_map(v: Option<&Value>) -> Option<IndexMap<String, Value>> {
    let obj = v?.as_object()?;
    let mut map = IndexMap::new();
    for (k, val) in obj {
        map.insert(k.clone(), val.clone());
    }
    Some(map)
}

fn body_str(ctx: &AuthEndpointContext, key: &str) -> Option<String> {
    ctx.body
        .get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn body_bool(ctx: &AuthEndpointContext, key: &str) -> Option<bool> {
    ctx.body.get(key).and_then(Value::as_bool)
}

fn body_u64(ctx: &AuthEndpointContext, key: &str) -> Option<u64> {
    ctx.body.get(key).and_then(Value::as_u64)
}

fn query_str(ctx: &AuthEndpointContext, key: &str) -> Option<String> {
    ctx.query
        .get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

/// `POST /subscription/upgrade`
pub fn upgrade_subscription(options: Arc<StripeOptions>) -> EndpointDef {
    let mut ep = create_auth_endpoint(
        "/subscription/upgrade",
        EndpointOptions {
            methods: vec![HttpMethod::Post],
            metadata: EndpointMetadata {
                openapi: Some(json!({ "operationId": "upgradeSubscription" })),
                ..Default::default()
            },
            middlewares: vec![
                stripe_session_middleware(),
                reference_middleware(
                    options.clone(),
                    AuthorizeReferenceAction::UpgradeSubscription,
                ),
                origin_check(|ctx| {
                    ["successUrl", "cancelUrl", "returnUrl"]
                        .iter()
                        .filter_map(|k| ctx.body.get(*k).and_then(Value::as_str))
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                }),
            ],
            ..Default::default()
        },
        move |ctx: Arc<AuthEndpointContext>| {
            let options = options.clone();
            Box::pin(async move { handle_upgrade_subscription(ctx, options).await })
        },
    );
    ep.operation_id = Some("upgradeSubscription".to_owned());
    ep
}

#[allow(clippy::too_many_lines)]
async fn handle_upgrade_subscription(
    ctx: Arc<AuthEndpointContext>,
    options: Arc<StripeOptions>,
) -> Result<EndpointResponse> {
    let Some(session_with_user) = ctx.session() else {
        return Err(
            ApiError::from(StatusCode::UNAUTHORIZED, STRIPE_ERROR_CODES.UNAUTHORIZED).into(),
        );
    };
    let user = session_with_user.user;
    let session = session_with_user.session;
    let resolved_ref = current_resolved_reference()
        .await?
        .ok_or_else(|| ApiError::from(StatusCode::UNAUTHORIZED, STRIPE_ERROR_CODES.UNAUTHORIZED))?;
    let customer_type = resolved_ref.customer_type;
    let reference_id = resolved_ref.reference_id;

    let Some(sub_opts) = options.subscription.as_ref().filter(|s| s.enabled) else {
        return Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            "Subscriptions are not enabled",
        )
        .into());
    };

    if !user.email_verified && sub_opts.require_email_verification {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            STRIPE_ERROR_CODES.EMAIL_VERIFICATION_REQUIRED,
        )
        .into());
    }

    let Some(plan_name) = body_str(&ctx, "plan").filter(|s| !s.is_empty()) else {
        return Err(ApiError::with_message(StatusCode::BAD_REQUEST, "plan is required").into());
    };
    let annual = body_bool(&ctx, "annual").unwrap_or(false);
    let body_subscription_id = body_str(&ctx, "subscriptionId").filter(|s| !s.is_empty());
    let body_seats = body_u64(&ctx, "seats");
    let body_locale = body_str(&ctx, "locale");
    let success_url = body_str(&ctx, "successUrl").unwrap_or_else(|| "/".to_owned());
    let cancel_url = body_str(&ctx, "cancelUrl").unwrap_or_else(|| "/".to_owned());
    let return_url = body_str(&ctx, "returnUrl");
    let schedule_at_period_end = body_bool(&ctx, "scheduleAtPeriodEnd").unwrap_or(false);
    let disable_redirect = body_bool(&ctx, "disableRedirect").unwrap_or(false);
    let body_metadata = value_as_meta_map(ctx.body.get("metadata"));

    let Some(plan) = get_plan_by_name(&options, &plan_name).await? else {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            STRIPE_ERROR_CODES.SUBSCRIPTION_PLAN_NOT_FOUND,
        )
        .into());
    };

    let subscription_to_update = if let Some(ref sub_id) = body_subscription_id {
        let rec = ctx
            .context
            .adapter
            .find_one(FindOneArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("stripeSubscriptionId", sub_id.as_str())],
            ))
            .await?;
        let Some(sub) = rec.map(subscription_from_record) else {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
            )
            .into());
        };
        if sub.reference_id != reference_id {
            return Err(ApiError::from(
                StatusCode::BAD_REQUEST,
                STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
            )
            .into());
        }
        Some(sub)
    } else {
        None
    };

    let client = &options.stripe_client;

    // Resolve or create Stripe customer ID
    let customer_id: String = if customer_type == CustomerType::Organization {
        if let Some(cid) = subscription_to_update
            .as_ref()
            .and_then(|s| s.stripe_customer_id.clone())
        {
            cid
        } else {
            let Some(org) = ctx
                .context
                .adapter
                .find_one(FindOneArgs::new(
                    "organization",
                    [Where::eq("id", reference_id.as_str())],
                ))
                .await?
            else {
                return Err(ApiError::from(
                    StatusCode::BAD_REQUEST,
                    STRIPE_ERROR_CODES.ORGANIZATION_NOT_FOUND,
                )
                .into());
            };
            if let Some(cid) = org
                .get("stripeCustomerId")
                .and_then(DbValue::as_str)
                .filter(|s| !s.is_empty())
            {
                cid.to_owned()
            } else {
                let org_id = org
                    .get("id")
                    .and_then(DbValue::as_str)
                    .unwrap_or(&reference_id)
                    .to_owned();
                let org_name = org
                    .get("name")
                    .and_then(DbValue::as_str)
                    .unwrap_or_default()
                    .to_owned();

                let existing = match client
                    .customers_search(
                        &format!(
                            "metadata[\"{}\"]:\"{}\" AND metadata[\"{}\"]:\"organization\"",
                            customer_metadata::ORGANIZATION_ID,
                            escape_stripe_search_value(&org_id),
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
                        match client.customers_list(None, 100).await {
                            Ok(list) => list.into_iter().find(|c| {
                                c.metadata
                                    .get(customer_metadata::ORGANIZATION_ID)
                                    .map(String::as_str)
                                    == Some(org_id.as_str())
                                    && c.metadata
                                        .get(customer_metadata::CUSTOMER_TYPE)
                                        .map(String::as_str)
                                        == Some("organization")
                            }),
                            Err(e) => {
                                ctx.context.logger.error(&e.to_string(), &[]);
                                return Err(ApiError::from(
                                    StatusCode::BAD_REQUEST,
                                    STRIPE_ERROR_CODES.UNABLE_TO_CREATE_CUSTOMER,
                                )
                                .into());
                            }
                        }
                    }
                };

                let stripe_customer = if let Some(c) = existing {
                    c
                } else {
                    let extra_params = if let Some(ref get_params) = options
                        .organization
                        .as_ref()
                        .and_then(|o| o.get_customer_create_params.clone())
                    {
                        match get_params((org.clone(), ctx.clone())).await {
                            Ok(v) => v,
                            Err(e) => {
                                ctx.context.logger.error(&e.to_string(), &[]);
                                return Err(ApiError::from(
                                    StatusCode::BAD_REQUEST,
                                    STRIPE_ERROR_CODES.UNABLE_TO_CREATE_CUSTOMER,
                                )
                                .into());
                            }
                        }
                    } else {
                        json!({})
                    };

                    let extra_meta = value_as_meta_map(extra_params.get("metadata"));
                    let metadata = customer_metadata::set(
                        CustomerInternalMetadata::Organization {
                            organization_id: &org_id,
                        },
                        &[extra_meta.as_ref(), body_metadata.as_ref()],
                    );
                    let primary = json!({
                        "name": org_name,
                        "metadata": metadata,
                    });
                    let create_params = defu_merge(primary, extra_params);

                    let created = match client.customers_create(create_params).await {
                        Ok(c) => c,
                        Err(e) => {
                            ctx.context.logger.error(&e.to_string(), &[]);
                            return Err(ApiError::from(
                                StatusCode::BAD_REQUEST,
                                STRIPE_ERROR_CODES.UNABLE_TO_CREATE_CUSTOMER,
                            )
                            .into());
                        }
                    };

                    if let Some(ref on_create) = options
                        .organization
                        .as_ref()
                        .and_then(|o| o.on_customer_create.clone())
                    {
                        let mut updated_org = org.clone();
                        updated_org.insert(
                            "stripeCustomerId".to_owned(),
                            DbValue::String(created.id.clone()),
                        );
                        if let Err(e) = on_create(OnOrgCustomerCreateArgs {
                            stripe_customer: created.clone(),
                            organization: updated_org,
                            ctx: ctx.clone(),
                        })
                        .await
                        {
                            ctx.context.logger.error(&e.to_string(), &[]);
                            return Err(ApiError::from(
                                StatusCode::BAD_REQUEST,
                                STRIPE_ERROR_CODES.UNABLE_TO_CREATE_CUSTOMER,
                            )
                            .into());
                        }
                    }
                    created
                };

                let mut org_upd = DbRecord::new();
                org_upd.insert(
                    "stripeCustomerId".to_owned(),
                    DbValue::String(stripe_customer.id.clone()),
                );
                ctx.context
                    .adapter
                    .update(UpdateArgs::new(
                        "organization",
                        [Where::eq("id", org_id.as_str())],
                        org_upd,
                    ))
                    .await?;
                stripe_customer.id
            }
        }
    } else {
        let existing_cid = subscription_to_update
            .as_ref()
            .and_then(|s| s.stripe_customer_id.clone())
            .or_else(|| {
                user.additional_fields
                    .get("stripeCustomerId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            });

        if let Some(cid) = existing_cid {
            cid
        } else {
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
                            ctx.context.logger.error(&e.to_string(), &[]);
                            return Err(ApiError::from(
                                StatusCode::BAD_REQUEST,
                                STRIPE_ERROR_CODES.UNABLE_TO_CREATE_CUSTOMER,
                            )
                            .into());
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

            let stripe_customer = if let Some(c) = stripe_customer {
                c
            } else {
                let metadata = customer_metadata::set(
                    CustomerInternalMetadata::User { user_id: &user.id },
                    &[body_metadata.as_ref()],
                );
                let create_params = json!({
                    "email": user.email,
                    "name": user.name,
                    "metadata": metadata,
                });
                match client.customers_create(create_params).await {
                    Ok(c) => c,
                    Err(e) => {
                        ctx.context.logger.error(&e.to_string(), &[]);
                        return Err(ApiError::from(
                            StatusCode::BAD_REQUEST,
                            STRIPE_ERROR_CODES.UNABLE_TO_CREATE_CUSTOMER,
                        )
                        .into());
                    }
                }
            };

            let mut user_upd = DbRecord::new();
            user_upd.insert(
                "stripeCustomerId".to_owned(),
                DbValue::String(stripe_customer.id.clone()),
            );
            ctx.context
                .adapter
                .update(UpdateArgs::new(
                    "user",
                    [Where::eq("id", user.id.as_str())],
                    user_upd,
                ))
                .await?;
            stripe_customer.id
        }
    };

    let mut active_or_trialing_sub: Option<Subscription> = None;
    let mut incomplete_sub: Option<Subscription> = None;
    if let Some(ref sub) = subscription_to_update {
        if is_active_or_trialing(sub) {
            active_or_trialing_sub = Some(sub.clone());
        } else if sub.status == "incomplete" {
            incomplete_sub = Some(sub.clone());
        }
    } else {
        active_or_trialing_sub =
            find_active_or_trialing_subscription(&ctx.context.adapter, &reference_id).await?;
        if active_or_trialing_sub.is_none() {
            incomplete_sub = ctx
                .context
                .adapter
                .find_one(FindOneArgs::new(
                    SUBSCRIPTION_TABLE_NAME,
                    [
                        Where::eq("referenceId", reference_id.as_str()),
                        Where::eq("status", "incomplete"),
                    ],
                ))
                .await?
                .map(subscription_from_record);
        }
    }

    let stripe_subs = client
        .subscriptions_list(&customer_id, None, 100)
        .await
        .map_err(stripe_err_to_bad_request)?;
    let active_stripe_sub = stripe_subs
        .into_iter()
        .filter(is_stripe_active_or_trialing)
        .find(|sub| {
            if subscription_to_update
                .as_ref()
                .and_then(|s| s.stripe_subscription_id.as_deref())
                .is_some()
                || body_subscription_id.is_some()
            {
                return subscription_to_update
                    .as_ref()
                    .and_then(|s| s.stripe_subscription_id.as_deref())
                    == Some(sub.id.as_str())
                    || body_subscription_id.as_deref() == Some(sub.id.as_str());
            }
            active_or_trialing_sub
                .as_ref()
                .and_then(|s| s.stripe_subscription_id.as_deref())
                == Some(sub.id.as_str())
        });

    let resolved_plan = match active_stripe_sub.as_ref() {
        Some(sub) => resolve_plan_item(&options, &sub.items.data).await?,
        None => None,
    };
    let plan_item = resolved_plan.as_ref().map(|r| &r.item);
    let stripe_subscription_price_id = plan_item.map(|i| i.price.id.as_str());

    let price_id = if annual {
        plan.annual_discount_price_id.as_deref()
    } else {
        plan.price_id.as_deref()
    };
    let lookup_key = if annual {
        plan.annual_discount_lookup_key.as_deref()
    } else {
        plan.lookup_key.as_deref()
    };
    let resolved_price = resolve_stripe_price(client.as_ref(), price_id, lookup_key).await;
    let price_id_to_use = resolved_price
        .as_ref()
        .map(|p| p.id.clone())
        .or_else(|| price_id.map(ToOwned::to_owned))
        .ok_or_else(|| {
            ApiError::with_message(
                StatusCode::BAD_REQUEST,
                "Price ID not found for the selected plan",
            )
        })?;

    let is_metered = is_metered_price(resolved_price.as_ref());
    let is_auto_managed_seats =
        plan.seat_price_id.is_some() && customer_type == CustomerType::Organization;

    let mut member_count: u64 = 0;
    if is_auto_managed_seats {
        member_count = ctx
            .context
            .adapter
            .count(WhereArgs::new(
                "member",
                [Where::eq("organizationId", reference_id.as_str())],
            ))
            .await?;
    }

    // Match upstream `ctx.body.seats || 1`: coerce 0 / unset to 1.
    let requested_seats = body_seats.filter(|&s| s > 0).unwrap_or(1);
    let is_same_plan = active_or_trialing_sub
        .as_ref()
        .is_some_and(|s| s.plan.eq_ignore_ascii_case(&plan_name));
    let is_same_seats = if is_auto_managed_seats {
        true
    } else {
        active_or_trialing_sub
            .as_ref()
            .and_then(|s| s.seats)
            .is_some_and(|s| s == requested_seats as i64)
    };
    let is_same_price_id = stripe_subscription_price_id == Some(price_id_to_use.as_str());
    let is_subscription_still_valid = active_or_trialing_sub
        .as_ref()
        .and_then(|s| s.period_end)
        .is_none_or(|end| end > Utc::now());
    let is_seat_only_plan =
        is_auto_managed_seats && plan.seat_price_id.as_deref() == plan.price_id.as_deref();

    if active_or_trialing_sub
        .as_ref()
        .is_some_and(|s| s.status == "active")
        && is_same_plan
        && is_same_seats
        && is_same_price_id
        && is_subscription_still_valid
    {
        return Err(ApiError::from(
            StatusCode::BAD_REQUEST,
            STRIPE_ERROR_CODES.ALREADY_SUBSCRIBED_PLAN,
        )
        .into());
    }

    // Upgrade existing active subscription
    if let Some(active_sub) = active_stripe_sub {
        let mut db_sub = ctx
            .context
            .adapter
            .find_one(FindOneArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("stripeSubscriptionId", active_sub.id.as_str())],
            ))
            .await?
            .map(subscription_from_record);

        if db_sub.is_none()
            && let Some(ref existing_db) = active_or_trialing_sub
        {
            let mut upd = DbRecord::new();
            upd.insert(
                "stripeSubscriptionId".to_owned(),
                DbValue::String(active_sub.id.clone()),
            );
            upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
            ctx.context
                .adapter
                .update(UpdateArgs::new(
                    SUBSCRIPTION_TABLE_NAME,
                    [Where::eq("id", existing_db.id.as_str())],
                    upd,
                ))
                .await?;
            db_sub = Some(existing_db.clone());
        }

        let Some(plan_item) = plan_item else {
            return Err(ApiError::from(
                StatusCode::NOT_FOUND,
                STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
            )
            .into());
        };

        // Release any existing plugin-created subscription schedule
        if active_sub.schedule.is_some() {
            let schedules = client
                .subscription_schedules_list(&customer_id)
                .await
                .map_err(stripe_err_to_bad_request)?;
            if let Some(existing_sched) = schedules.into_iter().find(|s| {
                s.subscription_id() == Some(active_sub.id.as_str()) && s.status == "active"
            }) && existing_sched.metadata.get("source").map(String::as_str)
                == Some("@better-auth/stripe")
            {
                client
                    .subscription_schedules_release(&existing_sched.id)
                    .await
                    .map_err(stripe_err_to_bad_request)?;
                if let Some(ref db_s) = db_sub {
                    let mut upd = DbRecord::new();
                    upd.insert("stripeScheduleId".to_owned(), DbValue::Null);
                    upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
                    ctx.context
                        .adapter
                        .update(UpdateArgs::new(
                            SUBSCRIPTION_TABLE_NAME,
                            [Where::eq("id", db_s.id.as_str())],
                            upd,
                        ))
                        .await?;
                }
            }
        }

        let old_plan = match active_or_trialing_sub.as_ref() {
            Some(s) => get_plan_by_name(&options, &s.plan).await?,
            None => None,
        };

        // Price replacement map: oldPriceId -> (newPriceId, Option<quantity>)
        let mut price_map: HashMap<String, (String, Option<u64>)> = HashMap::new();
        if is_auto_managed_seats
            && let Some(ref new_seat_price) = plan.seat_price_id
            && let Some(old_seat_price) = old_plan.as_ref().and_then(|p| p.seat_price_id.as_ref())
            && old_seat_price != new_seat_price
        {
            price_map.insert(
                old_seat_price.clone(),
                (new_seat_price.clone(), Some(member_count)),
            );
        }

        // Multiset diff of line items: old -> -1, new -> +1
        let mut line_item_delta: IndexMap<String, i64> = IndexMap::new();
        if let Some(ref op) = old_plan {
            for li in &op.line_items {
                *line_item_delta.entry(li.price.clone()).or_insert(0) -= 1;
            }
        }
        for li in &plan.line_items {
            *line_item_delta.entry(li.price.clone()).or_insert(0) += 1;
        }
        line_item_delta.retain(|_, delta| *delta != 0);

        let upgrade_url = if schedule_at_period_end {
            let schedule = client
                .subscription_schedules_create(json!({
                    "from_subscription": active_sub.id,
                }))
                .await
                .map_err(stripe_err_to_bad_request)?;

            let Some(current_phase) = schedule.phases.first() else {
                return Err(ApiError::with_message(
                    StatusCode::BAD_REQUEST,
                    "Subscription schedule has no phases",
                )
                .into());
            };

            let mut remove_quota: HashMap<String, i64> = HashMap::new();
            for (p, &d) in &line_item_delta {
                if d < 0 {
                    remove_quota.insert(p.clone(), -d);
                }
            }
            let mut add_delta = line_item_delta.clone();
            let mut new_phase_items: Vec<Value> = Vec::new();

            for item in &current_phase.items {
                let item_price_id = item.price_id();
                if let Some(q) = remove_quota.get_mut(&item_price_id)
                    && *q > 0
                {
                    *q -= 1;
                    continue;
                }
                if let Some((new_price, qty)) = price_map.get(&item_price_id) {
                    let mut obj = Map::new();
                    obj.insert("price".to_owned(), json!(new_price));
                    if let Some(q) = qty.or(item.quantity) {
                        obj.insert("quantity".to_owned(), json!(q));
                    }
                    new_phase_items.push(Value::Object(obj));
                    continue;
                }
                if Some(item_price_id.as_str()) == stripe_subscription_price_id {
                    let mut obj = Map::new();
                    obj.insert("price".to_owned(), json!(price_id_to_use));
                    if !is_metered {
                        obj.insert(
                            "quantity".to_owned(),
                            json!(if is_auto_managed_seats {
                                1
                            } else {
                                requested_seats
                            }),
                        );
                    }
                    new_phase_items.push(Value::Object(obj));
                    continue;
                }
                let mut obj = Map::new();
                obj.insert("price".to_owned(), json!(item_price_id));
                if let Some(q) = item.quantity {
                    obj.insert("quantity".to_owned(), json!(q));
                }
                new_phase_items.push(Value::Object(obj));
                if let Some(d) = add_delta.get_mut(&item_price_id)
                    && *d > 0
                {
                    *d -= 1;
                }
            }
            for (price, delta) in add_delta {
                if delta > 0 {
                    for _ in 0..delta {
                        new_phase_items.push(json!({ "price": price }));
                    }
                }
            }

            let cur_items: Vec<Value> = current_phase
                .items
                .iter()
                .map(|item| {
                    let mut obj = Map::new();
                    obj.insert("price".to_owned(), json!(item.price_id()));
                    if let Some(q) = item.quantity {
                        obj.insert("quantity".to_owned(), json!(q));
                    }
                    Value::Object(obj)
                })
                .collect();

            client
                .subscription_schedules_update(
                    &schedule.id,
                    json!({
                        "metadata": { "source": "@better-auth/stripe" },
                        "end_behavior": "release",
                        "phases": [
                            {
                                "items": cur_items,
                                "start_date": current_phase.start_date,
                                "end_date": current_phase.end_date,
                            },
                            {
                                "items": new_phase_items,
                                "start_date": current_phase.end_date,
                                "proration_behavior": "none",
                            },
                        ],
                    }),
                )
                .await
                .map_err(stripe_err_to_bad_request)?;

            if let Some(ref db_s) = db_sub {
                let mut upd = DbRecord::new();
                upd.insert(
                    "stripeScheduleId".to_owned(),
                    DbValue::String(schedule.id.clone()),
                );
                upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
                ctx.context
                    .adapter
                    .update(UpdateArgs::new(
                        SUBSCRIPTION_TABLE_NAME,
                        [Where::eq("id", db_s.id.as_str())],
                        upd,
                    ))
                    .await?;
            }

            get_url(&ctx, return_url.as_deref().unwrap_or("/"))
        } else if !price_map.is_empty() || !line_item_delta.is_empty() {
            let mut remove_quota: HashMap<String, i64> = HashMap::new();
            for (p, &d) in &line_item_delta {
                if d < 0 {
                    remove_quota.insert(p.clone(), -d);
                }
            }
            let mut add_delta = line_item_delta.clone();
            let mut item_updates: Vec<Value> = Vec::new();

            for si in &active_sub.items.data {
                if let Some(q) = remove_quota.get_mut(&si.price.id)
                    && *q > 0
                {
                    *q -= 1;
                    item_updates.push(json!({ "id": si.id, "deleted": true }));
                    continue;
                }
                if let Some((new_price, qty)) = price_map.get(&si.price.id) {
                    let mut obj = Map::new();
                    obj.insert("id".to_owned(), json!(si.id));
                    obj.insert("price".to_owned(), json!(new_price));
                    if let Some(q) = qty {
                        obj.insert("quantity".to_owned(), json!(q));
                    }
                    item_updates.push(Value::Object(obj));
                    continue;
                }
                if Some(si.price.id.as_str()) == stripe_subscription_price_id {
                    let mut obj = Map::new();
                    obj.insert("id".to_owned(), json!(si.id));
                    obj.insert("price".to_owned(), json!(price_id_to_use));
                    if !is_metered {
                        obj.insert(
                            "quantity".to_owned(),
                            json!(if is_auto_managed_seats {
                                1
                            } else {
                                requested_seats
                            }),
                        );
                    }
                    item_updates.push(Value::Object(obj));
                    continue;
                }
                if let Some(d) = add_delta.get_mut(&si.price.id)
                    && *d > 0
                {
                    *d -= 1;
                }
            }
            for (price, delta) in add_delta {
                if delta > 0 {
                    for _ in 0..delta {
                        item_updates.push(json!({ "price": price }));
                    }
                }
            }

            let updated_stripe_sub = client
                .subscriptions_update(
                    &active_sub.id,
                    json!({
                        "items": item_updates,
                        "proration_behavior": plan.proration_behavior.as_deref().unwrap_or("create_prorations"),
                    }),
                )
                .await
                .map_err(stripe_err_to_bad_request)?;

            if let Some(ref db_s) = db_sub {
                let persisted_seats = if is_auto_managed_seats {
                    member_count as i64
                } else {
                    resolve_plan_item(&options, &updated_stripe_sub.items.data)
                        .await?
                        .map(|resolved| {
                            resolve_quantity(
                                &updated_stripe_sub.items.data,
                                &resolved.item,
                                plan.seat_price_id.as_deref(),
                            )
                        })
                        .unwrap_or(requested_seats as i64)
                };
                let mut upd = DbRecord::new();
                upd.insert(
                    "plan".to_owned(),
                    DbValue::String(plan.name.to_ascii_lowercase()),
                );
                upd.insert("seats".to_owned(), DbValue::Integer(persisted_seats));
                upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
                ctx.context
                    .adapter
                    .update(UpdateArgs::new(
                        SUBSCRIPTION_TABLE_NAME,
                        [Where::eq("id", db_s.id.as_str())],
                        upd,
                    ))
                    .await?;
            }

            get_url(&ctx, return_url.as_deref().unwrap_or("/"))
        } else {
            let mut item_obj = Map::new();
            item_obj.insert("id".to_owned(), json!(plan_item.id));
            item_obj.insert("price".to_owned(), json!(price_id_to_use));
            if !is_auto_managed_seats && !is_metered {
                item_obj.insert("quantity".to_owned(), json!(requested_seats));
            }
            let portal = client
                .billing_portal_sessions_create(json!({
                    "customer": customer_id,
                    "return_url": get_url(&ctx, return_url.as_deref().unwrap_or("/")),
                    "flow_data": {
                        "type": "subscription_update_confirm",
                        "after_completion": {
                            "type": "redirect",
                            "redirect": {
                                "return_url": get_url(&ctx, return_url.as_deref().unwrap_or("/")),
                            },
                        },
                        "subscription_update_confirm": {
                            "subscription": active_sub.id,
                            "items": [Value::Object(item_obj)],
                        },
                    },
                }))
                .await
                .map_err(stripe_err_to_bad_request)?;
            portal.url
        };

        return Ok(EndpointResponse::Json(json!({
            "url": upgrade_url,
            "redirect": !disable_redirect,
        })));
    }

    // Create new Checkout Session
    let seats_for_db = if is_auto_managed_seats {
        member_count as i64
    } else {
        requested_seats as i64
    };

    let mut subscription = active_or_trialing_sub.or_else(|| incomplete_sub.clone());
    if let Some(ref inc) = incomplete_sub
        && subscription.as_ref().is_some_and(|s| s.id == inc.id)
    {
        let mut upd = DbRecord::new();
        upd.insert(
            "plan".to_owned(),
            DbValue::String(plan.name.to_ascii_lowercase()),
        );
        upd.insert("seats".to_owned(), DbValue::Integer(seats_for_db));
        upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
        if let Some(updated) = ctx
            .context
            .adapter
            .update(UpdateArgs::new(
                SUBSCRIPTION_TABLE_NAME,
                [Where::eq("id", inc.id.as_str())],
                upd,
            ))
            .await?
        {
            subscription = Some(subscription_from_record(updated));
        }
    }

    if subscription.is_none() {
        let mut data = DbRecord::new();
        data.insert(
            "plan".to_owned(),
            DbValue::String(plan.name.to_ascii_lowercase()),
        );
        data.insert(
            "stripeCustomerId".to_owned(),
            DbValue::String(customer_id.clone()),
        );
        data.insert(
            "status".to_owned(),
            DbValue::String("incomplete".to_owned()),
        );
        data.insert(
            "referenceId".to_owned(),
            DbValue::String(reference_id.clone()),
        );
        data.insert("seats".to_owned(), DbValue::Integer(seats_for_db));
        let created = ctx
            .context
            .adapter
            .create(CreateArgs::new(SUBSCRIPTION_TABLE_NAME, data))
            .await?;
        subscription = Some(subscription_from_record(created));
    }

    let Some(subscription) = subscription else {
        ctx.context.logger.error("Subscription ID not found", &[]);
        return Err(ApiError::from(
            StatusCode::NOT_FOUND,
            STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
        )
        .into());
    };

    let custom_params = if let Some(ref get_params) = sub_opts.get_checkout_session_params {
        Some(
            get_params(GetCheckoutSessionParamsArgs {
                user: user.clone(),
                session: session.clone(),
                plan: plan.clone(),
                subscription: subscription.clone(),
                ctx: ctx.clone(),
            })
            .await?,
        )
    } else {
        None
    };

    let has_ever_trialed = has_reference_ever_trialed(&ctx.context.adapter, &reference_id).await?;
    let trial_days = if !has_ever_trialed {
        plan.free_trial.as_ref().map(|ft| ft.days)
    } else {
        None
    };

    // Strip plugin-owned fields from custom params
    let custom_options = custom_params.as_ref().and_then(|o| o.options.clone());
    let mut additional_params = custom_params
        .and_then(|o| o.params)
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    for owned in [
        "mode",
        "customer",
        "customer_email",
        "success_url",
        "cancel_url",
        "line_items",
        "client_reference_id",
    ] {
        additional_params.remove(owned);
    }

    let additional_sub_data = additional_params
        .remove("subscription_data")
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let additional_sub_meta = value_as_meta_map(additional_sub_data.get("metadata"));
    let additional_meta = value_as_meta_map(additional_params.remove("metadata").as_ref());
    let additional_locale = additional_params
        .remove("locale")
        .and_then(|v| v.as_str().map(ToOwned::to_owned));
    let additional_customer_update = additional_params.remove("customer_update");

    let mut line_items: Vec<Value> = Vec::new();
    if !is_seat_only_plan {
        let mut base_item = Map::new();
        base_item.insert("price".to_owned(), json!(price_id_to_use));
        if !is_metered {
            base_item.insert(
                "quantity".to_owned(),
                json!(if is_auto_managed_seats {
                    1
                } else {
                    requested_seats
                }),
            );
        }
        line_items.push(Value::Object(base_item));
    }
    if is_auto_managed_seats && let Some(ref sp) = plan.seat_price_id {
        line_items.push(json!({ "price": sp, "quantity": member_count }));
    }
    for li in &plan.line_items {
        let mut obj = Map::new();
        obj.insert("price".to_owned(), json!(li.price));
        if let Some(q) = li.quantity {
            obj.insert("quantity".to_owned(), json!(q));
        }
        line_items.push(Value::Object(obj));
    }

    let mut sub_data_obj = Map::new();
    if let Some(days) = trial_days {
        sub_data_obj.insert("trial_period_days".to_owned(), json!(days));
    }
    for (k, v) in additional_sub_data {
        if k != "metadata" {
            sub_data_obj.insert(k, v);
        }
    }
    sub_data_obj.insert(
        "metadata".to_owned(),
        json!(subscription_metadata::set(
            &user.id,
            &subscription.id,
            &reference_id,
            &[body_metadata.as_ref(), additional_sub_meta.as_ref()],
        )),
    );

    let encoded_success: String =
        url::form_urlencoded::byte_serialize(success_url.as_bytes()).collect();
    let full_success_url = get_url(
        &ctx,
        &format!(
            "{}/subscription/success?callbackURL={}&checkoutSessionId={{CHECKOUT_SESSION_ID}}",
            ctx.context.base_url, encoded_success
        ),
    );

    let mut checkout_params = additional_params;
    checkout_params.insert("mode".to_owned(), json!("subscription"));
    if !customer_id.is_empty() {
        checkout_params.insert("customer".to_owned(), json!(customer_id));
        checkout_params.insert(
            "customer_update".to_owned(),
            additional_customer_update.unwrap_or_else(|| {
                if customer_type != CustomerType::User {
                    json!({ "address": "auto" })
                } else {
                    json!({ "name": "auto", "address": "auto" })
                }
            }),
        );
    } else {
        checkout_params.insert("customer_email".to_owned(), json!(user.email));
    }
    if let Some(loc) = body_locale.or(additional_locale) {
        checkout_params.insert("locale".to_owned(), json!(loc));
    }
    checkout_params.insert("success_url".to_owned(), json!(full_success_url));
    checkout_params.insert("cancel_url".to_owned(), json!(get_url(&ctx, &cancel_url)));
    checkout_params.insert("line_items".to_owned(), Value::Array(line_items));
    checkout_params.insert("client_reference_id".to_owned(), json!(reference_id));
    checkout_params.insert("subscription_data".to_owned(), Value::Object(sub_data_obj));
    checkout_params.insert(
        "metadata".to_owned(),
        json!(subscription_metadata::set(
            &user.id,
            &subscription.id,
            &reference_id,
            &[body_metadata.as_ref(), additional_meta.as_ref()],
        )),
    );

    let checkout_session = client
        .checkout_sessions_create_with_options(
            Value::Object(checkout_params),
            custom_options.as_ref(),
        )
        .await
        .map_err(stripe_err_to_bad_request)?;

    let mut resp = serde_json::to_value(&checkout_session)
        .unwrap_or_else(|_| json!({ "id": checkout_session.id, "url": checkout_session.url }));
    if let Some(obj) = resp.as_object_mut() {
        obj.insert("redirect".to_owned(), json!(!disable_redirect));
    }
    Ok(EndpointResponse::Json(resp))
}

/// `POST /subscription/cancel`
pub fn cancel_subscription(options: Arc<StripeOptions>) -> EndpointDef {
    let mut ep = create_auth_endpoint(
        "/subscription/cancel",
        EndpointOptions {
            methods: vec![HttpMethod::Post],
            metadata: EndpointMetadata {
                openapi: Some(json!({ "operationId": "cancelSubscription" })),
                ..Default::default()
            },
            middlewares: vec![
                stripe_session_middleware(),
                reference_middleware(
                    options.clone(),
                    AuthorizeReferenceAction::CancelSubscription,
                ),
                origin_check(|ctx| {
                    ctx.body
                        .get("returnUrl")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(|s| vec![s.to_owned()])
                        .unwrap_or_default()
                }),
            ],
            ..Default::default()
        },
        move |ctx: Arc<AuthEndpointContext>| {
            let options = options.clone();
            Box::pin(async move {
                let resolved_ref = current_resolved_reference().await?.ok_or_else(|| {
                    ApiError::from(StatusCode::UNAUTHORIZED, STRIPE_ERROR_CODES.UNAUTHORIZED)
                })?;
                let reference_id = resolved_ref.reference_id;
                let body_subscription_id =
                    body_str(&ctx, "subscriptionId").filter(|s| !s.is_empty());
                let return_url = body_str(&ctx, "returnUrl").unwrap_or_else(|| "/".to_owned());
                let disable_redirect = body_bool(&ctx, "disableRedirect").unwrap_or(false);

                let mut subscription = if let Some(ref sub_id) = body_subscription_id {
                    ctx.context
                        .adapter
                        .find_one(FindOneArgs::new(
                            SUBSCRIPTION_TABLE_NAME,
                            [Where::eq("stripeSubscriptionId", sub_id.as_str())],
                        ))
                        .await?
                        .map(subscription_from_record)
                } else {
                    find_active_or_trialing_subscription(&ctx.context.adapter, &reference_id)
                        .await?
                };
                if body_subscription_id.is_some()
                    && subscription
                        .as_ref()
                        .is_some_and(|s| s.reference_id != reference_id)
                {
                    subscription = None;
                }

                let Some(subscription) = subscription else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
                    )
                    .into());
                };
                let (Some(stripe_customer_id), Some(stripe_sub_id)) = (
                    subscription.stripe_customer_id.as_deref(),
                    subscription.stripe_subscription_id.as_deref(),
                ) else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
                    )
                    .into());
                };

                let client = &options.stripe_client;
                let fetched_sub =
                    retrieve_stripe_subscription(client.as_ref(), stripe_sub_id).await?;
                let active_sub = match fetched_sub {
                    Some(sub) if is_stripe_active_or_trialing(&sub) => sub,
                    maybe_non_active => {
                        // Sync non-active status without deleting the local row so trial
                        // history (`trialStart` / `trialEnd`) and past_due/unpaid records
                        // are preserved.
                        let mut upd = DbRecord::new();
                        if let Some(stripe_sub) = maybe_non_active {
                            let status = if stripe_sub.status.is_empty() {
                                "canceled".to_owned()
                            } else {
                                stripe_sub.status
                            };
                            upd.insert("status".to_owned(), DbValue::String(status));
                            upd.insert(
                                "cancelAtPeriodEnd".to_owned(),
                                DbValue::Bool(stripe_sub.cancel_at_period_end),
                            );
                            if let Some(d) = stripe_sub.cancel_at.and_then(ts_to_dt) {
                                upd.insert("cancelAt".to_owned(), DbValue::Date(d));
                            }
                            if let Some(d) = stripe_sub.canceled_at.and_then(ts_to_dt) {
                                upd.insert("canceledAt".to_owned(), DbValue::Date(d));
                            }
                            if let Some(d) = stripe_sub.ended_at.and_then(ts_to_dt) {
                                upd.insert("endedAt".to_owned(), DbValue::Date(d));
                            }
                            if let (Some(ts), Some(te)) =
                                (stripe_sub.trial_start, stripe_sub.trial_end)
                            {
                                if let Some(d) = ts_to_dt(ts) {
                                    upd.insert("trialStart".to_owned(), DbValue::Date(d));
                                }
                                if let Some(d) = ts_to_dt(te) {
                                    upd.insert("trialEnd".to_owned(), DbValue::Date(d));
                                }
                            }
                        } else {
                            upd.insert("status".to_owned(), DbValue::String("canceled".to_owned()));
                        }
                        upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
                        ctx.context
                            .adapter
                            .update(UpdateArgs::new(
                                SUBSCRIPTION_TABLE_NAME,
                                [Where::eq("id", subscription.id.as_str())],
                                upd,
                            ))
                            .await?;
                        return Err(ApiError::from(
                            StatusCode::BAD_REQUEST,
                            STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
                        )
                        .into());
                    }
                };

                let portal = client
                    .billing_portal_sessions_create(json!({
                        "customer": stripe_customer_id,
                        "return_url": get_url(&ctx, &return_url),
                        "flow_data": {
                            "type": "subscription_cancel",
                            "subscription_cancel": {
                                "subscription": active_sub.id,
                            },
                        },
                    }))
                    .await;

                match portal {
                    Ok(session) => Ok(EndpointResponse::Json(json!({
                        "url": session.url,
                        "redirect": !disable_redirect,
                    }))),
                    Err(e) => {
                        if e.message.contains("already set to be canceled")
                            && !is_pending_cancel(&subscription)
                            && let Ok(stripe_sub) =
                                client.subscriptions_retrieve(&active_sub.id).await
                        {
                            let mut upd = DbRecord::new();
                            upd.insert(
                                "cancelAtPeriodEnd".to_owned(),
                                DbValue::Bool(stripe_sub.cancel_at_period_end),
                            );
                            upd.insert(
                                "cancelAt".to_owned(),
                                stripe_sub
                                    .cancel_at
                                    .and_then(ts_to_dt)
                                    .map_or(DbValue::Null, DbValue::Date),
                            );
                            upd.insert(
                                "canceledAt".to_owned(),
                                stripe_sub
                                    .canceled_at
                                    .and_then(ts_to_dt)
                                    .map_or(DbValue::Null, DbValue::Date),
                            );
                            let _ = ctx
                                .context
                                .adapter
                                .update(UpdateArgs::new(
                                    SUBSCRIPTION_TABLE_NAME,
                                    [Where::eq("id", subscription.id.as_str())],
                                    upd,
                                ))
                                .await;
                        }
                        Err(stripe_err_to_bad_request(e))
                    }
                }
            })
        },
    );
    ep.operation_id = Some("cancelSubscription".to_owned());
    ep
}

/// `POST /subscription/restore`
pub fn restore_subscription(options: Arc<StripeOptions>) -> EndpointDef {
    let mut ep = create_auth_endpoint(
        "/subscription/restore",
        EndpointOptions {
            methods: vec![HttpMethod::Post],
            metadata: EndpointMetadata {
                openapi: Some(json!({ "operationId": "restoreSubscription" })),
                ..Default::default()
            },
            middlewares: vec![
                stripe_session_middleware(),
                reference_middleware(
                    options.clone(),
                    AuthorizeReferenceAction::RestoreSubscription,
                ),
            ],
            ..Default::default()
        },
        move |ctx: Arc<AuthEndpointContext>| {
            let options = options.clone();
            Box::pin(async move {
                let resolved_ref = current_resolved_reference().await?.ok_or_else(|| {
                    ApiError::from(StatusCode::UNAUTHORIZED, STRIPE_ERROR_CODES.UNAUTHORIZED)
                })?;
                let reference_id = resolved_ref.reference_id;
                let body_subscription_id =
                    body_str(&ctx, "subscriptionId").filter(|s| !s.is_empty());

                let mut subscription = if let Some(ref sub_id) = body_subscription_id {
                    ctx.context
                        .adapter
                        .find_one(FindOneArgs::new(
                            SUBSCRIPTION_TABLE_NAME,
                            [Where::eq("stripeSubscriptionId", sub_id.as_str())],
                        ))
                        .await?
                        .map(subscription_from_record)
                } else {
                    find_active_or_trialing_subscription(&ctx.context.adapter, &reference_id)
                        .await?
                };
                if body_subscription_id.is_some()
                    && subscription
                        .as_ref()
                        .is_some_and(|s| s.reference_id != reference_id)
                {
                    subscription = None;
                }

                let Some(subscription) = subscription else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
                    )
                    .into());
                };
                if subscription.stripe_customer_id.is_none() {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
                    )
                    .into());
                }
                if !is_active_or_trialing(&subscription) {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_ACTIVE,
                    )
                    .into());
                }

                let has_pending_cancel = is_pending_cancel(&subscription);
                let schedule_id = subscription.stripe_schedule_id.clone();

                if !has_pending_cancel && schedule_id.is_none() {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_PENDING_CHANGE,
                    )
                    .into());
                }

                let client = &options.stripe_client;
                let Some(stripe_sub_id) = subscription.stripe_subscription_id.as_deref() else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
                    )
                    .into());
                };

                if let Some(sched_id) = schedule_id {
                    let schedule = client
                        .subscription_schedules_retrieve(&sched_id)
                        .await
                        .map_err(stripe_err_to_bad_request)?;
                    if schedule.status == "active" {
                        client
                            .subscription_schedules_release(&sched_id)
                            .await
                            .map_err(stripe_err_to_bad_request)?;
                    }
                    let mut upd = DbRecord::new();
                    upd.insert("stripeScheduleId".to_owned(), DbValue::Null);
                    upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
                    ctx.context
                        .adapter
                        .update(UpdateArgs::new(
                            SUBSCRIPTION_TABLE_NAME,
                            [Where::eq("id", subscription.id.as_str())],
                            upd,
                        ))
                        .await?;
                    let released_sub = client
                        .subscriptions_retrieve(stripe_sub_id)
                        .await
                        .map_err(stripe_err_to_bad_request)?;
                    return Ok(EndpointResponse::Json(
                        serde_json::to_value(released_sub).unwrap_or(Value::Null),
                    ));
                }

                let active_sub =
                    retrieve_stripe_subscription(client.as_ref(), stripe_sub_id).await?;
                let Some(active_sub) = active_sub.filter(is_stripe_active_or_trialing) else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.SUBSCRIPTION_NOT_FOUND,
                    )
                    .into());
                };

                let mut update_params = Map::new();
                if active_sub.cancel_at.is_some() {
                    update_params.insert("cancel_at".to_owned(), json!(""));
                } else if active_sub.cancel_at_period_end {
                    update_params.insert("cancel_at_period_end".to_owned(), json!(false));
                }

                let new_sub = client
                    .subscriptions_update(&active_sub.id, Value::Object(update_params))
                    .await
                    .map_err(stripe_err_to_bad_request)?;

                let mut upd = DbRecord::new();
                upd.insert("cancelAtPeriodEnd".to_owned(), DbValue::Bool(false));
                upd.insert("cancelAt".to_owned(), DbValue::Null);
                upd.insert("canceledAt".to_owned(), DbValue::Null);
                upd.insert("updatedAt".to_owned(), DbValue::Date(Utc::now()));
                ctx.context
                    .adapter
                    .update(UpdateArgs::new(
                        SUBSCRIPTION_TABLE_NAME,
                        [Where::eq("id", subscription.id.as_str())],
                        upd,
                    ))
                    .await?;

                Ok(EndpointResponse::Json(
                    serde_json::to_value(new_sub).unwrap_or(Value::Null),
                ))
            })
        },
    );
    ep.operation_id = Some("restoreSubscription".to_owned());
    ep
}

/// `GET /subscription/list`
pub fn list_active_subscriptions(options: Arc<StripeOptions>) -> EndpointDef {
    let mut ep = create_auth_endpoint(
        "/subscription/list",
        EndpointOptions {
            methods: vec![HttpMethod::Get],
            metadata: EndpointMetadata {
                openapi: Some(json!({ "operationId": "listActiveSubscriptions" })),
                ..Default::default()
            },
            middlewares: vec![
                stripe_session_middleware(),
                reference_middleware(options.clone(), AuthorizeReferenceAction::ListSubscription),
            ],
            ..Default::default()
        },
        move |ctx: Arc<AuthEndpointContext>| {
            let options = options.clone();
            Box::pin(async move {
                let resolved_ref = current_resolved_reference().await?.ok_or_else(|| {
                    ApiError::from(StatusCode::UNAUTHORIZED, STRIPE_ERROR_CODES.UNAUTHORIZED)
                })?;
                let reference_id = resolved_ref.reference_id;

                let records = ctx
                    .context
                    .adapter
                    .find_many(FindManyArgs::new(
                        SUBSCRIPTION_TABLE_NAME,
                        [
                            Where::eq("referenceId", reference_id.as_str()),
                            active_or_trialing_status_where(),
                        ],
                    ))
                    .await?;
                if records.is_empty() {
                    return Ok(EndpointResponse::Json(json!([])));
                }
                let plans = get_plans(options.subscription.as_ref()).await?;

                let subs: Vec<Subscription> = records
                    .into_iter()
                    .map(subscription_from_record)
                    .map(|mut sub| {
                        let plan = plans
                            .iter()
                            .find(|p| p.name.eq_ignore_ascii_case(&sub.plan));
                        let price_id = if sub.billing_interval.as_deref() == Some("year") {
                            plan.and_then(|p| {
                                p.annual_discount_price_id
                                    .clone()
                                    .or_else(|| p.price_id.clone())
                            })
                        } else {
                            plan.and_then(|p| p.price_id.clone())
                        };
                        sub.limits = plan.and_then(|p| p.limits.clone());
                        sub.price_id = price_id;
                        sub
                    })
                    .collect();

                Ok(EndpointResponse::Json(
                    serde_json::to_value(subs).unwrap_or_else(|_| json!([])),
                ))
            })
        },
    );
    ep.operation_id = Some("listActiveSubscriptions".to_owned());
    ep
}

/// `GET /subscription/success`
pub fn subscription_success(options: Arc<StripeOptions>) -> EndpointDef {
    let mut ep = create_auth_endpoint(
        "/subscription/success",
        EndpointOptions {
            methods: vec![HttpMethod::Get],
            metadata: EndpointMetadata {
                openapi: Some(json!({ "operationId": "handleSubscriptionSuccess" })),
                ..Default::default()
            },
            middlewares: vec![origin_check(|ctx| {
                let callback = ctx
                    .query
                    .get("callbackURL")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let checkout_id = ctx
                    .query
                    .get("checkoutSessionId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                match (callback, checkout_id) {
                    (Some(cb), Some(cid)) => {
                        vec![cb.to_owned(), fill_checkout_session_id(cb, cid)]
                    }
                    (Some(cb), None) => vec![cb.to_owned()],
                    _ => Vec::new(),
                }
            })],
            ..Default::default()
        },
        move |ctx: Arc<AuthEndpointContext>| {
            let options = options.clone();
            Box::pin(async move {
                let mut callback_url = query_str(&ctx, "callbackURL").unwrap_or_else(|| "/".into());

                let Some(checkout_session_id) =
                    query_str(&ctx, "checkoutSessionId").filter(|s| !s.is_empty())
                else {
                    return Err(redirect_error(&ctx, &get_url(&ctx, &callback_url)));
                };

                if !is_valid_checkout_session_id(&checkout_session_id) {
                    return Err(ApiError::with_message(
                        StatusCode::BAD_REQUEST,
                        "Invalid checkoutSessionId",
                    )
                    .into());
                }

                let session = get_session_from_ctx(&ctx, GetSessionOptions::default()).await;
                if session.is_none() {
                    return Err(redirect_error(&ctx, &get_url(&ctx, &callback_url)));
                }

                callback_url = fill_checkout_session_id(&callback_url, &checkout_session_id);
                let target = get_url(&ctx, &callback_url);

                let client = &options.stripe_client;
                let checkout_session = match client
                    .checkout_sessions_retrieve(&checkout_session_id)
                    .await
                {
                    Ok(cs) => cs,
                    Err(e) => {
                        ctx.context.logger.error(
                            &format!("Error retrieving checkout session from Stripe: {e}"),
                            &[],
                        );
                        return Err(redirect_error(&ctx, &target));
                    }
                };

                let Some(subscription_id) =
                    subscription_metadata::get(Some(&checkout_session.metadata)).subscription_id
                else {
                    ctx.context.logger.warn(
                        &format!(
                            "No subscriptionId in checkout session metadata: {}",
                            checkout_session.id
                        ),
                        &[],
                    );
                    return Err(redirect_error(&ctx, &target));
                };

                let Some(sub_rec) = ctx
                    .context
                    .adapter
                    .find_one(FindOneArgs::new(
                        SUBSCRIPTION_TABLE_NAME,
                        [Where::eq("id", subscription_id.as_str())],
                    ))
                    .await?
                else {
                    ctx.context.logger.warn(
                        &format!(
                            "Subscription record not found for subscriptionId: {subscription_id}"
                        ),
                        &[],
                    );
                    return Err(redirect_error(&ctx, &target));
                };
                let subscription = subscription_from_record(sub_rec);

                if is_active_or_trialing(&subscription) {
                    return Err(redirect_error(&ctx, &target));
                }

                let Some(stripe_sub_id) = checkout_session.subscription_id() else {
                    return Err(redirect_error(&ctx, &target));
                };
                if checkout_session.payment_status.as_deref() == Some("unpaid") {
                    return Err(redirect_error(&ctx, &target));
                }

                let stripe_sub = match client.subscriptions_retrieve(stripe_sub_id).await {
                    Ok(s) => s,
                    Err(e) => {
                        ctx.context.logger.error(
                            &format!("Error fetching subscription from Stripe: {e}"),
                            &[],
                        );
                        return Err(redirect_error(&ctx, &target));
                    }
                };

                let Some(resolved) = resolve_plan_item(&options, &stripe_sub.items.data).await?
                else {
                    ctx.context.logger.warn(
                        &format!(
                            "No subscription items found for Stripe subscription {}",
                            stripe_sub.id
                        ),
                        &[],
                    );
                    return Err(redirect_error(&ctx, &target));
                };

                let Some(plan) = resolved.plan else {
                    ctx.context.logger.warn(
                        &format!("Plan not found for price {}", resolved.item.price.id),
                        &[],
                    );
                    return Err(redirect_error(&ctx, &target));
                };

                let qty = resolve_quantity(
                    &stripe_sub.items.data,
                    &resolved.item,
                    plan.seat_price_id.as_deref(),
                );
                let seats = if qty == 0 { 1 } else { qty };

                let mut upd = DbRecord::new();
                if let (Some(ts), Some(te)) = (stripe_sub.trial_start, stripe_sub.trial_end)
                    && let (Some(ts_dt), Some(te_dt)) = (ts_to_dt(ts), ts_to_dt(te))
                {
                    upd.insert("trialStart".to_owned(), DbValue::Date(ts_dt));
                    upd.insert("trialEnd".to_owned(), DbValue::Date(te_dt));
                }
                upd.insert("status".to_owned(), DbValue::String(stripe_sub.status));
                upd.insert("seats".to_owned(), DbValue::Integer(seats));
                upd.insert(
                    "plan".to_owned(),
                    DbValue::String(plan.name.to_ascii_lowercase()),
                );
                if let Some(interval) = resolved
                    .item
                    .price
                    .recurring
                    .as_ref()
                    .and_then(|r| r.interval.as_deref())
                {
                    upd.insert(
                        "billingInterval".to_owned(),
                        DbValue::String(interval.to_owned()),
                    );
                }
                if let Some(pe) = ts_to_dt(resolved.item.current_period_end) {
                    upd.insert("periodEnd".to_owned(), DbValue::Date(pe));
                }
                if let Some(ps) = ts_to_dt(resolved.item.current_period_start) {
                    upd.insert("periodStart".to_owned(), DbValue::Date(ps));
                }
                upd.insert(
                    "stripeSubscriptionId".to_owned(),
                    DbValue::String(stripe_sub.id),
                );
                upd.insert(
                    "cancelAtPeriodEnd".to_owned(),
                    DbValue::Bool(stripe_sub.cancel_at_period_end),
                );
                upd.insert(
                    "cancelAt".to_owned(),
                    stripe_sub
                        .cancel_at
                        .and_then(ts_to_dt)
                        .map_or(DbValue::Null, DbValue::Date),
                );
                upd.insert(
                    "canceledAt".to_owned(),
                    stripe_sub
                        .canceled_at
                        .and_then(ts_to_dt)
                        .map_or(DbValue::Null, DbValue::Date),
                );

                ctx.context
                    .adapter
                    .update(UpdateArgs::new(
                        SUBSCRIPTION_TABLE_NAME,
                        [Where::eq("id", subscription.id.as_str())],
                        upd,
                    ))
                    .await?;

                Err::<EndpointResponse, _>(redirect_error(&ctx, &target))
            })
        },
    );
    ep.operation_id = Some("handleSubscriptionSuccess".to_owned());
    ep
}

/// `POST /subscription/billing-portal`
pub fn create_billing_portal(options: Arc<StripeOptions>) -> EndpointDef {
    let mut ep = create_auth_endpoint(
        "/subscription/billing-portal",
        EndpointOptions {
            methods: vec![HttpMethod::Post],
            metadata: EndpointMetadata {
                openapi: Some(json!({ "operationId": "createBillingPortal" })),
                ..Default::default()
            },
            middlewares: vec![
                stripe_session_middleware(),
                reference_middleware(options.clone(), AuthorizeReferenceAction::BillingPortal),
                origin_check(|ctx| {
                    ctx.body
                        .get("returnUrl")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(|s| vec![s.to_owned()])
                        .unwrap_or_default()
                }),
            ],
            ..Default::default()
        },
        move |ctx: Arc<AuthEndpointContext>| {
            let options = options.clone();
            Box::pin(async move {
                let Some(session_with_user) = ctx.session() else {
                    return Err(ApiError::from(
                        StatusCode::UNAUTHORIZED,
                        STRIPE_ERROR_CODES.UNAUTHORIZED,
                    )
                    .into());
                };
                let resolved_ref = current_resolved_reference().await?.ok_or_else(|| {
                    ApiError::from(StatusCode::UNAUTHORIZED, STRIPE_ERROR_CODES.UNAUTHORIZED)
                })?;
                let customer_type = resolved_ref.customer_type;
                let reference_id = resolved_ref.reference_id;
                let locale = body_str(&ctx, "locale");
                let return_url = body_str(&ctx, "returnUrl").unwrap_or_else(|| "/".to_owned());
                let disable_redirect = body_bool(&ctx, "disableRedirect").unwrap_or(false);

                let mut customer_id: Option<String> = if customer_type == CustomerType::Organization
                {
                    let org = ctx
                        .context
                        .adapter
                        .find_one(FindOneArgs::new(
                            "organization",
                            [Where::eq("id", reference_id.as_str())],
                        ))
                        .await?;
                    org.and_then(|o| {
                        o.get("stripeCustomerId")
                            .and_then(DbValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                    })
                } else {
                    session_with_user
                        .user
                        .additional_fields
                        .get("stripeCustomerId")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                };

                if customer_id.is_none()
                    && let Some(sub) =
                        find_active_or_trialing_subscription(&ctx.context.adapter, &reference_id)
                            .await?
                {
                    customer_id = sub.stripe_customer_id;
                }

                let Some(customer_id) = customer_id else {
                    return Err(ApiError::from(
                        StatusCode::NOT_FOUND,
                        STRIPE_ERROR_CODES.CUSTOMER_NOT_FOUND,
                    )
                    .into());
                };

                let mut params = Map::new();
                if let Some(loc) = locale {
                    params.insert("locale".to_owned(), json!(loc));
                }
                params.insert("customer".to_owned(), json!(customer_id));
                params.insert("return_url".to_owned(), json!(get_url(&ctx, &return_url)));

                let portal = match options
                    .stripe_client
                    .billing_portal_sessions_create(Value::Object(params))
                    .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        ctx.context
                            .logger
                            .error(&format!("Error creating billing portal session: {e}"), &[]);
                        return Err(ApiError::from(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            STRIPE_ERROR_CODES.UNABLE_TO_CREATE_BILLING_PORTAL,
                        )
                        .into());
                    }
                };

                Ok(EndpointResponse::Json(json!({
                    "url": portal.url,
                    "redirect": !disable_redirect,
                })))
            })
        },
    );
    ep.operation_id = Some("createBillingPortal".to_owned());
    ep
}

/// `POST /stripe/webhook`
pub fn stripe_webhook(options: Arc<StripeOptions>) -> EndpointDef {
    let mut ep = create_auth_endpoint(
        "/stripe/webhook",
        EndpointOptions {
            methods: vec![HttpMethod::Post],
            metadata: EndpointMetadata {
                scope: Some(EndpointScope::Server),
                allowed_media_types: vec!["*/*".to_owned()],
                openapi: Some(json!({ "operationId": "handleStripeWebhook" })),
                ..Default::default()
            },
            ..Default::default()
        },
        move |ctx: Arc<AuthEndpointContext>| {
            let options = options.clone();
            Box::pin(async move {
                let Some(request) = ctx.request.as_ref() else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.INVALID_REQUEST_BODY,
                    )
                    .into());
                };
                if request.body().is_empty() {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.INVALID_REQUEST_BODY,
                    )
                    .into());
                }

                let sig = request
                    .headers()
                    .get("stripe-signature")
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| !s.is_empty());
                let Some(sig) = sig else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.STRIPE_SIGNATURE_NOT_FOUND,
                    )
                    .into());
                };

                if options.stripe_webhook_secret.is_empty() {
                    return Err(ApiError::from(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        STRIPE_ERROR_CODES.STRIPE_WEBHOOK_SECRET_NOT_FOUND,
                    )
                    .into());
                }

                let event = match options
                    .stripe_client
                    .construct_event(request.body(), sig, &options.stripe_webhook_secret)
                    .await
                {
                    Ok(ev) => ev,
                    Err(e) => {
                        ctx.context.logger.error(&e.to_string(), &[]);
                        return Err(ApiError::from(
                            StatusCode::BAD_REQUEST,
                            STRIPE_ERROR_CODES.FAILED_TO_CONSTRUCT_STRIPE_EVENT,
                        )
                        .into());
                    }
                };

                let event_marker_id = (!event.id.is_empty()).then(|| format!("event:{}", event.id));

                // Atomically claim the event ID BEFORE dispatching so concurrent
                // webhook deliveries cannot execute handlers or `on_event` twice.
                if let Some(ref marker_id) = event_marker_id {
                    let mut claim = DbRecord::new();
                    claim.insert("eventId".to_owned(), DbValue::String(marker_id.clone()));
                    claim.insert(
                        "eventType".to_owned(),
                        DbValue::String(event.event_type.clone()),
                    );
                    claim.insert(
                        "value".to_owned(),
                        DbValue::String(
                            json!({
                                "type": event.event_type,
                                "created": event.created,
                            })
                            .to_string(),
                        ),
                    );
                    claim.insert(
                        "expiresAt".to_owned(),
                        DbValue::Date(Utc::now() + chrono::Duration::days(30)),
                    );
                    match ctx
                        .context
                        .adapter
                        .create(CreateArgs::new(STRIPE_WEBHOOK_EVENT_TABLE_NAME, claim))
                        .await
                    {
                        Ok(_) => {}
                        Err(err) if is_unique_violation(&err) => {
                            return Ok(EndpointResponse::Json(json!({ "success": true })));
                        }
                        Err(err) => return Err(err),
                    }
                }

                let dispatch_result: Result<()> = async {
                    match event.event_type.as_str() {
                        "checkout.session.completed" => {
                            on_checkout_session_completed(ctx.clone(), &options, &event).await?;
                        }
                        "customer.subscription.created" => {
                            on_subscription_created(ctx.clone(), &options, &event).await?;
                        }
                        "customer.subscription.updated" => {
                            on_subscription_updated(ctx.clone(), &options, &event).await?;
                        }
                        "customer.subscription.deleted" => {
                            on_subscription_deleted(ctx.clone(), &options, &event).await?;
                        }
                        _ => {}
                    }
                    if let Some(ref on_event) = options.on_event {
                        on_event(event.clone()).await?;
                    }
                    Ok(())
                }
                .await;

                if let Err(e) = dispatch_result {
                    // Release the claim so Stripe retries can re-process this event.
                    if let Some(ref marker_id) = event_marker_id
                        && let Err(del_err) = ctx
                            .context
                            .adapter
                            .delete(WhereArgs::new(
                                STRIPE_WEBHOOK_EVENT_TABLE_NAME,
                                [Where::eq("eventId", marker_id.as_str())],
                            ))
                            .await
                    {
                        ctx.context.logger.error(
                            &format!(
                                "Failed to release Stripe webhook claim for {}: {del_err}",
                                event.id
                            ),
                            &[],
                        );
                    }
                    ctx.context
                        .logger
                        .error(&format!("Stripe webhook failed. Error: {e}"), &[]);
                    return Err(ApiError::from(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        STRIPE_ERROR_CODES.STRIPE_WEBHOOK_ERROR,
                    )
                    .into());
                }

                Ok(EndpointResponse::Json(json!({ "success": true })))
            })
        },
    );
    ep.operation_id = Some("handleStripeWebhook".to_owned());
    ep
}

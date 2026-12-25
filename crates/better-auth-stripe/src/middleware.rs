//! Session and reference-authorization middlewares for Stripe subscription endpoints.

use std::sync::{Arc, LazyLock, Mutex, PoisonError};

use better_auth::api::routes::session::session_middleware;
use better_auth_core::context::{RequestState, define_request_state};
use better_auth_core::error::{ApiError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, HookEndpointContext, MiddlewareOutcome,
};
use http::StatusCode;
use serde_json::Value;

use crate::error_codes::STRIPE_ERROR_CODES;
use crate::types::{AuthorizeReferenceAction, AuthorizeReferenceArgs, CustomerType, StripeOptions};

/// The reference ID and customer type validated by [`reference_middleware`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedReference {
    pub reference_id: String,
    pub customer_type: CustomerType,
}

type RefSlot = Arc<Mutex<Option<ResolvedReference>>>;

static RESOLVED_REFERENCE: LazyLock<RequestState<RefSlot>> =
    LazyLock::new(|| define_request_state(|| async { Ok(RefSlot::default()) }));

/// Reads the [`ResolvedReference`] authorized by [`reference_middleware`] for this request.
pub async fn current_resolved_reference() -> Result<Option<ResolvedReference>> {
    let slot = RESOLVED_REFERENCE.get().await?;
    Ok(slot.lock().unwrap_or_else(PoisonError::into_inner).clone())
}

async fn set_resolved_reference(resolved: ResolvedReference) -> Result<()> {
    let slot = RESOLVED_REFERENCE.get().await?;
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(resolved);
    Ok(())
}

/// Requires an authenticated session.
pub fn stripe_session_middleware() -> AuthMiddleware {
    session_middleware()
}

/// Validates and authorizes `referenceId` and `customerType` (from body or query)
/// before running a subscription endpoint handler.
pub fn reference_middleware(
    options: Arc<StripeOptions>,
    action: AuthorizeReferenceAction,
) -> AuthMiddleware {
    AsyncCallback::from_async(move |ctx: HookEndpointContext| {
        let options = options.clone();
        Box::pin(async move {
            let Some(session) = ctx.session() else {
                return Err(ApiError::from(
                    StatusCode::UNAUTHORIZED,
                    STRIPE_ERROR_CODES.UNAUTHORIZED,
                )
                .into());
            };

            let sub_opts = options.subscription.as_ref();

            let raw_customer_type = ctx
                .body
                .get("customerType")
                .and_then(Value::as_str)
                .or_else(|| ctx.query.get("customerType").and_then(Value::as_str));

            let explicit_reference_id = ctx
                .body
                .get("referenceId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    ctx.query
                        .get("referenceId")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                });

            if raw_customer_type == Some("organization") {
                if !options.organization_enabled() {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.ORGANIZATION_SUBSCRIPTION_NOT_ENABLED,
                    )
                    .into());
                }

                let Some(authorize) = sub_opts.and_then(|s| s.authorize_reference.as_ref()) else {
                    ctx.context.logger.error(
                        "Organization subscriptions require authorizeReference to be defined in your stripe plugin config.",
                        &[],
                    );
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.AUTHORIZE_REFERENCE_REQUIRED,
                    )
                    .into());
                };

                let active_org_id = session
                    .session
                    .additional_fields
                    .get("activeOrganizationId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());

                let Some(reference_id) = explicit_reference_id.or(active_org_id) else {
                    return Err(ApiError::from(
                        StatusCode::BAD_REQUEST,
                        STRIPE_ERROR_CODES.ORGANIZATION_REFERENCE_ID_REQUIRED,
                    )
                    .into());
                };

                let ref_id = reference_id.to_owned();
                let is_authorized = authorize(AuthorizeReferenceArgs {
                    user: session.user,
                    session: session.session,
                    reference_id: ref_id.clone(),
                    action,
                    ctx: ctx.endpoint.clone(),
                })
                .await?;

                if !is_authorized {
                    return Err(ApiError::from(
                        StatusCode::UNAUTHORIZED,
                        STRIPE_ERROR_CODES.UNAUTHORIZED,
                    )
                    .into());
                }

                set_resolved_reference(ResolvedReference {
                    reference_id: ref_id,
                    customer_type: CustomerType::Organization,
                })
                .await?;

                return Ok(MiddlewareOutcome::Continue);
            }

            let reference_id = explicit_reference_id.unwrap_or(&session.user.id);
            if explicit_reference_id.is_none()
                || explicit_reference_id == Some(session.user.id.as_str())
            {
                set_resolved_reference(ResolvedReference {
                    reference_id: reference_id.to_owned(),
                    customer_type: CustomerType::User,
                })
                .await?;
                return Ok(MiddlewareOutcome::Continue);
            }

            let Some(authorize) = sub_opts.and_then(|s| s.authorize_reference.as_ref()) else {
                ctx.context.logger.error(
                    "Passing referenceId into a subscription action isn't allowed if subscription.authorizeReference isn't defined in your stripe plugin config.",
                    &[],
                );
                return Err(ApiError::from(
                    StatusCode::BAD_REQUEST,
                    STRIPE_ERROR_CODES.REFERENCE_ID_NOT_ALLOWED,
                )
                .into());
            };

            let ref_id = reference_id.to_owned();
            let is_authorized = authorize(AuthorizeReferenceArgs {
                user: session.user,
                session: session.session,
                reference_id: ref_id.clone(),
                action,
                ctx: ctx.endpoint.clone(),
            })
            .await?;

            if !is_authorized {
                return Err(ApiError::from(
                    StatusCode::UNAUTHORIZED,
                    STRIPE_ERROR_CODES.UNAUTHORIZED,
                )
                .into());
            }

            set_resolved_reference(ResolvedReference {
                reference_id: ref_id,
                customer_type: CustomerType::User,
            })
            .await?;

            Ok(MiddlewareOutcome::Continue)
        })
    })
}

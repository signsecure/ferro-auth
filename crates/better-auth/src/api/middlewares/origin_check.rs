//! Protects against cross-site request forgery and open redirects.

use std::sync::atomic::{AtomicBool, Ordering};

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, AuthRequest, HookEndpointContext, MiddlewareOutcome,
    SkipOriginCheck, TrustedOrigins,
};
use better_auth_utils::matches_origin_pattern;
use better_auth_utils::url::{get_base_url, get_origin};
use http::header::{COOKIE, ORIGIN, REFERER};
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};

use crate::api::request_path::RequestPath;
use crate::context::helpers::{base_path, request_source, url_error};

fn forbidden(error: RawError) -> ApiError {
    ApiError::from(StatusCode::FORBIDDEN, error)
}

/// Disabling the origin check used to disable the CSRF check too. That stays so
/// until the latter is set explicitly.
fn skips_csrf_for_compatibility(ctx: &AuthEndpointContext) -> bool {
    let context = &ctx.context;
    context.skip_origin_check == SkipOriginCheck::All(true)
        && context.options.advanced.disable_csrf_check.is_none()
}

fn skips_origin_check(ctx: &AuthEndpointContext) -> bool {
    let paths = match &ctx.context.skip_origin_check {
        SkipOriginCheck::All(skip) => return *skip,
        SkipOriginCheck::Paths(paths) => paths,
    };
    let (Some(request), Ok(base_url)) = (&ctx.request, url::Url::parse(&ctx.context.base_url))
    else {
        return false;
    };
    let path = RequestPath::of(request, base_url.path());
    let path = path.normalized();
    // Only the path itself and those below it, so that `/public/data` does not
    // also exempt `/public/database`.
    paths.iter().any(|skipped| {
        let rest = path.strip_prefix(skipped.trim_end_matches('/'));
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn log_untrusted(ctx: &AuthEndpointContext, label: &str, url: &str, trusted: &[String]) {
    let logger = &ctx.context.logger;
    logger.error(&format!("Invalid {label}: {url}"), &[]);
    logger.info(
        &format!("If it's a valid URL, please add {url} to trustedOrigins in your auth config\n"),
        &[format!("Current list of trustedOrigins: {}", trusted.join(",")).into()],
    );
}

fn validate_url(ctx: &AuthEndpointContext, label: &str, url: &str) -> Result<()> {
    if url.is_empty() || ctx.context.is_trusted_origin(url, true) {
        return Ok(());
    }
    log_untrusted(ctx, label, url, &ctx.context.trusted_origins);
    Err(forbidden(match label {
        "redirectURL" => BASE_ERROR_CODES.INVALID_REDIRECT_URL,
        "errorCallbackURL" => BASE_ERROR_CODES.INVALID_ERROR_CALLBACK_URL,
        "newUserCallbackURL" => BASE_ERROR_CODES.INVALID_NEW_USER_CALLBACK_URL,
        _ => BASE_ERROR_CODES.INVALID_CALLBACK_URL,
    })
    .into())
}

/// Whether a value counts as given. Empty and false ones do not.
fn is_given(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => false,
        Value::String(text) => !text.is_empty(),
        Value::Number(number) => number.as_f64() != Some(0.0),
        _ => true,
    }
}

/// Checks a value that was not validated yet.
fn validate_raw_url(ctx: &AuthEndpointContext, label: &str, value: Option<&Value>) -> Result<()> {
    match value.filter(|value| is_given(value)) {
        None => Ok(()),
        Some(Value::String(url)) => validate_url(ctx, label, url),
        Some(_) => Err(ApiError::with_message(
            StatusCode::BAD_REQUEST,
            format!("Invalid {label}: expected a string"),
        )
        .into()),
    }
}

/// Checks the origin of requests that change something, and the URLs they
/// redirect to. The router runs it for every request.
pub fn origin_check_middleware() -> AuthMiddleware {
    AsyncCallback::from_async(|ctx: HookEndpointContext| async move {
        let Some(request) = &ctx.request else {
            return Ok(MiddlewareOutcome::Continue);
        };
        if [Method::GET, Method::OPTIONS, Method::HEAD].contains(request.method()) {
            return Ok(MiddlewareOutcome::Continue);
        }
        validate_origin(&ctx, false).await?;
        if skips_origin_check(&ctx) {
            return Ok(MiddlewareOutcome::Continue);
        }
        let body = |name: &str| ctx.body.get(name);
        let callback = body("callbackURL").filter(|value| is_given(value));
        let callback = callback.or_else(|| ctx.query.get("callbackURL"));
        validate_raw_url(&ctx, "callbackURL", callback)?;
        validate_raw_url(&ctx, "redirectURL", body("redirectTo"))?;
        validate_raw_url(&ctx, "errorCallbackURL", body("errorCallbackURL"))?;
        validate_raw_url(&ctx, "newUserCallbackURL", body("newUserCallbackURL"))?;
        Ok(MiddlewareOutcome::Continue)
    })
}

/// Checks URLs that an endpoint redirects to, however the request carries them.
pub fn origin_check<F>(get_urls: F) -> AuthMiddleware
where
    F: Fn(&AuthEndpointContext) -> Vec<String> + Send + Sync + 'static,
{
    let get_urls = std::sync::Arc::new(get_urls);
    AsyncCallback::from_async(move |ctx: HookEndpointContext| {
        let get_urls = get_urls.clone();
        async move {
            if ctx.request.is_some() && !skips_origin_check(&ctx) {
                for url in get_urls(&ctx) {
                    validate_url(&ctx, "callbackURL", &url)?;
                }
            }
            Ok(MiddlewareOutcome::Continue)
        }
    })
}

fn header<'a>(headers: &'a HeaderMap, name: &http::HeaderName) -> Option<&'a str> {
    let value = headers.get(name)?.to_str().ok()?;
    (!value.is_empty()).then_some(value)
}

fn infer_origin(ctx: &AuthEndpointContext, request: &AuthRequest) -> Result<Option<String>> {
    let options = &ctx.context.options;
    let base_url = get_base_url(
        None,
        Some(base_path(options)),
        Some(&request_source(request)),
        false,
        options.advanced.trusted_proxy_headers == Some(true),
    )
    .map_err(url_error)?;
    Ok(base_url.as_deref().and_then(get_origin))
}

/// Whether an instance logged that the options depend on each other.
#[derive(Debug, Default)]
pub(crate) struct CouplingWarning(AtomicBool);

fn warn_about_coupling(ctx: &AuthEndpointContext) {
    let warned = ctx
        .context
        .extensions
        .get::<CouplingWarning>()
        .unwrap_or_default();
    if ctx.context.options.advanced.disable_origin_check == Some(true)
        && !warned.0.swap(true, Ordering::Relaxed)
    {
        ctx.context.logger.warn("[Deprecation] disableOriginCheck: true currently also disables CSRF checks. In a future version, disableOriginCheck will ONLY disable URL validation. To keep CSRF disabled, add disableCSRFCheck: true to your config.", &[]);
    }
}

/// Compares the origin of a request with the trusted ones. Requests without
/// cookies carry no authority, so they pass unless `force` is set.
async fn validate_origin(ctx: &AuthEndpointContext, force: bool) -> Result<()> {
    let Some(request) = &ctx.request else {
        return Ok(());
    };
    let headers = request.headers();
    if ctx.context.skip_csrf_check {
        return Ok(());
    }
    if skips_csrf_for_compatibility(ctx) {
        warn_about_coupling(ctx);
        return Ok(());
    }
    if skips_origin_check(ctx) || !(force || headers.contains_key(COOKIE)) {
        return Ok(());
    }

    let origin = header(headers, &ORIGIN);
    // A same-origin form with the referrer policy `no-referrer` sends
    // `Origin: null`. Fetch metadata then vouches for the request's own origin.
    let is_same_origin = headers
        .get("sec-fetch-site")
        .is_some_and(|site| site == "same-origin");
    let inferred = if origin == Some("null") && is_same_origin {
        infer_origin(ctx, request)?
    } else {
        None
    };
    let origin = inferred
        .as_deref()
        .or(origin)
        .or_else(|| header(headers, &REFERER));
    let Some(origin) = origin.filter(|origin| *origin != "null") else {
        return Err(forbidden(BASE_ERROR_CODES.MISSING_OR_NULL_ORIGIN).into());
    };

    let mut trusted = ctx.context.trusted_origins.clone();
    if let Some(TrustedOrigins::Dynamic(resolve)) = &ctx.context.options.trusted_origins {
        trusted.extend(resolve(Some(request.clone())).await?);
        trusted.retain(|origin| !origin.is_empty());
    }
    if trusted
        .iter()
        .any(|pattern| matches_origin_pattern(origin, pattern, None))
    {
        return Ok(());
    }
    log_untrusted(ctx, "origin", origin, &trusted);
    Err(forbidden(BASE_ERROR_CODES.INVALID_ORIGIN).into())
}

/// Protects endpoints that sign in. The client has no cookies then, so fetch
/// metadata tells whether another site sent the request.
pub fn form_csrf_middleware() -> AuthMiddleware {
    AsyncCallback::from_async(|ctx: HookEndpointContext| async move {
        validate_form_csrf(&ctx).await?;
        Ok(MiddlewareOutcome::Continue)
    })
}

async fn validate_form_csrf(ctx: &AuthEndpointContext) -> Result<()> {
    let Some(request) = &ctx.request else {
        return Ok(());
    };
    if ctx.context.skip_csrf_check || skips_csrf_for_compatibility(ctx) {
        return Ok(());
    }
    let headers = request.headers();
    if headers.contains_key(COOKIE) {
        return validate_origin(ctx, false).await;
    }
    let metadata = ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]
        .map(|name| headers.get(name).and_then(|value| value.to_str().ok()));
    let has_metadata = metadata
        .iter()
        .flatten()
        .any(|value| !value.trim().is_empty());
    if has_metadata {
        let [site, mode, dest] = metadata;
        if site == Some("cross-site") && mode == Some("navigate") {
            ctx.context.logger.error(
                "Blocked cross-site navigation login attempt (CSRF protection)",
                &[json!({
                    "secFetchSite": site,
                    "secFetchMode": mode,
                    "secFetchDest": dest,
                })
                .into()],
            );
            return Err(forbidden(BASE_ERROR_CODES.CROSS_SITE_NAVIGATION_LOGIN_BLOCKED).into());
        }
        return validate_origin(ctx, true).await;
    }
    // Clients that are not browsers send neither, and carry no ambient
    // authority to abuse.
    if header(headers, &ORIGIN).is_some() || header(headers, &REFERER).is_some() {
        return validate_origin(ctx, true).await;
    }
    Ok(())
}

//! Signing requests in with an `Authorization` header.

use std::collections::BTreeSet;

use better_auth_core::error::{Error, Result};
use better_auth_core::types::{
    AsyncCallback, Callback, EndpointContextPatch, HookEndpointContext, MiddlewareOutcome, Plugin,
    PluginHook, PluginHooks,
};
use better_auth_crypto::cookies::{parse_set_cookie_header, set_request_cookie, sign_cookie_value};
use http::header::{ACCESS_CONTROL_EXPOSE_HEADERS, AUTHORIZATION, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue};
use percent_encoding::percent_decode_str;

const SCHEME: &str = "bearer ";
const SET_AUTH_TOKEN: &str = "set-auth-token";

/// Accepts the session token as a bearer token, and returns new ones in the
/// header `set-auth-token`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Bearer {
    /// Refuses tokens without a signature.
    pub require_signature: bool,
}

fn authorization(ctx: &HookEndpointContext) -> Option<&str> {
    let from = |headers: &HeaderMap| headers.contains_key(AUTHORIZATION);
    let request = ctx.request.as_ref().map(|request| request.headers());
    let headers = request
        .filter(|headers| from(headers))
        .unwrap_or(&ctx.headers);
    headers.get(AUTHORIZATION)?.to_str().ok()
}

impl Bearer {
    fn authenticate(self, ctx: &HookEndpointContext) -> Option<HeaderMap> {
        let header = authorization(ctx)?;
        let scheme = header.get(..SCHEME.len())?;
        let token = header[SCHEME.len()..].trim();
        if !scheme.eq_ignore_ascii_case(SCHEME) || token.is_empty() {
            return None;
        }
        let key = ctx.context.secret.0.as_str().into();
        let signed = if token.contains('.') {
            match percent_decode_str(token).decode_utf8() {
                Ok(token) => token.into_owned(),
                Err(_) => token.to_owned(),
            }
        } else if self.require_signature {
            return None;
        } else {
            sign_cookie_value(token, &key).ok()?
        };
        better_auth_crypto::cookies::verify_signed_cookie_value(&signed, &key)?;
        let request = ctx.request.as_ref().map(|request| request.headers());
        let mut headers = request.unwrap_or(&ctx.headers).clone();
        let cookie = &ctx.context.auth_cookies.session_token.name;
        set_request_cookie(&mut headers, cookie, &signed);
        Some(headers)
    }
}

fn expose_token(ctx: &HookEndpointContext) -> Result<()> {
    let Some(headers) = &ctx.response_headers else {
        return Ok(());
    };
    let cookie = &ctx.context.auth_cookies.session_token.name;
    let set_cookies = headers.get_all(SET_COOKIE).iter();
    let token = set_cookies
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| parse_set_cookie_header(value).shift_remove(cookie))
        .next_back()
        .filter(|cookie| !cookie.value.is_empty() && cookie.max_age != Some(0));
    let Some(token) = token else {
        return Ok(());
    };
    let exposed = headers.get(ACCESS_CONTROL_EXPOSE_HEADERS);
    let exposed = exposed
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let mut exposed: BTreeSet<&str> = exposed.split(',').map(str::trim).collect();
    exposed.remove("");
    exposed.insert(SET_AUTH_TOKEN);
    let exposed = exposed.into_iter().collect::<Vec<_>>().join(", ");
    let value = |text: String| HeaderValue::try_from(text).map_err(Error::other);
    ctx.set_header(HeaderName::from_static(SET_AUTH_TOKEN), value(token.value)?);
    ctx.set_header(ACCESS_CONTROL_EXPOSE_HEADERS, value(exposed)?);
    Ok(())
}

impl Plugin for Bearer {
    fn id(&self) -> &str {
        "bearer"
    }

    fn hooks(&self) -> PluginHooks {
        let bearer = *self;
        let before = PluginHook {
            matcher: Callback(std::sync::Arc::new(|ctx: &HookEndpointContext| {
                authorization(ctx).is_some()
            })),
            handler: AsyncCallback::from_async(move |ctx: HookEndpointContext| async move {
                Ok(match bearer.authenticate(&ctx) {
                    Some(headers) => MiddlewareOutcome::Patch(Box::new(EndpointContextPatch {
                        headers: Some(headers),
                        ..Default::default()
                    })),
                    None => MiddlewareOutcome::Continue,
                })
            }),
        };
        let after = PluginHook {
            matcher: Callback(std::sync::Arc::new(|_: &HookEndpointContext| true)),
            handler: AsyncCallback::from_async(|ctx: HookEndpointContext| async move {
                expose_token(&ctx)?;
                Ok(MiddlewareOutcome::Continue)
            }),
        };
        PluginHooks {
            before: vec![before],
            after: vec![after],
        }
    }
}

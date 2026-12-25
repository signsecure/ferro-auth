//! Cookies of the OAuth flow.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{self as core, Account, AuthContext, BaseUrlConfig, CookieOptions};
use better_auth_crypto::SecretKey;
use better_auth_crypto::cookies::{
    BetterAuthCookie, CookieAttributes, CookieConfig, CookieSource, create_cookie_factory,
    expire_cookie, get_cookie, get_signed_cookie, serialize_set_cookie, set_account_cookie,
    sign_cookie_value,
};
use http::header::SET_COOKIE;
use http::{HeaderMap, HeaderValue};

use super::utils::secret_key;

fn attributes(options: &CookieOptions) -> CookieAttributes {
    CookieAttributes {
        max_age: options.max_age,
        expires: options.expires,
        domain: options.domain.clone(),
        path: options.path.clone(),
        secure: options.secure,
        http_only: options.http_only,
        partitioned: options.partitioned,
        same_site: options
            .same_site
            .map(|same_site| same_site.as_str().to_ascii_lowercase()),
        ..Default::default()
    }
}

fn convert(cookie: &core::BetterAuthCookie) -> BetterAuthCookie {
    BetterAuthCookie {
        name: cookie.name.clone(),
        attributes: attributes(&cookie.attributes),
    }
}

/// The cookie settings of the options, for contexts created without
/// [`create_auth_cookie`](AuthContext::create_auth_cookie).
fn cookie_config(context: &AuthContext) -> CookieConfig {
    let advanced = &context.options.advanced;
    let cross_domain = advanced.cross_sub_domain_cookies.as_ref();
    CookieConfig {
        base_url: match &context.options.base_url {
            Some(BaseUrlConfig::Static(url)) => Some(url.clone()),
            _ => Some(context.base_url.clone()),
        },
        use_secure_cookies: advanced.use_secure_cookies,
        cross_subdomain_cookies: cross_domain.is_some_and(|cookies| cookies.enabled),
        domain: cross_domain.and_then(|cookies| cookies.domain.clone()),
        cookie_prefix: advanced.cookie_prefix.clone(),
        default_cookie_attributes: advanced
            .default_cookie_attributes
            .as_ref()
            .map(attributes)
            .unwrap_or_default(),
        cookies: advanced
            .cookies
            .iter()
            .map(|(kind, cookie)| {
                let cookie = BetterAuthCookie {
                    name: cookie.name.clone().unwrap_or_default(),
                    attributes: cookie
                        .attributes
                        .as_ref()
                        .map(attributes)
                        .unwrap_or_default(),
                };
                (kind.clone(), cookie)
            })
            .collect(),
        ..Default::default()
    }
}

/// The name and attributes of the cookie `kind`.
pub(super) fn auth_cookie(
    context: &AuthContext,
    kind: &str,
    max_age: Option<i64>,
) -> Result<BetterAuthCookie> {
    if let Some(create) = &context.create_auth_cookie {
        let options = CookieOptions {
            max_age,
            ..Default::default()
        };
        return Ok(convert(&create(kind, Some(&options))));
    }
    let factory = create_cookie_factory(cookie_config(context)).map_err(Error::other)?;
    let overrides = CookieAttributes {
        max_age,
        ..Default::default()
    };
    Ok(factory.create(kind, overrides))
}

pub(super) fn set_cookie(
    ctx: &AuthEndpointContext,
    cookie: &BetterAuthCookie,
    value: &str,
) -> Result<()> {
    let header =
        serialize_set_cookie(&cookie.name, value, &cookie.attributes).map_err(Error::other)?;
    let mut header = HeaderValue::try_from(header).map_err(Error::other)?;
    header.set_sensitive(true);
    ctx.append_header(SET_COOKIE, header);
    Ok(())
}

/// The key that signs cookies, the same as for every other signed cookie of the
/// instance. Versioned secrets only encrypt data, so a cookie that was set
/// before a rotation still verifies after it.
fn signing_key(context: &AuthContext) -> SecretKey {
    SecretKey::Single(context.secret.0.clone())
}

pub(super) fn set_signed(
    ctx: &AuthEndpointContext,
    cookie: &BetterAuthCookie,
    value: &str,
) -> Result<()> {
    let key = signing_key(&ctx.context);
    let signed = sign_cookie_value(value, &key).map_err(Error::other)?;
    set_cookie(ctx, cookie, &signed)
}

pub(super) fn read(ctx: &AuthEndpointContext, cookie: &BetterAuthCookie) -> Option<String> {
    get_cookie(&ctx.headers, &cookie.name).filter(|value| !value.is_empty())
}

pub(super) fn read_signed(ctx: &AuthEndpointContext, cookie: &BetterAuthCookie) -> Option<String> {
    let key = signing_key(&ctx.context);
    get_signed_cookie(&ctx.headers, &cookie.name, &key)
}

fn append_all(ctx: &AuthEndpointContext, headers: &HeaderMap) {
    for header in headers.get_all(SET_COOKIE) {
        ctx.append_header(SET_COOKIE, header.clone());
    }
}

pub(super) fn expire(ctx: &AuthEndpointContext, cookie: &BetterAuthCookie) -> Result<()> {
    let mut headers = HeaderMap::new();
    expire_cookie(&mut headers, cookie).map_err(Error::other)?;
    append_all(ctx, &headers);
    Ok(())
}

/// Stores an account in the encrypted account cookie.
pub(super) fn store_account(ctx: &AuthEndpointContext, account: &Account) -> Result<()> {
    let context = &ctx.context;
    let configured = &context.auth_cookies.account_data;
    let cookie = if configured.name.is_empty() {
        auth_cookie(context, "account_data", None)?
    } else {
        convert(configured)
    };
    let mut headers = HeaderMap::new();
    set_account_cookie(
        &mut headers,
        &ctx.headers.cookie_header(),
        &cookie,
        &secret_key(context),
        &serde_json::to_value(account)?,
    )
    .map_err(Error::other)?;
    append_all(ctx, &headers);
    Ok(())
}

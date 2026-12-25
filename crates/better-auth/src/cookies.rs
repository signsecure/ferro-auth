//! Cookies of the auth instance.
//!
//! The cookie format lives in `better-auth-crypto`; this module applies it to
//! the types of `better-auth-core` and writes to the response of an endpoint.

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::env::Logger;
use better_auth_core::error::{BetterAuthError, Error, Result};
use better_auth_core::types::{
    self as core, AuthContext, BaseUrlConfig, BetterAuthOptions, Callback, CookieCachePayload,
    CookieCacheStrategy, CookieCacheVersion, CookieOptions, SameSite, SessionWithUser,
};
use better_auth_crypto::cookies::{
    self as crypto, CacheOptions, CacheStrategy, CookieAttributes, CookieConfig, CookieSource,
    CookieStore,
};
use better_auth_crypto::{CryptoError, SecretConfig, SecretKey};
use http::header::SET_COOKIE;
use http::{HeaderMap, HeaderValue};
use serde_json::Value;

use crate::api::state::is_session_outside_store;
use crate::context::store_capabilities::should_bind_account_cookie_to_session_user;
use crate::db::{parse_user_output, visible_session_fields};

pub use better_auth_crypto::cookies::{
    SECURE_COOKIE_PREFIX, apply_set_cookies, get_session_cookie, parse_cookies,
    parse_set_cookie_header, set_cookie_to_header, set_request_cookie, split_set_cookie_header,
};

fn crypto_error(error: CryptoError) -> Error {
    match error {
        CryptoError::Config(message) => BetterAuthError::new(message).into(),
        error => Error::other(error),
    }
}

/// The secret, with the older versions that still decrypt data.
pub fn secret_key(context: &AuthContext) -> SecretKey {
    match &context.secret_config {
        Some(config) => SecretKey::Rotated(SecretConfig {
            keys: config.keys.clone(),
            current_version: config.current_version,
            legacy_secret: config.legacy_secret.clone(),
        }),
        None => SecretKey::Single(context.secret.0.clone()),
    }
}

/// The key that signs cookies. Older versions of the secret do not verify them.
fn signing_key(context: &AuthContext) -> SecretKey {
    SecretKey::Single(context.secret.0.clone())
}

/// Converts cookie options to the attributes the cookie writer takes.
pub fn to_attributes(options: &CookieOptions) -> CookieAttributes {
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

fn to_options(attributes: &CookieAttributes) -> CookieOptions {
    CookieOptions {
        domain: attributes.domain.clone(),
        expires: attributes.expires,
        http_only: attributes.http_only,
        max_age: attributes.max_age,
        path: attributes.path.clone(),
        secure: attributes.secure,
        same_site: attributes.same_site.as_deref().and_then(|same_site| {
            match same_site.to_ascii_lowercase().as_str() {
                "strict" => Some(SameSite::Strict),
                "lax" => Some(SameSite::Lax),
                "none" => Some(SameSite::None),
                _ => None,
            }
        }),
        partitioned: attributes.partitioned,
        prefix: None,
    }
}

fn to_crypto(cookie: &core::BetterAuthCookie) -> crypto::BetterAuthCookie {
    crypto::BetterAuthCookie {
        name: cookie.name.clone(),
        attributes: to_attributes(&cookie.attributes),
    }
}

fn to_core(cookie: &crypto::BetterAuthCookie) -> core::BetterAuthCookie {
    core::BetterAuthCookie {
        name: cookie.name.clone(),
        attributes: to_options(&cookie.attributes),
    }
}

fn all_to_crypto(cookies: &core::BetterAuthCookies) -> crypto::BetterAuthCookies {
    crypto::BetterAuthCookies {
        session_token: to_crypto(&cookies.session_token),
        session_data: to_crypto(&cookies.session_data),
        account_data: to_crypto(&cookies.account_data),
        dont_remember_token: to_crypto(&cookies.dont_remember_token),
    }
}

fn cookie_config(options: &BetterAuthOptions, production: bool) -> CookieConfig {
    let advanced = &options.advanced;
    let cross_domain = advanced.cross_sub_domain_cookies.as_ref();
    let attributes =
        |options: &Option<CookieOptions>| options.as_ref().map(to_attributes).unwrap_or_default();
    CookieConfig {
        base_url: match &options.base_url {
            Some(BaseUrlConfig::Static(url)) => Some(url.clone()),
            _ => None,
        },
        dynamic_protocol: match &options.base_url {
            Some(BaseUrlConfig::Dynamic(config)) => Some(match config.protocol {
                Some(core::BaseUrlProtocol::Http) => "http".into(),
                Some(core::BaseUrlProtocol::Https) => "https".into(),
                _ => "auto".into(),
            }),
            _ => None,
        },
        use_secure_cookies: advanced.use_secure_cookies,
        production: Some(production),
        cross_subdomain_cookies: cross_domain.is_some_and(|cookies| cookies.enabled),
        domain: cross_domain.and_then(|cookies| cookies.domain.clone()),
        cookie_prefix: advanced.cookie_prefix.clone(),
        default_cookie_attributes: attributes(&advanced.default_cookie_attributes),
        cookies: advanced
            .cookies
            .iter()
            .map(|(kind, cookie)| {
                let cookie = crypto::BetterAuthCookie {
                    name: cookie.name.clone().unwrap_or_default(),
                    attributes: attributes(&cookie.attributes),
                };
                (kind.clone(), cookie)
            })
            .collect(),
        session_expires_in: options.session.expires_in,
        cache_max_age: options.session.cookie_cache.max_age,
    }
}

/// The cookies of an instance with these options.
///
/// # Errors
///
/// Fails when cross-subdomain cookies are enabled without a known domain.
pub fn get_cookies(
    options: &BetterAuthOptions,
    production: bool,
) -> Result<core::BetterAuthCookies> {
    let cookies = crypto::get_cookies(&cookie_config(options, production)).map_err(crypto_error)?;
    Ok(core::BetterAuthCookies {
        session_token: to_core(&cookies.session_token),
        session_data: to_core(&cookies.session_data),
        account_data: to_core(&cookies.account_data),
        dont_remember_token: to_core(&cookies.dont_remember_token),
    })
}

/// A function that creates further cookies in the style of the instance.
///
/// # Errors
///
/// Fails like [`get_cookies`].
pub fn create_cookie_getter(
    options: &BetterAuthOptions,
    production: bool,
) -> Result<core::CreateAuthCookie> {
    let factory =
        crypto::create_cookie_factory(cookie_config(options, production)).map_err(crypto_error)?;
    Ok(Callback(Arc::new(
        move |kind: &str, overrides: Option<&CookieOptions>| {
            to_core(&factory.create(kind, overrides.map(to_attributes).unwrap_or_default()))
        },
    )))
}

fn sensitive(value: String) -> Result<HeaderValue> {
    let mut value = HeaderValue::try_from(value).map_err(Error::other)?;
    value.set_sensitive(true);
    Ok(value)
}

/// Adds a cookie to the response.
///
/// # Errors
///
/// Fails when the name or an attribute is invalid.
pub fn set_cookie(
    ctx: &AuthEndpointContext,
    cookie: &core::BetterAuthCookie,
    value: &str,
) -> Result<()> {
    let attributes = to_attributes(&cookie.attributes);
    let header =
        crypto::serialize_set_cookie(&cookie.name, value, &attributes).map_err(crypto_error)?;
    ctx.append_header(SET_COOKIE, sensitive(header)?);
    Ok(())
}

/// Adds a signed cookie to the response.
///
/// # Errors
///
/// Fails like [`set_cookie`].
pub fn set_signed_cookie(
    ctx: &AuthEndpointContext,
    cookie: &core::BetterAuthCookie,
    value: &str,
) -> Result<()> {
    let signed =
        crypto::sign_cookie_value(value, &signing_key(&ctx.context)).map_err(crypto_error)?;
    set_cookie(ctx, cookie, &signed)
}

/// Reads a signed cookie of the request. Returns `None` when it is missing or
/// its signature is wrong.
pub fn get_signed_cookie(ctx: &AuthEndpointContext, name: &str) -> Option<String> {
    crypto::get_signed_cookie(&ctx.headers, name, &signing_key(&ctx.context))
}

/// Edits the response headers with a function of the crypto crate, which works
/// on a plain header map.
fn edit_cookies(
    ctx: &AuthEndpointContext,
    edit: impl FnOnce(&mut HeaderMap, &str) -> std::result::Result<(), CryptoError>,
) -> Result<()> {
    let mut headers = HeaderMap::new();
    for value in ctx.response_headers().get_all(SET_COOKIE) {
        headers.append(SET_COOKIE, value.clone());
    }
    edit(&mut headers, &ctx.headers.cookie_header()).map_err(crypto_error)?;
    replace_cookies(ctx, &headers);
    Ok(())
}

/// Makes the cookies of `headers` those of the response.
fn replace_cookies(ctx: &AuthEndpointContext, headers: &HeaderMap) {
    let mut values = headers
        .get_all(SET_COOKIE)
        .iter()
        .cloned()
        .map(|mut value| {
            value.set_sensitive(true);
            value
        });
    if let Some(first) = values.next() {
        ctx.set_header(SET_COOKIE, first);
        values.for_each(|value| ctx.append_header(SET_COOKIE, value));
    }
}

/// Expires a cookie, and drops values the response set for it before, so that
/// a session that was set and then withdrawn does not leak.
///
/// # Errors
///
/// Fails when the name or an attribute is invalid.
pub fn expire_cookie(ctx: &AuthEndpointContext, cookie: &core::BetterAuthCookie) -> Result<()> {
    let cookie = to_crypto(cookie);
    edit_cookies(ctx, |headers, _| crypto::expire_cookie(headers, &cookie))
}

/// Expires the chunks of the cookie cache the client sent.
pub(crate) fn clean_session_chunks(ctx: &AuthEndpointContext) -> Result<()> {
    let cookie = to_crypto(&ctx.context.auth_cookies.session_data);
    edit_cookies(ctx, |headers, request| {
        for chunk in CookieStore::new(&cookie, request).clean() {
            chunk.append_to(headers)?;
        }
        Ok(())
    })
}

/// Expires every cookie that belongs to the session.
///
/// # Errors
///
/// Fails when a cookie is configured with an invalid name or attribute.
pub fn delete_session_cookie(ctx: &AuthEndpointContext, skip_dont_remember_me: bool) -> Result<()> {
    let context = &ctx.context;
    let cookies = all_to_crypto(&context.auth_cookies);
    let deletes_account = context.options.account.store_account_cookie == Some(true);
    let keeps_state = context.oauth_config.store_state_strategy == core::StoreStateStrategy::Cookie;
    let state = context
        .create_auth_cookie
        .as_ref()
        .filter(|_| keeps_state)
        .map(|create| to_crypto(&create("oauth_state", None)));
    edit_cookies(ctx, |headers, request| {
        crypto::delete_session_cookie(
            headers,
            request,
            &cookies,
            deletes_account,
            skip_dont_remember_me,
            state.as_ref(),
        )
    })
}

/// The account cookie of the request.
pub fn get_account_cookie(ctx: &AuthEndpointContext) -> Option<core::Account> {
    let account = crypto::get_account_cookie(
        &ctx.headers.cookie_header(),
        &to_crypto(&ctx.context.auth_cookies.account_data),
        &secret_key(&ctx.context),
    )?;
    serde_json::from_value(account).ok()
}

/// Stores an account in the encrypted account cookie.
///
/// # Errors
///
/// Fails when the cookie is configured with an invalid name or attribute.
pub fn set_account_cookie(ctx: &AuthEndpointContext, account: &core::Account) -> Result<()> {
    let cookie = to_crypto(&ctx.context.auth_cookies.account_data);
    let key = secret_key(&ctx.context);
    let account = serde_json::to_value(account)?;
    edit_cookies(ctx, |headers, request| {
        crypto::set_account_cookie(headers, request, &cookie, &key, &account)
    })
}

/// The cookie cache of the request, joined from its chunks.
pub fn get_session_data_cookie(ctx: &AuthEndpointContext) -> Option<String> {
    crypto::get_chunked_cookie(&ctx.headers, &ctx.context.auth_cookies.session_data.name)
}

fn strategy(ctx: &AuthEndpointContext) -> CacheStrategy {
    match ctx.context.options.session.cookie_cache.strategy {
        None | Some(CookieCacheStrategy::Compact) => CacheStrategy::Compact,
        Some(CookieCacheStrategy::Jwt) => CacheStrategy::Jwt,
        Some(CookieCacheStrategy::Jwe) => CacheStrategy::Jwe,
    }
}

/// The version the cookie cache of a session must have.
pub(crate) async fn cache_version(
    ctx: &AuthEndpointContext,
    session: &SessionWithUser,
) -> Result<String> {
    match &ctx.context.options.session.cookie_cache.version {
        Some(CookieCacheVersion::Static(version)) if !version.is_empty() => Ok(version.clone()),
        Some(CookieCacheVersion::Dynamic(version)) => {
            version((session.session.clone(), session.user.clone())).await
        }
        _ => Ok("1".into()),
    }
}

fn warner(logger: &Logger) -> impl Fn(&str) + Send + Sync + '_ {
    |message| logger.warn(message, &[])
}

/// A decoded cookie cache.
#[derive(Debug, Clone)]
pub struct DecodedCookieCache {
    /// The cached session and user.
    pub payload: CookieCachePayload,
    /// When the cache expires, in milliseconds since the Unix epoch.
    pub expires_at: i64,
}

/// Verifies a cookie cache value. Returns `None` when it is invalid.
///
/// # Errors
///
/// Fails when a custom signer fails.
pub async fn decode_cookie_cache(
    ctx: &AuthEndpointContext,
    value: &str,
) -> Result<Option<DecodedCookieCache>> {
    let strategy = strategy(ctx);
    if strategy == CacheStrategy::Jwt
        && let Some(signer) = &ctx.context.session_config.cookie_cache_signer
    {
        let verified = signer.verify(ctx, value).await?;
        return Ok(verified.map(|verified| DecodedCookieCache {
            payload: verified.payload,
            expires_at: verified.expires_at,
        }));
    }
    let key = secret_key(&ctx.context);
    let warn = warner(&ctx.context.logger);
    let options = CacheOptions {
        strategy,
        secret: Some(&key),
        warn: Some(&warn),
        ..Default::default()
    };
    let decoded = crypto::decode_cookie_cache(value, &options).map_err(crypto_error)?;
    Ok(decoded.and_then(|decoded| {
        Some(DecodedCookieCache {
            payload: serde_json::from_value(decoded.payload).ok()?,
            expires_at: decoded.expires_at,
        })
    }))
}

/// Writes the cookie cache, if it is enabled.
///
/// # Errors
///
/// Fails when the version function, a custom signer, or the encoding fails.
pub async fn set_cookie_cache(
    ctx: &AuthEndpointContext,
    session: &SessionWithUser,
    dont_remember_me: bool,
) -> Result<()> {
    let context = &ctx.context;
    if context.options.session.cookie_cache.enabled != Some(true)
        || is_session_outside_store(&session.session.token).await
    {
        return Ok(());
    }
    let version = cache_version(ctx, session).await?;
    let session_json =
        Value::from_iter(visible_session_fields(&context.options, &session.session)?);
    let user_json = parse_user_output(&context.options, &session.user)?;
    let mut cookie = to_crypto(&context.auth_cookies.session_data);
    if dont_remember_me {
        cookie.attributes.max_age = None;
    }
    let max_age = cookie.attributes.max_age;
    let key = secret_key(context);

    let strategy = strategy(ctx);
    let signer = context
        .session_config
        .cookie_cache_signer
        .as_ref()
        .filter(|_| strategy == CacheStrategy::Jwt);
    let options = CacheOptions {
        strategy,
        secret: Some(&key),
        version: Some(version),
        max_age,
        dont_remember_me: Some(dont_remember_me),
        ..Default::default()
    };
    let payload =
        crypto::cache_payload(&session_json, &user_json, &options).map_err(crypto_error)?;
    let value = match signer {
        Some(signer) => {
            let payload = serde_json::from_value(payload)?;
            let expires_in = max_age.filter(|age| *age != 0).unwrap_or(300);
            signer.sign(ctx, &payload, expires_in).await?
        }
        None => crypto::encode_cookie_cache(&payload, &options).map_err(crypto_error)?,
    };

    let warn = warner(&context.logger);
    let account = to_crypto(&context.auth_cookies.account_data);
    let stores_account = context.options.account.store_account_cookie == Some(true);
    let bind_user = should_bind_account_cookie_to_session_user(&context.options)
        .then_some(session.user.id.as_str());
    edit_cookies(ctx, |headers, request| {
        let chunks = CookieStore::new(&cookie, request).chunk_with_logger(&value, Some(&warn))?;
        for chunk in chunks {
            chunk.append_to(headers)?;
        }
        if stores_account {
            crypto::sync_account_cookie(headers, request, &account, &key, bind_user)?;
        }
        Ok(())
    })
}

/// Signs the client in: writes the session cookie and the cookie cache, and
/// makes the session the new session of the call.
///
/// Without `dont_remember_me`, the choice made at sign-in is kept.
///
/// # Errors
///
/// Fails like [`set_cookie_cache`].
pub async fn set_session_cookie(
    ctx: &AuthEndpointContext,
    session: SessionWithUser,
    dont_remember_me: Option<bool>,
) -> Result<()> {
    if is_session_outside_store(&session.session.token).await {
        return Ok(());
    }
    let cookies = &ctx.context.auth_cookies;
    let has_marker = get_signed_cookie(ctx, &cookies.dont_remember_token.name).is_some();
    let dont_remember_me = dont_remember_me.unwrap_or(has_marker);
    refresh_session_token(ctx, &session.session.token, dont_remember_me)?;
    if dont_remember_me {
        set_signed_cookie(ctx, &cookies.dont_remember_token, "true")?;
    } else if has_marker {
        expire_cookie(ctx, &cookies.dont_remember_token)?;
    }
    set_cookie_cache(ctx, &session, dont_remember_me).await?;
    ctx.set_new_session(Some(session));
    Ok(())
}

/// Writes the session token cookie with a new lifetime.
pub(crate) fn refresh_session_token(
    ctx: &AuthEndpointContext,
    token: &str,
    dont_remember_me: bool,
) -> Result<()> {
    let mut cookie = ctx.context.auth_cookies.session_token.clone();
    cookie.attributes.max_age =
        (!dont_remember_me).then_some(ctx.context.session_config.expires_in);
    set_signed_cookie(ctx, &cookie, token)
}

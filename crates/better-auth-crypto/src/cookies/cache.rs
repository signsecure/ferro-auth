//! Session cache.
use super::{
    BetterAuthCookie, BetterAuthCookies, Cookie, CookieAttributes, CookieSource, CookieStore,
    expire_cookie, get_chunked_cookie, get_signed_cookie, sign_cookie_value,
};
use crate::{
    CryptoError::{Config, InvalidKey, InvalidToken},
    Result, SecretKey,
    jwt::{
        self, Jwk, Jwks, decode_protected_header, sign_jws, sign_jwt, symmetric_decode_jwt,
        symmetric_encode_jwt, verify_jwt,
    },
    sign_hmac_base64url_nopad, verify_hmac_base64url_nopad,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chrono::{DateTime, SecondsFormat, Utc};
use http::HeaderMap;
use serde_json::{Value, json};

pub const SESSION_COOKIE_JWT_TYPE: &str = "better-auth.session-cache+jwt";
pub const SESSION_COOKIE_JWT_AUDIENCE: &str = "better-auth:session-cache";
pub const SESSION_COOKIE_JWT_ISSUER: &str = "better-auth:session-cache";
const SALT: &str = "better-auth-session";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CacheStrategy {
    #[default]
    Compact,
    Jwt,
    Jwe,
}

#[derive(Default, Clone)]
pub struct CacheOptions<'a> {
    pub strategy: CacheStrategy,
    pub secret: Option<&'a SecretKey>,
    pub signing_key: Option<&'a Jwk>,
    pub jwks: Option<&'a Jwks>,
    pub issuer: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub version: Option<String>,
    pub version_fn: Option<fn(&Value, &Value) -> String>,
    pub max_age: Option<i64>,
    /// Inherit the signed request marker when omitted on a session write.
    pub dont_remember_me: Option<bool>,
    /// Session lifetime in seconds, independent of the cache lifetime.
    pub session_expires_in: Option<i64>,
    /// Applied last, only to the session token.
    pub overrides: Option<CookieAttributes>,
    pub exclude_user_fields: &'a [&'a str],
    pub exclude_session_fields: &'a [&'a str],
    pub warn: Option<&'a (dyn Fn(&str) + Send + Sync)>,
    pub disable_cache: bool,
    pub outside_store: bool,
    /// Refresh a previously issued account cookie while writing the session cache.
    pub account_cookie: Option<&'a BetterAuthCookie>,
    pub bind_account_to_user: bool,
}

impl CacheOptions<'_> {
    fn version_for(&self, payload: &Value) -> Option<String> {
        self.version_fn
            .map(|f| f(&payload["session"], &payload["user"]))
            .or_else(|| self.version.as_ref().filter(|s| !s.is_empty()).cloned())
    }
    fn secret(&self) -> Result<std::borrow::Cow<'_, SecretKey>> {
        if let Some(s) = self
            .secret
            .filter(|s| !matches!(s,SecretKey::Single(s) if s.is_empty()))
        {
            return Ok(std::borrow::Cow::Borrowed(s));
        }
        const MISSING: &str = "getCookieCache requires a secret to be provided. Either pass it as an option or set the BETTER_AUTH_SECRET environment variable";
        std::env::var("BETTER_AUTH_SECRET")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| std::borrow::Cow::Owned(s.into()))
            .ok_or_else(|| Config(MISSING.into()))
    }
}

pub fn cache_payload(session: &Value, user: &Value, options: &CacheOptions<'_>) -> Result<Value> {
    let mut payload =
        json!({"session":session,"user":user,"updatedAt":Utc::now().timestamp_millis()});
    let version = options.version_for(&payload).unwrap_or_else(|| "1".into());
    payload["version"] = json!(version);
    for (name, excluded) in [
        ("session", options.exclude_session_fields),
        ("user", options.exclude_user_fields),
    ] {
        let object = payload[name].as_object_mut().ok_or(InvalidToken)?;
        object.retain(|field, _| !excluded.contains(&field.as_str()));
    }
    Ok(payload)
}

fn iso_time(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    if !text.ends_with('Z') || text.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    Some(DateTime::parse_from_rfc3339(text).ok()?.timestamp_millis())
}

pub fn parse_cookie_cache_payload(mut payload: Value) -> Option<Value> {
    let obj = payload.as_object_mut()?;
    if !obj.get("updatedAt")?.is_number() || obj.get("version").is_some_and(|v| !v.is_string()) {
        return None;
    }
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    for name in ["session", "user"] {
        let record = obj.get_mut(name)?.as_object_mut()?;
        record.get("id")?.as_str()?;
        for field in ["createdAt", "updatedAt"] {
            iso_time(record.entry(field).or_insert_with(|| json!(now)))?;
        }
    }
    let session = payload["session"].as_object_mut()?;
    session.get("token")?.as_str()?;
    iso_time(session.get("expiresAt")?)?;
    let id = session.get_mut("userId")?;
    if id.is_number() {
        *id = Value::String(id.to_string())
    }
    id.as_str()?;
    for field in ["ipAddress", "userAgent"] {
        if session
            .get(field)
            .is_some_and(|v| !v.is_null() && !v.is_string())
        {
            return None;
        }
    }
    let user = payload["user"].as_object_mut()?;
    user.get("name")?.as_str()?;
    let email = user.get_mut("email")?;
    *email = Value::String(email.as_str()?.to_lowercase());
    user.entry("emailVerified")
        .or_insert(json!(false))
        .as_bool()?;
    if user
        .get("image")
        .is_some_and(|v| !v.is_null() && !v.is_string())
    {
        return None;
    }
    Some(payload)
}

fn sign_cache_jwt(
    payload: &Value,
    key: &Jwk,
    options: &CacheOptions<'_>,
    ttl: i64,
) -> Result<String> {
    let alg = serde_json::from_value(key["alg"].clone()).map_err(|_| InvalidKey)?;
    if key["kid"].as_str().is_none_or(str::is_empty) {
        return Err(InvalidKey);
    }
    let mut claims = payload.clone();
    claims["sid"] = payload["session"]["token"].clone();
    let mut claims = jwt::timed_payload(&claims, ttl)?;
    claims["iss"] = json!(options.issuer.unwrap_or(SESSION_COOKIE_JWT_ISSUER));
    claims["aud"] = json!(options.audience.unwrap_or(SESSION_COOKIE_JWT_AUDIENCE));
    claims["sub"] = payload["user"]["id"].clone();
    sign_jws(&claims, key, alg, Some(SESSION_COOKIE_JWT_TYPE))
}

pub fn verify_session_cookie_jwt_with_jwks(
    token: &str,
    jwks: &Jwks,
    issuer: Option<&str>,
    audience: Option<&str>,
) -> Option<Value> {
    let header = decode_protected_header(token)?;
    if header["typ"] != SESSION_COOKIE_JWT_TYPE {
        return None;
    }
    let kid = header["kid"].as_str().filter(|s| !s.is_empty())?;
    let key = jwks.keys.iter().find(|k| k["kid"] == kid)?;
    let alg = serde_json::from_value(key.get("alg").unwrap_or(&header["alg"]).clone()).ok()?;
    let data = jwt::verify_with_tolerance(token, key, alg, 15)?;
    let iss = data["iss"].as_str()?;
    let aud = audience.unwrap_or(SESSION_COOKIE_JWT_AUDIENCE);
    if iss.is_empty()
        || issuer.is_some_and(|s| !s.is_empty() && s != iss)
        || !(data["aud"] == aud
            || data["aud"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == aud)))
        || data["sub"] != data["user"]["id"]
        || data["sid"] != data["session"]["token"]
    {
        return None;
    }
    parse_cookie_cache_payload(data)
}

fn signed_text(payload: &Value, expires: i64) -> Result<String> {
    let mut signed = payload.clone();
    if !signed.is_object() || signed.get("expiresAt").is_some() {
        return Err(InvalidToken);
    }
    signed["expiresAt"] = json!(expires);
    super::json::stringify(&signed)
}

pub fn encode_cookie_cache(payload: &Value, options: &CacheOptions<'_>) -> Result<String> {
    if !payload.is_object() {
        return Err(InvalidToken);
    }
    let age = options
        .max_age
        .filter(|n| *n != 0 && options.dont_remember_me != Some(true));
    let ttl = age.unwrap_or(300);
    match options.strategy {
        CacheStrategy::Compact => {
            let expires = age
                .unwrap_or(if options.dont_remember_me == Some(true) {
                    60
                } else {
                    300
                })
                .checked_mul(1000)
                .and_then(|ms| Utc::now().timestamp_millis().checked_add(ms))
                .ok_or(InvalidToken)?;
            let signature = sign_hmac_base64url_nopad(
                &signed_text(payload, expires)?,
                options.secret()?.current()?.as_bytes(),
            );
            let wrapper = json!({"session":payload,"expiresAt":expires,"signature":signature});
            Ok(B64.encode(super::json::stringify(&wrapper)?))
        }
        CacheStrategy::Jwt => match options.signing_key {
            Some(key) => sign_cache_jwt(payload, key, options, ttl),
            None => sign_jwt(payload, options.secret()?.current()?, ttl),
        },
        CacheStrategy::Jwe => symmetric_encode_jwt(payload, options.secret()?.as_ref(), SALT, ttl),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCookieCache {
    pub payload: Value,
    /// Cache expiration as milliseconds since the Unix epoch.
    pub expires_at: i64,
}

fn compact(token: &str, secret: &str) -> Option<VerifiedCookieCache> {
    let raw = B64.decode(token).ok()?;
    let outer: Value = serde_json::from_slice(&raw).ok()?;
    let payload = &outer["session"];
    let expires = outer["expiresAt"].as_i64()?;
    let sig = outer["signature"].as_str()?;
    // Keep insertion order at every nesting level, including custom fields.
    let canonical = json!({"session":payload,"expiresAt":expires,"signature":sig});
    if expires < Utc::now().timestamp_millis()
        || super::json::stringify(&canonical).ok()?.as_bytes() != raw
    {
        return None;
    }
    let text = signed_text(payload, expires).ok()?;
    verify_hmac_base64url_nopad(&text, secret.as_bytes(), sig).then(|| VerifiedCookieCache {
        payload: payload.clone(),
        expires_at: expires,
    })
}

fn jwt_cache(payload: Value) -> Option<VerifiedCookieCache> {
    let expires_at = match payload.get("exp") {
        Some(exp) => exp.as_i64()?.checked_mul(1000)?,
        None => Utc::now().timestamp_millis(),
    };
    Some(VerifiedCookieCache {
        payload,
        expires_at,
    })
}

pub fn decode_cookie_cache(
    token: &str,
    options: &CacheOptions<'_>,
) -> Result<Option<VerifiedCookieCache>> {
    if options.disable_cache || options.outside_store || token.is_empty() {
        return Ok(None);
    }
    let decoded = match options.strategy {
        CacheStrategy::Compact => compact(token, options.secret()?.current()?),
        CacheStrategy::Jwt => match options.jwks {
            Some(keys) => {
                verify_session_cookie_jwt_with_jwks(token, keys, options.issuer, options.audience)
            }
            None => verify_jwt(token, options.secret()?.current()?),
        }
        .and_then(jwt_cache),
        CacheStrategy::Jwe => {
            symmetric_decode_jwt(token, options.secret()?.as_ref(), SALT).and_then(jwt_cache)
        }
    };
    let Some(VerifiedCookieCache {
        payload: data,
        expires_at,
    }) = decoded
    else {
        return Ok(None);
    };
    let Some(payload) = parse_cookie_cache_payload(data) else {
        let msg = "Cookie cache payload failed schema validation";
        if let Some(log) = options.warn {
            log(msg)
        } else {
            tracing::warn!("{msg}")
        }
        return Ok(None);
    };
    let version = payload["version"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or("1");
    if options.version_for(&payload).is_some_and(|v| v != version)
        || iso_time(&payload["session"]["expiresAt"])
            .is_none_or(|n| n < Utc::now().timestamp_millis())
    {
        return Ok(None);
    }
    Ok(Some(VerifiedCookieCache {
        payload,
        expires_at,
    }))
}

pub fn get_cookie_cache(
    source: &(impl CookieSource + ?Sized),
    cookie: &BetterAuthCookie,
    options: &CacheOptions<'_>,
) -> Result<Option<Value>> {
    let Some(token) = get_chunked_cookie(source, &cookie.name) else {
        return Ok(None);
    };
    Ok(decode_cookie_cache(&token, options)?.map(|cache| cache.payload))
}

pub fn set_cookie_cache(
    headers: &mut HeaderMap,
    request: &str,
    cookie: &BetterAuthCookie,
    session: &Value,
    user: &Value,
    options: &CacheOptions<'_>,
) -> Result<()> {
    if options.disable_cache || options.outside_store {
        return Ok(());
    }
    let mut cookie = cookie.clone();
    cookie.attributes.max_age = if options.dont_remember_me == Some(true) {
        None
    } else {
        options.max_age.or(cookie.attributes.max_age)
    };
    let options = CacheOptions {
        max_age: cookie.attributes.max_age,
        ..options.clone()
    };
    let payload = cache_payload(session, user, &options)?;
    let value = encode_cookie_cache(&payload, &options)?;
    for part in CookieStore::new(&cookie, request).chunk_with_logger(&value, options.warn)? {
        part.append_to(headers)?
    }
    if let Some(account) = options.account_cookie {
        let bind_user = if options.bind_account_to_user {
            Some(user["id"].as_str().ok_or(InvalidToken)?)
        } else {
            None
        };
        super::sync_account_cookie(
            headers,
            request,
            account,
            options.secret()?.as_ref(),
            bind_user,
        )?;
    }
    Ok(())
}

pub fn set_session_cookie(
    headers: &mut HeaderMap,
    request: &str,
    cookies: &BetterAuthCookies,
    session: &Value,
    user: &Value,
    options: &CacheOptions<'_>,
) -> Result<()> {
    if options.outside_store {
        return Ok(());
    }
    if !session.is_object() || !user.is_object() {
        return Err(InvalidToken);
    }
    let secret = options.secret()?;
    let marker = &cookies.dont_remember_token;
    let has_marker = get_signed_cookie(request, &marker.name, &secret).is_some();
    let dont_remember = options.dont_remember_me.unwrap_or(has_marker);
    let mut attributes = cookies.session_token.attributes.clone();
    attributes.max_age = if dont_remember {
        None
    } else {
        options.session_expires_in.or(attributes.max_age)
    };
    if let Some(overrides) = &options.overrides {
        attributes.overlay(overrides);
    }
    let value = sign_cookie_value(session["token"].as_str().ok_or(InvalidToken)?, &secret)?;
    Cookie {
        name: cookies.session_token.name.clone(),
        value,
        attributes,
    }
    .append_to(headers)?;
    if dont_remember {
        Cookie {
            name: marker.name.clone(),
            value: sign_cookie_value("true", &secret)?,
            attributes: marker.attributes.clone(),
        }
        .append_to(headers)?;
    } else if has_marker {
        expire_cookie(headers, marker)?
    }
    set_cookie_cache(
        headers,
        request,
        &cookies.session_data,
        session,
        user,
        &CacheOptions {
            dont_remember_me: Some(dont_remember),
            ..options.clone()
        },
    )
}

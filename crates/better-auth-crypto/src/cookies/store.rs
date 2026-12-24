//! Cookie stores.
use super::{
    BetterAuthCookie, BetterAuthCookies, CookieAttributes, CookieSource, encode, get_cookie,
    parse_cookies, serialize_set_cookie, split_set_cookie_bytes,
};
use crate::{CryptoError, Result, SecretKey, symmetric_decode_jwt, symmetric_encode_jwt};
use http::{HeaderMap, HeaderValue, header::SET_COOKIE};
use indexmap::IndexMap;
use serde_json::Value;

pub const MAX_COOKIE_SIZE: usize = 4050;
pub const MAX_COOKIE_CHUNKS: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub attributes: CookieAttributes,
}
impl Cookie {
    pub fn serialize(&self) -> Result<String> {
        serialize_set_cookie(&self.name, &self.value, &self.attributes)
    }
    pub fn append_to(&self, headers: &mut HeaderMap) -> Result<()> {
        headers.append(
            SET_COOKIE,
            HeaderValue::from_str(&self.serialize()?).map_err(|_| CryptoError::InvalidCookie)?,
        );
        Ok(())
    }
}

fn index(base: &str, name: &str) -> Option<u64> {
    let suffix = name.strip_prefix(base)?.strip_prefix('.')?;
    let n = suffix.parse::<u64>().ok()?;
    (n <= 9_007_199_254_740_991 && n.to_string() == suffix).then_some(n)
}

pub fn get_chunked_cookie(source: &(impl CookieSource + ?Sized), name: &str) -> Option<String> {
    let header = source.cookie_header();
    if let Some(value) = get_cookie(header.as_ref(), name).filter(|s| !s.is_empty()) {
        return Some(value);
    }
    let mut parts: Vec<_> = parse_cookies(&header)
        .into_iter()
        .filter_map(|(n, v)| Some((index(name, &n)?, v)))
        .collect();
    if parts.is_empty() {
        return None;
    }
    parts.sort_unstable_by_key(|(n, _)| *n);
    Some(parts.into_iter().map(|(_, v)| v).collect())
}

fn expired(name: String, attrs: &CookieAttributes) -> Cookie {
    Cookie {
        name,
        value: String::new(),
        attributes: CookieAttributes {
            max_age: Some(0),
            ..attrs.clone()
        },
    }
}

pub struct CookieStore {
    cookie: BetterAuthCookie,
    existing: Vec<String>,
    store_name: &'static str,
}

impl CookieStore {
    pub fn new(cookie: &BetterAuthCookie, source: &(impl CookieSource + ?Sized)) -> Self {
        let existing = parse_cookies(&source.cookie_header())
            .into_keys()
            .filter(|n| n == &cookie.name || index(&cookie.name, n).is_some())
            .collect();
        Self {
            cookie: cookie.clone(),
            existing,
            store_name: "Session",
        }
    }
    pub fn account(cookie: &BetterAuthCookie, source: &(impl CookieSource + ?Sized)) -> Self {
        Self {
            store_name: "Account",
            ..Self::new(cookie, source)
        }
    }
    pub fn clean(&mut self) -> Vec<Cookie> {
        self.existing
            .drain(..)
            .map(|name| expired(name, &self.cookie.attributes))
            .collect()
    }
    pub fn chunk(&mut self, value: &str) -> Result<Vec<Cookie>> {
        self.chunk_with_logger(value, None)
    }
    pub fn chunk_with_logger(
        &mut self,
        value: &str,
        warn: Option<&(dyn Fn(&str) + Send + Sync)>,
    ) -> Result<Vec<Cookie>> {
        let mut cookies: IndexMap<_, _> = self
            .clean()
            .into_iter()
            .map(|c| (c.name.clone(), c))
            .collect();
        let name = &self.cookie.name;
        let attrs = &self.cookie.attributes;
        let overhead =
            serialize_set_cookie(&format!("{name}.{}", MAX_COOKIE_CHUNKS - 1), "", attrs)?.len();
        let budget = MAX_COOKIE_SIZE.saturating_sub(overhead);
        let Some(parts) = split_value(value, budget) else {
            let msg = format!(
                "{} cookie is too large to store even after chunking, so the cookie cache was skipped. Reduce the cached data size or avoid storing this data in cookies.",
                self.store_name
            );
            if let Some(log) = warn {
                log(&msg)
            } else {
                tracing::warn!("{msg}")
            }
            return Ok(cookies.into_values().collect());
        };
        for (i, part) in parts.iter().enumerate() {
            let name = if parts.len() == 1 {
                name.clone()
            } else {
                format!("{name}.{i}")
            };
            self.existing.push(name.clone());
            cookies.insert(
                name.clone(),
                Cookie {
                    name,
                    value: (*part).into(),
                    attributes: attrs.clone(),
                },
            );
        }
        Ok(cookies.into_values().collect())
    }
}

fn split_value(value: &str, budget: usize) -> Option<Vec<&str>> {
    if budget == 0 || value.len() > budget * MAX_COOKIE_CHUNKS {
        return None;
    }
    let mut parts = Vec::new();
    let (mut start, mut size) = (0, 0);
    for (i, ch) in value.char_indices() {
        let len = if ch.is_ascii_alphanumeric() || "-_.!~*'()".contains(ch) {
            1
        } else {
            encode(ch.encode_utf8(&mut [0; 4])).len()
        };
        if len > budget {
            return None;
        }
        if size + len > budget {
            parts.push(&value[start..i]);
            if parts.len() >= MAX_COOKIE_CHUNKS {
                return None;
            }
            start = i;
            size = 0;
        }
        size += len;
    }
    parts.push(&value[start..]);
    Some(parts)
}

pub fn chunk_cookie(cookie: &BetterAuthCookie, value: &str, existing: &str) -> Result<Vec<Cookie>> {
    CookieStore::new(cookie, existing).chunk(value)
}

fn matches_cookie(line: &[u8], name: &str) -> bool {
    line.strip_prefix(name.as_bytes())
        .is_some_and(|tail| matches!(tail.first(), Some(b'=' | b'.')))
}

pub fn has_pending_set_cookie(headers: &HeaderMap, name: &str) -> bool {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .flat_map(|v| split_set_cookie_bytes(v.as_bytes()))
        .any(|s| matches_cookie(s, name))
}

pub fn expire_cookie(headers: &mut HeaderMap, cookie: &BetterAuthCookie) -> Result<()> {
    let mut keep = Vec::new();
    for value in headers.get_all(SET_COOKIE) {
        let parts = split_set_cookie_bytes(value.as_bytes());
        if !parts.iter().any(|line| matches_cookie(line, &cookie.name)) {
            keep.push(value.clone());
            continue;
        }
        for line in parts {
            if !matches_cookie(line, &cookie.name) {
                let mut survivor =
                    HeaderValue::from_bytes(line).map_err(|_| CryptoError::InvalidCookie)?;
                survivor.set_sensitive(value.is_sensitive());
                keep.push(survivor)
            }
        }
    }
    headers.remove(SET_COOKIE);
    for value in keep {
        headers.append(SET_COOKIE, value);
    }
    expired(cookie.name.clone(), &cookie.attributes).append_to(headers)
}

fn clear_store(headers: &mut HeaderMap, request: &str, cookie: &BetterAuthCookie) -> Result<()> {
    expire_cookie(headers, cookie)?;
    for c in CookieStore::new(cookie, request).clean() {
        if c.name != cookie.name {
            c.append_to(headers)?
        }
    }
    Ok(())
}

pub fn delete_session_cookie(
    headers: &mut HeaderMap,
    request: &str,
    cookies: &BetterAuthCookies,
    account: bool,
    skip_dont_remember: bool,
    oauth_state: Option<&BetterAuthCookie>,
) -> Result<()> {
    expire_cookie(headers, &cookies.session_token)?;
    clear_store(headers, request, &cookies.session_data)?;
    if account {
        clear_store(headers, request, &cookies.account_data)?
    }
    if let Some(cookie) = oauth_state {
        expire_cookie(headers, cookie)?;
    }
    if !skip_dont_remember {
        expire_cookie(headers, &cookies.dont_remember_token)?
    }
    Ok(())
}

pub fn get_account_cookie(
    request: &str,
    cookie: &BetterAuthCookie,
    secret: &SecretKey,
) -> Option<Value> {
    symmetric_decode_jwt(
        &get_chunked_cookie(request, &cookie.name)?,
        secret,
        "better-auth-account",
    )
}

pub fn set_account_cookie(
    headers: &mut HeaderMap,
    request: &str,
    cookie: &BetterAuthCookie,
    secret: &SecretKey,
    account: &Value,
) -> Result<()> {
    let mut cookie = cookie.clone();
    let ttl = *cookie.attributes.max_age.get_or_insert(300);
    let token = symmetric_encode_jwt(account, secret, "better-auth-account", ttl)?;
    for c in CookieStore::account(&cookie, request).chunk(&token)? {
        c.append_to(headers)?
    }
    Ok(())
}

pub fn sync_account_cookie(
    headers: &mut HeaderMap,
    request: &str,
    cookie: &BetterAuthCookie,
    secret: &SecretKey,
    bind_user: Option<&str>,
) -> Result<()> {
    if has_pending_set_cookie(headers, &cookie.name) {
        return Ok(());
    }
    if let Some(data) = get_account_cookie(request, cookie, secret) {
        if bind_user.is_some_and(|id| data["userId"] != id) {
            clear_store(headers, request, cookie)?
        } else {
            set_account_cookie(headers, request, cookie, secret, &data)?
        }
    }
    Ok(())
}

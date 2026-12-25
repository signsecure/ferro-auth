//! Limits how often a client may call an endpoint.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use better_auth_core::db::SecondaryStorage;
use better_auth_core::db::adapter::{
    CreateArgs, FindManyArgs, IncrementArgs, Operator, Where, WhereArgs,
};
use better_auth_core::error::{BetterAuthError, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AuthContext, AuthRequest, AuthResponse, CustomRateLimitRule, RateLimitDecision, RateLimitRule,
    RateLimitStorage, RateLimitStorageKind,
};
use better_auth_utils::ip::{
    GetIpHeaderOptions, IpAddressOptions, NormalizeIpOptions, get_ip, get_ip_from_header,
    normalize_ip,
};
use better_auth_utils::{create_rate_limit_key, wildcard_match};
use chrono::Utc;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, StatusCode};
use indexmap::IndexMap;
use serde_json::json;

use super::request_path::RequestPath;
use crate::context::helpers::{base_pathname, env_of};

const MODEL: &str = "rateLimit";

/// The number of counters kept in memory. Distinct keys, such as spoofed
/// addresses, must not let the store grow without bound.
const MAX_ENTRIES: usize = 100_000;

/// Takes the place of the address of a client that cannot be told. It is not a
/// valid address, so it never collides with one.
const NO_TRUSTED_IP: &str = "no-trusted-ip";

const DEFAULT_RULE: RateLimitRule = RateLimitRule { window: 10, max: 3 };
const EMAIL_RULE: RateLimitRule = RateLimitRule { window: 60, max: 3 };

/// Stricter limits for endpoints that take credentials or send emails.
fn special_rule(path: &str) -> Option<RateLimitRule> {
    let credentials = ["/sign-in", "/sign-up", "/change-password", "/change-email"];
    if credentials.iter().any(|prefix| path.starts_with(prefix)) {
        return Some(DEFAULT_RULE);
    }
    let emails = [
        "/request-password-reset",
        "/send-verification-email",
        "/email-otp/send-verification-otp",
        "/email-otp/request-password-reset",
    ];
    (emails.contains(&path) || path.starts_with("/forget-password")).then_some(EMAIL_RULE)
}

fn now() -> i64 {
    Utc::now().timestamp_millis()
}

fn millis(seconds: u64) -> i64 {
    i64::try_from(seconds.saturating_mul(1000)).unwrap_or(i64::MAX)
}

/// The seconds until the window that `last_request` belongs to ends.
fn retry_after(last_request: i64, window: u64) -> u64 {
    let left = last_request.saturating_add(millis(window)) - now();
    u64::try_from(left).map_or(0, |left| left.div_ceil(1000))
}

const ALLOWED: RateLimitDecision = RateLimitDecision {
    allowed: true,
    retry_after: None,
};

fn denied(retry_after: u64) -> RateLimitDecision {
    RateLimitDecision {
        allowed: false,
        retry_after: Some(retry_after),
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    count: u64,
    last_request: i64,
    expires_at: i64,
}

/// What the limiter of one instance remembers. Part of the extensions of its
/// context.
#[derive(Debug, Default)]
pub(crate) struct RateLimiterState {
    entries: Mutex<IndexMap<String, Entry>>,
    has_warned: AtomicBool,
    longest_window: AtomicU64,
}

/// Drops expired entries, then the oldest ones above the limit.
fn prune(entries: &mut IndexMap<String, Entry>, now: i64, max: usize) {
    entries.retain(|_, entry| now < entry.expires_at);
    let overflow = entries.len().saturating_sub(max);
    entries.drain(..overflow);
}

#[async_trait]
impl RateLimitStorage for RateLimiterState {
    async fn consume(&self, key: &str, rule: RateLimitRule) -> Result<RateLimitDecision> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let now = now();
        prune(&mut entries, now, MAX_ENTRIES);
        let count = match entries.get(key) {
            Some(entry) if now - entry.last_request < millis(rule.window) => {
                if entry.count >= rule.max {
                    return Ok(denied(retry_after(entry.last_request, rule.window)));
                }
                entry.count + 1
            }
            _ => 1,
        };
        let entry = Entry {
            count,
            last_request: now,
            expires_at: now.saturating_add(millis(rule.window)),
        };
        entries.insert(key.to_owned(), entry);
        Ok(ALLOWED)
    }
}

/// Counts in the secondary storage. A counter expires a fixed window after it
/// was created.
struct SecondaryStorageLimiter(Arc<dyn SecondaryStorage>);

#[async_trait]
impl RateLimitStorage for SecondaryStorageLimiter {
    async fn consume(&self, key: &str, rule: RateLimitRule) -> Result<RateLimitDecision> {
        let count = self.0.increment(key, rule.window).await?;
        Ok(if count <= rule.max {
            ALLOWED
        } else {
            denied(rule.window)
        })
    }
}

/// Counts in the database. Every write is guarded, so that concurrent requests
/// never exceed the limit.
struct DatabaseLimiter {
    context: Arc<AuthContext>,
    state: Arc<RateLimiterState>,
}

impl DatabaseLimiter {
    /// When the key was last used.
    async fn last_request(&self, key: &str) -> Result<Option<i64>> {
        let args = FindManyArgs::new(MODEL, vec![Where::eq("key", key)]);
        let rows = self.context.adapter.find_many(args).await?;
        Ok(rows.first().map(|row| {
            let value = row.get("lastRequest");
            value
                .and_then(|value| value.as_i64().or_else(|| value.as_str()?.parse().ok()))
                .unwrap_or_default()
        }))
    }

    /// Decides, or returns `None` when a concurrent request got in between.
    async fn try_consume(
        &self,
        key: &str,
        rule: RateLimitRule,
    ) -> Result<Option<RateLimitDecision>> {
        let adapter = &self.context.adapter;
        let last_request = self.last_request(key).await?;
        let now = now();
        let Some(last_request) = last_request else {
            let row = record! { "key" => key, "count" => 1, "lastRequest" => now };
            let created = adapter.create(CreateArgs::new(MODEL, row)).await;
            return match created {
                Ok(_) => Ok(Some(ALLOWED)),
                // Another request may have created it. Any other failure would
                // repeat itself.
                Err(error) => match self.last_request(key).await? {
                    Some(_) => Ok(None),
                    None => Err(error),
                },
            };
        };

        let window = millis(rule.window);
        if now - last_request >= window {
            let guard = vec![
                Where::eq("key", key),
                Where::new("lastRequest", Operator::Lte, last_request),
            ];
            let mut args = IncrementArgs::new(MODEL, guard, "count", 0.0);
            args.increment.clear();
            args.set = Some(record! { "count" => 1, "lastRequest" => now });
            if adapter.increment_one(args).await?.is_none() {
                return Ok(None);
            }
            self.delete_expired(now).await;
            return Ok(Some(ALLOWED));
        }

        let max = i64::try_from(rule.max).unwrap_or(i64::MAX);
        let guard = vec![
            Where::eq("key", key),
            Where::new("lastRequest", Operator::Gt, now - window),
            Where::new("count", Operator::Lt, max),
        ];
        let mut args = IncrementArgs::new(MODEL, guard, "count", 1.0);
        args.set = Some(record! { "lastRequest" => now });
        if adapter.increment_one(args).await?.is_some() {
            return Ok(Some(ALLOWED));
        }
        // The limit was reached, unless the window ended in the meantime.
        Ok(match self.last_request(key).await? {
            Some(last_request) if now - last_request < window => {
                Some(denied(retry_after(last_request, rule.window)))
            }
            _ => None,
        })
    }

    /// Keeps the table from growing.
    async fn delete_expired(&self, now: i64) {
        let context = self.context.clone();
        let cutoff = now - millis(self.state.longest_window.load(Ordering::Relaxed));
        let task = async move {
            let expired = vec![Where::new("lastRequest", Operator::Lt, cutoff)];
            let args = WhereArgs::new(MODEL, expired);
            if let Err(error) = context.adapter.delete_many(args).await {
                let logger = &context.logger;
                logger.error("Error pruning rate limit rows", &[error.into()]);
            }
            Ok(())
        };
        self.context.run_in_background_or_await(task).await;
    }
}

#[async_trait]
impl RateLimitStorage for DatabaseLimiter {
    async fn consume(&self, key: &str, rule: RateLimitRule) -> Result<RateLimitDecision> {
        let longest = longest_window(&self.context).max(rule.window);
        let longest_window = &self.state.longest_window;
        longest_window.fetch_max(longest, Ordering::Relaxed);
        loop {
            if let Some(decision) = self.try_consume(key, rule).await? {
                return Ok(decision);
            }
        }
    }
}

/// The longest window of any rule. Older rows no longer matter.
fn longest_window(context: &AuthContext) -> u64 {
    let limits = &context.rate_limit;
    let plugins = context.options.plugins.iter();
    let of_plugins = plugins.flat_map(|plugin| plugin.rate_limit());
    let custom = limits.custom_rules.values().filter_map(|rule| match rule {
        CustomRateLimitRule::Rule(rule) => Some(rule.window),
        _ => None,
    });
    [limits.window, DEFAULT_RULE.window, EMAIL_RULE.window]
        .into_iter()
        .chain(of_plugins.map(|plugin| plugin.rule.window))
        .chain(custom)
        .max()
        .unwrap_or_default()
}

fn get_storage(
    context: &Arc<AuthContext>,
    state: Arc<RateLimiterState>,
) -> Result<Arc<dyn RateLimitStorage>> {
    if let Some(storage) = &context.rate_limit.custom_storage {
        return Ok(storage.clone());
    }
    Ok(match context.rate_limit.storage {
        RateLimitStorageKind::Memory => state,
        RateLimitStorageKind::Database => Arc::new(DatabaseLimiter {
            context: context.clone(),
            state,
        }),
        RateLimitStorageKind::SecondaryStorage => {
            let storage = context.secondary_storage.clone().ok_or_else(|| {
                BetterAuthError::new(
                    "Secondary-storage rate limiting requires SecondaryStorage.increment.",
                )
            })?;
            Arc::new(SecondaryStorageLimiter(storage))
        }
    })
}

/// The address of whoever opened the connection of a request: the client, or
/// the last proxy in front of the server.
///
/// Servers add it to the [`extensions`](http::Request::extensions) of a
/// request. The router of
/// [`integrations::axum`](crate::integrations::axum) does so if it knows the
/// address.
///
/// ```
/// use better_auth::api::PeerAddr;
/// use better_auth_core::types::AuthRequest;
///
/// let mut request = AuthRequest::default();
/// let peer = PeerAddr([203, 0, 113, 7].into());
/// request.extensions_mut().insert(peer);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddr(pub IpAddr);

/// The address of the client that sent a request.
///
/// If the request has a [`PeerAddr`], the configured headers count only when it
/// belongs to one of the
/// [`trusted_proxies`](better_auth_core::types::IpAddressOptions::trusted_proxies),
/// since anyone else can make them up. Without one, this is the same as
/// [`get_client_ip`].
pub fn get_request_ip(context: &AuthContext, request: &AuthRequest) -> Option<String> {
    let Some(PeerAddr(peer)) = request.extensions().get() else {
        return get_client_ip(context, request.headers());
    };
    let options = &context.options.advanced.ip_address;
    if options.disable_ip_tracking == Some(true) {
        return None;
    }
    let peer = peer.to_string();
    let proxies = GetIpHeaderOptions {
        ipv6_subnet: options.ipv6_subnet,
        trusted_proxies: options.trusted_proxies.clone().unwrap_or_default(),
    };
    // Trusted proxies are left out of a chain, here one of a single address.
    let is_trusted = get_ip_from_header(&peer, &proxies).is_none();
    let forwarded = is_trusted.then(|| {
        let options = IpAddressOptions {
            disable_ip_tracking: false,
            ip_address_headers: options.ip_address_headers.clone(),
            ipv6_subnet: options.ipv6_subnet,
            trusted_proxies: proxies.trusted_proxies,
            dev_or_test_fallback: false,
        };
        get_ip(request.headers(), &options)
    });
    forwarded.flatten().or_else(|| {
        let ipv6_subnet = options.ipv6_subnet;
        Some(normalize_ip(&peer, NormalizeIpOptions { ipv6_subnet }))
    })
}

/// The address of the client, as far as the configured headers tell it.
///
/// Prefer [`get_request_ip`] for a request, which also considers who sent the
/// headers.
pub fn get_client_ip(context: &AuthContext, headers: &HeaderMap) -> Option<String> {
    let options = &context.options.advanced.ip_address;
    let env = env_of(context);
    let options = IpAddressOptions {
        disable_ip_tracking: options.disable_ip_tracking == Some(true),
        ip_address_headers: options.ip_address_headers.clone(),
        ipv6_subnet: options.ipv6_subnet,
        trusted_proxies: options.trusted_proxies.clone().unwrap_or_default(),
        dev_or_test_fallback: env.is_development() || env.node_env() == "test",
    };
    get_ip(headers, &options)
}

/// The key and rule for a request, or `None` when it is not limited.
async fn resolve_rule(
    request: &Arc<AuthRequest>,
    context: &AuthContext,
    state: &RateLimiterState,
) -> Result<Option<(String, RateLimitRule)>> {
    let path = RequestPath::of(request, &base_pathname(context));
    let path = path.normalized();
    let ip = get_request_ip(context, request);
    if ip.is_none() && context.options.advanced.ip_address.disable_ip_tracking == Some(true) {
        return Ok(None);
    }
    let limits = &context.rate_limit;
    let mut rule = special_rule(path).unwrap_or(RateLimitRule {
        window: limits.window,
        max: limits.max,
    });
    let of_plugin = context.options.plugins.iter().find_map(|plugin| {
        let rules = plugin.rate_limit().into_iter();
        let mut matching = rules.filter(|rule| (rule.path_matcher)(path));
        matching.next()
    });
    if let Some(plugin) = of_plugin {
        rule = plugin.rule;
    }
    let custom = limits.custom_rules.iter().find(|(pattern, _)| {
        if pattern.contains('*') {
            wildcard_match(pattern.as_str()).is_match(path)
        } else {
            *pattern == path
        }
    });
    match custom.map(|(_, rule)| rule) {
        None => {}
        Some(CustomRateLimitRule::Rule(custom)) => rule = *custom,
        Some(CustomRateLimitRule::Disabled) => return Ok(None),
        Some(CustomRateLimitRule::Dynamic(resolve)) => {
            match resolve((request.clone(), rule)).await? {
                Some(custom) => rule = custom,
                None => return Ok(None),
            }
        }
    }
    // Paths without a limit do not use up the only warning.
    if ip.is_none() && !state.has_warned.swap(true, Ordering::Relaxed) {
        context.logger.warn("Rate limiting could not determine a client IP and is falling back to a single shared per-path bucket. Ensure your runtime forwards a trusted client IP header, then set `advanced.ipAddress.ipAddressHeaders` or `advanced.ipAddress.trustedProxies` so the address can be resolved.", &[]);
    }
    let key = create_rate_limit_key(ip.as_deref().unwrap_or(NO_TRUSTED_IP), path);
    Ok(Some((key, rule)))
}

fn too_many_requests(retry_after: u64) -> AuthResponse {
    let body = json!({ "message": "Too many requests. Please try again later." });
    let mut response = AuthResponse::new(body.to_string().into());
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert("x-retry-after", HeaderValue::from(retry_after));
    response
}

/// Counts a request and answers it when the client sent too many.
pub(crate) async fn on_request_rate_limit(
    request: &Arc<AuthRequest>,
    context: &Arc<AuthContext>,
) -> Result<Option<AuthResponse>> {
    if !context.rate_limit.enabled {
        return Ok(None);
    }
    let state = context.extensions.get::<RateLimiterState>();
    let state = state.unwrap_or_default();
    let Some((key, rule)) = resolve_rule(request, context, &state).await? else {
        return Ok(None);
    };
    let decision = get_storage(context, state)?.consume(&key, rule).await?;
    Ok((!decision.allowed).then(|| too_many_requests(decision.retry_after.unwrap_or(rule.window))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_the_memory_store() {
        let entry = |expires_at| Entry {
            count: 1,
            last_request: 0,
            expires_at,
        };
        let mut entries = IndexMap::from([("expired".to_owned(), entry(5))]);
        for index in 0..5 {
            entries.insert(format!("key-{index}"), entry(20));
        }
        prune(&mut entries, 10, 3);
        let keys: Vec<_> = entries.keys().cloned().collect();
        assert_eq!(keys, ["key-2", "key-3", "key-4"]);
    }
}

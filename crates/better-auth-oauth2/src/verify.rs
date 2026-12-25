//! Access token & JWS verification, JWKS caching (TTL, cooldown, stale-if-error,
//! singleflight refetch, timeout), RFC 6750 insufficient-scope errors, remote
//! introspection, and RFC 9449 DPoP resource request verification.
//!
//! Ported from `packages/core/src/oauth2/verify.ts`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use better_auth_utils::request::get_joined_header;
use http::{HeaderMap, Method};
use indexmap::IndexMap;
use serde_json::Value;
use tokio::sync::watch;

use crate::dpop::{
    AccessTokenAuthorizationScheme, DpopReplayStore, EnforceDpopBindingParams,
    create_in_memory_dpop_replay_store, enforce_dpop_binding, get_dpop_jkt_from_payload,
    parse_access_token_authorization,
};
use crate::error::{JoseError, OAuth2Error};
use crate::jws::{
    JwtPayload, JwtVerifyOptions, MaxTokenAge, RawJwks, VerifiedJwt, decode_protected_header,
    verify_jws_with_raw_jwks, verify_jwt_claims,
};
use crate::oauth_provider::BoxFuture;
use crate::reject_redirects::{FetchOptions, fetch_refusing_redirects};

/// How long a cached JWKS is trusted before it is refetched (5 minutes).
pub const JWKS_CACHE_TTL_MS: u64 = 5 * 60 * 1000;
/// Minimum spacing between refetches of a fresh key set lacking a token's key (30 seconds).
pub const JWKS_REFETCH_COOLDOWN_MS: u64 = 30 * 1000;
/// Maximum time a caller waits for a JWKS fetch (5 seconds).
pub const JWKS_FETCH_TIMEOUT_MS: u64 = 5_000;
/// Maximum age an expired cached JWKS is trusted when refetch fails (10 minutes).
pub const JWKS_MAX_STALE_MS: u64 = 2 * JWKS_CACHE_TTL_MS;

/// Clock function returning current epoch milliseconds.
pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

fn system_now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

/// Stable cache key for function-backed JWKS sources (analogous to WeakMap object identity in JS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JwksCacheKey(u64);

impl JwksCacheKey {
    pub fn new() -> Self {
        static NEXT_KEY: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_KEY.fetch_add(1, Ordering::Relaxed))
    }
}

impl Default for JwksCacheKey {
    fn default() -> Self {
        Self::new()
    }
}

/// Error kind returned by a custom JWKS fetch callback.
#[derive(Debug, Clone)]
pub enum JwksFetchCallbackError {
    /// Infrastructure / network TypeError — sanitized to `"JWKS fetch failed"`.
    NetworkTypeError(String),
    /// Redirect refused error — preserved verbatim.
    RedirectRefused { endpoint: String },
    /// Other error — message preserved verbatim.
    Other(String),
}

impl JwksFetchCallbackError {
    fn into_oauth2_error(self) -> OAuth2Error {
        match self {
            Self::NetworkTypeError(detail) => {
                tracing::error!(error = %detail, "JWKS fetch failed:");
                OAuth2Error::JwksFetchFailed("JWKS fetch failed".to_string())
            }
            Self::RedirectRefused { endpoint } => OAuth2Error::RedirectRefused { endpoint },
            Self::Other(msg) => OAuth2Error::JwksFetchFailed(msg),
        }
    }
}

/// Callback fetching a JWKS (in-process or mocked).
pub type JwksFetchFn = Arc<
    dyn Fn() -> BoxFuture<'static, Result<Option<RawJwks>, JwksFetchCallbackError>> + Send + Sync,
>;

/// Source of a JWKS: either a remote HTTP URL or an async callback.
#[derive(Clone)]
pub enum JwksSource {
    Url(String),
    Function(JwksFetchFn),
}

#[derive(Clone)]
struct PendingFetch {
    id: u64,
    started_at: u64,
    rx: watch::Receiver<Option<Result<(RawJwks, u64), JwksFetchCallbackError>>>,
}

#[derive(Default)]
struct JwksCacheEntry {
    jwks: Option<RawJwks>,
    jwks_version: u64,
    fetched_at: u64,
    refetched_at: u64,
    failed_refresh: Option<(u64, u64)>, // (started_at, failed_at)
    pending: Option<PendingFetch>,
}

/// Thread-safe JWKS cache supporting URL-keyed and [`JwksCacheKey`]-keyed entries,
/// TTL expiration, kid-miss refetch cooldown, singleflight deduplication,
/// per-caller timeouts, and stale-if-error fallback.
pub struct JwksCache {
    url_entries: Mutex<HashMap<String, Arc<Mutex<JwksCacheEntry>>>>,
    fn_entries: Mutex<HashMap<JwksCacheKey, Arc<Mutex<JwksCacheEntry>>>>,
    next_pending_id: AtomicU64,
    clock: ClockFn,
    fetch_timeout_ms: u64,
}

impl JwksCache {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            url_entries: Mutex::new(HashMap::new()),
            fn_entries: Mutex::new(HashMap::new()),
            next_pending_id: AtomicU64::new(1),
            clock: Arc::new(system_now_ms),
            fetch_timeout_ms: JWKS_FETCH_TIMEOUT_MS,
        })
    }

    pub fn with_clock(clock: ClockFn) -> Arc<Self> {
        Arc::new(Self {
            url_entries: Mutex::new(HashMap::new()),
            fn_entries: Mutex::new(HashMap::new()),
            next_pending_id: AtomicU64::new(1),
            clock,
            fetch_timeout_ms: JWKS_FETCH_TIMEOUT_MS,
        })
    }

    pub fn with_clock_and_timeout(clock: ClockFn, fetch_timeout_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            url_entries: Mutex::new(HashMap::new()),
            fn_entries: Mutex::new(HashMap::new()),
            next_pending_id: AtomicU64::new(1),
            clock,
            fetch_timeout_ms,
        })
    }

    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    pub fn clear(&self) {
        self.url_entries.lock().unwrap().clear();
        self.fn_entries.lock().unwrap().clear();
    }

    pub fn url_entry_count(&self) -> usize {
        self.url_entries.lock().unwrap().len()
    }

    fn get_entry(
        &self,
        source: &JwksSource,
        cache_key: Option<JwksCacheKey>,
    ) -> Arc<Mutex<JwksCacheEntry>> {
        match source {
            JwksSource::Url(url) => {
                let mut map = self.url_entries.lock().unwrap();
                Arc::clone(
                    map.entry(url.clone())
                        .or_insert_with(|| Arc::new(Mutex::new(JwksCacheEntry::default()))),
                )
            }
            JwksSource::Function(_) => match cache_key {
                Some(key) => {
                    let mut map = self.fn_entries.lock().unwrap();
                    Arc::clone(
                        map.entry(key)
                            .or_insert_with(|| Arc::new(Mutex::new(JwksCacheEntry::default()))),
                    )
                }
                None => Arc::new(Mutex::new(JwksCacheEntry::default())),
            },
        }
    }
}

impl Default for JwksCache {
    fn default() -> Self {
        Self {
            url_entries: Mutex::new(HashMap::new()),
            fn_entries: Mutex::new(HashMap::new()),
            next_pending_id: AtomicU64::new(1),
            clock: Arc::new(system_now_ms),
            fetch_timeout_ms: JWKS_FETCH_TIMEOUT_MS,
        }
    }
}

/// Returns the process-wide shared JWKS cache.
pub fn global_jwks_cache() -> Arc<JwksCache> {
    static CACHE: OnceLock<Arc<JwksCache>> = OnceLock::new();
    Arc::clone(CACHE.get_or_init(JwksCache::new))
}

/// Clears all entries in the process-wide shared JWKS cache.
pub fn clear_jwks_cache() {
    global_jwks_cache().clear();
}

fn default_dpop_replay_store() -> Arc<dyn DpopReplayStore> {
    static STORE: OnceLock<Arc<dyn DpopReplayStore>> = OnceLock::new();
    Arc::clone(STORE.get_or_init(|| create_in_memory_dpop_replay_store()))
}

fn is_fetching(entry: &JwksCacheEntry, now: u64, timeout_ms: u64) -> bool {
    entry
        .pending
        .as_ref()
        .is_some_and(|p| now.saturating_sub(p.started_at) < timeout_ms)
}

fn is_in_refetch_cooldown(entry: &JwksCacheEntry, now: u64) -> bool {
    let last_refetch = entry
        .refetched_at
        .max(entry.failed_refresh.map(|(_, failed)| failed).unwrap_or(0));
    last_refetch > 0 && now.saturating_sub(last_refetch) < JWKS_REFETCH_COOLDOWN_MS
}

async fn execute_fetch_jwks(source: JwksSource) -> Result<RawJwks, JwksFetchCallbackError> {
    match source {
        JwksSource::Url(url) => {
            let mut headers = IndexMap::new();
            headers.insert("accept".to_string(), "application/json".to_string());
            let res = fetch_refusing_redirects::<Value>(
                &url,
                FetchOptions {
                    method: Method::GET,
                    headers,
                    body: None,
                    on_error: None,
                },
            )
            .await
            .map_err(|e| match e {
                OAuth2Error::RedirectRefused { endpoint } => {
                    JwksFetchCallbackError::RedirectRefused { endpoint }
                }
                OAuth2Error::Http(msg) => JwksFetchCallbackError::NetworkTypeError(msg),
                other => JwksFetchCallbackError::Other(other.to_string()),
            })?;

            if let Some(err) = res.error {
                return Err(JwksFetchCallbackError::Other(format!("Jwks failed: {err}")));
            }
            let val = res
                .data
                .ok_or_else(|| JwksFetchCallbackError::Other("No jwks found".to_string()))?;
            Ok(RawJwks(val))
        }
        JwksSource::Function(f) => {
            let maybe = f().await?;
            maybe.ok_or_else(|| JwksFetchCallbackError::Other("No jwks found".to_string()))
        }
    }
}

async fn load_jwks(
    cache: &Arc<JwksCache>,
    entry: &Arc<Mutex<JwksCacheEntry>>,
    source: &JwksSource,
    record_expired_refresh_failure: bool,
) -> Result<(RawJwks, u64), OAuth2Error> {
    let now = cache.now_ms();
    let timeout_ms = cache.fetch_timeout_ms;

    let (mut rx, started_at) = {
        let mut guard = entry.lock().unwrap();
        if let Some(ref p) = guard.pending
            && is_fetching(&guard, now, timeout_ms)
        {
            (p.rx.clone(), p.started_at)
        } else {
            let id = cache.next_pending_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = watch::channel(None);
            let pending = PendingFetch {
                id,
                started_at: now,
                rx: rx.clone(),
            };
            guard.pending = Some(pending);

            let pre_version = guard.jwks_version;
            let entry_clone = Arc::clone(entry);
            let source_clone = source.clone();
            tokio::spawn(async move {
                let res = execute_fetch_jwks(source_clone).await;
                let outcome = {
                    let mut g = entry_clone.lock().unwrap();
                    let outcome = match res {
                        Ok(jwks) => {
                            let assigned_version = if now >= g.fetched_at {
                                g.jwks = Some(jwks.clone());
                                g.jwks_version = g.jwks_version.wrapping_add(1);
                                g.fetched_at = now;
                                if let Some((fail_start, _)) = g.failed_refresh
                                    && now >= fail_start
                                {
                                    g.failed_refresh = None;
                                }
                                g.jwks_version
                            } else {
                                // A newer fetch already updated the cache; report the pre-fetch
                                // version so callers see `g.jwks_version != current_version`.
                                pre_version
                            };
                            Ok((jwks, assigned_version))
                        }
                        Err(e) => Err(e),
                    };
                    if g.pending.as_ref().is_some_and(|p| p.id == id) {
                        g.pending = None;
                    }
                    outcome
                };
                let _ = tx.send(Some(outcome));
            });

            (rx, now)
        }
    };

    let wait_ms = (started_at + timeout_ms).saturating_sub(now);
    let wait_res = tokio::time::timeout(Duration::from_millis(wait_ms), async {
        loop {
            if let Some(val) = rx.borrow().clone() {
                return val;
            }
            if rx.changed().await.is_err() {
                return Err(JwksFetchCallbackError::Other(
                    "JWKS fetch cancelled".to_string(),
                ));
            }
        }
    })
    .await;

    match wait_res {
        Ok(Ok((jwks, version))) => Ok((jwks, version)),
        Ok(Err(cb_err)) => {
            if record_expired_refresh_failure {
                let failed_at = cache.now_ms();
                let mut g = entry.lock().unwrap();
                let prev_fail_start = g.failed_refresh.map(|(s, _)| s).unwrap_or(0);
                if g.fetched_at < started_at && started_at >= prev_fail_start {
                    g.failed_refresh = Some((started_at, failed_at));
                }
            }
            Err(cb_err.into_oauth2_error())
        }
        Err(_) => {
            if record_expired_refresh_failure {
                let failed_at = cache.now_ms();
                let mut g = entry.lock().unwrap();
                let prev_fail_start = g.failed_refresh.map(|(s, _)| s).unwrap_or(0);
                if g.fetched_at < started_at && started_at >= prev_fail_start {
                    g.failed_refresh = Some((started_at, failed_at));
                }
            }
            Err(OAuth2Error::Jose(JoseError::JwksTimeout))
        }
    }
}

async fn refresh_jwks(
    cache: &Arc<JwksCache>,
    entry: &Arc<Mutex<JwksCacheEntry>>,
    current_version: u64,
    source: &JwksSource,
) -> Result<Option<(RawJwks, u64)>, OAuth2Error> {
    {
        let mut g = entry.lock().unwrap();
        if g.jwks_version != current_version
            && let Some(ref jwks) = g.jwks
        {
            return Ok(Some((jwks.clone(), g.jwks_version)));
        }
        let now = cache.now_ms();
        if !is_fetching(&g, now, cache.fetch_timeout_ms) {
            if is_in_refetch_cooldown(&g, now) {
                return Ok(None);
            }
            g.refetched_at = now;
        }
    }
    load_jwks(cache, entry, source, false).await.map(Some)
}

#[derive(Clone, Copy)]
enum RefreshMode {
    None,
    Fresh,
    Stale,
}

struct ResolvedJwks {
    jwks: RawJwks,
    version: u64,
    kid: Option<String>,
    refresh_mode: RefreshMode,
    entry: Arc<Mutex<JwksCacheEntry>>,
}

async fn get_jwks_for_verification(
    token: &str,
    cache: &Arc<JwksCache>,
    source: &JwksSource,
    cache_key: Option<JwksCacheKey>,
    allow_stale: bool,
) -> Result<ResolvedJwks, OAuth2Error> {
    let header = decode_protected_header(token)?;
    let kid = header.kid.filter(|k| !k.is_empty());
    let entry = cache.get_entry(source, cache_key);

    let resolve_cached =
        |cached: RawJwks, version: u64, kid: Option<String>, entry: Arc<Mutex<JwksCacheEntry>>| {
            let cache = Arc::clone(cache);
            let source = source.clone();
            async move {
                if kid.as_deref().is_none_or(|k| cached.has_kid(k)) {
                    return Ok(ResolvedJwks {
                        jwks: cached,
                        version,
                        kid,
                        refresh_mode: RefreshMode::Fresh,
                        entry,
                    });
                }
                let refreshed = refresh_jwks(&cache, &entry, version, &source).await?;
                let (jwks, ver) = refreshed.unwrap_or((cached, version));
                Ok(ResolvedJwks {
                    jwks,
                    version: ver,
                    kid,
                    refresh_mode: RefreshMode::None,
                    entry,
                })
            }
        };

    let now = cache.now_ms();
    let fresh_cached = {
        let g = entry.lock().unwrap();
        if g.fetched_at > 0 && now.saturating_sub(g.fetched_at) < JWKS_CACHE_TTL_MS {
            g.jwks.clone().map(|j| (j, g.jwks_version))
        } else {
            None
        }
    };
    if let Some((cached, ver)) = fresh_cached {
        return resolve_cached(cached, ver, kid, entry).await;
    }

    if !allow_stale {
        let (jwks, version) = load_jwks(cache, &entry, source, false).await?;
        return Ok(ResolvedJwks {
            jwks,
            version,
            kid,
            refresh_mode: RefreshMode::None,
            entry,
        });
    }

    let get_stale = |at: u64| -> Option<(RawJwks, u64, bool)> {
        let g = entry.lock().unwrap();
        let stale = g.jwks.as_ref()?;
        if !stale.has_keys_array()
            || g.fetched_at == 0
            || at.saturating_sub(g.fetched_at) >= JWKS_MAX_STALE_MS
        {
            return None;
        }
        let can_use = kid.as_deref().is_none_or(|k| stale.has_kid(k));
        Some((stale.clone(), g.jwks_version, can_use))
    };

    let expired_in_cooldown = {
        let g = entry.lock().unwrap();
        let in_cd = is_in_refetch_cooldown(&g, now);
        let fetching = is_fetching(&g, now, cache.fetch_timeout_ms);
        (in_cd, fetching)
    };
    if let Some((stale, ver, can_use)) = get_stale(now)
        && expired_in_cooldown.0
    {
        if can_use {
            return Ok(ResolvedJwks {
                jwks: stale,
                version: ver,
                kid,
                refresh_mode: RefreshMode::Stale,
                entry,
            });
        }
        if !expired_in_cooldown.1 {
            return Err(OAuth2Error::JwksFetchFailed(
                "JWKS fetch failed".to_string(),
            ));
        }
    }

    match load_jwks(cache, &entry, source, true).await {
        Ok((jwks, version)) => Ok(ResolvedJwks {
            jwks,
            version,
            kid,
            refresh_mode: RefreshMode::None,
            entry,
        }),
        Err(err) => {
            let failed_at = cache.now_ms();
            let maybe_fresh = {
                let g = entry.lock().unwrap();
                if g.fetched_at > 0 && failed_at.saturating_sub(g.fetched_at) < JWKS_CACHE_TTL_MS {
                    g.jwks.clone().map(|j| (j, g.jwks_version))
                } else {
                    None
                }
            };
            if let Some((fresh, ver)) = maybe_fresh {
                return resolve_cached(fresh, ver, kid, entry).await;
            }
            if let Some((stale, ver, true)) = get_stale(failed_at) {
                return Ok(ResolvedJwks {
                    jwks: stale,
                    version: ver,
                    kid,
                    refresh_mode: RefreshMode::Stale,
                    entry,
                });
            }
            Err(err)
        }
    }
}

/// Fetches the JWKS for a given token (without stale-if-error fallback).
pub async fn get_jwks(
    token: &str,
    source: JwksSource,
    cache_key: Option<JwksCacheKey>,
    cache: Option<Arc<JwksCache>>,
) -> Result<RawJwks, OAuth2Error> {
    let cache = cache.unwrap_or_else(global_jwks_cache);
    let resolved = get_jwks_for_verification(token, &cache, &source, cache_key, false).await?;
    Ok(resolved.jwks)
}

/// Options for [`verify_jws_token`].
pub struct VerifyJwsTokenOptions {
    pub jwks_source: JwksSource,
    pub jwks_cache_key: Option<JwksCacheKey>,
    pub verify_options: JwtVerifyOptions,
    pub allow_stale_jwks: bool,
    pub cache: Arc<JwksCache>,
}

fn should_refetch_without_kid(err: &OAuth2Error, resolved: &ResolvedJwks) -> bool {
    resolved.kid.is_none()
        && matches!(
            err,
            OAuth2Error::Jose(
                JoseError::JwksNoMatchingKey | JoseError::JwsSignatureVerificationFailed
            )
        )
}

/// Verifies a compact JWS token against a cached/fetched JWKS, retrying on key-miss for
/// kid-less tokens up to 2 times.
pub async fn verify_jws_token(
    token: &str,
    opts: VerifyJwsTokenOptions,
) -> Result<VerifiedJwt, OAuth2Error> {
    if token.split('.').count() != 3 {
        return Err(OAuth2Error::Jose(JoseError::JwsInvalid(
            "Invalid Compact JWS".to_string(),
        )));
    }
    let resolved = get_jwks_for_verification(
        token,
        &opts.cache,
        &opts.jwks_source,
        opts.jwks_cache_key,
        opts.allow_stale_jwks,
    )
    .await?;

    let mut jwks = resolved.jwks.clone();
    let mut version = resolved.version;

    for refreshes in 0.. {
        match verify_jws_with_raw_jwks(token, &jwks, &opts.verify_options) {
            Ok(verified) => return Ok(verified),
            Err(err) => {
                let refreshed = if refreshes < 2 && should_refetch_without_kid(&err, &resolved) {
                    match resolved.refresh_mode {
                        RefreshMode::None => None,
                        RefreshMode::Fresh => {
                            refresh_jwks(&opts.cache, &resolved.entry, version, &opts.jwks_source)
                                .await?
                        }
                        RefreshMode::Stale => {
                            refresh_jwks(&opts.cache, &resolved.entry, version, &opts.jwks_source)
                                .await
                                .ok()
                                .flatten()
                        }
                    }
                } else {
                    None
                };
                match refreshed {
                    Some((new_jwks, new_ver)) => {
                        jwks = new_jwks;
                        version = new_ver;
                    }
                    None => return Err(err),
                }
            }
        }
    }

    unreachable!()
}

/// Required-issuer, required-audience JWT verification options for access tokens (M3).
///
/// Deliberately does NOT implement `Default` so callers cannot accidentally omit `issuer`
/// or `audience` validation.
#[derive(Debug, Clone)]
pub struct AccessTokenJwtVerifyOptions {
    pub issuer: Vec<String>,
    pub audience: Vec<String>,
    pub algorithms: Option<Vec<String>>,
    pub required_claims: Option<Vec<String>>,
    pub clock_tolerance: Option<i64>,
    pub max_token_age: Option<MaxTokenAge>,
    pub typ: Option<String>,
    /// Override current UNIX timestamp (seconds) for deterministic testing.
    pub current_time_seconds: Option<i64>,
}

impl AccessTokenJwtVerifyOptions {
    /// Creates access-token verification options with required `issuer` and `audience`.
    pub fn new(issuer: Vec<String>, audience: Vec<String>) -> Self {
        Self {
            issuer,
            audience,
            algorithms: None,
            required_claims: None,
            clock_tolerance: None,
            max_token_age: None,
            typ: None,
            current_time_seconds: None,
        }
    }

    /// Converts to [`JwtVerifyOptions`], failing closed if `issuer` or `audience` contains
    /// no non-empty values.
    pub fn to_jwt_verify_options(&self) -> Result<JwtVerifyOptions, OAuth2Error> {
        let issuer: Vec<String> = self
            .issuer
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect();
        if issuer.is_empty() {
            return Err(OAuth2Error::InvalidConfig(
                "access token verification requires at least one non-empty issuer".to_string(),
            ));
        }
        let audience: Vec<String> = self
            .audience
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect();
        if audience.is_empty() {
            return Err(OAuth2Error::InvalidConfig(
                "access token verification requires at least one non-empty audience".to_string(),
            ));
        }
        Ok(JwtVerifyOptions {
            issuer: Some(issuer),
            audience: Some(audience),
            algorithms: self.algorithms.clone(),
            required_claims: self.required_claims.clone(),
            clock_tolerance: self.clock_tolerance,
            max_token_age: self.max_token_age.clone(),
            typ: self.typ.clone(),
            current_time_seconds: self.current_time_seconds,
            ignore_time_claims: false,
        })
    }
}

/// Options for [`verify_jws_access_token`].
pub struct VerifyJwsAccessTokenOptions {
    pub jwks_source: JwksSource,
    pub jwks_cache_key: Option<JwksCacheKey>,
    pub verify_options: AccessTokenJwtVerifyOptions,
    pub cache: Option<Arc<JwksCache>>,
}

/// Performs local JWS verification of an access token (with stale-if-error enabled) and
/// maps non-empty string `azp` -> `client_id` per RFC 7662 §2.2.
pub async fn verify_jws_access_token(
    token: &str,
    opts: VerifyJwsAccessTokenOptions,
) -> Result<JwtPayload, OAuth2Error> {
    let verify_options = opts.verify_options.to_jwt_verify_options()?;
    let mut verified = verify_jws_token(
        token,
        VerifyJwsTokenOptions {
            jwks_source: opts.jwks_source,
            jwks_cache_key: opts.jwks_cache_key,
            verify_options,
            allow_stale_jwks: true,
            cache: opts.cache.unwrap_or_else(global_jwks_cache),
        },
    )
    .await?;

    if let Some(azp) = verified
        .payload
        .get("azp")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    {
        verified
            .payload
            .insert("client_id".to_string(), Value::String(azp));
    }

    Ok(verified.payload)
}

// ---------------------------------------------------------------------------
// RFC 6750 Scope & Error Validation
// ---------------------------------------------------------------------------

fn is_oauth_scope_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b))
}

fn is_oauth_error_description(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
            (0x20..=0x21).contains(&b) || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b)
        })
}

fn validate_scope_tokens(scopes: &[String], label: &str) -> Result<(), OAuth2Error> {
    for s in scopes {
        if !is_oauth_scope_token(s) {
            return Err(OAuth2Error::InvalidConfig(format!(
                "invalid {label}: {s:?}"
            )));
        }
    }
    Ok(())
}

fn parse_granted_scopes(scope: Option<&Value>) -> Result<HashSet<String>, OAuth2Error> {
    let Some(val) = scope else {
        return Ok(HashSet::new());
    };
    let Some(s) = val.as_str() else {
        return Err(OAuth2Error::invalid_token(
            "access token scope claim is invalid",
        ));
    };
    if s.is_empty() || s.split(' ').any(|tok| !is_oauth_scope_token(tok)) {
        return Err(OAuth2Error::invalid_token(
            "access token scope claim is invalid",
        ));
    }
    Ok(s.split(' ').map(ToString::to_string).collect())
}

/// Builds a typed RFC 6750 §3.1 `insufficient_scope` failure (`HTTP 403`).
pub fn create_insufficient_scope_error(
    required_scopes: &[String],
    description: Option<&str>,
) -> Result<OAuth2Error, OAuth2Error> {
    if required_scopes.is_empty() {
        return Err(OAuth2Error::InvalidConfig(
            "requiredScopes must contain at least one scope".to_string(),
        ));
    }
    validate_scope_tokens(required_scopes, "required scope")?;

    let default_desc = format!(
        "access token is missing required scope: {}",
        required_scopes.join(" ")
    );
    let desc = description.unwrap_or(&default_desc);
    if !is_oauth_error_description(desc) {
        return Err(OAuth2Error::InvalidConfig(
            "invalid error_description".to_string(),
        ));
    }

    // Deduplicate preserving order
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for s in required_scopes {
        if seen.insert(s.as_str()) {
            unique.push(s.as_str());
        }
    }

    Ok(OAuth2Error::InsufficientScope {
        scope: unique.join(" "),
        description: desc.to_string(),
    })
}

/// Returns `true` if `err` is a typed RFC 6750 `insufficient_scope` error with valid scope tokens.
pub fn is_insufficient_scope_error(err: &OAuth2Error) -> bool {
    match err {
        OAuth2Error::InsufficientScope { scope, .. } => {
            let parts: Vec<&str> = scope.split(' ').collect();
            !parts.is_empty() && parts.iter().all(|s| is_oauth_scope_token(s))
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Remote Introspection & Access Token Verification
// ---------------------------------------------------------------------------

/// Remote RFC 7662 token introspection configuration.
#[derive(Clone)]
pub struct VerifyAccessTokenRemote {
    pub introspect_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub force: bool,
    pub allow_missing_audience: bool,
}

impl fmt::Debug for VerifyAccessTokenRemote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyAccessTokenRemote")
            .field("introspect_url", &self.introspect_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("force", &self.force)
            .field("allow_missing_audience", &self.allow_missing_audience)
            .finish()
    }
}

/// Scope-satisfaction matcher callback.
pub type ScopeMatcherFn = Arc<dyn Fn(&str, &HashSet<String>) -> bool + Send + Sync>;

/// Options for [`verify_bearer_token`].
#[derive(Clone)]
pub struct VerifyAccessTokenOptions {
    pub verify_options: AccessTokenJwtVerifyOptions,
    pub required_scopes: Option<Vec<String>>,
    pub is_scope_satisfied: Option<ScopeMatcherFn>,
    pub jwks_url: Option<String>,
    pub jwks_fetch: Option<JwksFetchFn>,
    pub jwks_cache_key: Option<JwksCacheKey>,
    pub remote_verify: Option<VerifyAccessTokenRemote>,
    pub cache: Option<Arc<JwksCache>>,
}

/// DPoP options for [`verify_access_token_request`].
#[derive(Clone, Default)]
pub struct DpopRequestOptions {
    pub proof_max_age_seconds: Option<i64>,
    pub replay_store: Option<Arc<dyn DpopReplayStore>>,
    pub signing_algorithms: Option<Vec<String>>,
    pub now_seconds: Option<i64>,
}

/// Options for [`verify_access_token_request`].
#[derive(Clone)]
pub struct VerifyAccessTokenRequestOptions {
    pub base: VerifyAccessTokenOptions,
    pub dpop: Option<DpopRequestOptions>,
}

/// HTTP resource request inputs for [`verify_access_token_request`].
#[derive(Clone)]
pub struct ResourceRequestInput {
    pub authorization_header: Option<String>,
    pub dpop_proof_jwt: Option<String>,
    pub method: String,
    pub url: String,
}

impl std::fmt::Debug for ResourceRequestInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceRequestInput")
            .field(
                "authorization_header",
                &self.authorization_header.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "dpop_proof_jwt",
                &self.dpop_proof_jwt.as_ref().map(|_| "[REDACTED]"),
            )
            .field("method", &self.method)
            .field("url", &self.url)
            .finish()
    }
}

/// Builds a [`ResourceRequestInput`] from HTTP headers, method, and URL.
///
/// Uses Web Fetch `Headers.get` comma-joining semantics. If multiple `DPoP` headers are
/// present (RFC 9449 §4.3), `dpop_proof_jwt` retains the comma-joined value (or `","`
/// if non-UTF-8) so [`verify_access_token_request`] explicitly rejects the request.
pub fn request_to_resource_input(
    method: &str,
    url: &str,
    headers: &HeaderMap,
) -> ResourceRequestInput {
    let dpop_count = headers.get_all("dpop").iter().count();
    let dpop_proof_jwt = match get_joined_header(headers, "dpop") {
        Some(joined) => Some(joined),
        None if dpop_count > 1 => Some(",".to_string()),
        None => None,
    };
    ResourceRequestInput {
        authorization_header: get_joined_header(headers, "authorization"),
        dpop_proof_jwt,
        method: method.to_string(),
        url: url.to_string(),
    }
}

async fn verify_access_token_payload(
    token: &str,
    opts: &VerifyAccessTokenOptions,
) -> Result<JwtPayload, OAuth2Error> {
    let mut payload: Option<JwtPayload> = None;

    let jwks_source = opts
        .jwks_fetch
        .clone()
        .map(JwksSource::Function)
        .or_else(|| opts.jwks_url.clone().map(JwksSource::Url));

    let force_remote = opts.remote_verify.as_ref().is_some_and(|r| r.force);

    if let Some(source) = jwks_source
        && !force_remote
    {
        match verify_jws_access_token(
            token,
            VerifyJwsAccessTokenOptions {
                jwks_source: source,
                jwks_cache_key: opts.jwks_cache_key,
                verify_options: opts.verify_options.clone(),
                cache: opts.cache.clone(),
            },
        )
        .await
        {
            Ok(p) => payload = Some(p),
            Err(OAuth2Error::Jose(JoseError::JwsInvalid(_))) => {
                // Likely an opaque token — continue to remoteVerify if configured.
            }
            Err(OAuth2Error::Jose(JoseError::JwtExpired)) => {
                return Err(OAuth2Error::invalid_token("token expired"));
            }
            Err(OAuth2Error::Jose(je)) => {
                if je.is_infrastructure_error() {
                    return Err(OAuth2Error::Jose(je));
                }
                return Err(OAuth2Error::invalid_token("invalid access token"));
            }
            Err(other) => return Err(other),
        }
    }

    if let Some(ref remote) = opts.remote_verify {
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("client_id", &remote.client_id);
            form.append_pair("client_secret", &remote.client_secret);
            form.append_pair("token", token);
            form.append_pair("token_type_hint", "access_token");
            form.finish()
        };

        let mut headers = IndexMap::new();
        headers.insert("accept".to_string(), "application/json".to_string());
        headers.insert(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        );

        let res = fetch_refusing_redirects::<JwtPayload>(
            &remote.introspect_url,
            FetchOptions {
                method: Method::POST,
                headers,
                body: Some(body),
                on_error: None,
            },
        )
        .await?;

        if let Some(ref err) = res.error {
            tracing::error!(error = %err, "Introspection failed");
        }
        let Some(introspect) = res.data else {
            return Err(OAuth2Error::InternalServerError(
                "introspection failed".to_string(),
            ));
        };

        let active = introspect
            .get("active")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !active {
            return Err(OAuth2Error::invalid_token("token inactive"));
        }

        // Validate claims using verify_options, omitting `typ` (header-only) and optionally `aud`.
        let mut claim_opts = opts.verify_options.to_jwt_verify_options()?;
        claim_opts.typ = None;
        let has_aud = introspect.get("aud").is_some_and(|v| !v.is_null());
        if !has_aud && remote.allow_missing_audience {
            claim_opts.audience = None;
        }

        match verify_jwt_claims(None, &introspect, &claim_opts) {
            Ok(()) => payload = Some(introspect),
            Err(OAuth2Error::Jose(JoseError::JwtExpired)) => {
                return Err(OAuth2Error::invalid_token("token expired"));
            }
            Err(OAuth2Error::Jose(je)) if !je.is_infrastructure_error() => {
                return Err(OAuth2Error::invalid_token("invalid access token"));
            }
            Err(other) => return Err(other),
        }
    }

    let Some(payload) = payload else {
        return Err(OAuth2Error::invalid_token("no token payload"));
    };

    let granted_scopes = parse_granted_scopes(payload.get("scope"))?;

    if let Some(ref required) = opts.required_scopes {
        let missing: Vec<String> = required
            .iter()
            .filter(|req| match &opts.is_scope_satisfied {
                Some(matcher) => !matcher(req, &granted_scopes),
                None => !granted_scopes.contains(req.as_str()),
            })
            .cloned()
            .collect();
        if !missing.is_empty() {
            return Err(create_insufficient_scope_error(&missing, None)?);
        }
    }

    Ok(payload)
}

/// Verifies a bearer access token locally and/or via remote introspection.
/// Rejects DPoP-bound tokens (which require [`verify_access_token_request`]).
pub async fn verify_bearer_token(
    token: &str,
    opts: &VerifyAccessTokenOptions,
) -> Result<JwtPayload, OAuth2Error> {
    if let Some(ref req) = opts.required_scopes {
        validate_scope_tokens(req, "required scope")?;
    }
    let payload = verify_access_token_payload(token, opts).await?;
    if get_dpop_jkt_from_payload(&payload).is_some() {
        return Err(OAuth2Error::dpop_unauthorized(
            "DPoP-bound access token requires verifyAccessTokenRequest",
            Some("invalid_token"),
        ));
    }
    Ok(payload)
}

/// Verifies an HTTP resource request carrying either a `Bearer` or `DPoP` access token.
pub async fn verify_access_token_request(
    request: &ResourceRequestInput,
    opts: &VerifyAccessTokenRequestOptions,
) -> Result<JwtPayload, OAuth2Error> {
    if let Some(ref req) = opts.base.required_scopes {
        validate_scope_tokens(req, "required scope")?;
    }

    // RFC 9449 §4.3: A request carrying more than one DPoP header MUST be rejected.
    if request
        .dpop_proof_jwt
        .as_deref()
        .is_some_and(|s| s.contains(','))
    {
        return Err(OAuth2Error::dpop_unauthorized(
            "Multiple DPoP proof headers are not allowed",
            Some("invalid_dpop_proof"),
        ));
    }

    let Some(authorization) =
        parse_access_token_authorization(request.authorization_header.as_deref())
    else {
        return Err(OAuth2Error::dpop_unauthorized(
            "missing authorization header",
            None,
        ));
    };

    if authorization.token.is_empty() {
        return Err(OAuth2Error::dpop_unauthorized(
            "missing authorization header",
            None,
        ));
    }

    if authorization.scheme == AccessTokenAuthorizationScheme::Unknown {
        return Err(OAuth2Error::dpop_unauthorized(
            "authorization scheme must be Bearer or DPoP",
            Some("invalid_token"),
        ));
    }

    let payload = verify_access_token_payload(&authorization.token, &opts.base).await?;

    let dpop_opts = opts.dpop.clone().unwrap_or_default();
    let replay_store = dpop_opts
        .replay_store
        .unwrap_or_else(default_dpop_replay_store);

    if let Err(err) = enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &payload,
        authorization: &authorization,
        proof_jwt: request.dpop_proof_jwt.as_deref(),
        method: &request.method,
        url: &request.url,
        replay_store: Some(replay_store),
        proof_max_age_seconds: dpop_opts.proof_max_age_seconds,
        signing_algorithms: dpop_opts.signing_algorithms,
        now_seconds: dpop_opts.now_seconds,
    })
    .await
    {
        match err {
            OAuth2Error::DpopBinding { code, message } => {
                return Err(OAuth2Error::dpop_unauthorized(message, Some(code.as_str())));
            }
            other => return Err(other),
        }
    }

    Ok(payload)
}

//! Client authentication with signed assertions (`private_key_jwt`).

use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, Where, encode_deterministic_id};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_oauth2::{
    CLIENT_ASSERTION_TYPE, JoseError, JwtVerifyOptions, OAuth2Error, RawJwks, decode_jwt_payload,
    decode_protected_header, verify_jws_with_raw_jwks,
};
use better_auth_utils::host::is_public_routable_host;
use chrono::Utc;
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header::ACCEPT};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;

use crate::authorize::get_issuer;
use crate::client_jwks::{ASSERTION_ALGORITHMS, validate_public_client_jwks};
use crate::error::{BASIC_CHALLENGE, bad_request, challenge_headers, oauth_api_error};
use crate::extensions::find_client_discovery;
use crate::fetch::HttpFetch;
use crate::provider::lock;
use crate::types::{
    Claims, Client, ClientDiscovery, ClientMetadataResourceFetch, FetchFailure, OAuthOptions,
    Provider, ResourceFetchRequest, SharedContext,
};

use crate::utils::{from_seconds, get_auth_endpoint_url, get_client};

const JWKS_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const JWKS_CACHE_MAX_ENTRIES: usize = 500;
pub(crate) const JWKS_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a caller waits for a request that ignores its timeout.
const JWKS_FETCH_SETTLE_DEADLINE: Duration = Duration::from_secs(6);
const MAX_JWKS_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_JWKS_STALE_IF_ERROR_SECONDS: f64 = 86_400.0;
/// How long stale keys are served after a failure before trying again.
const JWKS_STALE_REFETCH_INTERVAL: Duration = Duration::from_secs(60);
/// How long a failure still explains stale keys when this server itself
/// refuses to send another request.
const JWKS_STALE_REFUSAL_WINDOW: Duration = Duration::from_secs(5 * 60);
const MAX_ASSERTION_CLOCK_TOLERANCE_SECONDS: i64 = 60;

/// Why a key set could not be loaded.
#[derive(Debug, Clone)]
enum JwksFailure {
    /// The server of the client is unavailable for now.
    Transient(String),
    /// This server refused to send the request.
    Capacity,
    /// The request failed on the way.
    Transport,
    /// The server of the client answered with something other than a key set.
    Terminal,
}

/// The keys, or `None` when the document is not a valid key set.
type FetchedJwks = Option<Arc<Value>>;
type JwksResult = Result<FetchedJwks, JwksFailure>;

#[derive(Clone)]
struct CacheEntry {
    jwks: Arc<Value>,
    fetched_at: Instant,
    sequence: u64,
}

#[derive(Clone)]
struct PendingFetch {
    result: Shared<BoxFuture<'static, JwksResult>>,
    started_at: Instant,
    sequence: u64,
}

impl PendingFetch {
    fn is_fetching(&self, now: Instant) -> bool {
        now.duration_since(self.started_at) < JWKS_FETCH_TIMEOUT
    }
}

#[derive(Clone)]
struct RecordedFailure {
    /// When and why a transient failure happened. `None` for terminal ones.
    transient: Option<(Instant, String)>,
    sequence: u64,
}

#[derive(Default)]
struct CacheState {
    /// Key sets, least recently used first.
    sets: IndexMap<String, CacheEntry>,
    fetches: IndexMap<String, PendingFetch>,
    failures: IndexMap<String, RecordedFailure>,
    next_sequence: u64,
}

impl CacheState {
    fn read(&mut self, key: &str) -> Option<CacheEntry> {
        let entry = self.sets.shift_remove(key)?;
        self.sets.insert(key.to_owned(), entry.clone());
        Some(entry)
    }

    fn store(&mut self, key: &str, entry: CacheEntry) -> Arc<Value> {
        if let Some(current) = self.sets.get(key)
            && current.sequence > entry.sequence
        {
            return current.jwks.clone();
        }
        let jwks = entry.jwks.clone();
        self.sets.shift_remove(key);
        self.sets.insert(key.to_owned(), entry);
        if self.sets.len() > JWKS_CACHE_MAX_ENTRIES {
            self.sets.shift_remove_index(0);
        }
        jwks
    }

    fn record_failure(&mut self, key: &str, failure: &JwksFailure, sequence: u64) {
        let is_outdated = self
            .sets
            .get(key)
            .is_some_and(|cached| cached.sequence > sequence);
        if is_outdated || matches!(failure, JwksFailure::Capacity) {
            return;
        }
        let is_terminal = matches!(failure, JwksFailure::Terminal);
        let was_terminal = self
            .failures
            .get(key)
            .is_some_and(|failure| failure.transient.is_none());
        if !is_terminal && was_terminal {
            return;
        }
        self.failures.shift_remove(key);
        let transient = match failure {
            JwksFailure::Transport => return,
            JwksFailure::Transient(reason) => Some((Instant::now(), reason.clone())),
            JwksFailure::Terminal | JwksFailure::Capacity => None,
        };
        let failure = RecordedFailure {
            transient,
            sequence,
        };
        self.failures.insert(key.to_owned(), failure);
        if self.failures.len() > JWKS_CACHE_MAX_ENTRIES
            && let Some((oldest, failure)) = self.failures.shift_remove_index(0)
            && failure.transient.is_none()
        {
            // Without the failure the keys would look usable again.
            self.sets.shift_remove(&oldest);
        }
    }
}

/// The keys of clients, with requests in flight and recent failures.
#[derive(Clone, Default)]
pub(crate) struct ClientJwksCache(Arc<Mutex<CacheState>>);

struct LoadJwks<'a> {
    key: &'a str,
    uri: &'a Url,
    fetch: Arc<dyn ClientMetadataResourceFetch>,
    /// Only requests started since this one answer the caller.
    minimum_sequence: u64,
    records_failures: bool,
}

impl ClientJwksCache {
    fn next_sequence(&self) -> u64 {
        lock(&self.0).next_sequence
    }

    /// Joins a request in flight or starts a new one.
    fn start(&self, load: &LoadJwks<'_>, except: Option<u64>) -> (PendingFetch, bool) {
        let mut state = lock(&self.0);
        let now = Instant::now();
        state.fetches.retain(|_, fetch| fetch.is_fetching(now));
        if let Some(current) = state.fetches.get(load.key)
            && Some(current.sequence) != except
            && current.sequence >= load.minimum_sequence
        {
            return (current.clone(), true);
        }
        let sequence = state.next_sequence;
        state.next_sequence += 1;
        let cache = self.clone();
        let (key, uri, fetch) = (load.key.to_owned(), load.uri.clone(), load.fetch.clone());
        // The request outlives the caller, so its keys are cached even when
        // the caller gives up.
        let request = tokio::spawn(async move {
            let result = fetch_jwks(uri, fetch.as_ref()).await;
            let mut state = lock(&cache.0);
            if state
                .fetches
                .get(&key)
                .is_some_and(|fetch| fetch.sequence == sequence)
            {
                state.fetches.shift_remove(&key);
            }
            let Some(jwks) = result? else { return Ok(None) };
            if state
                .failures
                .get(&key)
                .is_some_and(|failure| sequence > failure.sequence)
            {
                state.failures.shift_remove(&key);
            }
            let entry = CacheEntry {
                jwks: Arc::new(jwks),
                fetched_at: now,
                sequence,
            };
            Ok(Some(state.store(&key, entry)))
        });
        let result = async move { request.await.unwrap_or(Err(JwksFailure::Transport)) };
        let fetch = PendingFetch {
            result: result.boxed().shared(),
            started_at: now,
            sequence,
        };
        state.fetches.insert(load.key.to_owned(), fetch.clone());
        (fetch, false)
    }

    async fn settle(fetch: &PendingFetch) -> JwksResult {
        let deadline = fetch.started_at + JWKS_FETCH_SETTLE_DEADLINE;
        tokio::time::timeout_at(deadline, fetch.result.clone())
            .await
            .unwrap_or(Err(JwksFailure::Transport))
    }

    async fn answer(&self, load: &LoadJwks<'_>, fetch: &PendingFetch) -> JwksResult {
        let result = Self::settle(fetch).await;
        if load.records_failures {
            let failure = match &result {
                Ok(Some(_)) => None,
                Ok(None) => Some(&JwksFailure::Terminal),
                Err(failure) => Some(failure),
            };
            if let Some(failure) = failure {
                lock(&self.0).record_failure(load.key, failure, fetch.sequence);
            }
        }
        result
    }

    async fn load(&self, load: LoadJwks<'_>) -> JwksResult {
        let (first, is_joined) = self.start(&load, None);
        if !is_joined {
            return self.answer(&load, &first).await;
        }
        if let Ok(Some(jwks)) = Self::settle(&first).await {
            return Ok(Some(jwks));
        }
        // Someone else's failed request does not decide this one.
        let (second, _) = self.start(&load, Some(first.sequence));
        self.answer(&load, &second).await
    }
}

async fn fetch_jwks(
    url: Url,
    fetch: &dyn ClientMetadataResourceFetch,
) -> Result<Option<Value>, JwksFailure> {
    static JSON_CONTENT_TYPE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^application/(?:[-\w.]+\+)?json\s*(?:;|$)").expect("valid pattern")
    });
    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    let request = ResourceFetchRequest {
        url,
        method: Method::GET,
        headers,
        body: None,
        max_bytes: MAX_JWKS_RESPONSE_BYTES,
    };
    let response = tokio::time::timeout(JWKS_FETCH_TIMEOUT, fetch.fetch(request))
        .await
        .map_err(|_| JwksFailure::Transient("JWKS fetch timed out".into()))?
        .map_err(|failure| match failure {
            FetchFailure::Transient(reason) => {
                JwksFailure::Transient(format!("JWKS fetch failed: {reason}"))
            }
            FetchFailure::Capacity(_) => JwksFailure::Capacity,
            FetchFailure::TooLarge(_) => JwksFailure::Terminal,
            FetchFailure::Refused(_) => JwksFailure::Transport,
        })?;
    match response.status {
        200 => {}
        status @ (500 | 502 | 503 | 504) => {
            return Err(JwksFailure::Transient(format!(
                "JWKS fetch returned {status}"
            )));
        }
        _ => return Err(JwksFailure::Terminal),
    }
    let content_type = super::header(&response.headers, "content-type").unwrap_or_default();
    if !JSON_CONTENT_TYPE.is_match(content_type) || response.body.len() > MAX_JWKS_RESPONSE_BYTES {
        return Err(JwksFailure::Terminal);
    }
    let document: Option<Value> = serde_json::from_slice(&response.body).ok();
    Ok(document.and_then(|document| validate_public_client_jwks(&document).ok()))
}

fn get_stale_if_error(discovery: Option<&dyn ClientDiscovery>) -> Duration {
    let seconds = discovery
        .and_then(ClientDiscovery::jwks_stale_if_error)
        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)
        .unwrap_or_default();
    Duration::from_secs_f64(seconds.min(MAX_JWKS_STALE_IF_ERROR_SECONDS))
}

fn get_cache_key(client: &Client) -> String {
    format!(
        "{}:{}",
        client.client_discovery_id.as_deref().unwrap_or("managed"),
        client.jwks_uri.as_deref().unwrap_or_default()
    )
}

pub(crate) fn get_assertion_clock_tolerance(opts: &OAuthOptions) -> i64 {
    opts.assertion_clock_tolerance
        .unwrap_or_default()
        .clamp(0, MAX_ASSERTION_CLOCK_TOLERANCE_SECONDS)
}

pub(crate) fn is_private_hostname(hostname: &str) -> bool {
    !is_public_routable_host(hostname)
}

/// Asks the discovery of a client whether its keys may live on another origin.
pub(crate) async fn is_cross_origin_jwks_uri_allowed_by_discovery(
    ctx: &SharedContext,
    discovery: Option<&dyn ClientDiscovery>,
    client_id: &str,
    jwks_uri: &str,
) -> bool {
    let Some(discovery) = discovery else {
        return false;
    };
    match discovery
        .is_cross_origin_jwks_uri_allowed(ctx, client_id, jwks_uri)
        .await
    {
        Ok(is_allowed) => is_allowed,
        Err(error) => {
            ctx.context.logger.error(
                &format!(
                    "oauth-provider: client discovery \"{}\" isCrossOriginJwksUriAllowed failed",
                    discovery.id()
                ),
                &[error.into()],
            );
            false
        }
    }
}

async fn validate_jwks_uri(
    ctx: &SharedContext,
    jwks_uri: &str,
    client: &Client,
    discovery: Option<&dyn ClientDiscovery>,
) -> Result<Url> {
    let refuse = |description: &str| Err(bad_request("invalid_client", description));
    let url = Url::parse(jwks_uri).map_err(Error::other)?;
    if url.scheme() != "https" {
        return refuse("jwks_uri must use HTTPS");
    }
    if !url.username().is_empty() || url.password().is_some_and(|p| !p.is_empty()) {
        return refuse("jwks_uri must not contain credentials");
    }
    if jwks_uri.contains('#') {
        return refuse("jwks_uri must not include a fragment component");
    }
    if is_private_hostname(url.host_str().unwrap_or_default()) {
        return refuse("jwks_uri must not point to a private or reserved address");
    }
    let is_discovered = client.client_discovery_id.is_some();
    let is_client_origin = is_discovered
        && Url::parse(&client.client_id).is_ok_and(|client_id| {
            matches!(client_id.scheme(), "http" | "https") && client_id.origin() == url.origin()
        });
    let is_trusted = is_client_origin
        || ctx.context.is_trusted_origin(url.as_str(), false)
        || (is_discovered
            && is_cross_origin_jwks_uri_allowed_by_discovery(
                ctx,
                discovery,
                &client.client_id,
                jwks_uri,
            )
            .await);
    if is_trusted {
        Ok(url)
    } else {
        refuse("client jwks_uri is not trusted")
    }
}

fn get_client_fetch(
    provider: &Provider,
    client: &Client,
    discovery: Option<&dyn ClientDiscovery>,
) -> Option<Arc<dyn ClientMetadataResourceFetch>> {
    match discovery {
        Some(discovery) => discovery.metadata_resource_fetch(),
        None if client.client_discovery_id.is_some() => None,
        None => Some(
            provider
                .fetch
                .clone()
                .unwrap_or_else(|| Arc::new(HttpFetch::new())),
        ),
    }
}

/// The keys of a client, from its registration, the cache, or its `jwks_uri`.
async fn get_client_jwks(
    ctx: &SharedContext,
    provider: &Provider,
    client: &Client,
) -> Result<Arc<Value>> {
    if let Some(jwks) = client.jwks.as_deref().filter(|jwks| !jwks.is_empty()) {
        return Ok(Arc::new(serde_json::from_str(jwks).map_err(Error::other)?));
    }
    let Some(jwks_uri) = client.jwks_uri.as_deref().filter(|uri| !uri.is_empty()) else {
        return Err(bad_request(
            "invalid_client",
            "client has no JWKS configured",
        ));
    };
    let discovery = find_client_discovery(provider, client.client_discovery_id.as_deref());
    let discovery = discovery.as_deref();
    let fetch = get_client_fetch(provider, client, discovery).ok_or_else(|| {
        bad_request(
            "invalid_client",
            "client discovery does not provide a metadata resource transport",
        )
    })?;
    let uri = validate_jwks_uri(ctx, jwks_uri, client, discovery).await?;

    let cache = provider.client_jwks();
    let key = get_cache_key(client);
    let now = Instant::now();
    let stale_limit = JWKS_CACHE_TTL * 2;
    let stale_if_error = get_stale_if_error(discovery);
    let serve_stale_keys = |keys: CacheEntry, reason: &str| {
        ctx.context.logger.warn(
            &format!(
                "oauth-provider is verifying client {} with cached keys from {jwks_uri} because refreshing them failed: {reason}",
                client.client_id
            ),
            &[],
        );
        Ok(keys.jwks)
    };
    let (cached, failure) = {
        let mut state = lock(&cache.0);
        (state.read(&key), state.failures.get(&key).cloned())
    };
    if let Some(cached) = cached {
        let age = now - cached.fetched_at;
        if age < JWKS_CACHE_TTL {
            return Ok(cached.jwks);
        }
        if let Some((failed_at, reason)) = failure.and_then(|failure| failure.transient)
            && age >= stale_limit
            && age <= stale_if_error
            && now - failed_at < JWKS_STALE_REFETCH_INTERVAL
        {
            return serve_stale_keys(cached, &reason);
        }
    }

    let refused = || bad_request("invalid_client", "failed to fetch client JWKS");
    let result = cache.load(LoadJwks {
        key: &key,
        uri: &uri,
        fetch,
        minimum_sequence: 0,
        records_failures: !stale_if_error.is_zero(),
    });
    let error = match result.await {
        Ok(jwks) => return jwks.ok_or_else(refused),
        Err(error) => error,
    };
    let (current, failure) = {
        let mut state = lock(&cache.0);
        (state.read(&key), state.failures.get(&key).cloned())
    };
    let Some(current) = current else {
        return Err(refused());
    };
    let failed_at = Instant::now();
    let age = failed_at - current.fetched_at;
    if age < stale_limit {
        return Ok(current.jwks);
    }
    let is_terminal = failure.as_ref().is_some_and(|f| f.transient.is_none());
    if !is_terminal && age <= stale_if_error {
        match (error, failure.and_then(|failure| failure.transient)) {
            (JwksFailure::Transient(reason), _) => return serve_stale_keys(current, &reason),
            (JwksFailure::Capacity, Some((at, reason)))
                if failed_at - at <= JWKS_STALE_REFUSAL_WINDOW =>
            {
                return serve_stale_keys(current, &reason);
            }
            _ => {}
        }
    }
    Err(refused())
}

/// Loads the keys of a client again, for an assertion signed with a key the
/// cached set does not have.
async fn refetch_client_jwks(
    provider: &Provider,
    client: &Client,
    minimum_sequence: u64,
) -> Option<Arc<Value>> {
    let uri = Url::parse(client.jwks_uri.as_deref()?).ok()?;
    let discovery = find_client_discovery(provider, client.client_discovery_id.as_deref());
    let discovery = discovery.as_deref();
    let load = LoadJwks {
        key: &get_cache_key(client),
        uri: &uri,
        fetch: get_client_fetch(provider, client, discovery)?,
        minimum_sequence,
        records_failures: !get_stale_if_error(discovery).is_zero(),
    };
    provider.client_jwks().load(load).await.ok().flatten()
}

/// Checks the audience and lifetime of an assertion and redeems its `jti`.
///
/// `namespace` separates the identifiers of different issuers. An assertion
/// can be redeemed once.
pub async fn consume_client_assertion(
    ctx: &SharedContext,
    opts: &OAuthOptions,
    namespace: &str,
    payload: &Claims,
    expected_audience: &str,
) -> Result<()> {
    let refuse = |description: &str| Err(bad_request("invalid_client", description));
    let is_for_endpoint = match payload.get("aud") {
        Some(Value::Array(audiences)) => audiences.iter().any(|aud| aud == expected_audience),
        Some(audience) => audience == expected_audience,
        None => false,
    };
    if !is_for_endpoint {
        return refuse("client assertion aud does not match the endpoint");
    }
    let max_lifetime = opts.assertion_max_lifetime.unwrap_or(300);
    let tolerance = get_assertion_clock_tolerance(opts);
    let now = Utc::now().timestamp();
    let Some(exp) = payload.get("exp").and_then(Value::as_f64) else {
        return refuse("client assertion must include exp claim");
    };
    if exp <= (now - tolerance) as f64 {
        return refuse("client assertion has expired");
    }
    if exp - now as f64 > (max_lifetime + tolerance) as f64 {
        return refuse(&format!(
            "client assertion exp is too far in the future (max {max_lifetime}s)"
        ));
    }
    if payload
        .get("iat")
        .and_then(Value::as_f64)
        .is_some_and(|iat| now as f64 - iat > (max_lifetime + tolerance) as f64)
    {
        return refuse(&format!(
            "client assertion iat is too far in the past (max {max_lifetime}s)"
        ));
    }
    let jti = payload.get("jti").and_then(Value::as_str);
    let Some(jti) = jti.filter(|jti| !jti.is_empty()) else {
        return refuse("client assertion must include jti claim");
    };
    const MODEL: &str = "oauthClientAssertion";
    let adapter = &ctx.context.adapter;
    let digest = Sha256::digest(format!("{namespace}:{jti}"));
    let id = encode_deterministic_id(
        &digest[..24],
        &ctx.context.options,
        Some((adapter.as_ref(), MODEL)),
    );
    let created = adapter
        .create(CreateArgs {
            model: MODEL.into(),
            data: record! {
                "id" => id.as_str(),
                "expiresAt" => from_seconds(exp.ceil() as i64 + tolerance),
            },
            select: None,
            force_allow_id: true,
        })
        .await;
    let Err(error) = created else { return Ok(()) };
    let used = adapter
        .find_one(FindOneArgs::new(MODEL, [Where::eq("id", id.as_str())]))
        .await;
    if matches!(used, Ok(Some(_))) {
        return refuse("client assertion jti has already been used");
    }
    Err(error)
}

/// Refuses clients.
pub type ClientCheck<'a> = dyn Fn(&Client) -> Result<()> + Send + Sync + 'a;

/// An assertion to verify and what it must match.
#[derive(Clone, Copy, Default)]
pub struct VerifyClientAssertion<'a> {
    /// The signed assertion.
    pub assertion: &'a str,
    /// The `client_assertion_type` of the request.
    pub assertion_type: &'a str,
    /// The `client_id` of the request.
    pub client_id_hint: Option<&'a str>,
    /// The URL of the endpoint. Defaults to the token endpoint.
    pub expected_audience: Option<&'a str>,
    /// Refuses the issuer of this server as audience.
    pub endpoint_audience_only: bool,
    /// Checks the client before its keys are loaded.
    pub assert_client: Option<&'a ClientCheck<'a>>,
}

/// Verifies an assertion and redeems it. Returns the client that signed it.
pub async fn verify_client_assertion(
    ctx: &SharedContext,
    provider: &Provider,
    request: VerifyClientAssertion<'_>,
) -> Result<Client> {
    let refuse = |description: &str| bad_request("invalid_client", description);
    let requested_sequence = provider.client_jwks().next_sequence();
    if request.assertion_type != CLIENT_ASSERTION_TYPE {
        return Err(refuse("unsupported client_assertion_type"));
    }
    let header = decode_protected_header(request.assertion)
        .map_err(|_| refuse("malformed client assertion: invalid JWT header"))?;
    let algorithm = header.alg.as_deref().unwrap_or("undefined");
    if !ASSERTION_ALGORITHMS.contains(&algorithm) {
        return Err(refuse(&format!(
            "unsupported assertion signing algorithm: {algorithm}"
        )));
    }
    let unverified = decode_jwt_payload(request.assertion)
        .map_err(|_| refuse("malformed client assertion: invalid JWT payload"))?;
    let client_id = ["sub", "iss"]
        .iter()
        .find_map(|claim| unverified.get(*claim).filter(|value| !value.is_null()))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| {
            refuse("client assertion must contain sub or iss claim identifying the client")
        })?;
    if request.client_id_hint.is_some_and(|hint| hint != client_id) {
        return Err(refuse("client_id in body does not match assertion sub/iss"));
    }
    let client = get_client(ctx, provider, client_id)
        .await?
        .ok_or_else(|| refuse("client not found"))?;
    if client.is_disabled() {
        return Err(refuse("client is disabled"));
    }
    if client.token_endpoint_auth_method.as_deref() != Some("private_key_jwt") {
        return Err(refuse(
            "client is not registered for private_key_jwt authentication",
        ));
    }
    if let Some(assert_client) = request.assert_client {
        assert_client(&client)?;
    }
    let jwks = get_client_jwks(ctx, provider, &client).await?;
    let mut audiences = vec![match request.expected_audience {
        Some(audience) => audience.to_owned(),
        None => get_auth_endpoint_url(&ctx.context, "/oauth2/token"),
    }];
    if !request.endpoint_audience_only {
        audiences.push(get_issuer(&ctx.context, provider));
    }
    let options = JwtVerifyOptions {
        issuer: Some(vec![client_id.to_owned()]),
        audience: Some(audiences.clone()),
        algorithms: Some(ASSERTION_ALGORITHMS.map(str::to_owned).to_vec()),
        clock_tolerance: Some(get_assertion_clock_tolerance(provider)),
        ..JwtVerifyOptions::default()
    };
    let verify = |jwks: &Value| {
        let verified =
            verify_jws_with_raw_jwks(request.assertion, &RawJwks(jwks.clone()), &options)?;
        if verified
            .payload
            .get("sub")
            .is_none_or(|sub| sub != client_id)
        {
            return Err(OAuth2Error::from(JoseError::JwtClaimValidationFailed {
                claim: "sub".into(),
                message: "unexpected \"sub\" claim value".into(),
            }));
        }
        Ok(verified.payload)
    };
    let mut result = verify(&jwks);
    if matches!(result, Err(OAuth2Error::Jose(JoseError::JwksNoMatchingKey)))
        && let Some(jwks) = refetch_client_jwks(provider, &client, requested_sequence).await
    {
        result = verify(&jwks);
    }
    let payload = result.map_err(|_| {
        oauth_api_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "client assertion signature verification failed",
        )
        .with_headers(challenge_headers(BASIC_CHALLENGE))
    })?;
    let accepts = |value: &str| audiences.iter().any(|audience| audience == value);
    let audience = match payload.get("aud") {
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(Value::as_str)
            .find(|value| accepts(value)),
        value => value.and_then(Value::as_str),
    };
    consume_client_assertion(
        ctx,
        provider,
        &format!("private_key_jwt:{client_id}"),
        &payload,
        audience.unwrap_or_default(),
    )
    .await?;
    Ok(client)
}

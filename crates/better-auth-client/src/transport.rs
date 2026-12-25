//! Async HTTP transport abstraction with [`ReqwestTransport`] (RFC 6265 scoped cookie jar,
//! redirect credential protection, and shared connection pooling) and [`FnTransport`].

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use better_auth_utils::AbortSignal;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use cookie::Cookie;
use http::header::{COOKIE, HeaderName, HeaderValue, SET_COOKIE};
use http::{Request, Response, StatusCode};
use serde::Serialize;
use url::Url;

use crate::error::ClientError;
use crate::fetch::CancelToken;
use crate::url::parse_absolute_http_url;

/// Composite RFC 6265 §5.3 storage key `(name, domain, path)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CookieKey {
    name: String,
    domain: String,
    path: String,
}

/// Scoped cookie entry stored inside [`ScopedCookieJar`].
#[derive(Clone, PartialEq, Eq)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    /// Normalized lowercase domain (without leading dot).
    pub domain: String,
    /// Cookie path (always starts with `/`).
    pub path: String,
    /// `true` when no `Domain` attribute was present (exact host match only).
    pub host_only: bool,
    /// `true` when the `Secure` attribute was set (HTTPS only).
    pub secure: bool,
    /// `true` when the `HttpOnly` attribute was set.
    pub http_only: bool,
    /// Absolute expiration timestamp (`None` for session cookies).
    pub expires_at: Option<DateTime<Utc>>,
    creation_order: u64,
}

impl std::fmt::Debug for StoredCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCookie")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("host_only", &self.host_only)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// RFC 6265 §§5.3–5.4 scoped in-memory cookie jar keyed by `(name, domain, path)`.
#[derive(Debug, Default, Clone)]
pub struct ScopedCookieJar {
    entries: HashMap<CookieKey, StoredCookie>,
    next_order: u64,
}

fn is_ip_host(host: &str) -> bool {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.parse::<IpAddr>().is_ok()
}

/// RFC 6265 §5.1.3 domain-match check (both arguments must already be normalized lowercase).
fn domain_matches(request_host: &str, cookie_domain: &str) -> bool {
    if request_host == cookie_domain {
        return true;
    }
    if is_ip_host(request_host) || is_ip_host(cookie_domain) {
        return false;
    }
    request_host.len() > cookie_domain.len()
        && request_host.ends_with(cookie_domain)
        && request_host.as_bytes()[request_host.len() - cookie_domain.len() - 1] == b'.'
}

/// RFC 6265 §5.1.4 default-path calculation from the request URI path.
fn default_cookie_path(uri_path: &str) -> String {
    if !uri_path.starts_with('/') {
        return "/".to_string();
    }
    match uri_path.rfind('/') {
        None | Some(0) => "/".to_string(),
        Some(idx) => uri_path[..idx].to_string(),
    }
}

/// RFC 6265 §5.1.4 path-match check (respects `/` boundaries, so `/api` does NOT match `/apiv2`).
fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    if request_path == cookie_path {
        return true;
    }
    if let Some(rest) = request_path.strip_prefix(cookie_path) {
        return cookie_path.ends_with('/') || rest.starts_with('/');
    }
    false
}

/// Parses an RFC 6265 §5.2.2 `Max-Age` attribute directly from a raw `Set-Cookie` header value
/// so zero, negative, and large positive integers are handled strictly per spec.
fn parse_max_age_attr(raw_header: &str) -> Option<i64> {
    let mut result = None;
    for attr in raw_header.split(';').skip(1) {
        let Some((name, value)) = attr.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("max-age") {
            continue;
        }
        let val = value.trim();
        if val.is_empty() {
            continue;
        }
        let digits = val.strip_prefix('-').unwrap_or(val);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if val.starts_with('-') {
            result = Some(val.parse::<i64>().unwrap_or(i64::MIN));
        } else {
            result = Some(val.parse::<i64>().unwrap_or(i64::MAX));
        }
    }
    result
}

/// Extracts raw `Domain` attribute value (if any) from `Set-Cookie`.
fn parse_domain_attr(raw_header: &str) -> Option<String> {
    let mut result = None;
    for attr in raw_header.split(';').skip(1) {
        let Some((name, value)) = attr.split_once('=') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("domain") {
            result = Some(value.trim().to_string());
        }
    }
    result
}

impl ScopedCookieJar {
    /// Creates an empty [`ScopedCookieJar`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes all expired cookies relative to `now`.
    pub fn prune_expired(&mut self, now: DateTime<Utc>) {
        self.entries
            .retain(|_, cookie| cookie.expires_at.is_none_or(|exp| exp > now));
    }

    /// Clears all stored cookies.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Returns `true` if the jar has no non-expired cookies at `now`.
    #[must_use]
    pub fn is_empty_at(&self, now: DateTime<Utc>) -> bool {
        !self
            .entries
            .values()
            .any(|c| c.expires_at.is_none_or(|exp| exp > now))
    }

    /// Returns all currently stored non-expired cookie entries.
    #[must_use]
    pub fn entries_at(&self, now: DateTime<Utc>) -> Vec<StoredCookie> {
        self.entries
            .values()
            .filter(|c| c.expires_at.is_none_or(|exp| exp > now))
            .cloned()
            .collect()
    }

    /// Stores a single `Set-Cookie` header value scoped to `request_url` at timestamp `now`.
    pub fn store_set_cookie(&mut self, request_url: &Url, raw: &str, now: DateTime<Utc>) {
        let Some(req_host_raw) = request_url.host_str() else {
            return;
        };
        let req_host = req_host_raw.to_ascii_lowercase();

        let Ok(parsed) = Cookie::parse(raw) else {
            return;
        };
        let name = parsed.name();
        if name.is_empty() {
            return;
        }

        // RFC 6265 §5.2.3 & §5.3 step 6: Domain attribute validation
        let (cookie_domain, host_only) = match parse_domain_attr(raw) {
            Some(raw_domain) if !raw_domain.is_empty() => {
                // Reject invalid control chars/whitespace/empty labels
                if raw_domain
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                {
                    return;
                }
                let stripped = raw_domain.strip_prefix('.').unwrap_or(&raw_domain);
                let normalized = stripped.to_ascii_lowercase();
                if normalized.is_empty()
                    || normalized.starts_with('.')
                    || normalized.ends_with('.')
                    || normalized.contains("..")
                {
                    return;
                }
                // Reject single-label non-exact domains (e.g. Domain=com for sub.example.com)
                if !normalized.contains('.') && normalized != req_host {
                    return;
                }
                // Request host MUST domain-match the Domain attribute
                if !domain_matches(&req_host, &normalized) {
                    return;
                }
                (normalized, false)
            }
            _ => (req_host, true),
        };

        // RFC 6265 §5.2.4 & §5.1.4: Path attribute or default-path
        let cookie_path = match parsed.path() {
            Some(p) if p.starts_with('/') => p.to_string(),
            _ => default_cookie_path(request_url.path()),
        };

        let key = CookieKey {
            name: name.to_string(),
            domain: cookie_domain.clone(),
            path: cookie_path.clone(),
        };

        // RFC 6265 §5.3 step 3: Max-Age takes precedence over Expires
        let expires_at = if let Some(max_age_secs) = parse_max_age_attr(raw) {
            if max_age_secs <= 0 {
                self.entries.remove(&key);
                return;
            }
            // Cap to reasonable delta to avoid chrono overflow
            let clamped = max_age_secs.min(60 * 60 * 24 * 365 * 100);
            Some(now + chrono::Duration::seconds(clamped))
        } else if let Some(cookie::Expiration::DateTime(odt)) = parsed.expires() {
            let exp = DateTime::<Utc>::from_timestamp(odt.unix_timestamp(), odt.nanosecond())
                .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
            if exp <= now {
                self.entries.remove(&key);
                return;
            }
            Some(exp)
        } else {
            None
        };

        let creation_order = self.entries.get(&key).map_or_else(
            || {
                self.next_order += 1;
                self.next_order
            },
            |existing| existing.creation_order,
        );

        self.entries.insert(
            key,
            StoredCookie {
                name: name.to_string(),
                value: parsed.value().to_string(),
                domain: cookie_domain,
                path: cookie_path,
                host_only,
                secure: parsed.secure().unwrap_or(false),
                http_only: parsed.http_only().unwrap_or(false),
                expires_at,
                creation_order,
            },
        );
    }

    /// Processes all `Set-Cookie` headers from an HTTP response for `request_url`.
    pub fn store_response_headers(
        &mut self,
        request_url: &Url,
        headers: &http::HeaderMap,
        now: DateTime<Utc>,
    ) {
        for value in headers.get_all(SET_COOKIE) {
            if let Ok(raw) = value.to_str() {
                self.store_set_cookie(request_url, raw, now);
            }
        }
    }

    /// Computes the RFC 6265 §5.4 `Cookie` header string for `request_url` at timestamp `now`.
    pub fn cookie_header_for(&mut self, request_url: &Url, now: DateTime<Utc>) -> Option<String> {
        self.prune_expired(now);

        let req_host = request_url.host_str()?.to_ascii_lowercase();
        let req_path = if request_url.path().is_empty() {
            "/"
        } else {
            request_url.path()
        };
        let is_https = request_url.scheme().eq_ignore_ascii_case("https");

        let mut matched: Vec<&StoredCookie> = self
            .entries
            .values()
            .filter(|c| {
                let host_ok = if c.host_only {
                    req_host == c.domain
                } else {
                    domain_matches(&req_host, &c.domain)
                };
                if !host_ok {
                    return false;
                }
                if !path_matches(req_path, &c.path) {
                    return false;
                }
                if c.secure && !is_https {
                    return false;
                }
                c.expires_at.is_none_or(|exp| exp > now)
            })
            .collect();

        if matched.is_empty() {
            return None;
        }

        // RFC 6265 §5.4 step 2: longer path first, then earlier creation order
        matched.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then_with(|| a.creation_order.cmp(&b.creation_order))
        });

        let joined = matched
            .into_iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ");
        Some(joined)
    }
}

/// Async HTTP transport trait used by [`FetchClient`](crate::fetch::FetchClient) and
/// [`AuthClient`](crate::client::AuthClient).
#[async_trait]
pub trait ClientTransport: Send + Sync {
    /// Sends an HTTP request and returns the raw HTTP response.
    async fn send(&self, req: Request<Bytes>) -> Result<Response<Bytes>, ClientError>;
}

/// Real HTTP transport backed by `reqwest`, with configurable timeout, strict no-auto-redirect
/// credential protection, and optional RFC 6265 scoped in-memory cookie jar persistence.
#[derive(Clone)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    cookies: Option<Arc<RwLock<ScopedCookieJar>>>,
}

impl std::fmt::Debug for ReqwestTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestTransport")
            .field("persist_cookies", &self.cookies.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for ReqwestTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestTransport {
    /// Creates a new `ReqwestTransport` with RFC 6265 cookie persistence enabled and a 30s timeout.
    #[must_use]
    pub fn new() -> Self {
        Self::builder().build().expect("default reqwest client")
    }

    /// Creates a new SSR-safe `ReqwestTransport` with cookie persistence disabled (`persist_cookies = false`).
    #[must_use]
    pub fn new_ssr() -> Self {
        Self::builder()
            .persist_cookies(false)
            .build()
            .expect("default ssr reqwest client")
    }

    /// Creates a builder to customize timeout and cookie storage.
    #[must_use]
    pub fn builder() -> ReqwestTransportBuilder {
        ReqwestTransportBuilder::default()
    }

    /// Creates a `ReqwestTransport` from an existing `reqwest::Client`.
    ///
    /// Note: For redirect credential safety, prefer building the client via
    /// [`ReqwestTransport::builder`] (which configures `reqwest::redirect::Policy::none()`).
    #[must_use]
    pub fn from_client(client: reqwest::Client, persist_cookies: bool) -> Self {
        Self {
            client,
            cookies: persist_cookies.then(|| Arc::new(RwLock::new(ScopedCookieJar::new()))),
        }
    }

    /// Creates a `ReqwestTransport` sharing an existing [`reqwest::Client`] connection pool while
    /// maintaining completely separate per-client cookie state (or disabled when `persist_cookies`
    /// is `false`, as required for SSR multi-user isolation).
    #[must_use]
    pub fn from_shared_pool(client: reqwest::Client, persist_cookies: bool) -> Self {
        Self::from_client(client, persist_cookies)
    }

    /// Returns a reference to the underlying pooled [`reqwest::Client`].
    #[must_use]
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Returns whether ambient cookie jar persistence is enabled on this transport.
    #[must_use]
    pub fn persists_cookies(&self) -> bool {
        self.cookies.is_some()
    }

    /// Creates a new [`ReqwestTransport`] that shares this transport's HTTP connection pool
    /// (`reqwest::Client`) without sharing its cookie jar.
    #[must_use]
    pub fn with_isolated_cookies(&self, persist_cookies: bool) -> Self {
        Self::from_shared_pool(self.client.clone(), persist_cookies)
    }

    /// Returns a flat `name -> value` snapshot of non-expired cookies stored in the in-memory
    /// cookie jar (if enabled). For full domain/path-scoped inspection, use
    /// [`ReqwestTransport::stored_cookie_entries`].
    #[must_use]
    pub fn stored_cookies(&self) -> HashMap<String, String> {
        let now = Utc::now();
        self.cookies
            .as_ref()
            .and_then(|jar| {
                jar.read().ok().map(|g| {
                    g.entries_at(now)
                        .into_iter()
                        .map(|c| (c.name, c.value))
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    /// Returns all non-expired scoped [`StoredCookie`] entries in the in-memory jar.
    #[must_use]
    pub fn stored_cookie_entries(&self) -> Vec<StoredCookie> {
        let now = Utc::now();
        self.cookies
            .as_ref()
            .and_then(|jar| jar.read().ok().map(|g| g.entries_at(now)))
            .unwrap_or_default()
    }

    /// Returns the RFC 6265 `Cookie` header that would be sent for `url` from the jar.
    #[must_use]
    pub fn cookie_header_for_url(&self, url: &Url) -> Option<String> {
        let jar = self.cookies.as_ref()?;
        let mut guard = jar.write().ok()?;
        guard.cookie_header_for(url, Utc::now())
    }

    /// Clears all cookies in the in-memory cookie jar.
    pub fn clear_cookies(&self) {
        if let Some(ref jar) = self.cookies
            && let Ok(mut guard) = jar.write()
        {
            guard.clear();
        }
    }

    fn apply_stored_cookies(&self, request_url: &Url, req: &mut Request<Bytes>) {
        let Some(ref jar) = self.cookies else {
            return;
        };
        let Ok(mut guard) = jar.write() else {
            return;
        };
        let Some(jar_header) = guard.cookie_header_for(request_url, Utc::now()) else {
            return;
        };

        let existing_parts: Vec<String> = req
            .headers()
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();

        let combined = if existing_parts.is_empty() {
            jar_header
        } else {
            format!("{jar_header}; {}", existing_parts.join("; "))
        };

        if let Ok(val) = HeaderValue::from_str(&combined) {
            req.headers_mut().insert(COOKIE, val);
        }
    }

    fn store_response_cookies(&self, request_url: &Url, headers: &http::HeaderMap) {
        let Some(ref jar) = self.cookies else {
            return;
        };
        let Ok(mut guard) = jar.write() else {
            return;
        };
        guard.store_response_headers(request_url, headers, Utc::now());
    }
}

/// Builder for [`ReqwestTransport`].
#[derive(Debug, Clone)]
pub struct ReqwestTransportBuilder {
    timeout: Option<Duration>,
    persist_cookies: bool,
}

impl Default for ReqwestTransportBuilder {
    fn default() -> Self {
        Self {
            timeout: Some(Duration::from_secs(30)),
            persist_cookies: true,
        }
    }
}

impl ReqwestTransportBuilder {
    /// Sets the per-request timeout.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Disables the default timeout.
    #[must_use]
    pub fn no_timeout(mut self) -> Self {
        self.timeout = None;
        self
    }

    /// Enables or disables automatic in-memory `Set-Cookie` / `Cookie` handling.
    #[must_use]
    pub fn cookie_store(mut self, enabled: bool) -> Self {
        self.persist_cookies = enabled;
        self
    }

    /// Enables or disables automatic in-memory `Set-Cookie` / `Cookie` persistence.
    #[must_use]
    pub fn persist_cookies(mut self, enabled: bool) -> Self {
        self.persist_cookies = enabled;
        self
    }

    /// Builds the [`ReqwestTransport`] with `reqwest::redirect::Policy::none()` so cookies and
    /// credentials can never leak across automatic redirects.
    pub fn build(self) -> Result<ReqwestTransport, ClientError> {
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if let Some(timeout) = self.timeout {
            builder = builder.timeout(timeout);
        }
        let client = builder
            .build()
            .map_err(|e| ClientError::Network(e.to_string()))?;
        Ok(ReqwestTransport::from_client(client, self.persist_cookies))
    }
}

fn is_request_cancelled(
    cancel_token: Option<&CancelToken>,
    abort_signal: Option<&AbortSignal>,
) -> bool {
    cancel_token.is_some_and(CancelToken::is_cancelled)
        || abort_signal.is_some_and(AbortSignal::is_aborted)
}

#[async_trait]
impl ClientTransport for ReqwestTransport {
    async fn send(&self, mut req: Request<Bytes>) -> Result<Response<Bytes>, ClientError> {
        let url_str = req.uri().to_string();
        let parsed_url = parse_absolute_http_url(&url_str)?;

        let cancel_token = req.extensions().get::<CancelToken>().cloned();
        let abort_signal = req.extensions().get::<AbortSignal>().cloned();
        if is_request_cancelled(cancel_token.as_ref(), abort_signal.as_ref()) {
            return Err(ClientError::Aborted);
        }

        self.apply_stored_cookies(&parsed_url, &mut req);

        let method = reqwest::Method::from_bytes(req.method().as_str().as_bytes())
            .map_err(|e| ClientError::Other(e.to_string()))?;

        let mut builder = self.client.request(method, parsed_url.as_str());
        for (name, value) in req.headers() {
            builder = builder.header(name.as_str(), value.as_bytes());
        }
        let body = req.into_body();
        if !body.is_empty() {
            builder = builder.body(body);
        }

        let resp = builder
            .send()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))?;

        let status = StatusCode::from_u16(resp.status().as_u16())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut response_builder = Response::builder().status(status);
        for (name, value) in resp.headers() {
            if let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(name.as_str().as_bytes()),
                HeaderValue::from_bytes(value.as_bytes()),
            ) {
                response_builder = response_builder.header(hname, hval);
            }
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ClientError::Network(e.to_string()))?;

        // Re-check cancellation BEFORE mutating the cookie jar so superseded/aborted requests
        // never pollute cookie state.
        if is_request_cancelled(cancel_token.as_ref(), abort_signal.as_ref()) {
            return Err(ClientError::Aborted);
        }

        let response = response_builder
            .body(bytes)
            .map_err(|e| ClientError::Other(e.to_string()))?;

        self.store_response_cookies(&parsed_url, response.headers());
        Ok(response)
    }
}

type BoxFutureResponse = Pin<Box<dyn Future<Output = Result<Response<Bytes>, ClientError>> + Send>>;
type TransportHandler = Arc<dyn Fn(Request<Bytes>) -> BoxFutureResponse + Send + Sync>;

/// Custom async function transport, equivalent to Better Auth's `fetchOptions.customFetchImpl`.
///
/// Allows wiring an [`AuthClient`](crate::client::AuthClient) directly to an in-process
/// `BetterAuth::handler`, `axum::Router`, or mock closure without opening a TCP socket.
#[derive(Clone)]
pub struct FnTransport {
    handler: TransportHandler,
}

impl std::fmt::Debug for FnTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FnTransport").finish_non_exhaustive()
    }
}

impl FnTransport {
    /// Creates an [`FnTransport`] from any async closure handling `http::Request<Bytes>`.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(Request<Bytes>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Response<Bytes>, ClientError>> + Send + 'static,
    {
        Self {
            handler: Arc::new(move |req| Box::pin(f(req))),
        }
    }

    /// Creates an [`FnTransport`] that always responds with the given JSON payload and HTTP 200.
    pub fn fixed_json<T: Serialize + Send + Sync + 'static>(value: T) -> Self {
        let payload = serde_json::to_vec(&value).unwrap_or_else(|_| b"null".to_vec());
        let bytes = Bytes::from(payload);
        Self::new(move |_req| {
            let body = bytes.clone();
            async move {
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .body(body)
                    .expect("valid response"))
            }
        })
    }
}

#[async_trait]
impl ClientTransport for FnTransport {
    async fn send(&self, req: Request<Bytes>) -> Result<Response<Bytes>, ClientError> {
        (self.handler)(req).await
    }
}

/// Helper to build a JSON `http::Response<Bytes>` in tests and custom transports.
#[must_use]
pub fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<Bytes> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"null".to_vec());
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Bytes::from(bytes))
        .expect("valid JSON response")
}

/// Helper to build an empty `http::Response<Bytes>` with the given status code.
#[must_use]
pub fn empty_response(status: StatusCode) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .body(Bytes::new())
        .expect("valid empty response")
}

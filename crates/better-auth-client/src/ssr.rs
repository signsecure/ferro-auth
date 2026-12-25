//! SSR (server-side rendering) header/cookie forwarding, Nuxt-compatible session fetch config,
//! and hydration-safe atom reading.
//!
//! Ported from `packages/better-auth/src/client/vue/index.ts`,
//! `packages/better-auth/src/client/vue/vue-store.ts`, and
//! `packages/better-auth/src/client/client-ssr.test.ts`.

use std::sync::Arc;

use better_auth_utils::url::trim_trailing_slashes;
use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use indexmap::IndexMap;

use crate::atom::Atom;
use crate::client::{AuthClient, ClientOptions};
use crate::environment::ClientEnvironment;
use crate::fetch::{RedactedHeaderMap, is_sensitive_header_name};
use crate::transport::ReqwestTransport;

/// Explicit allowlist of incoming request headers permitted to be forwarded during SSR.
///
/// Prevents hop-by-hop, host-spoofing, or internal infrastructure headers from leaking into
/// outbound Better Auth requests.
pub const ALLOWED_SSR_FORWARD_HEADERS: &[&str] = &[
    "cookie",
    "authorization",
    "user-agent",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "accept-language",
    "origin",
    "referer",
];

/// Returns `true` if `name` is on [`ALLOWED_SSR_FORWARD_HEADERS`] (case-insensitive).
#[must_use]
pub fn is_allowed_ssr_header(name: &str) -> bool {
    ALLOWED_SSR_FORWARD_HEADERS
        .iter()
        .any(|allowed| name.eq_ignore_ascii_case(allowed))
}

fn filter_allowed_header_map(headers: &HeaderMap) -> HeaderMap {
    let mut filtered = HeaderMap::new();
    for (name, value) in headers {
        if is_allowed_ssr_header(name.as_str()) {
            filtered.append(name.clone(), value.clone());
        }
    }
    filtered
}

/// Preserves standard header input representations (`HeaderMap`, optional-value map with `None`
/// entries stripped, or tuple pairs), matching `toHeadersInit` in `client/vue/index.ts`.
#[derive(Clone, PartialEq, Eq)]
pub enum SsrHeaders {
    /// Record-like map with optional values; `None` entries are omitted on normalization.
    Record(IndexMap<String, Option<String>>),
    /// Standard HTTP `HeaderMap`.
    HeaderMap(HeaderMap),
    /// Ordered `(name, value)` tuple list.
    Tuples(Vec<(String, String)>),
}

impl std::fmt::Debug for SsrHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HeaderMap(map) => f
                .debug_tuple("HeaderMap")
                .field(&RedactedHeaderMap(map))
                .finish(),
            Self::Record(rec) => {
                let mut map = f.debug_map();
                for (k, v) in rec {
                    if is_sensitive_header_name(k) {
                        map.entry(k, &v.as_ref().map(|_| "[REDACTED]"));
                    } else {
                        map.entry(k, v);
                    }
                }
                map.finish()
            }
            Self::Tuples(tuples) => {
                let mut list = f.debug_list();
                for (k, v) in tuples {
                    if is_sensitive_header_name(k) {
                        list.entry(&(k.as_str(), "[REDACTED]"));
                    } else {
                        list.entry(&(k.as_str(), v.as_str()));
                    }
                }
                list.finish()
            }
        }
    }
}

/// Normalized header output produced by [`to_headers_init`].
#[derive(Clone, PartialEq, Eq)]
pub enum NormalizedSsrHeaders {
    Record(IndexMap<String, String>),
    HeaderMap(HeaderMap),
    Tuples(Vec<(String, String)>),
}

impl std::fmt::Debug for NormalizedSsrHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HeaderMap(map) => f
                .debug_tuple("HeaderMap")
                .field(&RedactedHeaderMap(map))
                .finish(),
            Self::Record(rec) => {
                let mut map = f.debug_map();
                for (k, v) in rec {
                    if is_sensitive_header_name(k) {
                        map.entry(k, &"[REDACTED]");
                    } else {
                        map.entry(k, v);
                    }
                }
                map.finish()
            }
            Self::Tuples(tuples) => {
                let mut list = f.debug_list();
                for (k, v) in tuples {
                    if is_sensitive_header_name(k) {
                        list.entry(&(k.as_str(), "[REDACTED]"));
                    } else {
                        list.entry(&(k.as_str(), v.as_str()));
                    }
                }
                list.finish()
            }
        }
    }
}

/// Strips `None` entries and filters headers to [`ALLOWED_SSR_FORWARD_HEADERS`] while preserving
/// `HeaderMap`, `Record`, and tuple representations.
///
/// Mirrors `toHeadersInit(headers)` in `packages/better-auth/src/client/vue/index.ts`.
#[must_use]
pub fn to_headers_init(headers: Option<&SsrHeaders>) -> Option<NormalizedSsrHeaders> {
    match headers? {
        SsrHeaders::HeaderMap(map) => Some(NormalizedSsrHeaders::HeaderMap(
            filter_allowed_header_map(map),
        )),
        SsrHeaders::Tuples(tuples) => {
            let filtered = tuples
                .iter()
                .filter(|(k, _)| is_allowed_ssr_header(k))
                .cloned()
                .collect();
            Some(NormalizedSsrHeaders::Tuples(filtered))
        }
        SsrHeaders::Record(record) => {
            let mut normalized = IndexMap::new();
            for (name, value) in record {
                if let Some(v) = value
                    && is_allowed_ssr_header(name)
                {
                    normalized.insert(name.clone(), v.clone());
                }
            }
            Some(NormalizedSsrHeaders::Record(normalized))
        }
    }
}

/// Options passed to an SSR/Nuxt-compatible session fetcher (`useSession(useFetch)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrSessionFetchConfig {
    /// Target session URL (stays relative when `base_url` is unset so SSR forwards incoming cookies).
    pub url: String,
    /// Stable cache key (`better-auth:session:{baseURL|inferred}:{basePath}`).
    pub key: String,
    /// Normalized forwarded headers (including `cookie`).
    pub headers: Option<NormalizedSsrHeaders>,
}

/// Computes the SSR session fetch URL, stable cache key, and normalized headers.
///
/// Mirrors the `sessionURL` / `sessionCacheKey` / `toHeadersInit` logic in `client/vue/index.ts`:
/// - When `base_url` is `None` or empty, keeps `url` relative (`"/api/auth/get-session"`,
///   `"/auth/get-session"`, `"/get-session"`) even if `VERCEL_URL`, `NEXTAUTH_URL`, or
///   `NEXT_PUBLIC_AUTH_URL` are set in the process environment.
/// - When `base_url` is set, uses `"{resolved_base_url}/get-session"`.
#[must_use]
pub fn build_ssr_session_fetch_config(
    base_url: Option<&str>,
    base_path: Option<&str>,
    resolved_base_url: &str,
    headers: Option<&SsrHeaders>,
) -> SsrSessionFetchConfig {
    let non_empty_base_url = base_url.filter(|s| !s.is_empty());
    let base_url_key = non_empty_base_url.unwrap_or("inferred");
    let raw_base_path = base_path.unwrap_or("/api/auth");
    let key = format!("better-auth:session:{base_url_key}:{raw_base_path}");

    let with_leading = if raw_base_path.starts_with('/') {
        raw_base_path.to_string()
    } else {
        format!("/{raw_base_path}")
    };
    let session_path = trim_trailing_slashes(&with_leading);

    let url = if non_empty_base_url.is_some() {
        format!("{}/get-session", trim_trailing_slashes(resolved_base_url))
    } else {
        format!("{session_path}/get-session")
    };

    SsrSessionFetchConfig {
        url,
        key,
        headers: to_headers_init(headers),
    }
}

/// Reads an [`Atom<T>`] safely during SSR without attaching a listener that would outlive the
/// request and leak across concurrent renders.
///
/// Mirrors `useStore` in `packages/better-auth/src/client/vue/vue-store.ts`.
#[must_use]
pub fn read_store_ssr_safe<T: Clone + Send + Sync + 'static>(
    store: &Atom<T>,
    is_server: bool,
) -> (T, Option<crate::atom::Unsubscribe>) {
    if is_server {
        // On the server, scopes are never disposed, so read snapshot without subscribing!
        (store.get(), None)
    } else {
        let unsub = store.subscribe(|_, _| {});
        (store.get(), Some(unsub))
    }
}

/// SSR-configured wrapper around [`AuthClient`] (analogous to `createVueClient` in SSR mode:
/// `load_env = false`, enforced `is_server = true`, ambient cookie jar disabled by default,
/// allowlisted header forwarding, relative session URL when `base_url` is unset, and zero-leak
/// listener reading across repeated SSR renders).
#[derive(Clone)]
pub struct SsrAuthClient {
    client: AuthClient,
    raw_base_url: Option<String>,
    raw_base_path: Option<String>,
    ssr_headers: Option<SsrHeaders>,
    option_approved_headers: HeaderMap,
}

impl std::fmt::Debug for SsrAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsrAuthClient")
            .field("base_url", &self.client.base_url())
            .finish_non_exhaustive()
    }
}

impl SsrAuthClient {
    /// Creates an SSR-mode client (`load_env = false`, enforced server mode, ambient cookie jar
    /// disabled by default, and allowlisted multi-value-preserving header forwarding).
    pub fn new(
        mut options: ClientOptions,
        ssr_headers: Option<SsrHeaders>,
    ) -> Result<Self, crate::error::ClientError> {
        let raw_base_url = options.base_url.clone();
        let raw_base_path = options.base_path.clone();
        options.load_env = false;

        // Always enforce server mode so no browser subscriptions or timers can ever leak.
        match options.environment {
            Some(ref env) => env.set_server(true),
            None => options.environment = Some(ClientEnvironment::server()),
        }

        // Disable ambient cookie jar persistence by default on SSR clients so concurrent
        // requests can never mix user identities.
        if options.transport.is_none() {
            options.transport = Some(Arc::new(ReqwestTransport::new_ssr()));
        }

        // Capture approved headers already configured on `ClientOptions.fetch_options.headers`
        // so `use_session_fetch_config()` also reflects them.
        let option_approved_headers = filter_allowed_header_map(&options.fetch_options.headers);

        // Append only allowlisted SSR headers, preserving multi-value headers via `append`.
        if let Some(ref headers) = ssr_headers {
            match headers {
                SsrHeaders::HeaderMap(map) => {
                    for (k, v) in map {
                        if is_allowed_ssr_header(k.as_str()) {
                            options.fetch_options.headers.append(k.clone(), v.clone());
                        }
                    }
                }
                SsrHeaders::Tuples(tuples) => {
                    for (k, v) in tuples {
                        if is_allowed_ssr_header(k)
                            && let (Ok(name), Ok(val)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(v),
                            )
                        {
                            options.fetch_options.headers.append(name, val);
                        }
                    }
                }
                SsrHeaders::Record(rec) => {
                    for (k, v) in rec {
                        if let Some(val_str) = v
                            && is_allowed_ssr_header(k)
                            && let (Ok(name), Ok(val)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(val_str),
                            )
                        {
                            options.fetch_options.headers.append(name, val);
                        }
                    }
                }
            }
        }

        let client = AuthClient::new(options)?;
        Ok(Self {
            client,
            raw_base_url,
            raw_base_path,
            ssr_headers,
            option_approved_headers,
        })
    }

    /// Creates an SSR-mode client sharing a pooled [`reqwest::Client`] with ambient cookie jar
    /// persistence explicitly disabled (`persist_cookies = false`), ensuring complete identity
    /// isolation across concurrent SSR users.
    pub fn with_shared_pool(
        mut options: ClientOptions,
        ssr_headers: Option<SsrHeaders>,
        shared_pool: reqwest::Client,
    ) -> Result<Self, crate::error::ClientError> {
        options.transport = Some(Arc::new(ReqwestTransport::from_shared_pool(
            shared_pool,
            false,
        )));
        Self::new(options, ssr_headers)
    }

    /// Returns the underlying [`AuthClient`].
    #[must_use]
    pub fn inner(&self) -> &AuthClient {
        &self.client
    }

    /// Returns the SSR session fetch config (for Nuxt/framework `useSession(useFetch)`),
    /// combining allowlisted headers from both `ClientOptions.fetch_options.headers` and
    /// `ssr_headers`, and reads `$sessionSignal` without leaking listeners.
    #[must_use]
    pub fn use_session_fetch_config(&self) -> (SsrSessionFetchConfig, bool) {
        let signal_val = if let Some(crate::plugin::ClientAtom::Signal(sig)) =
            self.client.store().get("$sessionSignal")
        {
            let (val, _unsub) = read_store_ssr_safe(&sig, self.client.environment().is_server());
            val
        } else {
            false
        };

        let mut cfg = build_ssr_session_fetch_config(
            self.raw_base_url.as_deref(),
            self.raw_base_path.as_deref(),
            self.client.base_url(),
            self.ssr_headers.as_ref(),
        );

        if !self.option_approved_headers.is_empty() {
            cfg.headers = Some(match cfg.headers {
                None => NormalizedSsrHeaders::HeaderMap(self.option_approved_headers.clone()),
                Some(NormalizedSsrHeaders::HeaderMap(mut map)) => {
                    let mut combined = self.option_approved_headers.clone();
                    for (k, v) in map.drain() {
                        if let Some(name) = k {
                            combined.append(name, v);
                        }
                    }
                    NormalizedSsrHeaders::HeaderMap(combined)
                }
                Some(NormalizedSsrHeaders::Tuples(ssr_tuples)) => {
                    let mut combined = Vec::new();
                    for (k, v) in &self.option_approved_headers {
                        if let Ok(val) = v.to_str() {
                            combined.push((k.as_str().to_string(), val.to_string()));
                        }
                    }
                    combined.extend(ssr_tuples);
                    NormalizedSsrHeaders::Tuples(combined)
                }
                Some(NormalizedSsrHeaders::Record(ssr_rec)) => {
                    let mut combined = IndexMap::new();
                    for (k, v) in &self.option_approved_headers {
                        if let Ok(val) = v.to_str() {
                            combined.insert(k.as_str().to_string(), val.to_string());
                        }
                    }
                    for (k, v) in ssr_rec {
                        combined.insert(k, v);
                    }
                    NormalizedSsrHeaders::Record(combined)
                }
            });
        }

        (cfg, signal_val)
    }

    /// Reads the session atom snapshot without subscribing on the server (keeps `listener_count` unchanged).
    #[must_use]
    pub fn use_session_snapshot(
        &self,
    ) -> Arc<crate::query::AuthQueryState<crate::query::SessionData>> {
        let session_atom = self.client.use_session();
        if self.client.environment().is_server() {
            session_atom.value_arc()
        } else {
            let _ = session_atom.subscribe(|_, _| {});
            session_atom.value_arc()
        }
    }
}

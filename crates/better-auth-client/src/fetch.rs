//! Fetch client, cancellation tokens, lifecycle hooks, fetch plugins, and redirect plugin.
//!
//! Ported from `packages/better-auth/src/client/fetch-plugins.ts` and the
//! `@better-fetch/fetch` integration in `packages/better-auth/src/client/config.ts`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use better_auth_utils::url::is_safe_url_scheme;
use better_auth_utils::{AbortController, AbortSignal};
use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderName, HeaderValue, PROXY_AUTHORIZATION,
};
use http::{HeaderMap, Method, Request, Response};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::watch;

use crate::environment::ClientEnvironment;
use crate::error::{ClientError, FetchError, FetchResponse};
use crate::parser::{ParseOptions, parse_error_body, parse_json_value};
use crate::transport::ClientTransport;
use crate::url::{build_request_url, is_same_origin_request};

/// Returns `true` if `method` carries a JSON request body (mirrors `@better-fetch/fetch`'s `isPayloadMethod`).
#[must_use]
pub fn is_payload_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// Returns `true` for HTTP header names whose values may carry sensitive credentials.
pub(crate) fn is_sensitive_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("set-cookie")
        || name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
}

/// Helper formatting a `HeaderMap` with sensitive credential headers redacted.
pub(crate) struct RedactedHeaderMap<'a>(pub &'a HeaderMap);

impl std::fmt::Debug for RedactedHeaderMap<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = f.debug_map();
        for (name, value) in self.0 {
            if is_sensitive_header_name(name.as_str()) {
                map.entry(&name.as_str(), &"[REDACTED]");
            } else {
                map.entry(&name.as_str(), &value);
            }
        }
        map.finish()
    }
}

/// Awaitable cancellation controller paired with [`better_auth_utils::AbortController`].
///
/// Enables real async cancellation of in-flight transport requests via `tokio::select!` while
/// remaining compatible with [`AbortSignal`] observers.
#[derive(Debug, Clone)]
pub struct CancelController {
    abort: AbortController,
    tx: Arc<watch::Sender<bool>>,
}

impl Default for CancelController {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelController {
    /// Creates a new uncancelled [`CancelController`].
    #[must_use]
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            abort: AbortController::new(),
            tx: Arc::new(tx),
        }
    }

    /// Returns an awaitable [`CancelToken`] linked to this controller.
    #[must_use]
    pub fn token(&self) -> CancelToken {
        CancelToken {
            signal: self.abort.signal(),
            rx: self.tx.subscribe(),
        }
    }

    /// Returns the paired [`AbortSignal`].
    #[must_use]
    pub fn signal(&self) -> AbortSignal {
        self.abort.signal()
    }

    /// Cancels all tokens and aborts the paired [`AbortSignal`].
    pub fn cancel(&self, reason: impl Into<String>) {
        self.abort.abort(reason);
        let _ = self.tx.send(true);
    }

    /// Returns `true` if cancellation has already been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.abort.signal().is_aborted() || *self.tx.borrow()
    }
}

/// Awaitable cancellation token passed via [`FetchOptions`] and `http::Request` extensions.
#[derive(Debug, Clone)]
pub struct CancelToken {
    signal: AbortSignal,
    rx: watch::Receiver<bool>,
}

impl CancelToken {
    /// Returns `true` if cancellation has been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.signal.is_aborted() || *self.rx.borrow()
    }

    /// Returns the paired [`AbortSignal`].
    #[must_use]
    pub fn signal(&self) -> &AbortSignal {
        &self.signal
    }

    /// Resolves as soon as cancellation is triggered on the paired [`CancelController`].
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let mut rx = self.rx.clone();
        loop {
            if self.signal.is_aborted() || *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                if self.signal.is_aborted() {
                    return;
                }
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Context passed to `on_request` hooks.
#[derive(Clone)]
pub struct RequestContext {
    pub url: String,
    pub method: Method,
    pub headers: HeaderMap,
    pub body: Option<Value>,
    pub retry_attempts: u32,
    pub retry_attempt: u32,
}

impl std::fmt::Debug for RequestContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestContext")
            .field("url", &self.url)
            .field("method", &self.method)
            .field("headers", &RedactedHeaderMap(&self.headers))
            .field("body", &self.body.as_ref().map(|_| "[REDACTED]"))
            .field("retry_attempts", &self.retry_attempts)
            .field("retry_attempt", &self.retry_attempt)
            .finish()
    }
}

/// Context passed to `on_response` hooks.
#[derive(Clone)]
pub struct ResponseContext {
    pub url: String,
    pub status: u16,
    pub headers: HeaderMap,
    pub raw_body: Bytes,
}

impl std::fmt::Debug for ResponseContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseContext")
            .field("url", &self.url)
            .field("status", &self.status)
            .field("headers", &RedactedHeaderMap(&self.headers))
            .field("raw_body_len", &self.raw_body.len())
            .finish()
    }
}

/// Context passed to `on_success` hooks.
#[derive(Clone)]
pub struct SuccessContext {
    pub data: Value,
    pub status: u16,
    pub headers: HeaderMap,
}

impl std::fmt::Debug for SuccessContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SuccessContext")
            .field("data", &"[REDACTED]")
            .field("status", &self.status)
            .field("headers", &RedactedHeaderMap(&self.headers))
            .finish()
    }
}

/// Context passed to `on_error` hooks.
#[derive(Debug, Clone)]
pub struct ErrorContext {
    pub error: FetchError,
    pub retry_attempts: u32,
    pub retry_attempt: u32,
}

pub type BoxUnitFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
pub type OnRequestHook = Arc<dyn Fn(RequestContext) -> BoxUnitFuture + Send + Sync>;
pub type OnResponseHook = Arc<dyn Fn(ResponseContext) -> BoxUnitFuture + Send + Sync>;
pub type OnSuccessHook = Arc<dyn Fn(SuccessContext) -> BoxUnitFuture + Send + Sync>;
pub type OnErrorHook = Arc<dyn Fn(ErrorContext) -> BoxUnitFuture + Send + Sync>;

/// Fetch options matching `ClientFetchOption` / `BetterFetchOption`.
#[derive(Clone, Default)]
pub struct FetchOptions {
    pub method: Option<Method>,
    pub headers: HeaderMap,
    pub query: IndexMap<String, String>,
    pub body: Option<Value>,
    pub timeout: Option<Duration>,
    /// When `true`, callers can opt into throwing/returning errors directly.
    pub throw_on_error: bool,
    /// Suppresses atom signal notifications after a successful proxy call.
    pub disable_signal: bool,
    /// Optional retry count on non-2xx or network failures.
    pub retry_attempts: Option<u32>,
    /// Optional abort signal to cancel an in-flight request.
    pub signal: Option<AbortSignal>,
    /// Optional awaitable cancellation token raced against transport execution via `tokio::select!`.
    pub cancel_token: Option<CancelToken>,
    pub on_request: Option<OnRequestHook>,
    pub on_response: Option<OnResponseHook>,
    pub on_success: Option<OnSuccessHook>,
    pub on_error: Option<OnErrorHook>,
}

impl std::fmt::Debug for FetchOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchOptions")
            .field("method", &self.method)
            .field("headers", &RedactedHeaderMap(&self.headers))
            .field("query", &self.query)
            .field("body", &self.body.as_ref().map(|_| "[REDACTED]"))
            .field("timeout", &self.timeout)
            .field("throw_on_error", &self.throw_on_error)
            .field("disable_signal", &self.disable_signal)
            .field("retry_attempts", &self.retry_attempts)
            .field("has_signal", &self.signal.is_some())
            .field("has_cancel_token", &self.cancel_token.is_some())
            .finish_non_exhaustive()
    }
}

impl FetchOptions {
    /// Creates an empty [`FetchOptions`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the HTTP method (accepts `http::Method`).
    #[must_use]
    pub fn method(mut self, method: Method) -> Self {
        self.method = Some(method);
        self
    }

    /// Parses a case-insensitive method string (e.g. `"get"` -> `Method::GET`).
    pub fn method_str(mut self, method: &str) -> Result<Self, ClientError> {
        let parsed = Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|e| ClientError::Other(e.to_string()))?;
        self.method = Some(parsed);
        Ok(self)
    }

    /// Inserts a header (replacing any existing values for that header name).
    #[must_use]
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Appends a header value without overwriting existing values for that header name.
    #[must_use]
    pub fn append_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.append(name, value);
        self
    }

    /// Inserts a header from strings (ignores invalid HTTP header bytes).
    #[must_use]
    pub fn header_str(mut self, name: &str, value: &str) -> Self {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            self.headers.insert(k, v);
        }
        self
    }

    /// Appends a header from strings, preserving multi-value headers.
    #[must_use]
    pub fn append_header_str(mut self, name: &str, value: &str) -> Self {
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            self.headers.append(k, v);
        }
        self
    }

    /// Inserts a query parameter.
    #[must_use]
    pub fn query_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.insert(key.into(), value.into());
        self
    }

    /// Sets the JSON body.
    #[must_use]
    pub fn body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    /// Sets `disable_signal`.
    #[must_use]
    pub fn disable_signal(mut self, disable: bool) -> Self {
        self.disable_signal = disable;
        self
    }

    /// Sets `throw_on_error`.
    #[must_use]
    pub fn throw_on_error(mut self, throw: bool) -> Self {
        self.throw_on_error = throw;
        self
    }

    /// Sets the abort signal.
    #[must_use]
    pub fn signal(mut self, signal: AbortSignal) -> Self {
        self.signal = Some(signal);
        self
    }

    /// Sets the awaitable cancellation token (also sets `signal` to its paired [`AbortSignal`]).
    #[must_use]
    pub fn cancel_token(mut self, token: CancelToken) -> Self {
        self.signal = Some(token.signal().clone());
        self.cancel_token = Some(token);
        self
    }

    /// Sets an async `on_request` callback.
    #[must_use]
    pub fn on_request<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(RequestContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_request = Some(Arc::new(move |ctx| Box::pin(f(ctx))));
        self
    }

    /// Sets an async `on_response` callback.
    #[must_use]
    pub fn on_response<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(ResponseContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_response = Some(Arc::new(move |ctx| Box::pin(f(ctx))));
        self
    }

    /// Sets an async `on_success` callback.
    #[must_use]
    pub fn on_success<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(SuccessContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_success = Some(Arc::new(move |ctx| Box::pin(f(ctx))));
        self
    }

    /// Sets an async `on_error` callback.
    #[must_use]
    pub fn on_error<F, Fut>(mut self, f: F) -> Self
    where
        F: Fn(ErrorContext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.on_error = Some(Arc::new(move |ctx| Box::pin(f(ctx))));
        self
    }

    /// Merges `override_opts` on top of `self`, preserving multi-value headers cleanly.
    #[must_use]
    pub fn merge(&self, override_opts: &FetchOptions) -> FetchOptions {
        self.merge_with_origin_policy(override_opts, true)
    }

    fn merge_with_origin_policy(
        &self,
        override_opts: &FetchOptions,
        same_origin: bool,
    ) -> FetchOptions {
        let mut headers = self.headers.clone();
        if !same_origin {
            // Strip inherited credentials so SSR/default Cookie & Authorization headers NEVER
            // leak to cross-origin targets.
            headers.remove(COOKIE);
            headers.remove(AUTHORIZATION);
            headers.remove(PROXY_AUTHORIZATION);
        }
        // Replace each overridden header key while preserving multi-value entries in override_opts
        for name in override_opts.headers.keys() {
            headers.remove(name);
            for value in override_opts.headers.get_all(name) {
                headers.append(name.clone(), value.clone());
            }
        }

        let mut query = self.query.clone();
        for (k, v) in &override_opts.query {
            query.insert(k.clone(), v.clone());
        }
        let body = match (&self.body, &override_opts.body) {
            (Some(Value::Object(a)), Some(Value::Object(b))) => {
                let mut merged = a.clone();
                for (k, v) in b {
                    merged.insert(k.clone(), v.clone());
                }
                Some(Value::Object(merged))
            }
            (_, Some(b)) => Some(b.clone()),
            (Some(a), None) => Some(a.clone()),
            (None, None) => None,
        };

        FetchOptions {
            method: override_opts.method.clone().or_else(|| self.method.clone()),
            headers,
            query,
            body,
            timeout: override_opts.timeout.or(self.timeout),
            throw_on_error: override_opts.throw_on_error || self.throw_on_error,
            disable_signal: override_opts.disable_signal || self.disable_signal,
            retry_attempts: override_opts.retry_attempts.or(self.retry_attempts),
            signal: override_opts.signal.clone().or_else(|| self.signal.clone()),
            cancel_token: override_opts
                .cancel_token
                .clone()
                .or_else(|| self.cancel_token.clone()),
            on_request: override_opts.on_request.clone(),
            on_response: override_opts.on_response.clone(),
            on_success: override_opts.on_success.clone(),
            on_error: override_opts.on_error.clone(),
        }
    }
}

/// Plugin extending [`FetchClient`] with lifecycle hooks (mirrors `BetterFetchPlugin`).
#[async_trait]
pub trait FetchPlugin: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str {
        self.id()
    }
    async fn on_request(&self, _ctx: &RequestContext) {}
    async fn on_response(&self, _ctx: &ResponseContext) {}
    async fn on_success(&self, _ctx: &SuccessContext) {}
    async fn on_error(&self, _ctx: &ErrorContext) {}
}

/// Built-in redirect plugin ported from `packages/better-auth/src/client/fetch-plugins.ts`.
///
/// When a response payload contains `{ url: "...", redirect: true }` and `is_safe_url_scheme(url)`
/// returns `true`, navigates in browser mode.
pub struct RedirectPlugin {
    env: ClientEnvironment,
}

impl RedirectPlugin {
    #[must_use]
    pub fn new(env: ClientEnvironment) -> Self {
        Self { env }
    }
}

#[async_trait]
impl FetchPlugin for RedirectPlugin {
    fn id(&self) -> &str {
        "redirect"
    }

    fn name(&self) -> &str {
        "Redirect"
    }

    async fn on_success(&self, ctx: &SuccessContext) {
        let Some(url) = ctx.data.get("url").and_then(Value::as_str) else {
            return;
        };
        let redirect = ctx
            .data
            .get("redirect")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if redirect && is_safe_url_scheme(url) {
            self.env.navigate(url);
        }
    }
}

/// Core HTTP fetch client mirroring Better Auth's `$fetch`.
#[derive(Clone)]
pub struct FetchClient {
    base_url: String,
    transport: Arc<dyn ClientTransport>,
    default_options: FetchOptions,
    plugins: Vec<Arc<dyn FetchPlugin>>,
}

impl std::fmt::Debug for FetchClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchClient")
            .field("base_url", &self.base_url)
            .field("plugins_count", &self.plugins.len())
            .finish_non_exhaustive()
    }
}

impl FetchClient {
    /// Creates a new [`FetchClient`].
    #[must_use]
    pub fn new(
        base_url: impl Into<String>,
        transport: Arc<dyn ClientTransport>,
        default_options: FetchOptions,
        plugins: Vec<Arc<dyn FetchPlugin>>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            transport,
            default_options,
            plugins,
        }
    }

    /// Returns the resolved base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns a reference to the default fetch options.
    #[must_use]
    pub fn default_options(&self) -> &FetchOptions {
        &self.default_options
    }

    /// Sends a request and returns a raw JSON [`FetchResponse<Value>`].
    pub async fn fetch_value(
        &self,
        path: &str,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let call_opts = options.unwrap_or_default();

        // Compute query & resolved URL first so we can apply same-origin credential checks
        let mut combined_query = self.default_options.query.clone();
        for (k, v) in &call_opts.query {
            combined_query.insert(k.clone(), v.clone());
        }
        let url = build_request_url(&self.base_url, path, Some(&combined_query))?;
        let same_origin = is_same_origin_request(&self.base_url, &url);

        let merged = self
            .default_options
            .merge_with_origin_policy(&call_opts, same_origin);
        let method = merged.method.clone().unwrap_or(Method::GET);

        let retry_attempts = merged.retry_attempts.unwrap_or(0);
        let mut attempt: u32 = 0;

        loop {
            if merged
                .cancel_token
                .as_ref()
                .is_some_and(CancelToken::is_cancelled)
                || merged.signal.as_ref().is_some_and(AbortSignal::is_aborted)
            {
                return Err(ClientError::Aborted);
            }

            let body_for_request = if is_payload_method(&method) {
                merged.body.clone()
            } else {
                None
            };

            let req_ctx = RequestContext {
                url: url.clone(),
                method: method.clone(),
                headers: merged.headers.clone(),
                body: body_for_request.clone(),
                retry_attempts,
                retry_attempt: attempt,
            };

            if let Some(ref hook) = self.default_options.on_request {
                hook(req_ctx.clone()).await;
            }
            for plugin in &self.plugins {
                plugin.on_request(&req_ctx).await;
            }
            if let Some(ref hook) = call_opts.on_request {
                hook(req_ctx.clone()).await;
            }

            if merged
                .cancel_token
                .as_ref()
                .is_some_and(CancelToken::is_cancelled)
                || merged.signal.as_ref().is_some_and(AbortSignal::is_aborted)
            {
                return Err(ClientError::Aborted);
            }

            let mut builder = Request::builder().method(method.clone()).uri(&url);
            for (name, value) in &merged.headers {
                builder = builder.header(name, value);
            }

            let body_bytes = if let Some(ref json_body) = body_for_request {
                if !merged.headers.contains_key(CONTENT_TYPE) {
                    builder = builder.header(CONTENT_TYPE, "application/json");
                }
                let encoded = serde_json::to_vec(json_body)
                    .map_err(|e| ClientError::Serialization(e.to_string()))?;
                Bytes::from(encoded)
            } else {
                Bytes::new()
            };

            let mut request = builder
                .body(body_bytes)
                .map_err(|e| ClientError::InvalidUrl(e.to_string()))?;

            if let Some(ref sig) = merged.signal {
                request.extensions_mut().insert(sig.clone());
            }
            if let Some(ref tok) = merged.cancel_token {
                request.extensions_mut().insert(tok.clone());
            }

            let send_fut = self.transport.send(request);
            let send_result: Result<Response<Bytes>, ClientError> = match (
                &merged.cancel_token,
                merged.timeout,
            ) {
                (Some(token), Some(timeout)) => {
                    tokio::select! {
                        biased;
                        () = token.cancelled() => Err(ClientError::Aborted),
                        timed = tokio::time::timeout(timeout, send_fut) => match timed {
                            Ok(res) => res,
                            Err(_) => Err(ClientError::Network("Request timed out".to_string())),
                        }
                    }
                }
                (Some(token), None) => {
                    tokio::select! {
                        biased;
                        () = token.cancelled() => Err(ClientError::Aborted),
                        res = send_fut => res,
                    }
                }
                (None, Some(timeout)) => match tokio::time::timeout(timeout, send_fut).await {
                    Ok(res) => res,
                    Err(_) => Err(ClientError::Network("Request timed out".to_string())),
                },
                (None, None) => send_fut.await,
            };

            match send_result {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let status_text = resp.status().canonical_reason().unwrap_or("").to_string();
                    let headers = resp.headers().clone();
                    let raw_body = resp.into_body();

                    let resp_ctx = ResponseContext {
                        url: url.clone(),
                        status,
                        headers: headers.clone(),
                        raw_body: raw_body.clone(),
                    };
                    if let Some(ref hook) = self.default_options.on_response {
                        hook(resp_ctx.clone()).await;
                    }
                    for plugin in &self.plugins {
                        plugin.on_response(&resp_ctx).await;
                    }
                    if let Some(ref hook) = call_opts.on_response {
                        hook(resp_ctx).await;
                    }

                    if (200..300).contains(&status) {
                        let parsed = if raw_body.is_empty() {
                            Value::Null
                        } else {
                            let text = String::from_utf8_lossy(&raw_body);
                            parse_json_value(&text, &ParseOptions::lenient())
                                .unwrap_or(Value::String(text.into_owned()))
                        };

                        let success_ctx = SuccessContext {
                            data: parsed.clone(),
                            status,
                            headers,
                        };
                        if let Some(ref hook) = self.default_options.on_success {
                            hook(success_ctx.clone()).await;
                        }
                        for plugin in &self.plugins {
                            plugin.on_success(&success_ctx).await;
                        }
                        if let Some(ref hook) = call_opts.on_success {
                            hook(success_ctx).await;
                        }

                        return Ok(FetchResponse::ok(Some(parsed)));
                    }

                    let fetch_error = parse_error_body(status, &status_text, &raw_body);
                    let err_ctx = ErrorContext {
                        error: fetch_error.clone(),
                        retry_attempts,
                        retry_attempt: attempt,
                    };
                    if let Some(ref hook) = self.default_options.on_error {
                        hook(err_ctx.clone()).await;
                    }
                    for plugin in &self.plugins {
                        plugin.on_error(&err_ctx).await;
                    }
                    if let Some(ref hook) = call_opts.on_error {
                        hook(err_ctx).await;
                    }

                    if attempt < retry_attempts {
                        attempt += 1;
                        continue;
                    }

                    if merged.throw_on_error {
                        return Err(ClientError::Http(Box::new(crate::error::HttpError {
                            status,
                            status_text,
                            message: fetch_error.message,
                            code: fetch_error.code,
                            body: fetch_error.body,
                        })));
                    }
                    return Ok(FetchResponse::err(fetch_error));
                }
                Err(err) => {
                    if matches!(err, ClientError::Aborted) {
                        return Err(err);
                    }

                    let fetch_error = FetchError::from_client_error(&err);
                    let err_ctx = ErrorContext {
                        error: fetch_error.clone(),
                        retry_attempts,
                        retry_attempt: attempt,
                    };
                    if let Some(ref hook) = self.default_options.on_error {
                        hook(err_ctx.clone()).await;
                    }
                    for plugin in &self.plugins {
                        plugin.on_error(&err_ctx).await;
                    }
                    if let Some(ref hook) = call_opts.on_error {
                        hook(err_ctx).await;
                    }

                    if attempt < retry_attempts {
                        attempt += 1;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Sends a request and deserializes the response payload into `T`.
    pub async fn fetch<T: DeserializeOwned>(
        &self,
        path: &str,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<T>, ClientError> {
        let resp = self.fetch_value(path, options).await?;
        if let Some(err) = resp.error {
            return Ok(FetchResponse::err(err));
        }
        match resp.data {
            None | Some(Value::Null) => Ok(FetchResponse::ok(None)),
            Some(val) => {
                let parsed: T =
                    serde_json::from_value(val).map_err(|e| ClientError::Parse(e.to_string()))?;
                Ok(FetchResponse::ok(Some(parsed)))
            }
        }
    }
}

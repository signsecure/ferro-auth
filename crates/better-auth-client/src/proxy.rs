//! Dynamic path proxy: `camelCase` -> `kebab-case` route conversion, HTTP method inference,
//! custom action routing, and post-success atom signal notifications.
//!
//! Ported from `packages/better-auth/src/client/proxy.ts` and `packages/better-auth/src/client/config.ts`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use better_auth_utils::to_kebab_case;
use http::Method;
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::error::{ClientError, FetchResponse};
use crate::fetch::{FetchClient, FetchOptions, is_payload_method};
use crate::plugin::{ActionMap, ClientAtom, ClientAtomListener, ClientStore, resolve_action};

/// Default session-mutating route matcher from `packages/better-auth/src/client/config.ts`.
#[must_use]
pub fn matches_session_signal(path: &str) -> bool {
    matches!(
        path,
        "/sign-out"
            | "/update-user"
            | "/update-session"
            | "/sign-up/email"
            | "/sign-in/email"
            | "/delete-user"
            | "/verify-email"
            | "/revoke-sessions"
            | "/revoke-session"
            | "/revoke-other-sessions"
            | "/change-email"
            | "/change-password"
    )
}

/// Converts a slice of camelCase path segments into a kebab-case route path
/// (e.g. `&["signIn", "email"]` -> `"/sign-in/email"`).
#[must_use]
pub fn path_segments_to_route(segments: &[&str]) -> String {
    let joined = segments
        .iter()
        .map(|seg| to_kebab_case(seg))
        .collect::<Vec<_>>()
        .join("/");
    format!("/{joined}")
}

/// Returns `true` for JS promise property names (`"then"`, `"catch"`, `"finally"`) that must
/// never be treated as proxy path segments.
#[must_use]
pub fn is_ignored_proxy_property(prop: &str) -> bool {
    matches!(prop, "then" | "catch" | "finally")
}

/// Resolves the HTTP method for a dynamic proxy request following upstream precedence:
/// 1. `known_path_methods[route_path]`
/// 2. `explicit_method` (from `FetchOptions`)
/// 3. `POST` if the request body is non-empty, otherwise `GET`.
#[must_use]
pub fn resolve_http_method(
    route_path: &str,
    known_path_methods: &IndexMap<String, Method>,
    explicit_method: Option<&Method>,
    has_body: bool,
) -> Method {
    if let Some(m) = known_path_methods.get(route_path) {
        return m.clone();
    }
    if let Some(m) = explicit_method {
        return m.clone();
    }
    if has_body { Method::POST } else { Method::GET }
}

fn json_value_to_query_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        other => Some(other.to_string()),
    }
}

fn extract_query_map(val: &Value) -> IndexMap<String, String> {
    let mut out = IndexMap::new();
    if let Value::Object(map) = val {
        for (k, v) in map {
            if let Some(s) = json_value_to_query_string(v) {
                out.insert(k.clone(), s);
            }
        }
    }
    out
}

fn parse_inline_fetch_options(val: &Value) -> Result<FetchOptions, ClientError> {
    let mut opts = FetchOptions::default();
    let Some(map) = val.as_object() else {
        return Ok(opts);
    };

    if let Some(method_str) = map.get("method").and_then(Value::as_str) {
        opts = opts.method_str(method_str)?;
    }
    if let Some(headers_obj) = map.get("headers").and_then(Value::as_object) {
        for (k, v) in headers_obj {
            if let Some(val_str) = json_value_to_query_string(v) {
                opts = opts.append_header_str(k, &val_str);
            }
        }
    }
    if let Some(query_val) = map.get("query") {
        for (k, v) in extract_query_map(query_val) {
            opts.query.insert(k, v);
        }
    }
    if let Some(body_val) = map.get("body") {
        opts.body = Some(body_val.clone());
    }
    if let Some(disable_signal) = map.get("disableSignal").and_then(Value::as_bool) {
        opts.disable_signal = disable_signal;
    }
    if let Some(throw_on_error) = map.get("throwOnError").and_then(Value::as_bool) {
        opts.throw_on_error = throw_on_error;
    }
    if let Some(retry_attempts) = map
        .get("retryAttempts")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        opts.retry_attempts = Some(retry_attempts);
    }
    if let Some(timeout_ms) = map.get("timeout").and_then(Value::as_u64) {
        opts.timeout = Some(Duration::from_millis(timeout_ms));
    }

    Ok(opts)
}

/// Dynamic path proxy mirroring `createDynamicPathProxy` in `packages/better-auth/src/client/proxy.ts`.
#[derive(Clone)]
pub struct DynamicPathProxy {
    fetcher: FetchClient,
    known_path_methods: Arc<IndexMap<String, Method>>,
    store: ClientStore,
    atom_listeners: Arc<Vec<ClientAtomListener>>,
    actions: Arc<ActionMap>,
    segments: Vec<String>,
}

impl std::fmt::Debug for DynamicPathProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicPathProxy")
            .field("segments", &self.segments)
            .finish_non_exhaustive()
    }
}

impl DynamicPathProxy {
    /// Creates a root [`DynamicPathProxy`].
    #[must_use]
    pub fn new(
        fetcher: FetchClient,
        known_path_methods: IndexMap<String, Method>,
        store: ClientStore,
        atom_listeners: Vec<ClientAtomListener>,
        actions: ActionMap,
    ) -> Self {
        Self {
            fetcher,
            known_path_methods: Arc::new(known_path_methods),
            store,
            atom_listeners: Arc::new(atom_listeners),
            actions: Arc::new(actions),
            segments: Vec::new(),
        }
    }

    /// Appends a camelCase segment (e.g. `proxy.segment("signIn").segment("email")`).
    /// Returns `None` for promise-like properties (`then`, `catch`, `finally`).
    #[must_use]
    pub fn segment(&self, prop: &str) -> Option<Self> {
        if is_ignored_proxy_property(prop) {
            return None;
        }
        let mut next = self.clone();
        next.segments.push(prop.to_string());
        Some(next)
    }

    /// Returns the kebab-case route path corresponding to the accumulated segments.
    #[must_use]
    pub fn route_path(&self) -> String {
        let refs: Vec<&str> = self.segments.iter().map(String::as_str).collect();
        path_segments_to_route(&refs)
    }

    /// Looks up a registered custom plugin action at the current path segments, if any.
    #[must_use]
    pub fn has_custom_action(&self) -> bool {
        let refs: Vec<&str> = self.segments.iter().map(String::as_str).collect();
        resolve_action(&self.actions, &refs).is_some()
    }

    /// Invokes a registered custom plugin action at `path` (e.g. `&["signIn", "methodA"]`).
    pub async fn call_custom_action(
        &self,
        path: &[&str],
        arg: Value,
    ) -> Option<Result<Value, ClientError>> {
        let action = resolve_action(&self.actions, path)?;
        Some(action(arg).await)
    }

    /// Executes the proxy call for the accumulated path segments.
    pub async fn call(
        &self,
        body: Option<Value>,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let refs: Vec<&str> = self.segments.iter().map(String::as_str).collect();
        if let Some(action) = resolve_action(&self.actions, &refs) {
            let val = action(body.unwrap_or(Value::Null)).await?;
            return Ok(FetchResponse::ok(Some(val)));
        }

        let route_path = path_segments_to_route(&refs);
        self.call_route(&route_path, body, options).await
    }

    /// Executes a dynamic call for explicit camelCase segments (e.g. `&["signIn", "email"]`).
    pub async fn call_path(
        &self,
        segments: &[&str],
        body: Option<Value>,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        if let Some(action) = resolve_action(&self.actions, segments) {
            let val = action(body.unwrap_or(Value::Null)).await?;
            return Ok(FetchResponse::ok(Some(val)));
        }

        let route_path = path_segments_to_route(segments);
        self.call_route(&route_path, body, options).await
    }

    /// Executes a call against an explicit kebab-case route path (e.g. `"/change-password"`),
    /// extracting reserved `query` and `fetchOptions` keys from the first argument before
    /// inferring `GET` vs `POST`, applying `known_path_methods`, and running `atom_listeners`
    /// on success.
    pub async fn call_route(
        &self,
        route_path: &str,
        body: Option<Value>,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let base_opts = options.unwrap_or_default();

        // Match upstream proxy.ts:
        // `const { query, fetchOptions: argFetchOptions, ...body } = arg;`
        let mut extracted_query: Option<IndexMap<String, String>> = None;
        let mut extracted_fetch_opts: Option<FetchOptions> = None;

        let remaining_body = match body {
            Some(Value::Object(mut map)) => {
                if let Some(q) = map.remove("query") {
                    extracted_query = Some(extract_query_map(&q));
                }
                if let Some(fo) = map.remove("fetchOptions") {
                    extracted_fetch_opts = Some(parse_inline_fetch_options(&fo)?);
                }
                Some(Value::Object(map))
            }
            other => other,
        };

        let mut opts = if let Some(inline_opts) = extracted_fetch_opts {
            let mut merged = base_opts.merge(&inline_opts);
            // Preserve callbacks from base_opts since JSON inline fetchOptions cannot carry closures
            merged.on_request = base_opts.on_request;
            merged.on_response = base_opts.on_response;
            merged.on_success = base_opts.on_success;
            merged.on_error = base_opts.on_error;
            merged
        } else {
            base_opts
        };

        if let Some(q) = extracted_query {
            for (k, v) in q {
                opts.query.insert(k, v);
            }
        }

        // Infer GET vs POST only from non-reserved remaining body keys
        let has_body = match &remaining_body {
            Some(Value::Object(map)) => !map.is_empty(),
            Some(Value::Null) | None => false,
            Some(_) => true,
        };

        let method = resolve_http_method(
            route_path,
            &self.known_path_methods,
            opts.method.as_ref(),
            has_body,
        );
        opts.method = Some(method.clone());

        if is_payload_method(&method) {
            let merged_body = match (remaining_body, opts.body.take()) {
                (Some(Value::Object(mut a)), Some(Value::Object(b))) => {
                    for (k, v) in b {
                        a.insert(k, v);
                    }
                    Some(Value::Object(a))
                }
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (Some(_), Some(b)) => Some(b),
                (None, None) => Some(Value::Object(Map::new())),
            };
            opts.body = merged_body;
        } else {
            opts.body = None;
        }

        let disable_signal = opts.disable_signal;
        let user_on_success = opts.on_success.clone();
        let store = self.store.clone();
        let listeners = Arc::clone(&self.atom_listeners);
        let route_owned = route_path.to_string();

        opts.on_success = Some(Arc::new(move |ctx| {
            let user_cb = user_on_success.clone();
            let store = store.clone();
            let listeners = Arc::clone(&listeners);
            let route_owned = route_owned.clone();
            Box::pin(async move {
                if let Some(cb) = user_cb {
                    cb(ctx).await;
                }
                if disable_signal || listeners.is_empty() {
                    return;
                }

                let mut visited: HashSet<String> = HashSet::new();
                for listener in listeners.iter() {
                    if !(listener.matcher)(&route_owned) {
                        continue;
                    }
                    let Some(ClientAtom::Signal(signal_atom)) = store.get(&listener.signal) else {
                        // Signal not registered: skip without stopping later listeners (#13167)
                        continue;
                    };
                    if !visited.insert(listener.signal.clone()) {
                        continue;
                    }

                    // Toggle signal after 10ms delay to avoid race conditions (matching proxy.ts)
                    let val = signal_atom.get();
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let sig = signal_atom.clone();
                        let sleep = tokio::time::sleep(Duration::from_millis(10));
                        handle.spawn(async move {
                            sleep.await;
                            sig.set(!val);
                        });
                    } else {
                        signal_atom.set(!val);
                    }

                    if let Some(ref cb) = listener.callback {
                        cb(&route_owned);
                    }
                }
            })
        }));

        self.fetcher.fetch_value(route_path, Some(opts)).await
    }

    /// Typed convenience wrapper around [`DynamicPathProxy::call_route`].
    pub async fn call_route_typed<T: DeserializeOwned>(
        &self,
        route_path: &str,
        body: Option<Value>,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<T>, ClientError> {
        let resp = self.call_route(route_path, body, options).await?;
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

//! The API of an instance: its endpoints, the router, and direct calls.

mod call_state;
pub mod dispatch;
pub mod middlewares;
pub mod rate_limiter;
pub(crate) mod request_path;
mod response;
pub(crate) mod router;
pub mod routes;
pub mod state;
pub(crate) mod validation;

use std::sync::Arc;

use better_auth_core::context::{RequestStateStore, has_request_state, run_with_request_state};
use better_auth_core::env::Logger;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{
    AuthContext, AuthRequest, AuthResponse, BaseUrlConfig, BetterAuthOptions, EndpointDef,
    HttpMethod, Plugin, SessionWithUser,
};
use http::{HeaderMap, Method, StatusCode};
use indexmap::{IndexMap, IndexSet};
use serde_json::Value;

pub use better_auth_core::api::{
    EndpointOptions, HIDE_METADATA, NO_STORE_HEADERS, apply_no_store_headers, create_auth_endpoint,
    create_server_only_endpoint,
};
pub use dispatch::{
    ApiOutput, DispatchInput, dispatch_auth_endpoint, dispatch_to_response, get_operation_id,
};
pub use rate_limiter::{PeerAddr, get_client_ip, get_request_ip};
pub use response::{error_to_response, to_response};

use crate::auth::LazyContext;
use crate::context::helpers::{pick_source, resolve_request_context};
use router::is_routable;

/// What a direct call passes to an endpoint.
///
/// ```
/// use better_auth::api::ApiInput;
/// use serde_json::json;
///
/// let input = ApiInput::new()
///     .body(json!({ "token": "abc" }))
///     .param("id", "google");
/// assert_eq!(input.params["id"], "google");
/// ```
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct ApiInput {
    pub body: Value,
    pub query: IndexMap<String, Value>,
    pub params: IndexMap<String, String>,
    pub headers: HeaderMap,
    /// Whether `headers` were passed although they are empty.
    pub has_headers: bool,
    pub request: Option<Arc<AuthRequest>>,
    pub method: Option<Method>,
}

impl ApiInput {
    /// A call without any input.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the body.
    #[must_use]
    pub fn body(mut self, body: Value) -> Self {
        self.body = body;
        self
    }

    /// Adds a query parameter.
    #[must_use]
    pub fn query(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.query.insert(name.into(), value.into());
        self
    }

    /// Adds a path parameter.
    #[must_use]
    pub fn param(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.insert(name.into(), value.into());
        self
    }

    /// Sets the headers, such as those of the request being served. Even empty
    /// ones mark the call as one for a client, who then needs a session where
    /// server code does not.
    #[must_use]
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self.has_headers = true;
        self
    }

    /// Sets the request being served.
    #[must_use]
    pub fn request(mut self, request: Arc<AuthRequest>) -> Self {
        self.request = Some(request);
        self
    }

    /// Sets the method, for endpoints that accept several.
    #[must_use]
    pub fn method(mut self, method: Method) -> Self {
        self.method = Some(method);
        self
    }
}

/// The endpoints of an instance, callable by name.
///
/// Calls run the same hooks as requests do. The names are those of
/// `auth.api` in Better Auth, such as `signInEmail`.
#[derive(Clone)]
pub struct Api {
    endpoints: Arc<IndexMap<String, EndpointDef>>,
    context: LazyContext,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("endpoints", &self.endpoints.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

fn unknown_endpoint(name: &str) -> Error {
    Error::msg(format!("The API has no endpoint \"{name}\"."))
}

/// What the middlewares of the router leave to the endpoint.
#[derive(Default)]
pub(crate) struct Carried {
    pub response_headers: HeaderMap,
    pub session: Option<SessionWithUser>,
    pub new_session: Option<SessionWithUser>,
}

/// Runs a request or a direct call with its own request state, unless it is
/// part of another request.
pub(crate) async fn with_request_state<T>(run: impl Future<Output = Result<T>>) -> Result<T> {
    if has_request_state() {
        return run.await;
    }
    run_with_request_state(Arc::new(RequestStateStore::new()), run).await
}

impl Api {
    pub(crate) fn new(endpoints: IndexMap<String, EndpointDef>, context: LazyContext) -> Self {
        Self {
            endpoints: Arc::new(endpoints),
            context,
        }
    }

    /// The endpoints by name.
    pub fn endpoints(&self) -> &IndexMap<String, EndpointDef> {
        &self.endpoints
    }

    /// The endpoint with this name.
    pub fn endpoint(&self, name: &str) -> Option<&EndpointDef> {
        self.endpoints.get(name)
    }

    /// Calls an endpoint and returns its value with the headers and status it
    /// set.
    ///
    /// # Errors
    ///
    /// Fails when the endpoint or a hook does, and for unknown names.
    pub async fn call(&self, name: &str, input: ApiInput) -> Result<ApiOutput> {
        let endpoint = self.endpoint(name).ok_or_else(|| unknown_endpoint(name))?;
        with_request_state(Box::pin(async {
            let context = self.context.get().await?;
            let input = prepare(context, name, endpoint, input).await?;
            dispatch_auth_endpoint(endpoint, input).await
        }))
        .await
    }

    /// Calls an endpoint and returns the response a client would get. API
    /// errors of the endpoint become responses as well.
    ///
    /// # Errors
    ///
    /// Fails when a before hook does, with errors of the server, and for
    /// unknown names.
    pub async fn respond(&self, name: &str, input: ApiInput) -> Result<AuthResponse> {
        let context = self.context.get().await?;
        self.respond_with(context, name, input, Carried::default())
            .await
    }

    pub(crate) async fn respond_with(
        &self,
        context: Arc<AuthContext>,
        name: &str,
        input: ApiInput,
        carried: Carried,
    ) -> Result<AuthResponse> {
        let endpoint = self.endpoint(name).ok_or_else(|| unknown_endpoint(name))?;
        with_request_state(Box::pin(async {
            let input = DispatchInput {
                response_headers: carried.response_headers,
                session: carried.session,
                new_session: carried.new_session,
                ..prepare(context, name, endpoint, input).await?
            };
            dispatch_to_response(endpoint, input).await
        }))
        .await
    }
}

async fn prepare(
    context: Arc<AuthContext>,
    name: &str,
    endpoint: &EndpointDef,
    input: ApiInput,
) -> Result<DispatchInput> {
    if let Some(check) = context
        .check_schema
        .as_ref()
        .and_then(|check| check.check())
    {
        check.await?;
    }
    let context = resolve_dynamic_context(context, &input).await?;
    Ok(DispatchInput {
        operation_id: Some(get_operation_id(endpoint, Some(name))),
        method: input.method,
        headers: input.headers,
        has_headers: input.has_headers,
        query: input.query,
        params: input.params,
        body: input.body,
        request: input.request,
        ..DispatchInput::new(context)
    })
}

/// Resolves a base URL that depends on the request for a direct call. The
/// router has done so already for requests.
async fn resolve_dynamic_context(
    context: Arc<AuthContext>,
    input: &ApiInput,
) -> Result<Arc<AuthContext>> {
    let Some(BaseUrlConfig::Dynamic(config)) = &context.options.base_url else {
        return Ok(context);
    };
    if !context.base_url.is_empty() {
        return Ok(context);
    }
    let server_error =
        |message: String| ApiError::with_message(StatusCode::INTERNAL_SERVER_ERROR, message);
    let source = pick_source(input.request.as_ref(), &input.headers);
    let has_fallback = config.fallback.as_ref().is_some_and(|url| !url.is_empty());
    if source.is_none() && !has_fallback {
        return Err(server_error(
            "Dynamic baseURL could not be resolved for this direct auth.api call. Pass `headers: request.headers` (or `request`) to the call, or add `fallback` to your baseURL config.".into(),
        )
        .into());
    }
    let trusts_proxy = context.options.advanced.trusted_proxy_headers == Some(true);
    match resolve_request_context(&context, source.as_ref(), trusts_proxy).await {
        Ok(context) => Ok(Arc::new(context)),
        Err(Error::BetterAuth(error)) => Err(server_error(error.message).into()),
        Err(error) => Err(error),
    }
}

/// The route and methods, for endpoints that requests can reach.
fn http_route(endpoint: &EndpointDef) -> Option<(Vec<&'static str>, &str)> {
    if !is_routable(endpoint) {
        return None;
    }
    let mut methods: Vec<_> = endpoint.methods.iter().map(|m| m.as_str()).collect();
    methods.sort_unstable();
    methods.dedup();
    Some((methods, endpoint.path.as_deref()?))
}

struct Override {
    name: String,
    plugin: String,
    previous: String,
}

/// The endpoints of all plugins with the plugin they come from. Later plugins
/// replace endpoints of the same name.
fn plugin_endpoints(
    plugins: &[Arc<dyn Plugin>],
) -> (IndexMap<String, (String, EndpointDef)>, Vec<Override>) {
    let mut endpoints: IndexMap<String, (String, EndpointDef)> = IndexMap::new();
    let mut overrides = Vec::new();
    for plugin in plugins {
        for (name, endpoint) in plugin.endpoints() {
            // Keeping the route is how a plugin replaces a handler on purpose.
            if let Some((previous, replaced)) = endpoints.get(&name)
                && http_route(replaced) != http_route(&endpoint)
            {
                overrides.push(Override {
                    name: name.clone(),
                    plugin: plugin.id().to_owned(),
                    previous: previous.clone(),
                });
            }
            endpoints.insert(name, (plugin.id().to_owned(), endpoint));
        }
    }
    (endpoints, overrides)
}

/// The endpoints of the core and the plugins by name.
pub(crate) fn get_endpoints(options: &BetterAuthOptions) -> IndexMap<String, EndpointDef> {
    let mut endpoints = routes::endpoints();
    let (of_plugins, _) = plugin_endpoints(&options.plugins);
    for (name, (_, endpoint)) in of_plugins {
        endpoints.insert(name, endpoint);
    }
    endpoints.insert("ok".into(), routes::ok::ok());
    endpoints.insert("error".into(), routes::error::error());
    endpoints
}

/// Logs endpoints of plugins that get in each other's way.
pub fn check_endpoint_conflicts(plugins: &[Arc<dyn Plugin>], logger: &Logger) {
    let (endpoints, overrides) = plugin_endpoints(plugins);
    for Override {
        name,
        plugin,
        previous,
    } in overrides
    {
        logger.warn(
            &format!("Plugin \"{plugin}\" replaces endpoint \"{name}\" from plugin \"{previous}\" with a different route."),
            &[],
        );
    }

    // The plugins by method, by path.
    let mut routes: IndexMap<&str, IndexMap<&str, Vec<&str>>> = IndexMap::new();
    for (plugin, endpoint) in endpoints.values() {
        let Some(path) = endpoint.path.as_deref().filter(|_| is_routable(endpoint)) else {
            continue;
        };
        let methods = if endpoint.methods.is_empty() {
            &[HttpMethod::Any][..]
        } else {
            &endpoint.methods
        };
        // An endpoint that lists a method twice does not conflict with itself.
        let methods: IndexSet<&str> = methods.iter().map(|method| method.as_str()).collect();
        for method in methods {
            let users = routes.entry(path).or_default();
            users.entry(method).or_default().push(plugin);
        }
    }

    let mut conflicts = Vec::new();
    for (path, methods) in &routes {
        let endpoint_count: usize = methods.values().map(Vec::len).sum();
        let has_wildcard = methods.contains_key("*") && endpoint_count > 1;
        let conflicting: Vec<_> = methods
            .iter()
            .filter(|(_, plugins)| has_wildcard || plugins.len() > 1)
            .collect();
        if conflicting.is_empty() {
            continue;
        }
        let plugins: IndexSet<&str> = conflicting
            .iter()
            .flat_map(|(_, plugins)| plugins.iter().copied())
            .collect();
        let methods: Vec<&str> = conflicting.iter().map(|(method, _)| **method).collect();
        let plugins: Vec<&str> = plugins.into_iter().collect();
        conflicts.push(format!(
            "  - \"{path}\" [{}] used by plugins: {}",
            methods.join(", "),
            plugins.join(", ")
        ));
    }
    if conflicts.is_empty() {
        return;
    }
    logger.error(
        &format!(
            "Endpoint path conflicts detected! Multiple plugins are trying to use the same endpoint paths with conflicting HTTP methods:\n{}\n\nTo resolve this, you can:\n\t1. Use only one of the conflicting plugins\n\t2. Configure the plugins to use different paths (if supported)\n\t3. Ensure plugins use different HTTP methods for the same path\n",
            conflicts.join("\n")
        ),
        &[],
    );
}

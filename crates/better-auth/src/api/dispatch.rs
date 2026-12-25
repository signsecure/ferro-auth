//! Runs an endpoint with the hooks of the options and plugins around it.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use better_auth_core::context::{AuthEndpointContext, run_with_endpoint_context};
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::instrumentation::{
    ATTR_CONTEXT, ATTR_HOOK_TYPE, ATTR_HTTP_ROUTE, ATTR_OPERATION_ID, SpanRunner, create_with_span,
};
use better_auth_core::types::{
    AuthContext, AuthMiddleware, AuthRequest, AuthResponse, Callback, EndpointContextPatch,
    EndpointDef, EndpointResponse, HookEndpointContext, HttpMethod, MiddlewareOutcome, PluginHook,
    SessionWithUser,
};
use http::header::ACCESS_CONTROL_EXPOSE_HEADERS;
use http::{HeaderMap, Method, StatusCode};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::call_state::run_call;
use super::response::{error_to_response, merge_headers, merge_new_headers, to_response};

const VIRTUAL_ROUTE: &str = "/:virtual";

/// What an endpoint is called with.
#[derive(Clone)]
#[allow(missing_docs)]
pub struct DispatchInput {
    /// The context, with its base URL already resolved.
    pub context: Arc<AuthContext>,
    /// Names the operation in spans.
    pub operation_id: Option<String>,
    pub method: Option<Method>,
    pub headers: HeaderMap,
    /// Whether `headers` were passed although they are empty. The call then
    /// counts as that of a client that sent none, and not as one of the server.
    pub has_headers: bool,
    pub query: IndexMap<String, Value>,
    pub params: IndexMap<String, String>,
    pub body: Value,
    pub request: Option<Arc<AuthRequest>>,
    /// Response headers that were set before the call.
    pub response_headers: HeaderMap,
    /// The session of the call this one resumes.
    pub session: Option<SessionWithUser>,
    /// The new session of the call this one resumes.
    pub new_session: Option<SessionWithUser>,
}

impl DispatchInput {
    /// A call without any input.
    pub fn new(context: Arc<AuthContext>) -> Self {
        Self {
            context,
            operation_id: None,
            method: None,
            headers: HeaderMap::new(),
            has_headers: false,
            query: IndexMap::new(),
            params: IndexMap::new(),
            body: Value::Null,
            request: None,
            response_headers: HeaderMap::new(),
            session: None,
            new_session: None,
        }
    }
}

/// What a call returned.
#[derive(Debug, Clone)]
pub struct ApiOutput {
    /// The value or the response.
    pub response: EndpointResponse,
    /// The response headers the endpoint and hooks set.
    pub headers: HeaderMap,
    /// The status the endpoint set.
    pub status: Option<StatusCode>,
}

impl ApiOutput {
    /// The returned value, null when the endpoint returned a full response.
    pub fn json(&self) -> &Value {
        match &self.response {
            EndpointResponse::Json(value) => value,
            EndpointResponse::Response(_) => &Value::Null,
        }
    }

    /// The returned value.
    pub fn into_json(self) -> Value {
        match self.response {
            EndpointResponse::Json(value) => value,
            EndpointResponse::Response(_) => Value::Null,
        }
    }

    /// The returned value as a type.
    ///
    /// # Errors
    ///
    /// Fails when the value has another shape.
    pub fn parse<T: DeserializeOwned>(self) -> Result<T> {
        Ok(serde_json::from_value(self.into_json())?)
    }
}

/// The operation id of an endpoint: its own, that of its OpenAPI description,
/// the name in the API, or the path.
pub fn get_operation_id(endpoint: &EndpointDef, name: Option<&str>) -> String {
    let openapi = endpoint.metadata.openapi.as_ref();
    endpoint
        .operation_id
        .as_deref()
        .or_else(|| openapi?.get("operationId")?.as_str())
        .or(name)
        .or(endpoint.path.as_deref())
        .unwrap_or(VIRTUAL_ROUTE)
        .to_owned()
}

/// Runs an endpoint with its hooks and returns its value.
///
/// Plugins call this to enter the hooks again on purpose, such as when they
/// resume an authorization after the user signed in. The router and
/// [`Api`](super::Api) end up here as well.
///
/// # Errors
///
/// Fails when a hook or the endpoint does. The error carries the response
/// headers set so far.
pub async fn dispatch_auth_endpoint(
    endpoint: &EndpointDef,
    input: DispatchInput,
) -> Result<ApiOutput> {
    let call = Call::new(endpoint, input);
    let run = async {
        let mut outcome = call.run().await?;
        match outcome.returned {
            Ok(response) => Ok(ApiOutput {
                response,
                headers: std::mem::take(&mut outcome.headers),
                status: outcome.status,
            }),
            Err(mut error) => {
                error.response_headers = Some(Box::new(outcome.headers));
                Err(error.into())
            }
        }
    };
    call.span(Box::pin(run)).await
}

/// Like [`dispatch_auth_endpoint`], but returns the response a client gets, also
/// when the endpoint fails with an API error.
///
/// # Errors
///
/// Fails when a before hook does, and with errors of the server.
pub async fn dispatch_to_response(
    endpoint: &EndpointDef,
    input: DispatchInput,
) -> Result<AuthResponse> {
    let call = Call::new(endpoint, input);
    let run = async {
        let outcome = call.run().await?;
        Ok(match outcome.returned {
            Ok(returned) => to_response(returned, outcome.headers, outcome.status),
            Err(error) => error_to_response(&error, Some(outcome.headers)),
        })
    };
    call.span(Box::pin(run)).await
}

struct Outcome {
    returned: Result<EndpointResponse, ApiError>,
    headers: HeaderMap,
    status: Option<StatusCode>,
}

struct Hook {
    hook: PluginHook,
    source: String,
}

enum Before {
    Continue(Option<EndpointContextPatch>),
    Respond(EndpointResponse),
}

struct Call<'a> {
    endpoint: &'a EndpointDef,
    context: Arc<AuthEndpointContext>,
    operation_id: String,
    route: &'a str,
    has_headers: bool,
    spans: SpanRunner,
}

impl<'a> Call<'a> {
    fn new(endpoint: &'a EndpointDef, input: DispatchInput) -> Self {
        let operation_id = input
            .operation_id
            .unwrap_or_else(|| get_operation_id(endpoint, None));
        let mut context = AuthEndpointContext::new(input.context);
        context.path = endpoint.path.clone().unwrap_or_default();
        context.method = input
            .method
            .or_else(|| Some(input.request.as_ref()?.method().clone()))
            .or_else(|| match endpoint.methods.first()? {
                HttpMethod::Any => Some(Method::GET),
                method => method.as_str().parse().ok(),
            });
        let has_headers = input.has_headers || !input.headers.is_empty();
        context.headers = match &input.request {
            Some(request) if !has_headers => request.headers().clone(),
            _ => input.headers,
        };
        context.query = input.query;
        context.params = input.params;
        context.body = input.body;
        context.request = input.request;
        context.set_session(input.session);
        context.set_new_session(input.new_session);
        set_response_headers(&context, &input.response_headers);
        Self {
            endpoint,
            spans: create_with_span(&context.context.options),
            context: Arc::new(context),
            operation_id,
            route: endpoint.path.as_deref().unwrap_or(VIRTUAL_ROUTE),
            has_headers,
        }
    }

    async fn span<T>(&self, run: impl Future<Output = Result<T>>) -> Result<T> {
        let method = self.context.method.as_ref().map_or("?", Method::as_str);
        let attributes = vec![
            (ATTR_HTTP_ROUTE, self.route.into()),
            (ATTR_OPERATION_ID, self.operation_id.as_str().into()),
        ];
        let run = run_with_endpoint_context(self.context.clone(), run);
        let run = run_call(self.has_headers, run);
        self.spans
            .run(&format!("{method} {}", self.route), attributes, run)
            .await
    }

    async fn run_hook(
        &self,
        hook: &Hook,
        hook_type: &'static str,
        input: HookEndpointContext,
    ) -> Result<MiddlewareOutcome> {
        let context = input.endpoint.clone();
        let attributes = vec![
            (ATTR_HOOK_TYPE, hook_type.into()),
            (ATTR_HTTP_ROUTE, self.route.into()),
            (ATTR_CONTEXT, hook.source.as_str().into()),
            (ATTR_OPERATION_ID, self.operation_id.as_str().into()),
        ];
        let name = format!("hook {hook_type} {} {}", self.route, hook.source);
        keep_exposed_headers(&context, || {
            let run = (hook.hook.handler)(input);
            let run = run_with_endpoint_context(context.clone(), run);
            self.spans.run(&name, attributes, run)
        })
        .await
    }

    /// Whether a before hook applies. A panicking matcher fails the call and
    /// leaves only a hint of the reason, since the client gets to see the error.
    fn matches(&self, hook: &Hook, input: &HookEndpointContext) -> Result<bool> {
        let matches = || (hook.hook.matcher)(input);
        catch_unwind(AssertUnwindSafe(matches)).map_err(|panic| {
            let reason = panic
                .downcast_ref::<&str>()
                .map(|reason| (*reason).to_owned())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            let message = format!(
                "An error occurred during {} hook matcher execution:",
                hook.source
            );
            self.context
                .context
                .logger
                .error(&message, &[reason.into()]);
            ApiError::with_message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "An error occurred during hook matcher execution. Check the logs for more details.",
            )
            .into()
        })
    }

    async fn run_before(&self, hooks: &[Hook]) -> Result<Before> {
        let mut changes: Option<EndpointContextPatch> = None;
        let input = HookEndpointContext {
            endpoint: self.context.clone(),
            returned: None,
            response_headers: None,
        };
        for hook in hooks {
            if !self.matches(hook, &input)? {
                continue;
            }
            let outcome = self.run_hook(hook, "before", input.clone()).await;
            match outcome.map_err(|error| attach_response_headers(&self.context, error))? {
                MiddlewareOutcome::Continue => {}
                MiddlewareOutcome::Respond(response) => return Ok(Before::Respond(response)),
                MiddlewareOutcome::Patch(patch) => match &mut changes {
                    Some(changes) => merge_patch(changes, *patch),
                    None => changes = Some(*patch),
                },
            }
        }
        Ok(Before::Continue(changes))
    }

    async fn run(&self) -> Result<Outcome> {
        let context = &self.context.context;
        let (before_hooks, after_hooks) = get_hooks(context);
        let context = match self.run_before(&before_hooks).await? {
            Before::Respond(response) => {
                return Ok(Outcome {
                    returned: Ok(response),
                    headers: self.context.response_headers(),
                    status: None,
                });
            }
            Before::Continue(None) => self.context.clone(),
            Before::Continue(Some(changes)) => Arc::new(with_changes(&self.context, changes)),
        };

        let attributes = vec![
            (ATTR_HTTP_ROUTE, self.route.into()),
            (ATTR_OPERATION_ID, self.operation_id.as_str().into()),
        ];
        let context = std::sync::Mutex::new(context);
        let handled = keep_exposed_headers(&self.context, || async {
            let current = lock(&context);
            let run = async {
                let current = run_middlewares(self.endpoint, current, &context).await?;
                match current {
                    Ok(current) => (self.endpoint.handler)(current).await,
                    Err(response) => Ok(response),
                }
            };
            let name = format!("handler {}", self.route);
            self.spans.run(&name, attributes, Box::pin(run)).await
        })
        .await;
        let context = lock(&context);
        let status = context.response_status();
        let returned = match handled {
            // A full response is final, so the after hooks do not see it.
            Ok(response @ EndpointResponse::Response(_)) => Ok(response),
            Ok(returned) => {
                let returned = Ok(returned);
                self.run_after(&after_hooks, &context, returned).await?
            }
            Err(error) => {
                let returned = Err(add_error_headers(&context, error)?);
                self.run_after(&after_hooks, &context, returned).await?
            }
        };
        Ok(Outcome {
            returned,
            headers: context.response_headers(),
            status,
        })
    }

    async fn run_after(
        &self,
        hooks: &[Hook],
        context: &Arc<AuthEndpointContext>,
        mut returned: Result<EndpointResponse, ApiError>,
    ) -> Result<Result<EndpointResponse, ApiError>> {
        for hook in hooks {
            let input = HookEndpointContext {
                endpoint: context.clone(),
                returned: Some(returned.clone()),
                response_headers: Some(context.response_headers()),
            };
            if !(hook.hook.matcher)(&input) {
                continue;
            }
            match self.run_hook(hook, "after", input).await {
                Ok(MiddlewareOutcome::Respond(response)) => returned = Ok(response),
                Ok(MiddlewareOutcome::Continue | MiddlewareOutcome::Patch(_)) => {}
                Err(error) => returned = Err(add_error_headers(context, error)?),
            }
        }
        Ok(returned)
    }
}

fn lock(context: &std::sync::Mutex<Arc<AuthEndpointContext>>) -> Arc<AuthEndpointContext> {
    let context = context.lock();
    context
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Runs the middlewares of the endpoint itself, which validate the input and
/// look up the session.
async fn run_middlewares(
    endpoint: &EndpointDef,
    mut context: Arc<AuthEndpointContext>,
    latest: &std::sync::Mutex<Arc<AuthEndpointContext>>,
) -> Result<Result<Arc<AuthEndpointContext>, EndpointResponse>> {
    for middleware in &endpoint.middlewares {
        let input = HookEndpointContext {
            endpoint: context.clone(),
            returned: None,
            response_headers: None,
        };
        let run = run_with_endpoint_context(context.clone(), middleware(input));
        match run.await? {
            MiddlewareOutcome::Continue => {}
            MiddlewareOutcome::Respond(response) => return Ok(Err(response)),
            MiddlewareOutcome::Patch(patch) => {
                context = Arc::new(with_replacements(&context, *patch));
                let mut latest = latest
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *latest = context.clone();
            }
        }
    }
    Ok(Ok(context))
}

/// Awaits `run` and adds back the exposed header names it replaced.
async fn keep_exposed_headers<T, F: Future<Output = T>>(
    context: &AuthEndpointContext,
    run: impl FnOnce() -> F,
) -> T {
    let name = ACCESS_CONTROL_EXPOSE_HEADERS;
    let earlier = context.response_headers().get(&name).cloned();
    let result = run().await;
    let Some(earlier) = earlier else {
        return result;
    };
    if let Some(later) = context.response_headers().get(&name).cloned()
        && later != earlier
    {
        let mut merged = HeaderMap::from_iter([(name.clone(), earlier)]);
        merge_headers(&mut merged, &HeaderMap::from_iter([(name.clone(), later)]));
        context.set_header(name.clone(), merged[&name].clone());
    }
    result
}

/// Adds the headers of an API error to the response. Any other error is
/// returned as it is.
fn add_error_headers(context: &AuthEndpointContext, error: Error) -> Result<ApiError> {
    let Some(api_error) = error.as_api_error().cloned() else {
        return Err(error);
    };
    let mut merged = context.response_headers();
    merge_headers(&mut merged, &api_error.headers);
    set_response_headers(context, &merged);
    Ok(api_error)
}

/// Gives an API error that ends a call early every header its response needs:
/// those set so far, and those it brings itself.
pub(crate) fn attach_response_headers(context: &AuthEndpointContext, error: Error) -> Error {
    let Some(api_error) = error.as_api_error() else {
        return error;
    };
    let mut api_error = api_error.clone();
    let mut merged = context.response_headers();
    if let Some(earlier) = &api_error.response_headers {
        merge_new_headers(&mut merged, earlier);
    }
    merge_new_headers(&mut merged, &api_error.headers);
    api_error.response_headers = Some(Box::new(merged));
    api_error.into()
}

/// Replaces the response headers of these names.
pub(crate) fn set_response_headers(context: &AuthEndpointContext, headers: &HeaderMap) {
    for name in headers.keys() {
        let mut values = headers.get_all(name).iter().cloned();
        if let Some(first) = values.next() {
            context.set_header(name.clone(), first);
        }
        for value in values {
            context.append_header(name.clone(), value);
        }
    }
}

/// Merges `value` into `target`. Objects are merged, null is skipped, and
/// anything else, including an array, replaces the earlier value.
fn merge_value(target: &mut Value, value: Value) {
    match (target, value) {
        (_, Value::Null) => {}
        (Value::Object(target), Value::Object(fields)) => {
            for (key, field) in fields {
                match target.get_mut(&key) {
                    Some(current) => merge_value(current, field),
                    None => {
                        target.insert(key, field);
                    }
                }
            }
        }
        (target, value) => *target = value,
    }
}

fn merge_query(target: &mut IndexMap<String, Value>, query: IndexMap<String, Value>) {
    for (key, value) in query {
        match target.get_mut(&key) {
            Some(current) => merge_value(current, value),
            None => {
                target.insert(key, value);
            }
        }
    }
}

fn replace_headers(target: &mut HeaderMap, headers: &HeaderMap) {
    for name in headers.keys() {
        target.remove(name);
        for value in headers.get_all(name) {
            target.append(name.clone(), value.clone());
        }
    }
}

/// Adds a later change to an earlier one, which it takes precedence over.
fn merge_patch(target: &mut EndpointContextPatch, patch: EndpointContextPatch) {
    if let Some(headers) = patch.headers {
        replace_headers(target.headers.get_or_insert_default(), &headers);
    }
    if let Some(query) = patch.query {
        merge_query(target.query.get_or_insert_default(), query);
    }
    if let Some(params) = patch.params {
        target.params.get_or_insert_default().extend(params);
    }
    if let Some(body) = patch.body {
        merge_value(target.body.get_or_insert_default(), body);
    }
}

/// A copy of the context for the same call.
pub(crate) fn copy_context(context: &AuthEndpointContext) -> AuthEndpointContext {
    let mut copy = AuthEndpointContext::new(context.context.clone());
    copy.path.clone_from(&context.path);
    copy.method.clone_from(&context.method);
    copy.headers.clone_from(&context.headers);
    copy.query.clone_from(&context.query);
    copy.params.clone_from(&context.params);
    copy.body.clone_from(&context.body);
    copy.request.clone_from(&context.request);
    copy.set_session(context.session());
    copy.set_new_session(context.new_session());
    copy
}

/// Like [`copy_context`], with the response set so far.
pub(crate) fn copy_with_response(context: &AuthEndpointContext) -> AuthEndpointContext {
    let copy = copy_context(context);
    set_response_headers(&copy, &context.response_headers());
    if let Some(status) = context.response_status() {
        copy.set_status(status);
    }
    copy
}

fn with_changes(
    context: &AuthEndpointContext,
    changes: EndpointContextPatch,
) -> AuthEndpointContext {
    let mut changed = copy_with_response(context);
    if let Some(headers) = changes.headers {
        replace_headers(&mut changed.headers, &headers);
    }
    if let Some(query) = changes.query {
        merge_query(&mut changed.query, query);
    }
    changed.params.extend(changes.params.unwrap_or_default());
    merge_value(&mut changed.body, changes.body.unwrap_or_default());
    changed
}

pub(crate) fn with_replacements(
    context: &AuthEndpointContext,
    patch: EndpointContextPatch,
) -> AuthEndpointContext {
    let mut changed = copy_with_response(context);
    if let Some(headers) = patch.headers {
        changed.headers = headers;
    }
    if let Some(query) = patch.query {
        changed.query = query;
    }
    if let Some(params) = patch.params {
        changed.params = params;
    }
    if let Some(body) = patch.body {
        changed.body = body;
    }
    changed
}

/// The hooks before and after an endpoint. Those of the options run before
/// those of the plugins.
fn get_hooks(context: &AuthContext) -> (Vec<Hook>, Vec<Hook>) {
    fn of_user(handler: Option<&AuthMiddleware>) -> Vec<Hook> {
        let hooks = handler.into_iter().map(|handler| Hook {
            hook: PluginHook {
                matcher: Callback(Arc::new(|_| true)),
                handler: handler.clone(),
            },
            source: "user".into(),
        });
        hooks.collect()
    }
    let options = &context.options;
    let mut before = of_user(options.hooks.before.as_ref());
    let mut after = of_user(options.hooks.after.as_ref());
    for plugin in &options.plugins {
        let source = format!("plugin:{}", plugin.id());
        let sourced = |hook| Hook {
            hook,
            source: source.clone(),
        };
        let hooks = plugin.hooks();
        before.extend(hooks.before.into_iter().map(sourced));
        after.extend(hooks.after.into_iter().map(sourced));
    }
    (before, after)
}

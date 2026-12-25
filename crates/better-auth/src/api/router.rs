//! Finds the endpoint of an HTTP request and answers with its response.

use std::sync::Arc;

use better_auth_core::context::{AuthEndpointContext, run_with_endpoint_context};
use better_auth_core::env::LogLevel;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::instrumentation::{
    ATTR_CONTEXT, ATTR_HOOK_TYPE, ATTR_HTTP_RESPONSE_STATUS_CODE, ATTR_HTTP_ROUTE, SpanRunner,
    create_with_span,
};
use better_auth_core::types::{
    AuthContext, AuthMiddleware, AuthRequest, AuthResponse, BetterAuthOptions, EndpointDef,
    HookEndpointContext, HttpMethod, MiddlewareOutcome, Plugin, RequestOutcome, ResponseOutcome,
};
use http::header::CONTENT_TYPE;
use http::{HeaderMap, Method, StatusCode};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::dispatch::{attach_response_headers, copy_with_response, with_replacements};
use super::middlewares::origin_check::origin_check_middleware;
use super::rate_limiter::on_request_rate_limit;
use super::request_path::RequestPath;
use super::response::{empty_response, error_to_response, to_response};
use super::{Api, ApiInput, Carried};
use crate::context::helpers::base_pathname;

/// The media type of an endpoint that never reads its body.
pub(crate) const IGNORES_BODY: &str = "*/*";

/// How specific the match of a segment is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Wildcard,
    Param,
    Static,
}

/// A path that may contain parameters and wildcards.
#[derive(Debug, Clone)]
struct Pattern {
    segments: Vec<String>,
    kinds: Vec<Kind>,
}

fn split(path: &str) -> Vec<&str> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let path = path.strip_suffix('/').unwrap_or(path);
    if path.is_empty() {
        return Vec::new();
    }
    path.split('/').collect()
}

impl Pattern {
    fn new(path: &str) -> Self {
        let mut segments = Vec::new();
        let mut kinds = Vec::new();
        for segment in split(path) {
            segments.push(segment.to_owned());
            kinds.push(match segment {
                _ if segment.starts_with("**") => Kind::Wildcard,
                _ if segment == "*" || segment.starts_with(':') => Kind::Param,
                _ => Kind::Static,
            });
            if kinds.last() == Some(&Kind::Wildcard) {
                break;
            }
        }
        Self { segments, kinds }
    }

    /// The parameters of a path that matches.
    fn params(&self, path: &[&str]) -> Option<IndexMap<String, String>> {
        let mut params = IndexMap::new();
        let mut unnamed = 0..;
        for (index, (segment, kind)) in self.segments.iter().zip(&self.kinds).enumerate() {
            match kind {
                Kind::Wildcard => {
                    let name = segment.split_once(':').map(|(_, name)| name);
                    let rest = &path[index..];
                    if name.is_some() && rest.is_empty() {
                        return None;
                    }
                    params.insert(name.unwrap_or("_").to_owned(), rest.join("/"));
                    return Some(params);
                }
                Kind::Param => match path.get(index) {
                    Some(value) => {
                        let name = match segment.strip_prefix(':') {
                            Some(name) => name.to_owned(),
                            None => unnamed.next().unwrap_or(0).to_string(),
                        };
                        params.insert(name, (*value).to_owned());
                    }
                    // A trailing `*` also matches the path without it.
                    None if segment == "*" && index + 1 == self.segments.len() => {}
                    None => return None,
                },
                Kind::Static => {
                    if path.get(index) != Some(&segment.as_str()) {
                        return None;
                    }
                }
            }
        }
        (path.len() <= self.segments.len()).then_some(params)
    }
}

struct Route {
    pattern: Pattern,
    path: String,
    methods: Vec<HttpMethod>,
    name: String,
}

struct RouterMiddleware {
    pattern: Pattern,
    path: String,
    /// The plugin it belongs to. Absent for the origin check.
    plugin: Option<String>,
    middleware: AuthMiddleware,
}

/// The routes and middlewares of an instance.
pub(crate) struct Router {
    routes: Vec<Route>,
    middlewares: Vec<RouterMiddleware>,
}

/// Whether requests can reach an endpoint.
pub(crate) fn is_routable(endpoint: &EndpointDef) -> bool {
    let has_path = endpoint.path.as_ref().is_some_and(|path| !path.is_empty());
    has_path && !endpoint.metadata.server_only
}

impl Router {
    pub(crate) fn new(
        endpoints: &IndexMap<String, EndpointDef>,
        options: &BetterAuthOptions,
    ) -> Self {
        let routes = endpoints
            .iter()
            .filter(|(_, endpoint)| is_routable(endpoint))
            .filter_map(|(name, endpoint)| {
                let path = endpoint.path.clone()?;
                Some(Route {
                    pattern: Pattern::new(&path),
                    path,
                    methods: endpoint.methods.clone(),
                    name: name.clone(),
                })
            })
            .collect();
        let mut middlewares = vec![RouterMiddleware {
            pattern: Pattern::new("/**"),
            path: "/**".into(),
            plugin: None,
            middleware: origin_check_middleware(),
        }];
        for plugin in &options.plugins {
            let of_plugin = plugin.middlewares().into_iter();
            middlewares.extend(of_plugin.map(|entry| RouterMiddleware {
                pattern: Pattern::new(&entry.path),
                path: entry.path,
                plugin: Some(plugin.id().to_owned()),
                middleware: entry.middleware,
            }));
        }
        // General middlewares run before specific ones.
        middlewares.sort_by(|a, b| a.pattern.kinds.cmp(&b.pattern.kinds));
        Self {
            routes,
            middlewares,
        }
    }

    fn find(&self, method: &Method, path: &str) -> Option<(&Route, IndexMap<String, String>)> {
        let segments = split(path);
        let mut best: Option<(&Route, IndexMap<String, String>)> = None;
        for route in &self.routes {
            let accepts =
                route.methods.is_empty() || route.methods.iter().any(|item| item.matches(method));
            if !accepts {
                continue;
            }
            let Some(params) = route.pattern.params(&segments) else {
                continue;
            };
            if best
                .as_ref()
                .is_none_or(|(best, _)| route.pattern.kinds > best.pattern.kinds)
            {
                best = Some((route, params));
            }
        }
        best
    }

    /// Answers a request.
    ///
    /// # Errors
    ///
    /// Fails when a plugin or the rate limiter does, and with every error when
    /// the options ask for it.
    pub(crate) async fn handle(
        &self,
        api: &Api,
        context: Arc<AuthContext>,
        mut request: AuthRequest,
    ) -> Result<AuthResponse> {
        let spans = create_with_span(&context.options);
        let base_path = base_pathname(&context);
        RequestPath::attach(&mut request, &base_path);
        let request = match Box::pin(on_request(spans, &context, request, &base_path)).await? {
            RequestOutcome::Respond(response) => return Ok(response),
            RequestOutcome::Continue(mut request) => {
                // A plugin may have replaced the request.
                RequestPath::attach(&mut request, &base_path);
                Arc::new(request)
            }
        };
        let response = match self.process(api, &context, &request, &base_path).await {
            Ok(response) => response,
            Err(error) => on_error(&context, error).await?,
        };
        on_response(spans, &context, response).await
    }

    async fn process(
        &self,
        api: &Api,
        context: &Arc<AuthContext>,
        request: &Arc<AuthRequest>,
        base_path: &str,
    ) -> Result<AuthResponse> {
        let path = RequestPath::of(request, base_path);
        let Some(path) = path.route() else {
            return Ok(empty_response(StatusCode::NOT_FOUND));
        };
        let Some((route, params)) = self.find(request.method(), path) else {
            return Ok(empty_response(StatusCode::NOT_FOUND));
        };
        if path.ends_with('/') != route.path.ends_with('/')
            && context.options.advanced.skip_trailing_slashes != Some(true)
        {
            return Ok(empty_response(StatusCode::NOT_FOUND));
        }
        let Some(endpoint) = api.endpoint(&route.name) else {
            return Ok(empty_response(StatusCode::NOT_FOUND));
        };
        let query = parse_query(request.uri().query().unwrap_or_default());
        let body = parse_body(request, &endpoint.metadata.allowed_media_types)?;
        let input = ApiInput {
            body,
            query,
            params,
            headers: request.headers().clone(),
            has_headers: true,
            request: Some(request.clone()),
            method: Some(request.method().clone()),
        };
        match self.run_middlewares(context, path, input).await? {
            Routed::Respond(response) => Ok(response),
            Routed::Continue(input) => {
                let (input, carried) = *input;
                let context = context.clone();
                api.respond_with(context, &route.name, input, carried).await
            }
        }
    }

    /// Runs the middlewares of a path one after another. Each sees the changes,
    /// the response headers, and the session of those before it, and so does
    /// the endpoint.
    async fn run_middlewares(
        &self,
        context: &Arc<AuthContext>,
        path: &str,
        input: ApiInput,
    ) -> Result<Routed> {
        let segments = split(path);
        let spans = create_with_span(&context.options);
        // The parameters of the endpoint. A middleware has those of its own
        // path instead.
        let mut endpoint_params = input.params;
        let mut shared = AuthEndpointContext::new(context.clone());
        shared.path = path.to_owned();
        shared.method = input.method;
        shared.headers = input.headers;
        shared.query = input.query;
        shared.body = input.body;
        shared.request = input.request;
        let mut shared = Arc::new(shared);
        for entry in &self.middlewares {
            let Some(params) = entry.pattern.params(&segments) else {
                continue;
            };
            let mut endpoint = copy_with_response(&shared);
            endpoint.params = params;
            let endpoint = Arc::new(endpoint);
            let run = (entry.middleware)(HookEndpointContext {
                endpoint: endpoint.clone(),
                returned: None,
                response_headers: None,
            });
            let run = run_with_endpoint_context(endpoint.clone(), run);
            let outcome = match &entry.plugin {
                None => run.await,
                Some(plugin) => {
                    let attributes = vec![
                        (ATTR_HOOK_TYPE, "middleware".into()),
                        (ATTR_HTTP_ROUTE, entry.path.as_str().into()),
                        (ATTR_CONTEXT, format!("plugin:{plugin}").into()),
                    ];
                    let name = format!("middleware {} {plugin}", entry.path);
                    spans.run(&name, attributes, run).await
                }
            };
            let outcome = outcome.map_err(|error| attach_response_headers(&endpoint, error))?;
            shared = match outcome {
                MiddlewareOutcome::Continue => endpoint,
                MiddlewareOutcome::Patch(mut patch) => {
                    if let Some(params) = patch.params.take() {
                        endpoint_params = params;
                    }
                    Arc::new(with_replacements(&endpoint, *patch))
                }
                MiddlewareOutcome::Respond(response) => {
                    let headers = endpoint.response_headers();
                    let status = endpoint.response_status();
                    return Ok(Routed::Respond(to_response(response, headers, status)));
                }
            };
        }
        let input = ApiInput {
            body: shared.body.clone(),
            query: shared.query.clone(),
            params: endpoint_params,
            headers: shared.headers.clone(),
            has_headers: true,
            request: shared.request.clone(),
            method: shared.method.clone(),
        };
        let carried = Carried {
            response_headers: shared.response_headers(),
            session: shared.session(),
            new_session: shared.new_session(),
        };
        Ok(Routed::Continue(Box::new((input, carried))))
    }
}

/// What the middlewares of a path decided.
enum Routed {
    /// Calls the endpoint with this input.
    Continue(Box<(ApiInput, Carried)>),
    /// Answers with this response instead.
    Respond(AuthResponse),
}

fn plugin_context(plugin: &dyn Plugin) -> String {
    format!("plugin:{}", plugin.id())
}

async fn on_request(
    spans: SpanRunner,
    context: &Arc<AuthContext>,
    request: AuthRequest,
    base_path: &str,
) -> Result<RequestOutcome> {
    let path = RequestPath::of(&request, base_path);
    let mut disabled = context.options.disabled_paths.iter();
    if disabled.any(|disabled| disabled == path.normalized()) {
        let mut response = AuthResponse::new("Not Found".into());
        *response.status_mut() = StatusCode::NOT_FOUND;
        let text = http::HeaderValue::from_static("text/plain;charset=UTF-8");
        response.headers_mut().insert(CONTENT_TYPE, text);
        return Ok(RequestOutcome::Respond(response));
    }
    if let Some(check) = context
        .check_schema
        .as_ref()
        .and_then(|check| check.check())
    {
        check.await?;
    }
    let request = Arc::new(request);
    if let Some(response) = on_request_rate_limit(&request, context).await? {
        return Ok(RequestOutcome::Respond(response));
    }
    let mut request = Arc::unwrap_or_clone(request);
    for plugin in &context.options.plugins {
        let attributes = vec![
            (ATTR_HOOK_TYPE, "onRequest".into()),
            (ATTR_CONTEXT, plugin_context(&**plugin).into()),
        ];
        let name = format!("onRequest {}", plugin.id());
        let run = plugin.on_request(request, context);
        match spans.run(&name, attributes, run).await? {
            RequestOutcome::Continue(next) => request = next,
            response @ RequestOutcome::Respond(_) => return Ok(response),
        }
    }
    Ok(RequestOutcome::Continue(request))
}

async fn on_response(
    spans: SpanRunner,
    context: &Arc<AuthContext>,
    mut response: AuthResponse,
) -> Result<AuthResponse> {
    for plugin in &context.options.plugins {
        let status = i64::from(response.status().as_u16());
        let attributes = vec![
            (ATTR_HOOK_TYPE, "onResponse".into()),
            (ATTR_CONTEXT, plugin_context(&**plugin).into()),
            (ATTR_HTTP_RESPONSE_STATUS_CODE, status.into()),
        ];
        let name = format!("onResponse {}", plugin.id());
        let run = plugin.on_response(response, context);
        match spans.run(&name, attributes, run).await? {
            ResponseOutcome::Continue(next) => response = next,
            ResponseOutcome::Respond(response) => return Ok(response),
        }
    }
    Ok(response)
}

/// Whether the message is that of a database without the expected tables.
fn is_database_error(message: &str) -> bool {
    ["column", "relation", "table", "does not exist"]
        .iter()
        .any(|part| message.contains(part))
}

/// Reports an error and turns it into a response.
async fn on_error(context: &Arc<AuthContext>, error: Error) -> Result<AuthResponse> {
    let api_error = error.as_api_error().cloned();
    let is_redirect = matches!(&api_error, Some(error) if error.status == StatusCode::FOUND);
    if !is_redirect {
        let options = &context.options;
        if options.on_api_error.throw == Some(true) {
            return Err(error);
        }
        report(context, &error, api_error.as_ref()).await;
    }
    Ok(match &api_error {
        Some(api_error) => error_to_response(api_error, None),
        None => empty_response(StatusCode::INTERNAL_SERVER_ERROR),
    })
}

async fn report(context: &Arc<AuthContext>, error: &Error, api_error: Option<&ApiError>) {
    let logger = &context.logger;
    if let Some(on_error) = &context.options.on_api_error.on_error {
        if let Err(error) = on_error((error.clone(), context.clone())).await {
            logger.error("onAPIError.onError threw", &[error.into()]);
        }
        return;
    }
    let message = error.to_string();
    if is_database_error(&message) {
        logger.error(&message, &[]);
        return;
    }
    match api_error {
        Some(api_error) => {
            if api_error.status == StatusCode::INTERNAL_SERVER_ERROR {
                logger.error("INTERNAL_SERVER_ERROR", &[error.clone().into()]);
            } else if logger.level() == LogLevel::Debug {
                logger.error(api_error.message(), &[]);
            }
        }
        None => logger.error("Error", &[error.clone().into()]),
    }
}

/// The query, in which a repeated key becomes a list.
fn parse_query(query: &str) -> IndexMap<String, Value> {
    let mut parsed: IndexMap<String, Value> = IndexMap::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let value = Value::String(value.into_owned());
        match parsed.get_mut(&*key) {
            Some(Value::Array(values)) => values.push(value),
            Some(current) => *current = Value::Array(vec![current.take(), value]),
            None => {
                parsed.insert(key.into_owned(), value);
            }
        }
    }
    parsed
}

fn is_json(media_type: &str) -> bool {
    let subtype = media_type.strip_prefix("application/").unwrap_or_default();
    let subtype = subtype.split(';').next().unwrap_or_default().trim_end();
    subtype.starts_with("json")
        || subtype
            .rsplit_once('+')
            .is_some_and(|(_, suffix)| suffix.starts_with("json"))
}

fn unsupported_media_type(message: String) -> Error {
    let body = json!({ "message": message, "code": "UNSUPPORTED_MEDIA_TYPE" });
    ApiError::from_status(StatusCode::UNSUPPORTED_MEDIA_TYPE, Some(body)).into()
}

fn content_type(headers: &HeaderMap) -> &str {
    let value = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    value.unwrap_or_default()
}

/// The body in the format its content type names.
fn parse_body(request: &AuthRequest, allowed: &[String]) -> Result<Value> {
    if request.body().is_empty() || allowed.iter().any(|item| item == IGNORES_BODY) {
        return Ok(Value::Null);
    }
    let sent = content_type(request.headers());
    let normalized = sent.to_lowercase();
    let media_type = normalized.split(';').next().unwrap_or_default().trim();
    let default = ["application/json".to_owned()];
    let allowed = if allowed.is_empty() {
        &default
    } else {
        allowed
    };
    let is_allowed = allowed
        .iter()
        .any(|allowed| allowed.trim().eq_ignore_ascii_case(media_type));
    if !is_allowed {
        let allowed = allowed.join(", ");
        return Err(unsupported_media_type(if sent.is_empty() {
            format!("Content-Type is required. Allowed types: {allowed}")
        } else {
            format!("Content-Type \"{sent}\" is not allowed. Allowed types: {allowed}")
        }));
    }
    if is_json(&normalized) {
        return serde_json::from_slice(request.body()).map_err(|_| {
            let body = json!({
                "message": "Invalid JSON in request body",
                "code": "BAD_REQUEST",
            });
            ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into()
        });
    }
    if media_type == "application/x-www-form-urlencoded" {
        let fields = url::form_urlencoded::parse(request.body());
        let fields: Map<String, Value> = fields
            .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
            .collect();
        return Ok(Value::Object(fields));
    }
    Ok(Value::String(
        String::from_utf8_lossy(request.body()).into_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pattern: &str, path: &str) -> Option<Vec<(String, String)>> {
        let params = Pattern::new(pattern).params(&split(path))?;
        Some(params.into_iter().collect())
    }

    #[test]
    fn matches_paths() {
        assert_eq!(params("/ok", "/ok"), Some(vec![]));
        assert_eq!(params("/ok", "/ok/no"), None);
        assert_eq!(params("/ok/no", "/ok"), None);
        assert_eq!(
            params("/callback/:id", "/callback/google"),
            Some(vec![("id".into(), "google".into())])
        );
        assert_eq!(params("/callback/:id", "/callback"), None);
        assert!(params("/organization/*", "/organization").is_some());
        assert!(params("/organization/*", "/organization/a").is_some());
        assert!(params("/organization/*", "/organization/a/b").is_none());
        assert!(params("/**", "/organization/a/b").is_some());
        assert!(params("/files/**:rest", "/files").is_none());
    }

    #[test]
    fn prefers_specific_segments() {
        let kinds = |path: &str| Pattern::new(path).kinds;
        assert!(kinds("/user/me") > kinds("/user/:id"));
        assert!(kinds("/user/:id") > kinds("/user/**"));
    }

    #[test]
    fn recognizes_json() {
        assert!(is_json("application/json; charset=utf-8"));
        assert!(is_json("application/scim+json"));
        assert!(!is_json("text/plain"));
    }
}

//! Plugins and the endpoints and hooks they add.

use std::any::Any;
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderMap, Method};
use indexmap::IndexMap;
use serde_json::Value;

use super::{
    AsyncCallback, AuthContext, AuthRequest, AuthResponse, Callback, PartialBetterAuthOptions,
    RateLimitRule,
};
use crate::context::AuthEndpointContext;
use crate::db::DbValue;
use crate::db::schema::BetterAuthPluginDBSchema;
use crate::error::{ApiError, RawError, Result};
use crate::utils::redact::{
    RequestSummary, ResponseSummary, header_names, names, redacted, redacted_debug,
};

/// The identity of a plugin.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginMetadata {
    /// The unique id.
    pub id: String,
    /// The version.
    pub version: Option<String>,
}

/// Extends an auth instance with endpoints, hooks, and database fields.
///
/// Every method but [`id`](Plugin::id) has a default that adds nothing.
///
/// ```
/// use better_auth_core::types::Plugin;
///
/// struct Greeting;
///
/// impl Plugin for Greeting {
///     fn id(&self) -> &str {
///         "greeting"
///     }
/// }
/// ```
#[async_trait]
pub trait Plugin: Any + Send + Sync {
    /// The unique id, such as `two-factor`.
    fn id(&self) -> &str;

    /// The version.
    fn version(&self) -> Option<&str> {
        None
    }

    /// The id and version together.
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: self.id().to_owned(),
            version: self.version().map(str::to_owned),
        }
    }

    /// Runs while the auth context is created and may change it.
    async fn init(&self, _context: &AuthContext) -> Result<PluginInit> {
        Ok(PluginInit::default())
    }

    /// The endpoints by API name.
    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        IndexMap::new()
    }

    /// Middlewares that run for matching paths.
    fn middlewares(&self) -> Vec<PathMiddleware> {
        Vec::new()
    }

    /// Runs for every request before routing.
    async fn on_request(
        &self,
        request: AuthRequest,
        _context: &AuthContext,
    ) -> Result<RequestOutcome> {
        Ok(RequestOutcome::Continue(request))
    }

    /// Runs for every response, unless an earlier plugin replaced it.
    async fn on_response(
        &self,
        response: AuthResponse,
        _context: &AuthContext,
    ) -> Result<ResponseOutcome> {
        Ok(ResponseOutcome::Continue(response))
    }

    /// Hooks around endpoints of the core and other plugins.
    fn hooks(&self) -> PluginHooks {
        PluginHooks::default()
    }

    /// The tables and fields the plugin needs.
    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        None
    }

    /// Migrations by name, for tables that opted out of the ones generated from
    /// [`schema`](Self::schema).
    fn migrations(&self) -> IndexMap<String, Arc<dyn Migration>> {
        IndexMap::new()
    }

    /// Replaces database operations by name.
    fn adapter_overrides(&self) -> IndexMap<String, AdapterOverride> {
        IndexMap::new()
    }

    /// The options the plugin was created with.
    fn options(&self) -> Option<Value> {
        None
    }

    /// Rate limits for paths of the plugin.
    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        Vec::new()
    }

    /// The error codes the plugin returns.
    fn error_codes(&self) -> &[RawError] {
        &[]
    }
}

impl fmt::Debug for dyn Plugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plugin")
            .field("id", &self.id())
            .field("version", &self.version())
            .finish_non_exhaustive()
    }
}

/// A database operation of a plugin. It receives the arguments in order.
pub type AdapterOverride = AsyncCallback<Vec<DbValue>, DbValue>;

/// Runs the statements of a [`Migration`].
#[async_trait]
pub trait MigrationExecutor: Send + Sync {
    /// The SQL dialect, such as `postgres`, `mysql`, `sqlite`, or `mssql`.
    fn dialect(&self) -> &str;

    /// Runs a statement.
    async fn execute(&self, sql: &str) -> Result<()>;
}

/// A hand-written change of the database schema.
#[async_trait]
pub trait Migration: Send + Sync {
    /// Applies the change.
    async fn up(&self, database: &dyn MigrationExecutor) -> Result<()>;

    /// Reverts the change. Does nothing by default.
    async fn down(&self, _database: &dyn MigrationExecutor) -> Result<()> {
        Ok(())
    }
}

impl fmt::Debug for dyn Migration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Migration")
    }
}

/// Changes a plugin makes to the context.
pub type ContextPatch = Box<dyn FnOnce(&mut AuthContext) + Send>;

/// What [`Plugin::init`] changes.
///
/// [`AuthContext::init_plugins`] applies it.
#[derive(Default)]
pub struct PluginInit {
    /// Updates the context. Changes to its
    /// [`options`](AuthContext::options) are lost, so use the field below.
    pub context: Option<ContextPatch>,
    /// Defaults for options the user did not set.
    pub options: Option<PartialBetterAuthOptions>,
}

impl fmt::Debug for PluginInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PluginInit")
            .field("context", &self.context.as_ref().map(|_| "<function>"))
            .field("options", &self.options)
            .finish()
    }
}

/// What [`Plugin::on_request`] decided.
pub enum RequestOutcome {
    /// Proceeds with this request.
    Continue(AuthRequest),
    /// Answers with this response right away.
    Respond(AuthResponse),
}

impl fmt::Debug for RequestOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continue(request) => f
                .debug_tuple("Continue")
                .field(&RequestSummary(request))
                .finish(),
            Self::Respond(response) => f
                .debug_tuple("Respond")
                .field(&ResponseSummary(response))
                .finish(),
        }
    }
}

/// What [`Plugin::on_response`] decided.
pub enum ResponseOutcome {
    /// Passes this response on to the next plugin.
    Continue(AuthResponse),
    /// Sends this response right away. Later plugins do not see it.
    Respond(AuthResponse),
}

impl fmt::Debug for ResponseOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, response) = match self {
            Self::Continue(response) => ("Continue", response),
            Self::Respond(response) => ("Respond", response),
        };
        f.debug_tuple(name)
            .field(&ResponseSummary(response))
            .finish()
    }
}

/// An HTTP method an endpoint accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    /// Every method, written `*`.
    Any,
}

impl HttpMethod {
    /// The name in uppercase, or `*`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Any => "*",
        }
    }

    /// Whether a request with `method` is accepted.
    pub fn matches(self, method: &Method) -> bool {
        self == Self::Any || self.as_str() == method.as_str()
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an endpoint returns.
#[derive(Clone)]
pub enum EndpointResponse {
    /// A JSON body, sent with the headers and status set on the context.
    Json(Value),
    /// A complete response.
    Response(AuthResponse),
}

/// Lists field names only, since bodies include session tokens.
impl fmt::Debug for EndpointResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(body) => f
                .debug_tuple("Json")
                .field(&body.as_object().map(names))
                .finish(),
            Self::Response(response) => f
                .debug_tuple("Response")
                .field(&ResponseSummary(response))
                .finish(),
        }
    }
}

impl From<Value> for EndpointResponse {
    fn from(value: Value) -> Self {
        Self::Json(value)
    }
}

impl From<AuthResponse> for EndpointResponse {
    fn from(response: AuthResponse) -> Self {
        Self::Response(response)
    }
}

/// Properties of an endpoint beyond its route.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EndpointMetadata {
    /// Forbids caching the response. See [`crate::api::NO_STORE_HEADERS`].
    pub no_store: bool,
    /// Keeps the endpoint off the HTTP router and out of the OpenAPI schema,
    /// callable by server code only.
    pub server_only: bool,
    /// Leaves the endpoint out of the generated client. See
    /// [`crate::api::HIDE_METADATA`].
    pub scope: Option<EndpointScope>,
    /// The OpenAPI description.
    pub openapi: Option<Value>,
    /// Accepted media types. Any when empty.
    pub allowed_media_types: Vec<String>,
}

/// Who an endpoint is meant for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointScope {
    /// Reachable over HTTP, but not part of the client.
    Server,
    /// Reachable over HTTP only.
    Http,
}

/// The function behind an endpoint.
pub type EndpointHandler = AsyncCallback<Arc<AuthEndpointContext>, EndpointResponse>;

/// An endpoint of the API.
///
/// Create one with [`create_auth_endpoint`](crate::api::create_auth_endpoint).
#[derive(Debug, Clone)]
pub struct EndpointDef {
    /// The route, such as `/sign-in/email`. Absent for server-only endpoints.
    pub path: Option<String>,
    /// The accepted methods.
    pub methods: Vec<HttpMethod>,
    /// The operation id in the OpenAPI schema.
    pub operation_id: Option<String>,
    /// Further properties.
    pub metadata: EndpointMetadata,
    /// Middlewares that run before the handler.
    pub middlewares: Vec<AuthMiddleware>,
    /// The function to call.
    pub handler: EndpointHandler,
}

/// The endpoint context a hook sees.
///
/// It dereferences to the context of the endpoint.
#[derive(Clone)]
pub struct HookEndpointContext {
    /// The endpoint being served.
    pub endpoint: Arc<AuthEndpointContext>,
    /// What the endpoint returned. Set for `after` hooks only.
    pub returned: Option<Result<EndpointResponse, ApiError>>,
    /// The headers of the response. Set for `after` hooks only.
    pub response_headers: Option<HeaderMap>,
}

redacted_debug!(HookEndpointContext {
    endpoint,
    returned,
    response_headers => response_headers.as_ref().map(header_names),
});

impl Deref for HookEndpointContext {
    type Target = AuthEndpointContext;

    fn deref(&self) -> &Self::Target {
        &self.endpoint
    }
}

/// Replaces parts of the endpoint context. Unset parts stay as they are.
#[derive(Clone, Default)]
#[allow(missing_docs)]
pub struct EndpointContextPatch {
    pub headers: Option<HeaderMap>,
    pub query: Option<IndexMap<String, Value>>,
    pub params: Option<IndexMap<String, String>>,
    pub body: Option<Value>,
}

redacted_debug!(EndpointContextPatch {
    headers => headers.as_ref().map(header_names),
    query => query.as_ref().map(names),
    params => params.as_ref().map(names),
    body => redacted(body),
});

/// What a middleware decided.
#[derive(Debug, Clone, Default)]
pub enum MiddlewareOutcome {
    /// Proceeds.
    #[default]
    Continue,
    /// Proceeds with a changed context.
    Patch(Box<EndpointContextPatch>),
    /// Answers with this response, replacing that of the endpoint.
    Respond(EndpointResponse),
}

/// A function that runs before or after an endpoint.
pub type AuthMiddleware = AsyncCallback<HookEndpointContext, MiddlewareOutcome>;

/// A middleware for a path, which may contain wildcards.
#[derive(Debug, Clone)]
pub struct PathMiddleware {
    /// The path, such as `/organization/*`.
    pub path: String,
    /// The middleware.
    pub middleware: AuthMiddleware,
}

/// A middleware with the condition it runs on.
#[derive(Debug, Clone)]
pub struct PluginHook {
    /// Selects the calls the hook runs for.
    pub matcher: Callback<dyn Fn(&HookEndpointContext) -> bool + Send + Sync>,
    /// The middleware.
    pub handler: AuthMiddleware,
}

/// Hooks around endpoints.
#[derive(Debug, Clone, Default)]
pub struct PluginHooks {
    /// Run before the endpoint.
    pub before: Vec<PluginHook>,
    /// Run after the endpoint.
    pub after: Vec<PluginHook>,
}

/// A rate limit for the paths a plugin selects.
#[derive(Debug, Clone)]
pub struct PluginRateLimitRule {
    /// The limit.
    pub rule: RateLimitRule,
    /// Selects the paths.
    pub path_matcher: Callback<dyn Fn(&str) -> bool + Send + Sync>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_http_methods() {
        assert!(HttpMethod::Get.matches(&Method::GET));
        assert!(!HttpMethod::Get.matches(&Method::POST));
        assert!(HttpMethod::Any.matches(&Method::DELETE));
    }

    #[test]
    fn plugins_add_nothing_by_default() {
        struct Empty;
        impl Plugin for Empty {
            fn id(&self) -> &str {
                "empty"
            }
        }
        let plugin: Arc<dyn Plugin> = Arc::new(Empty);
        assert_eq!(plugin.metadata().id, "empty");
        assert!(plugin.endpoints().is_empty());
        assert!(plugin.schema().is_none());
        assert!(plugin.migrations().is_empty());
        assert!(plugin.adapter_overrides().is_empty());
        assert!(format!("{plugin:?}").contains("empty"));
    }

    #[tokio::test]
    async fn plugins_provide_migrations_and_adapter_overrides() {
        use std::sync::Mutex;

        #[derive(Default)]
        struct Recorder(Mutex<Vec<String>>);
        #[async_trait]
        impl MigrationExecutor for Recorder {
            fn dialect(&self) -> &str {
                "sqlite"
            }

            async fn execute(&self, sql: &str) -> Result<()> {
                self.0.lock().unwrap().push(sql.to_owned());
                Ok(())
            }
        }

        struct CreateAudit;
        #[async_trait]
        impl Migration for CreateAudit {
            async fn up(&self, database: &dyn MigrationExecutor) -> Result<()> {
                assert_eq!(database.dialect(), "sqlite");
                database.execute("create table audit (id text)").await
            }
        }

        struct Audit;
        impl Plugin for Audit {
            fn id(&self) -> &str {
                "audit"
            }

            fn migrations(&self) -> IndexMap<String, Arc<dyn Migration>> {
                IndexMap::from([("001".to_owned(), Arc::new(CreateAudit) as _)])
            }

            fn adapter_overrides(&self) -> IndexMap<String, AdapterOverride> {
                let count = AdapterOverride::from_async(|arguments: Vec<DbValue>| async move {
                    Ok(DbValue::Integer(arguments.len() as i64))
                });
                IndexMap::from([("count".to_owned(), count)])
            }
        }

        let plugin: Arc<dyn Plugin> = Arc::new(Audit);
        let database = Recorder::default();
        let migrations = plugin.migrations();
        migrations["001"].up(&database).await.unwrap();
        migrations["001"].down(&database).await.unwrap();
        assert_eq!(
            *database.0.lock().unwrap(),
            ["create table audit (id text)"]
        );
        let count = &plugin.adapter_overrides()["count"];
        let arguments = vec![DbValue::Null, DbValue::Null];
        assert_eq!(count(arguments).await.unwrap(), DbValue::Integer(2));
    }

    #[test]
    fn hides_credentials_in_debug_output() {
        use crate::utils::redact::testing::{SENTINEL, assert_redacted};

        let mut request = AuthRequest::new(SENTINEL.into());
        *request.uri_mut() = format!("/verify?token={SENTINEL}").parse().unwrap();
        assert_redacted(&RequestOutcome::Continue(request));
        let response = http::Response::builder()
            .header("set-cookie", SENTINEL)
            .body(SENTINEL.into())
            .unwrap();
        assert_redacted(&RequestOutcome::Respond(response.clone()));
        assert_redacted(&ResponseOutcome::Continue(response.clone()));
        assert_redacted(&ResponseOutcome::Respond(response.clone()));
        assert_redacted(&EndpointResponse::from(response.clone()));
        let json = serde_json::json!({ "token": SENTINEL });
        assert_redacted(&EndpointResponse::Json(json.clone()));
        assert_redacted(&HookEndpointContext {
            endpoint: crate::test_utils::endpoint_context(),
            returned: Some(Ok(json.clone().into())),
            response_headers: Some(response.headers().clone()),
        });
        assert_redacted(&MiddlewareOutcome::Patch(Box::new(EndpointContextPatch {
            headers: Some(response.headers().clone()),
            query: Some(IndexMap::from([("token".into(), SENTINEL.into())])),
            params: Some(IndexMap::from([("token".into(), SENTINEL.into())])),
            body: Some(json),
        })));
    }
}

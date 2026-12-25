use std::sync::Arc;

use async_trait::async_trait;
use better_auth::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::error::{RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, AuthMiddleware, AuthRequest, AuthResponse, Callback, EndpointDef,
    EndpointResponse, HookEndpointContext, HttpMethod, PathMiddleware, Plugin, PluginHook,
    PluginHooks, PluginInit, PluginRateLimitRule, RequestOutcome, ResponseOutcome,
};
use indexmap::IndexMap;

type OnRequest = AsyncCallback<(AuthRequest, AuthContext), RequestOutcome>;
type OnResponse = AsyncCallback<AuthResponse, ResponseOutcome>;

/// A plugin made of its parts.
#[derive(Clone, Default)]
pub struct TestPlugin {
    pub id: String,
    pub version: Option<String>,
    pub endpoints: IndexMap<String, EndpointDef>,
    pub middlewares: Vec<(String, AuthMiddleware)>,
    pub before: Vec<PluginHook>,
    pub after: Vec<PluginHook>,
    pub on_request: Option<OnRequest>,
    pub on_response: Option<OnResponse>,
    pub init: Option<AsyncCallback<AuthContext, PluginInit>>,
    pub schema: Option<BetterAuthPluginDBSchema>,
    pub rate_limit: Vec<PluginRateLimitRule>,
    pub error_codes: Vec<RawError>,
}

impl TestPlugin {
    pub fn new(id: &str) -> Self {
        Self {
            id: id.into(),
            ..Default::default()
        }
    }

    pub fn endpoint(mut self, name: &str, endpoint: EndpointDef) -> Self {
        self.endpoints.insert(name.into(), endpoint);
        self
    }

    pub fn middleware(mut self, path: &str, middleware: AuthMiddleware) -> Self {
        self.middlewares.push((path.into(), middleware));
        self
    }

    /// Runs a hook before every endpoint.
    pub fn before(self, handler: AuthMiddleware) -> Self {
        self.before_if(|_| true, handler)
    }

    pub fn before_if(
        mut self,
        matcher: impl Fn(&HookEndpointContext) -> bool + Send + Sync + 'static,
        handler: AuthMiddleware,
    ) -> Self {
        self.before.push(hook(matcher, handler));
        self
    }

    /// Runs a hook after every endpoint.
    pub fn after(self, handler: AuthMiddleware) -> Self {
        self.after_if(|_| true, handler)
    }

    pub fn after_if(
        mut self,
        matcher: impl Fn(&HookEndpointContext) -> bool + Send + Sync + 'static,
        handler: AuthMiddleware,
    ) -> Self {
        self.after.push(hook(matcher, handler));
        self
    }

    pub fn on_request<Fut>(mut self, f: impl Fn(AuthRequest) -> Fut + Send + Sync + 'static) -> Self
    where
        Fut: Future<Output = Result<RequestOutcome>> + Send + 'static,
    {
        self.on_request = Some(AsyncCallback::from_async(move |(request, _)| f(request)));
        self
    }

    pub fn on_response(
        mut self,
        f: impl Fn(AuthResponse) -> ResponseOutcome + Send + Sync + 'static,
    ) -> Self {
        self.on_response = Some(AsyncCallback::from_async(move |response| {
            let response = f(response);
            async { Ok(response) }
        }));
        self
    }

    pub fn init(
        mut self,
        f: impl Fn(&AuthContext) -> Result<PluginInit> + Send + Sync + 'static,
    ) -> Self {
        self.init = Some(AsyncCallback::from_async(move |context| {
            let init = f(&context);
            async { init }
        }));
        self
    }

    pub fn build(self) -> Arc<dyn Plugin> {
        Arc::new(self)
    }
}

fn hook(
    matcher: impl Fn(&HookEndpointContext) -> bool + Send + Sync + 'static,
    handler: AuthMiddleware,
) -> PluginHook {
    PluginHook {
        matcher: Callback(Arc::new(matcher)),
        handler,
    }
}

#[async_trait]
impl Plugin for TestPlugin {
    fn id(&self) -> &str {
        &self.id
    }

    fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    async fn init(&self, context: &AuthContext) -> Result<PluginInit> {
        match &self.init {
            Some(init) => init(context.clone()).await,
            None => Ok(PluginInit::default()),
        }
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        self.endpoints.clone()
    }

    fn middlewares(&self) -> Vec<PathMiddleware> {
        let middlewares = self.middlewares.iter().cloned();
        middlewares
            .map(|(path, middleware)| PathMiddleware { path, middleware })
            .collect()
    }

    async fn on_request(
        &self,
        request: AuthRequest,
        context: &AuthContext,
    ) -> Result<RequestOutcome> {
        match &self.on_request {
            Some(on_request) => on_request((request, context.clone())).await,
            None => Ok(RequestOutcome::Continue(request)),
        }
    }

    async fn on_response(
        &self,
        response: AuthResponse,
        _context: &AuthContext,
    ) -> Result<ResponseOutcome> {
        match &self.on_response {
            Some(on_response) => on_response(response).await,
            None => Ok(ResponseOutcome::Continue(response)),
        }
    }

    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            before: self.before.clone(),
            after: self.after.clone(),
        }
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        self.schema.clone()
    }

    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        self.rate_limit.clone()
    }

    fn error_codes(&self) -> &[RawError] {
        &self.error_codes
    }
}

/// An endpoint from an async function.
pub fn endpoint<F, Fut, R>(path: &str, method: HttpMethod, handler: F) -> EndpointDef
where
    F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R>> + Send + 'static,
    R: Into<EndpointResponse> + 'static,
{
    create_auth_endpoint(path, EndpointOptions::new(method), handler)
}

/// An endpoint with middlewares.
pub fn endpoint_with<F, Fut, R>(
    path: &str,
    method: HttpMethod,
    middlewares: Vec<AuthMiddleware>,
    handler: F,
) -> EndpointDef
where
    F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R>> + Send + 'static,
    R: Into<EndpointResponse> + 'static,
{
    let options = EndpointOptions {
        middlewares,
        ..EndpointOptions::new(method)
    };
    create_auth_endpoint(path, options, handler)
}

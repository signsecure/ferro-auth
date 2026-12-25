//! The plugin: its options, hooks, rate limits, and discovery routes.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use better_auth::api::state::{add_oauth_server_context, get_oauth_state};
use better_auth_cimd::CimdPlugin;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbValue;
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::env::logger;
use better_auth_core::error::{ApiError, BetterAuthError, Error, Result};
use better_auth_core::types::{
    AsyncCallback, AuthContext, AuthRequest, AuthResponse, BaseUrlConfig, Callback, DatabaseHooks,
    EndpointDef, EndpointResponse, GenerateId, HookData, HookDecision, HookEndpointContext,
    MiddlewareOutcome, ModelHooks, OperationHooks, PartialBetterAuthOptions, Plugin, PluginHook,
    PluginHooks, PluginInit, PluginRateLimitRule, RateLimitRule, RequestOutcome,
};
use better_auth_crypto::cookies::parse_set_cookie_header;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::header::{ALLOW, SET_COOKIE};
use http::{HeaderValue, Method, StatusCode};
use indexmap::IndexMap;
use serde_json::{Map, Value, json};
use url::Url;

use crate::authorize::{AuthorizeSettings, resume_authorization};
use crate::cimd::CimdClientDiscovery;
use crate::endpoints::endpoints;
use crate::extensions::{
    extend_provider, validate_advertised_auth_methods_shape, validate_oauth_provider_extensions,
};
use crate::logout::{
    BackchannelLogoutPlan, apply_backchannel_logout_plan, is_browser_navigation,
    prepare_backchannel_logout_plan,
};
use crate::metadata::{authorization_server_metadata, metadata_response, oidc_server_metadata};
use crate::provider::lock;
use crate::resources::{enforcement_message, log_startup_seed_failure, seed_resources_once};
use crate::schema::get_schema;
use crate::signed_query::{
    POST_LOGIN_CLEARED_PARAM, SIGNED_QUERY_ISSUED_AT_PARAM, get_signed_query_issued_at,
};
use crate::state::{OAuthProviderState, get_oauth_provider_state, set_oauth_provider_state};
use crate::types::oauth::{AUTHORIZATION_CODE, CLIENT_CREDENTIALS, REFRESH_TOKEN};
use crate::types::{
    EndpointRateLimit, OAuthOptions, OAuthProviderExtension, Provider, StoreClientSecret,
};
use crate::utils::jwks::{get_jwt_plugin, get_token_issuer};
use crate::utils::params::SearchParams;
use crate::utils::{
    get_pairwise_secret, is_session_fresh_for_signed_query, remove_max_age_from_query,
    remove_prompt_from_query, unique, verify_oauth_query_params,
};

pub(crate) use crate::endpoints::authorize_endpoint_def;

/// The scopes of a provider without the `scopes` option.
pub const DEFAULT_OAUTH_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

const SIGNED_QUERY_ISSUED_AT_MS: &str = "signedQueryIssuedAtMs";

/// The plans of sessions about to be deleted, by the request that deletes
/// them.
type LogoutPlans = Arc<Mutex<Vec<(Weak<AuthEndpointContext>, String, BackchannelLogoutPlan)>>>;

/// Answers requests for further public documents, or returns `None`.
pub type DocumentHandlerFn =
    Arc<dyn Fn(&AuthContext, &AuthRequest) -> Result<Option<AuthResponse>> + Send + Sync>;

/// Makes the server an OAuth 2.1 and OpenID Connect provider.
#[derive(Clone)]
pub struct OAuthProviderPlugin {
    provider: Provider,
    logout_plans: LogoutPlans,
    /// The discovery of an installed `cimd` plugin.
    cimd: Arc<OnceLock<Arc<OAuthProviderExtension>>>,
    documents: Option<DocumentHandlerFn>,
}

fn fail<T>(message: impl Into<String>) -> Result<T> {
    Err(BetterAuthError::new(message).into())
}

fn check_registration_resources(options: &OAuthOptions) -> Result<()> {
    let configured: HashSet<_> = options
        .resources
        .iter()
        .map(|resource| resource.identifier.as_str())
        .collect();
    let lists = [
        (
            "clientRegistrationDefaultResources",
            &options.client_registration_default_resources,
        ),
        (
            "clientRegistrationAllowedResources",
            &options.client_registration_allowed_resources,
        ),
    ];
    for (name, identifiers) in lists {
        for identifier in identifiers.iter().flatten() {
            if !configured.contains(identifier.as_str()) {
                return fail(format!(
                    "{name} resource {identifier} not found in resources"
                ));
            }
        }
    }
    Ok(())
}

fn check_secret_storage(options: &OAuthOptions) -> Result<()> {
    match (&options.store_client_secret, options.disable_jwt_plugin) {
        (Some(StoreClientSecret::Hashed | StoreClientSecret::CustomHash { .. }), true) => {
            fail("unable to store hashed secrets because id tokens will be signed with secret")
        }
        (
            Some(StoreClientSecret::Encrypted | StoreClientSecret::CustomEncryption { .. }),
            false,
        ) => fail("encryption method not recommended, please use 'hashed' or the 'hash' function"),
        _ => Ok(()),
    }
}

/// Fills in the defaults and checks the options.
fn resolve_options(mut options: OAuthOptions) -> Result<OAuthOptions> {
    if let Some(defaults) = &options.client_registration_default_scopes {
        let allowed = options.client_registration_allowed_scopes.take();
        let allowed = allowed.unwrap_or_default().into_iter();
        options.client_registration_allowed_scopes =
            Some(unique(allowed.chain(defaults.iter().cloned())));
    }
    let scopes = match options.scopes.take() {
        Some(scopes) => scopes,
        None => DEFAULT_OAUTH_SCOPES.map(str::to_owned).to_vec(),
    };
    let scopes = unique(scopes.into_iter().filter(|scope| !scope.is_empty()));
    for scope in options.client_registration_allowed_scopes.iter().flatten() {
        if !scopes.contains(scope) {
            return fail(format!(
                "clientRegistrationAllowedScope {scope} not found in scopes"
            ));
        }
    }
    let advertised = options
        .advertised_metadata
        .as_ref()
        .and_then(|metadata| metadata.scopes_supported.as_ref());
    for scope in advertised.into_iter().flatten() {
        if !scopes.contains(scope) {
            return fail(format!(
                "advertisedMetadata.scopes_supported {scope} not found in scopes"
            ));
        }
    }
    if options.require_open_id && !scopes.iter().any(|scope| scope == "openid") {
        return fail("requireOpenId requires openid in scopes");
    }
    options.scopes = Some(scopes);
    check_registration_resources(&options)?;
    options.store_client_secret.get_or_insert({
        if options.disable_jwt_plugin {
            StoreClientSecret::Encrypted
        } else {
            StoreClientSecret::Hashed
        }
    });
    let grants = options.grant_types.get_or_insert_with(|| {
        [AUTHORIZATION_CODE, CLIENT_CREDENTIALS, REFRESH_TOKEN]
            .map(str::to_owned)
            .to_vec()
    });
    let has_grant = |name: &str| grants.iter().any(|grant| grant == name);
    let is_refresh_only = has_grant(REFRESH_TOKEN) && !has_grant(AUTHORIZATION_CODE);
    validate_oauth_provider_extensions(&options.extensions)?;
    validate_advertised_auth_methods_shape(&options)?;
    // An empty secret is no secret.
    options.pairwise_secret.take_if(|secret| secret.is_empty());
    if get_pairwise_secret(&options).is_some_and(|secret| secret.encode_utf16().count() < 32) {
        return fail(
            "pairwiseSecret must be at least 32 characters long for adequate HMAC-SHA256 security",
        );
    }
    if is_refresh_only {
        return fail("refresh_token grant requires authorization_code grant");
    }
    check_secret_storage(&options)?;
    Ok(options)
}

/// Creates the plugin.
///
/// # Errors
///
/// Fails when the options contradict each other.
pub fn oauth_provider(options: OAuthOptions) -> Result<OAuthProviderPlugin> {
    Ok(OAuthProviderPlugin {
        provider: Provider::new(resolve_options(options)?),
        logout_plans: Arc::default(),
        cimd: Arc::default(),
        documents: None,
    })
}

fn issuer_path(ctx: &AuthContext, provider: &Provider) -> String {
    let path = |url: &str| {
        let url = Url::parse(url).ok()?;
        let path = url.path();
        Some(path.strip_suffix('/').unwrap_or(path).to_owned())
    };
    get_token_issuer(ctx, provider)
        .ok()
        .and_then(|issuer| path(&issuer))
        .or_else(|| path(&ctx.base_url))
        .unwrap_or_default()
}

fn has_openid(provider: &Provider) -> bool {
    provider
        .supported_scopes()
        .iter()
        .any(|scope| scope == "openid")
}

/// The document of the authorization server, which is the OpenID one for an
/// OpenID provider.
pub(crate) fn server_metadata(
    ctx: &Arc<AuthEndpointContext>,
    provider: &Provider,
) -> Result<Value> {
    if has_openid(provider) {
        oidc_server_metadata(ctx, provider)
    } else {
        authorization_server_metadata(ctx, provider)
    }
}

pub(crate) fn open_id_metadata(
    ctx: &Arc<AuthEndpointContext>,
    provider: &Provider,
) -> Result<Value> {
    if !has_openid(provider) {
        return Err(ApiError::from_status(StatusCode::NOT_FOUND, None).into());
    }
    oidc_server_metadata(ctx, provider)
}

/// Whether a public document may be read with this method, and the answer if
/// not.
fn check_metadata_method(method: &Method) -> Option<AuthResponse> {
    if matches!(*method, Method::GET | Method::HEAD) {
        return None;
    }
    let mut response = AuthResponse::new(Bytes::new());
    *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
    Some(response)
}

/// The path of a request, without trailing slashes when the options skip them.
pub fn request_pathname<'a>(ctx: &AuthContext, request: &'a AuthRequest) -> &'a str {
    let path = request.uri().path();
    if ctx.options.advanced.skip_trailing_slashes != Some(true) {
        return path;
    }
    match path.trim_end_matches('/') {
        "" => "/",
        path => path,
    }
}

/// Answers a request for a public document.
///
/// # Errors
///
/// Fails when the document cannot be built.
pub fn serve_metadata(
    method: &Method,
    document: impl FnOnce() -> Result<Value>,
) -> Result<AuthResponse> {
    if let Some(response) = check_metadata_method(method) {
        return Ok(response);
    }
    let mut response = metadata_response(&document()?, None);
    if method == Method::HEAD {
        *response.body_mut() = Bytes::new();
    }
    Ok(response)
}

fn is_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Number(number)) => number.as_f64() != Some(0.0),
        Some(_) => true,
    }
}

/// Reads the signed authorization request a call continues.
async fn restore_request(ctx: HookEndpointContext) -> Result<MiddlewareOutcome> {
    let ctx = &ctx.endpoint;
    let query = ctx.body.get("oauth_query").and_then(Value::as_str);
    let query = query.unwrap_or_default();
    if !verify_oauth_query_params(query, &ctx.context.secret.0) {
        let body = json!({ "error": "invalid_signature" });
        return Err(ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into());
    }
    let signed_query_issued_at = get_signed_query_issued_at(query);
    let mut params = SearchParams::parse(query);
    let post_login_cleared_for_session = params.get(POST_LOGIN_CLEARED_PARAM).map(str::to_owned);
    for name in [
        "sig",
        "exp",
        SIGNED_QUERY_ISSUED_AT_PARAM,
        POST_LOGIN_CLEARED_PARAM,
    ] {
        params.delete(name);
    }
    let query = params.to_string();
    if matches!(ctx.path.as_str(), "/sign-in/social" | "/sign-in/sso") {
        let mut values = Map::new();
        values.insert("query".into(), query.clone().into());
        if let Some(issued_at) = signed_query_issued_at {
            values.insert(
                SIGNED_QUERY_ISSUED_AT_MS.into(),
                issued_at.timestamp_millis().into(),
            );
        }
        add_oauth_server_context(values).await?;
    }
    set_oauth_provider_state(OAuthProviderState {
        query: Some(query),
        signed_query_issued_at,
        post_login_cleared_for_session,
    })?;
    Ok(MiddlewareOutcome::Continue)
}

/// The session token in the cookies of a response.
fn new_session_token(ctx: &HookEndpointContext) -> Option<String> {
    let name = &ctx.endpoint.context.auth_cookies.session_token.name;
    let cookies = ctx.response_headers.as_ref()?.get_all(SET_COOKIE);
    let cookie = cookies
        .iter()
        .filter_map(|header| header.to_str().ok())
        .filter_map(|header| parse_set_cookie_header(header).shift_remove(name))
        .next_back()?;
    let token = cookie.value.split('.').next().unwrap_or_default();
    Some(token.to_owned())
}

/// Reads when a query was signed from the state of a social sign-in.
fn issued_at_of_state(state: Option<&Map<String, Value>>) -> Option<DateTime<Utc>> {
    let millis = match state?.get(SIGNED_QUERY_ISSUED_AT_MS)? {
        Value::String(text) => text.parse().ok()?,
        value => value.as_f64()?,
    };
    if !millis.is_finite() || millis <= 0.0 {
        return None;
    }
    DateTime::from_timestamp_millis(millis as i64)
}

/// Continues the authorization request after a sign-in.
async fn continue_request(
    provider: Provider,
    ctx: HookEndpointContext,
) -> Result<MiddlewareOutcome> {
    let Some(token) = new_session_token(&ctx).filter(|token| !token.is_empty()) else {
        return Ok(MiddlewareOutcome::Continue);
    };
    let ctx = &ctx.endpoint;
    let request = get_oauth_provider_state().await?.unwrap_or_default();
    let state = get_oauth_state().await?;
    let server_context = state
        .as_ref()
        .and_then(|state| state.server_context.as_ref());
    let query = request.query.or_else(|| {
        let query = server_context?.get("query")?.as_str()?;
        Some(query.to_owned())
    });
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(MiddlewareOutcome::Continue);
    };
    let adapter = ctx.context.require_internal_adapter()?;
    let Some(session) = adapter.find_session(&token).await? else {
        return Ok(MiddlewareOutcome::Continue);
    };
    let issued_at = request
        .signed_query_issued_at
        .or_else(|| issued_at_of_state(server_context));
    let is_fresh = is_session_fresh_for_signed_query(Some(session.session.created_at), issued_at);
    ctx.set_session(Some(session));
    let accepts_json = !ctx
        .request
        .as_ref()
        .is_some_and(|request| is_browser_navigation(request.headers()));
    let mut query = SearchParams::parse(&query);
    // A response can also refresh the cookie of an old session, which is not
    // the sign-in the client asked for.
    if is_fresh {
        query = remove_prompt_from_query(&query, "login");
        query = remove_max_age_from_query(&query);
    }
    let settings = AuthorizeSettings::default();
    let value = resume_authorization(ctx, &provider, &query, settings, accepts_json).await?;
    Ok(MiddlewareOutcome::Respond(EndpointResponse::Json(value)))
}

fn text_of(value: Option<&DbValue>) -> Option<String> {
    match value? {
        DbValue::String(text) => Some(text.clone()),
        DbValue::Integer(number) => Some(number.to_string()),
        _ => None,
    }
}

async fn plan_logout(plans: LogoutPlans, provider: Provider, hook: HookData) -> Result<()> {
    let Some(ctx) = hook.context else {
        return Ok(());
    };
    let Some(session_id) = text_of(hook.data.get("id")) else {
        return Ok(());
    };
    let user_id = text_of(hook.data.get("userId")).unwrap_or_default();
    let plan = prepare_backchannel_logout_plan(&ctx, &provider, &session_id, &user_id).await;
    let mut plans = lock(&plans);
    // Requests may end between the two hooks.
    plans.retain(|(ctx, ..)| ctx.strong_count() > 0);
    if let Some(plan) = plan {
        plans.push((Arc::downgrade(&ctx), session_id, plan));
    }
    Ok(())
}

async fn run_logout(plans: LogoutPlans, provider: Provider, hook: HookData) -> Result<()> {
    let Some(ctx) = hook.context else {
        return Ok(());
    };
    let session_id = text_of(hook.data.get("id"));
    let plan = {
        let mut plans = lock(&plans);
        let index = plans.iter().position(|(owner, id, _)| {
            std::ptr::eq(owner.as_ptr(), Arc::as_ptr(&ctx)) && Some(id) == session_id.as_ref()
        });
        index.map(|index| plans.swap_remove(index).2)
    };
    let Some(plan) = plan else {
        return Ok(());
    };
    let context = ctx.context.clone();
    context
        .run_in_background_or_await(async move {
            if let Err(error) = apply_backchannel_logout_plan(&ctx, &provider, plan).await {
                ctx.context.logger.error(
                    "Back-channel logout failed after session deletion",
                    &[error.into()],
                );
            }
            Ok(())
        })
        .await;
    Ok(())
}

fn is_dynamic_base_url(ctx: &AuthContext) -> bool {
    matches!(ctx.options.base_url, Some(BaseUrlConfig::Dynamic(_)))
}

impl OAuthProviderPlugin {
    /// Serves further public documents, such as the metadata of a protected
    /// resource, from any path.
    #[must_use]
    pub fn with_documents(mut self, handler: DocumentHandlerFn) -> Self {
        self.documents = Some(handler);
        self
    }

    /// The options together with the state of the provider.
    pub fn provider(&self) -> &Provider {
        &self.provider
    }

    fn extend_with_cimd(&self, ctx: &AuthContext) -> Result<()> {
        let Some(plugin) = ctx.get_plugin_as::<CimdPlugin>() else {
            return Ok(());
        };
        let extension = self.cimd.get_or_init(|| {
            Arc::new(OAuthProviderExtension {
                client_discovery: vec![Arc::new(CimdClientDiscovery::of_plugin(
                    plugin.service.clone(),
                ))],
                ..OAuthProviderExtension::default()
            })
        });
        extend_provider(&self.provider, extension.clone())
    }

    fn check_context(&self, ctx: &AuthContext) -> Result<()> {
        let options = &ctx.options;
        if options.secondary_storage.is_some()
            && options.session.store_session_in_database != Some(true)
        {
            return fail(
                "OAuth Provider requires `session.storeSessionInDatabase: true` when using secondaryStorage",
            );
        }
        if self.provider.allow_client_key_rotation {
            let is_serial = matches!(
                options.advanced.database.generate_id,
                Some(GenerateId::Serial)
            );
            let gap = if ctx.adapter.id() == "memory" {
                Some("the memory adapter")
            } else if is_serial {
                Some("`advanced.database.generateId: \"serial\"`")
            } else {
                None
            };
            if let Some(gap) = gap {
                return fail(format!(
                    "`allowClientKeyRotation` requires single-use client assertions, which {gap} does not enforce"
                ));
            }
        }
        Ok(())
    }

    fn check_issuer(&self, ctx: &AuthContext) -> Result<()> {
        if self.provider.disable_jwt_plugin {
            return Ok(());
        }
        let configured = get_jwt_plugin(ctx)?.issuer.clone();
        let is_resolved_later = configured.is_none() && is_dynamic_base_url(ctx);
        let issuer = configured.unwrap_or_else(|| ctx.base_url.clone());
        if Url::parse(&issuer).is_ok() || is_resolved_later && issuer.is_empty() {
            return Ok(());
        }
        Err(Error::msg(format!("Invalid URL: {issuer}")))
    }

    fn serve_discovery(
        &self,
        request: &AuthRequest,
        ctx: &AuthContext,
    ) -> Result<Option<AuthResponse>> {
        const AUTH_SERVER: &str = "/.well-known/oauth-authorization-server";
        const OPENID: &str = "/.well-known/openid-configuration";
        let path = request_pathname(ctx, request);
        if !path.contains(AUTH_SERVER) && !path.contains(OPENID) {
            return Ok(None);
        }
        let provider = &self.provider;
        let issuer_path = issuer_path(ctx, provider);
        let is_auth_server = path == format!("{AUTH_SERVER}{issuer_path}")
            || path == format!("{issuer_path}{AUTH_SERVER}");
        let is_openid = has_openid(provider) && path == format!("{issuer_path}{OPENID}");
        if !is_auth_server && !is_openid {
            return Ok(None);
        }
        serve_metadata(request.method(), || {
            let ctx = Arc::new(AuthEndpointContext::new(Arc::new(ctx.clone())));
            server_metadata(&ctx, provider)
        })
        .map(Some)
    }

    fn logout_hooks(&self) -> DatabaseHooks {
        let (plans, provider) = (self.logout_plans.clone(), self.provider.clone());
        let before = AsyncCallback::from_async(move |hook: HookData| {
            let (plans, provider) = (plans.clone(), provider.clone());
            Box::pin(async move {
                plan_logout(plans, provider, hook).await?;
                Ok(HookDecision::Continue)
            })
        });
        let (plans, provider) = (self.logout_plans.clone(), self.provider.clone());
        let after = AsyncCallback::from_async(move |hook: HookData| {
            Box::pin(run_logout(plans.clone(), provider.clone(), hook))
        });
        DatabaseHooks {
            session: ModelHooks {
                delete: OperationHooks {
                    before: Some(before),
                    after: Some(after),
                },
                ..ModelHooks::default()
            },
            ..DatabaseHooks::default()
        }
    }
}

#[async_trait::async_trait]
impl Plugin for OAuthProviderPlugin {
    fn id(&self) -> &str {
        "oauth-provider"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, ctx: &AuthContext) -> Result<PluginInit> {
        self.check_context(ctx)?;
        self.extend_with_cimd(ctx)?;
        if let Err(error) = seed_resources_once(ctx, &self.provider).await {
            log_startup_seed_failure(ctx, error);
        }
        logger().info(&enforcement_message(&self.provider), &[]);
        self.check_issuer(ctx)?;
        Ok(PluginInit {
            context: None,
            options: Some(PartialBetterAuthOptions {
                database_hooks: Some(self.logout_hooks()),
                ..PartialBetterAuthOptions::default()
            }),
        })
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        endpoints(&self.provider)
    }

    async fn on_request(&self, request: AuthRequest, ctx: &AuthContext) -> Result<RequestOutcome> {
        let response = match self.serve_discovery(&request, ctx)? {
            Some(response) => Some(response),
            None => match &self.documents {
                Some(serve) => serve(ctx, &request)?,
                None => None,
            },
        };
        Ok(match response {
            Some(response) => RequestOutcome::Respond(response),
            None => RequestOutcome::Continue(request),
        })
    }

    fn hooks(&self) -> PluginHooks {
        let provider = self.provider.clone();
        PluginHooks {
            before: vec![PluginHook {
                matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                    is_truthy(ctx.endpoint.body.get("oauth_query"))
                })),
                handler: AsyncCallback::from_async(|ctx| Box::pin(restore_request(ctx))),
            }],
            after: vec![PluginHook {
                matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                    new_session_token(ctx).is_some()
                })),
                handler: AsyncCallback::from_async(move |ctx| {
                    Box::pin(continue_request(provider.clone(), ctx))
                }),
            }],
        }
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(get_schema(self.provider.schema.as_ref()))
    }

    fn rate_limit(&self) -> Vec<PluginRateLimitRule> {
        let limits = &self.provider.rate_limit;
        let rules = [
            ("/oauth2/token", limits.token, 20),
            ("/oauth2/authorize", limits.authorize, 30),
            ("/oauth2/introspect", limits.introspect, 100),
            ("/oauth2/revoke", limits.revoke, 30),
            ("/oauth2/register", limits.register, 5),
            ("/oauth2/client/rotate-keys", limits.rotate_client_keys, 5),
            ("/oauth2/userinfo", limits.userinfo, 60),
        ];
        rules
            .into_iter()
            .filter_map(|(path, limit, default_max)| {
                let rule = match limit {
                    EndpointRateLimit::Disabled => return None,
                    EndpointRateLimit::Default => RateLimitRule {
                        window: 60,
                        max: default_max,
                    },
                    EndpointRateLimit::Limit { window, max } => RateLimitRule { window, max },
                };
                Some(PluginRateLimitRule {
                    rule,
                    path_matcher: Callback(Arc::new(move |request: &str| request == path)),
                })
            })
            .collect()
    }
}

impl std::fmt::Debug for OAuthProviderPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthProviderPlugin")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

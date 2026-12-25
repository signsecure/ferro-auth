//! Trusted origins and the context of a single request.

use std::sync::Arc;

use better_auth_core::env::Env;
use better_auth_core::error::{BetterAuthError, Error, Result};
use better_auth_core::types::{
    AuthContext, AuthRequest, BaseUrlConfig, BaseUrlProtocol, BetterAuthOptions, SocialProvider,
    TrustedOrigins, TrustedProviders,
};
use better_auth_utils::url as urls;
use better_auth_utils::{UrlRequestSource, UtilsError, is_loopback_host};
use bytes::Bytes;
use http::HeaderMap;
use http::header::HOST;

use crate::cookies::{create_cookie_getter, get_cookies};

/// The base path of an instance that sets none.
pub const DEFAULT_BASE_PATH: &str = "/api/auth";

/// The environment variables an instance was created with. Part of the
/// [`extensions`](AuthContext::extensions) of its context.
#[derive(Debug, Clone)]
pub struct RuntimeEnv(pub Env);

/// The environment of a context, by default that of the process.
pub(crate) fn env_of(context: &AuthContext) -> Env {
    match context.extensions.get::<RuntimeEnv>() {
        Some(env) => env.0.clone(),
        None => Env::process(),
    }
}

pub(crate) fn url_error(error: UtilsError) -> Error {
    BetterAuthError::new(error.to_string()).into()
}

/// The base path of the options.
pub fn base_path(options: &BetterAuthOptions) -> &str {
    match options.base_path.as_deref() {
        None | Some("") => DEFAULT_BASE_PATH,
        Some(path) => path,
    }
}

/// The path of the base URL of a context.
pub(crate) fn base_pathname(context: &AuthContext) -> String {
    let url = url::Url::parse(&context.base_url);
    url.map_or_else(|_| "/".to_owned(), |url| url.path().to_owned())
}

/// The URL of a request. Servers pass on only the path, so the `Host` header
/// completes it.
pub fn request_url(request: &AuthRequest) -> String {
    let uri = request.uri();
    if uri.scheme().is_some() && uri.authority().is_some() {
        return uri.to_string();
    }
    let host = uri
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| request.headers().get(HOST)?.to_str().ok())
        .filter(|host| !host.is_empty())
        .unwrap_or("localhost");
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    format!("http://{host}{path}")
}

/// The parts of a request that identify its host.
pub fn request_source(request: &AuthRequest) -> UrlRequestSource {
    UrlRequestSource::from_request(request_url(request), request.headers().clone())
}

/// The variables that can hold the base URL, by precedence.
const BASE_URL_VARIABLES: [&str; 5] = [
    "BETTER_AUTH_URL",
    "NEXT_PUBLIC_BETTER_AUTH_URL",
    "PUBLIC_BETTER_AUTH_URL",
    "NUXT_PUBLIC_BETTER_AUTH_URL",
    "NUXT_PUBLIC_AUTH_URL",
];

fn base_url_from_env(env: &Env) -> Option<String> {
    let find = |key: &str| env.get(key).filter(|url| !url.is_empty());
    let mut named = BASE_URL_VARIABLES.iter();
    named
        .find_map(|key| find(key))
        .or_else(|| find("BASE_URL").filter(|url| url != "/"))
}

/// The base URL with the base path, or `None` when neither the options, the
/// environment, nor the request tell it.
///
/// # Errors
///
/// Fails when the URL is invalid.
pub fn get_base_url(
    options: &BetterAuthOptions,
    request: Option<&UrlRequestSource>,
    env: &Env,
) -> Result<Option<String>> {
    let configured = match &options.base_url {
        Some(BaseUrlConfig::Static(url)) if !url.is_empty() => Some(url.clone()),
        _ => base_url_from_env(env),
    };
    urls::get_base_url(
        configured.as_deref(),
        // An empty path means none at all here, and the default elsewhere.
        options.base_path.as_deref(),
        request,
        false,
        options.advanced.trusted_proxy_headers == Some(true),
    )
    .map_err(url_error)
}

/// The origins an instance trusts, for one request or in general.
///
/// # Errors
///
/// Fails when the base URL is invalid or the function of the options fails.
pub async fn get_trusted_origins(
    options: &BetterAuthOptions,
    request: Option<Arc<AuthRequest>>,
    env: &Env,
) -> Result<Vec<String>> {
    let mut origins = Vec::new();
    if let Some(BaseUrlConfig::Dynamic(config)) = &options.base_url {
        for host in &config.allowed_hosts {
            if host.contains("://") {
                origins.push(host.clone());
                continue;
            }
            if config.protocol != Some(BaseUrlProtocol::Http) {
                origins.push(format!("https://{host}"));
            }
            if matches!(
                config.protocol,
                Some(BaseUrlProtocol::Http | BaseUrlProtocol::Auto)
            ) || is_loopback_host(host)
            {
                origins.push(format!("http://{host}"));
            }
        }
        origins.extend(config.fallback.as_deref().and_then(urls::get_origin));
    } else {
        let source = request.as_deref().map(request_source);
        let base_url = get_base_url(options, source.as_ref(), env)?;
        origins.extend(base_url.as_deref().and_then(urls::get_origin));
    }
    match &options.trusted_origins {
        Some(TrustedOrigins::Static(configured)) => origins.extend(configured.iter().cloned()),
        Some(TrustedOrigins::Dynamic(resolve)) => origins.extend(resolve(request).await?),
        None => {}
    }
    if let Some(configured) = env.get("BETTER_AUTH_TRUSTED_ORIGINS") {
        origins.extend(configured.split(',').map(str::to_owned));
    }
    origins.retain(|origin| !origin.is_empty());
    Ok(origins)
}

/// The providers trusted for account linking.
///
/// # Errors
///
/// Fails when the function of the options fails.
pub async fn get_trusted_providers(
    options: &BetterAuthOptions,
    request: Option<Arc<AuthRequest>>,
) -> Result<Vec<String>> {
    let mut providers = match &options.account.account_linking.trusted_providers {
        Some(TrustedProviders::Static(providers)) => providers.clone(),
        Some(TrustedProviders::Dynamic(resolve)) => resolve(request).await?,
        None => Vec::new(),
    };
    providers.retain(|provider| !provider.is_empty());
    Ok(providers)
}

/// Where a direct API call came from, if it tells: its request, or headers that
/// name a host.
pub fn pick_source(
    request: Option<&Arc<AuthRequest>>,
    headers: &HeaderMap,
) -> Option<RequestSource> {
    if let Some(request) = request {
        return Some(RequestSource::Request(request.clone()));
    }
    (headers.contains_key(HOST) || headers.contains_key("x-forwarded-host"))
        .then(|| RequestSource::Headers(headers.clone()))
}

/// The origin of a call.
#[derive(Debug, Clone)]
pub enum RequestSource {
    /// A full request.
    Request(Arc<AuthRequest>),
    /// Only headers.
    Headers(HeaderMap),
}

impl RequestSource {
    fn to_url_source(&self) -> UrlRequestSource {
        match self {
            Self::Request(request) => request_source(request),
            Self::Headers(headers) => UrlRequestSource::Headers(headers.clone()),
        }
    }

    /// The request the callbacks of the options receive.
    fn to_request(&self, base_url: &str) -> Option<Arc<AuthRequest>> {
        match self {
            Self::Request(request) => Some(request.clone()),
            Self::Headers(headers) => {
                let request = http::Request::builder().uri(base_url).body(Bytes::new());
                let mut request = request.ok()?;
                *request.headers_mut() = headers.clone();
                Some(Arc::new(request))
            }
        }
    }
}

fn to_utils(config: &BaseUrlConfig) -> urls::BaseUrlConfig {
    match config {
        BaseUrlConfig::Static(url) => urls::BaseUrlConfig::Static(url.clone()),
        BaseUrlConfig::Dynamic(config) => {
            urls::BaseUrlConfig::Dynamic(urls::DynamicBaseUrlConfig {
                allowed_hosts: config.allowed_hosts.clone(),
                fallback: config.fallback.clone(),
                protocol: config.protocol.map(|protocol| match protocol {
                    BaseUrlProtocol::Http => urls::BaseUrlProtocol::Http,
                    BaseUrlProtocol::Https => urls::BaseUrlProtocol::Https,
                    BaseUrlProtocol::Auto => urls::BaseUrlProtocol::Auto,
                }),
            })
        }
    }
}

/// Whether the base URL depends on the request.
pub fn is_dynamic(options: &BetterAuthOptions) -> bool {
    matches!(options.base_url, Some(BaseUrlConfig::Dynamic(_)))
}

/// A copy of the context for one call, with the base URL, the trusted origins
/// and providers, and the cookies of the host the call was made to.
///
/// # Errors
///
/// Fails when the host is not allowed and there is no fallback.
pub async fn resolve_request_context(
    context: &AuthContext,
    source: Option<&RequestSource>,
    trusted_proxy_headers: bool,
) -> Result<AuthContext> {
    let options = &context.options;
    let env = env_of(context);
    let url_source = source.map(RequestSource::to_url_source);
    let config = options.base_url.as_ref().map(to_utils);
    let base_url = urls::resolve_base_url(
        config.as_ref(),
        base_path(options),
        url_source.as_ref(),
        true,
        trusted_proxy_headers,
    )
    .map_err(url_error)?
    .ok_or_else(|| {
        BetterAuthError::new(
            "Could not resolve base URL from request. Check your allowedHosts config.",
        )
    })?;

    let mut resolved = context.clone();
    let origin = urls::get_origin(&base_url);
    Arc::make_mut(&mut resolved.options).base_url = origin.map(BaseUrlConfig::Static);
    let depends_on_request = matches!(options.trusted_origins, Some(TrustedOrigins::Dynamic(_)))
        || matches!(
            options.account.account_linking.trusted_providers,
            Some(TrustedProviders::Dynamic(_))
        );
    let request = source
        .filter(|_| depends_on_request)
        .and_then(|source| source.to_request(&base_url));
    // The dynamic options, whose allowed hosts are all trusted.
    resolved.trusted_origins = get_trusted_origins(options, request.clone(), &env).await?;
    resolved.trusted_providers = get_trusted_providers(options, request).await?;
    let cross_domain = options.advanced.cross_sub_domain_cookies.as_ref();
    if cross_domain.is_some_and(|cookies| cookies.enabled) {
        resolved.auth_cookies = get_cookies(&resolved.options, env.is_production())?;
        resolved.create_auth_cookie = Some(create_cookie_getter(
            &resolved.options,
            env.is_production(),
        )?);
    }
    resolved.base_url = base_url;
    Ok(resolved)
}

/// The context a request over HTTP is served with.
///
/// # Errors
///
/// Fails when the base URL cannot be told from the request.
pub async fn context_for_request(
    context: &AuthContext,
    request: &Arc<AuthRequest>,
) -> Result<AuthContext> {
    let options = &context.options;
    if is_dynamic(options) {
        let trusts_proxy = options.advanced.trusted_proxy_headers == Some(true);
        let source = RequestSource::Request(request.clone());
        return resolve_request_context(context, Some(&source), trusts_proxy).await;
    }
    let env = env_of(context);
    let mut resolved = context.clone();
    let is_set = matches!(&options.base_url, Some(BaseUrlConfig::Static(url)) if !url.is_empty());
    if !is_set {
        let source = request_source(request);
        let base_url = get_base_url(options, Some(&source), &env)?.ok_or_else(|| {
            BetterAuthError::new(
                "Could not get base URL from request. Please provide a valid base URL.",
            )
        })?;
        let origin = urls::get_origin(&base_url).unwrap_or_default();
        Arc::make_mut(&mut resolved.options).base_url = Some(BaseUrlConfig::Static(origin));
        resolved.base_url = base_url;
    }
    resolved.trusted_origins =
        get_trusted_origins(&resolved.options, Some(request.clone()), &env).await?;
    resolved.trusted_providers =
        get_trusted_providers(&resolved.options, Some(request.clone())).await?;
    Ok(resolved)
}

/// The social provider with this id.
pub fn find_provider(context: &AuthContext, id: &str) -> Option<Arc<dyn SocialProvider>> {
    let mut providers = context.social_providers.iter();
    providers.find(|provider| provider.id() == id).cloned()
}

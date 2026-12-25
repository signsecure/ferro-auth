//! Protects an MCP endpoint in the process of its authorization server.

use std::future::Future;
use std::sync::Arc;

use better_auth::BetterAuth;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, AuthRequest, AuthResponse};
use better_auth_oauth_provider::types::Claims;
use better_auth_oauth_provider::{create_dpop_replay_store, local_jwks_source};
use better_auth_oauth2::{AccessTokenJwtVerifyOptions, ScopeMatcherFn};
use better_auth_plugins_auth::jwt::JwtPlugin;

use crate::handler::{
    Guard, McpDpopOptions, McpProtectedRequestHandlerOptions, ProtectedRequestHandler,
    validate_mcp_resource,
};

/// Options of [`require_mcp_auth`].
#[derive(Clone, Default)]
pub struct RequireMcpAuthOptions {
    /// The URL of the MCP resource. Defaults to the base URL.
    pub resource: Option<String>,
    /// The issuer of the tokens. Defaults to the base URL.
    pub issuer: Option<String>,
    /// Where the keys are published. Read in process by default.
    pub jwks_url: Option<String>,
    /// The scopes a client should request. Defaults to `required_scopes`.
    pub challenge_scopes: Option<Vec<String>>,
    /// The scopes a token needs.
    pub required_scopes: Option<Vec<String>>,
    /// Decides whether the scopes of a token satisfy a required one.
    pub is_scope_satisfied: Option<ScopeMatcherFn>,
    /// How DPoP proofs are checked. Used proofs are remembered in the storage
    /// of the auth instance by default.
    pub dpop: Option<McpDpopOptions>,
}

async fn guard(
    auth: &BetterAuth,
    options: &RequireMcpAuthOptions,
    request: &AuthRequest,
) -> Result<Guard> {
    let context = auth.context().await?;
    if context.base_url.is_empty() {
        return Err(Error::msg(
            "requireMcpAuth requires a resolvable base URL. For dynamic base URLs use `createMcpProtectedRequestHandler` with explicit verification options.",
        ));
    }
    let base_url = &context.base_url;
    let or_base_url = |value: &Option<String>| value.clone().unwrap_or_else(|| base_url.clone());
    let jwks_url = options.jwks_url.clone().filter(|url| !url.is_empty());
    let local_jwks = match &jwks_url {
        Some(_) => None,
        None => local_jwks_source(&context, Some(Arc::new(request.clone()))),
    };
    let jwks_url = jwks_url
        .or_else(|| context.get_plugin_as::<JwtPlugin>()?.remote_url.clone())
        .unwrap_or_else(|| format!("{base_url}/jwks"));
    let mut dpop = options.dpop.clone().unwrap_or_default();
    if dpop.replay_store.is_none() {
        dpop.replay_store = Some(create_dpop_replay_store(&context)?);
    }
    let mut jwt_verify_options = AccessTokenJwtVerifyOptions::new(vec![], vec![]);
    jwt_verify_options.required_claims = Some(vec!["azp".to_owned()]);
    let options = McpProtectedRequestHandlerOptions {
        issuer: or_base_url(&options.issuer),
        audience: or_base_url(&options.resource),
        jwt_verify_options: Some(jwt_verify_options),
        jwks_url: Some(jwks_url),
        remote_verify: None,
        required_scopes: options.required_scopes.clone(),
        challenge_scopes: options.challenge_scopes.clone(),
        is_scope_satisfied: options.is_scope_satisfied.clone(),
        dpop: Some(dpop),
    };
    Guard::new(options, local_jwks)
}

/// Wraps the handler of an MCP endpoint that runs next to its authorization
/// server. The handler gets the claims of the verified access token.
///
/// # Errors
///
/// Fails when the resource is not a valid MCP resource URL.
pub fn require_mcp_auth<F, Fut>(
    auth: BetterAuth,
    handler: F,
    options: RequireMcpAuthOptions,
) -> Result<ProtectedRequestHandler>
where
    F: Fn(AuthRequest, Claims) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<AuthResponse>> + Send + 'static,
{
    if let Some(resource) = &options.resource {
        validate_mcp_resource(resource)?;
    }
    let shared = Arc::new((auth, handler, options));
    Ok(AsyncCallback::from_async(move |request: AuthRequest| {
        let shared = shared.clone();
        Box::pin(async move {
            let (auth, handler, options) = &*shared;
            let guard = guard(auth, options, &request).await?;
            guard.handle(request, handler).await
        })
    }))
}

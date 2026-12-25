//! The authorization server of an MCP resource.

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{AuthContext, AuthRequest, AuthResponse};
use better_auth_oauth_provider::types::{OAuthOptions, Provider};
use better_auth_oauth_provider::{
    OAuthProviderPlugin, get_issuer, oauth_provider, request_pathname, serve_metadata,
};
use better_auth_oauth2::DPOP_SIGNING_ALGORITHMS;
use serde_json::{Value, json};
use url::Url;

use crate::handler::validate_mcp_resource;

const PROTECTED_RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
/// Scopes that concern the authorization server, not the resource.
const AUTHORIZATION_SERVER_ONLY_SCOPES: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "phone",
    "address",
    "offline_access",
];

/// Options of [`mcp`].
#[derive(Clone, Default)]
pub struct McpOptions {
    /// The URL of the MCP resource.
    pub resource: String,
    /// The options of the OAuth provider. The refresh token reuse interval
    /// defaults to 30 seconds here, since MCP clients often refresh in
    /// parallel.
    pub oauth: OAuthOptions,
}

fn resource_server_metadata(
    ctx: &Arc<AuthEndpointContext>,
    provider: &Provider,
    resource: &str,
) -> Value {
    let advertised = provider.advertised_metadata.as_ref();
    let scopes = advertised
        .and_then(|metadata| metadata.scopes_supported.as_ref())
        .or(provider.scopes.as_ref());
    let scopes: Vec<_> = scopes
        .into_iter()
        .flatten()
        .filter(|scope| !AUTHORIZATION_SERVER_ONLY_SCOPES.contains(&scope.as_str()))
        .collect();
    let algorithms = match &provider.dpop.signing_algorithms {
        Some(algorithms) => json!(algorithms),
        None => json!(DPOP_SIGNING_ALGORITHMS),
    };
    let mut metadata = json!({
        "resource": resource,
        "authorization_servers": [get_issuer(&ctx.context, provider)],
        "bearer_methods_supported": ["header"],
        "dpop_signing_alg_values_supported": algorithms,
    });
    let requires_dpop = provider
        .resources
        .iter()
        .find(|configured| configured.identifier == resource)
        .is_some_and(|configured| configured.dpop_bound_access_tokens_required == Some(true));
    if requires_dpop {
        metadata["dpop_bound_access_tokens_required"] = true.into();
    }
    if !scopes.is_empty() {
        metadata["scopes_supported"] = json!(scopes);
    }
    metadata
}

/// Creates an OAuth provider that issues tokens for an MCP resource and
/// describes the resource to clients.
///
/// # Errors
///
/// Fails when the resource is not a valid MCP resource URL or when the options
/// contradict each other.
pub fn mcp(options: McpOptions) -> Result<OAuthProviderPlugin> {
    let McpOptions {
        resource,
        mut oauth,
    } = options;
    validate_mcp_resource(&resource)?;
    oauth.refresh_token_reuse_interval.get_or_insert(30);
    let is_resource = |identifier: &String| *identifier == resource;
    if !oauth.resources.iter().any(|r| is_resource(&r.identifier)) {
        oauth.resources.push(resource.as_str().into());
    }
    let defaults = oauth
        .client_registration_default_resources
        .get_or_insert_default();
    if !defaults.iter().any(is_resource) {
        defaults.push(resource.clone());
    }
    let resource_path = Url::parse(&resource).map_or_else(
        |_| String::new(),
        |url| {
            url.path()
                .strip_suffix('/')
                .unwrap_or(url.path())
                .to_owned()
        },
    );
    let plugin = oauth_provider(oauth)?;
    let provider = plugin.provider().clone();
    let alias = format!("{PROTECTED_RESOURCE_METADATA_PATH}{resource_path}");
    let serve = move |ctx: &AuthContext, request: &AuthRequest| -> Result<Option<AuthResponse>> {
        let path = request_pathname(ctx, request);
        if path != PROTECTED_RESOURCE_METADATA_PATH && path != alias {
            return Ok(None);
        }
        serve_metadata(request.method(), || {
            let ctx = Arc::new(AuthEndpointContext::new(Arc::new(ctx.clone())));
            Ok(resource_server_metadata(&ctx, &provider, &resource))
        })
        .map(Some)
    };
    Ok(plugin.with_documents(Arc::new(serve)))
}

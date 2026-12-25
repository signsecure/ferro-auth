//! The discovery documents.

use better_auth::BetterAuth;
use better_auth::api::ApiInput;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AuthRequest, AuthResponse, EndpointResponse};
use better_auth_oauth2::DPOP_SIGNING_ALGORITHMS;
use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};

use crate::authentication_context::LEVEL_0_ACR;
use crate::authorize::validate_issuer_url;
use crate::client_jwks::ASSERTION_ALGORITHMS;
use crate::extensions::{
    apply_metadata_extensions, assert_advertised_auth_methods_supported, get_client_discoveries,
    get_supported_auth_methods, get_supported_grant_types,
};
use crate::standard_claims::get_supported_claims;
use crate::types::oauth::AUTHORIZATION_CODE;
use crate::types::{Claims, MetadataType, Provider, SharedContext};
use crate::utils::jwks::{get_jwt_plugin, get_token_issuer};
use crate::utils::{get_auth_endpoint_url, get_pairwise_secret, unique};

/// How long shared caches may keep a discovery document.
pub(crate) const METADATA_CACHE_CONTROL: &str =
    "public, max-age=15, stale-while-revalidate=15, stale-if-error=86400";

/// The members only this server decides. Some are absent when what they
/// describe is disabled, and then nothing else may add them.
const RESERVED_MEMBERS: [&str; 32] = [
    "acr_values_supported",
    "authorization_endpoint",
    "authorization_response_iss_parameter_supported",
    "backchannel_logout_session_supported",
    "backchannel_logout_supported",
    "claims_parameter_supported",
    "claims_supported",
    "code_challenge_methods_supported",
    "dpop_signing_alg_values_supported",
    "end_session_endpoint",
    "grant_types_supported",
    "id_token_signing_alg_values_supported",
    "introspection_endpoint",
    "introspection_endpoint_auth_methods_supported",
    "introspection_endpoint_auth_signing_alg_values_supported",
    "issuer",
    "jwks_uri",
    "prompt_values_supported",
    "registration_endpoint",
    "request_parameter_supported",
    "request_uri_parameter_supported",
    "response_modes_supported",
    "response_types_supported",
    "revocation_endpoint",
    "revocation_endpoint_auth_methods_supported",
    "revocation_endpoint_auth_signing_alg_values_supported",
    "scopes_supported",
    "subject_types_supported",
    "token_endpoint",
    "token_endpoint_auth_methods_supported",
    "token_endpoint_auth_signing_alg_values_supported",
    "userinfo_endpoint",
];

pub(crate) fn is_reserved_member(name: &str) -> bool {
    RESERVED_MEMBERS.contains(&name)
}

/// The members both documents share, over what client discoveries add.
fn build_auth_server_metadata(ctx: &SharedContext, provider: &Provider) -> Result<Claims> {
    let context = &ctx.context;
    let plugin = match provider.disable_jwt_plugin {
        true => None,
        false => Some(get_jwt_plugin(context)?),
    };
    let discoveries = get_client_discoveries(provider);
    assert_advertised_auth_methods_supported(provider)?;
    let advertised = provider.advertised_metadata.as_ref();
    let advertised_methods =
        advertised.and_then(|metadata| metadata.token_endpoint_auth_methods_supported.clone());
    let supports_public_clients = match &advertised_methods {
        Some(methods) => methods.iter().any(|method| method == "none"),
        None => provider.allow_unauthenticated_client_registration || !discoveries.is_empty(),
    };
    let token_methods = advertised_methods
        .unwrap_or_else(|| get_supported_auth_methods(provider, supports_public_clients));
    let endpoint_methods = get_supported_auth_methods(provider, false);
    let mut revocation_methods = endpoint_methods.clone();
    if token_methods.iter().any(|method| method == "none") {
        revocation_methods.insert(0, "none".to_owned());
    }
    let grant_types = get_supported_grant_types(provider);
    let response_types: &[&str] = if grant_types.iter().any(|grant| grant == AUTHORIZATION_CODE) {
        &["code"]
    } else {
        &[]
    };
    let scopes = advertised
        .and_then(|metadata| metadata.scopes_supported.as_ref())
        .or(provider.scopes.as_ref());
    let dpop_algorithms = provider
        .dpop
        .signing_algorithms
        .clone()
        .unwrap_or_else(|| unique(DPOP_SIGNING_ALGORITHMS.iter().copied()));
    let endpoint = |path: &str| get_auth_endpoint_url(context, path);

    let mut metadata = Claims::new();
    for discovery in &discoveries {
        let members = discovery.discovery_metadata().into_iter();
        metadata.extend(members.filter(|(name, _)| !is_reserved_member(name)));
    }
    let mut set = |name: &str, value: Value| metadata.insert(name.to_owned(), value);
    if let Some(scopes) = scopes {
        set("scopes_supported", scopes.clone().into());
    }
    let issuer = get_token_issuer(context, provider)?;
    set("issuer", validate_issuer_url(&issuer).into());
    set(
        "authorization_endpoint",
        endpoint("/oauth2/authorize").into(),
    );
    set("token_endpoint", endpoint("/oauth2/token").into());
    if let Some(plugin) = &plugin {
        let url = match &plugin.remote_url {
            Some(url) => url.clone(),
            None => endpoint(&plugin.jwks_path),
        };
        set("jwks_uri", url.into());
    }
    if provider.allow_dynamic_client_registration {
        set("registration_endpoint", endpoint("/oauth2/register").into());
    }
    set(
        "introspection_endpoint",
        endpoint("/oauth2/introspect").into(),
    );
    set("revocation_endpoint", endpoint("/oauth2/revoke").into());
    set("response_types_supported", json!(response_types));
    set("response_modes_supported", json!(["query"]));
    set("grant_types_supported", grant_types.into());
    set(
        "token_endpoint_auth_methods_supported",
        token_methods.into(),
    );
    set(
        "introspection_endpoint_auth_methods_supported",
        endpoint_methods.into(),
    );
    set(
        "revocation_endpoint_auth_methods_supported",
        revocation_methods.into(),
    );
    for name in ["token", "introspection", "revocation"] {
        set(
            &format!("{name}_endpoint_auth_signing_alg_values_supported"),
            json!(ASSERTION_ALGORITHMS),
        );
    }
    set("code_challenge_methods_supported", json!(["S256"]));
    set(
        "authorization_response_iss_parameter_supported",
        true.into(),
    );
    set("dpop_signing_alg_values_supported", dpop_algorithms.into());
    let supports_backchannel = plugin.is_some();
    set("backchannel_logout_supported", supports_backchannel.into());
    set(
        "backchannel_logout_session_supported",
        supports_backchannel.into(),
    );
    Ok(metadata)
}

/// The RFC 8414 document.
pub(crate) fn authorization_server_metadata(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let metadata = build_auth_server_metadata(ctx, provider)?;
    let kind = MetadataType::OAuthAuthorizationServer;
    Ok(apply_metadata_extensions(ctx, provider, kind, metadata).into())
}

/// The OpenID Connect Discovery document.
pub(crate) fn oidc_server_metadata(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let mut metadata = build_auth_server_metadata(ctx, provider)?;
    let algorithms = if provider.disable_jwt_plugin {
        vec!["HS256".to_owned()]
    } else {
        let plugin = get_jwt_plugin(&ctx.context)?;
        let primary = plugin.algorithm.unwrap_or_default();
        let algorithms = std::iter::once(&primary).chain(&plugin.additional_algorithms);
        unique(algorithms.map(|algorithm| format!("{algorithm:?}")))
    };
    let subject_types: &[&str] = if get_pairwise_secret(provider).is_some() {
        &["public", "pairwise"]
    } else {
        &["public"]
    };
    let endpoint = |path: &str| get_auth_endpoint_url(&ctx.context, path);
    let members = [
        ("claims_supported", get_supported_claims(provider).into()),
        ("claims_parameter_supported", true.into()),
        ("userinfo_endpoint", endpoint("/oauth2/userinfo").into()),
        ("subject_types_supported", json!(subject_types)),
        ("acr_values_supported", json!([LEVEL_0_ACR])),
        ("id_token_signing_alg_values_supported", algorithms.into()),
        (
            "end_session_endpoint",
            endpoint("/oauth2/end-session").into(),
        ),
        ("request_parameter_supported", false.into()),
        ("request_uri_parameter_supported", false.into()),
        (
            "prompt_values_supported",
            json!(["login", "consent", "create", "select_account", "none"]),
        ),
    ];
    for (name, value) in members {
        metadata.insert(name.to_owned(), value);
    }
    let kind = MetadataType::OpenIdConfiguration;
    Ok(apply_metadata_extensions(ctx, provider, kind, metadata).into())
}

/// Serves a discovery document. `headers` win over the default caching.
pub fn metadata_response(body: &Value, headers: Option<&HeaderMap>) -> AuthResponse {
    let mut response = AuthResponse::new(Bytes::from(body.to_string()));
    let target = response.headers_mut();
    if let Some(headers) = headers {
        *target = headers.clone();
    }
    if !target.contains_key(CACHE_CONTROL) {
        target.insert(
            CACHE_CONTROL,
            HeaderValue::from_static(METADATA_CACHE_CONTROL),
        );
    }
    target.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

async fn serve(
    auth: &BetterAuth,
    operation: &str,
    request: AuthRequest,
    headers: Option<&HeaderMap>,
) -> Result<AuthResponse> {
    let output = auth
        .api()
        .call(
            operation,
            ApiInput::new().request(std::sync::Arc::new(request)),
        )
        .await?;
    match output.response {
        EndpointResponse::Json(metadata) => Ok(metadata_response(&metadata, headers)),
        EndpointResponse::Response(_) => Err(Error::msg("Unexpected metadata response")),
    }
}

/// Serves the RFC 8414 document from a route outside of the base path.
///
/// # Errors
///
/// Fails when the document cannot be built.
pub async fn oauth_provider_auth_server_metadata(
    auth: &BetterAuth,
    request: AuthRequest,
    headers: Option<&HeaderMap>,
) -> Result<AuthResponse> {
    serve(auth, "getOAuthServerConfig", request, headers).await
}

/// Serves the OpenID Connect Discovery document from a route outside of the
/// base path.
///
/// # Errors
///
/// Fails when the document cannot be built or `openid` is not a scope.
pub async fn oauth_provider_open_id_config_metadata(
    auth: &BetterAuth,
    request: AuthRequest,
    headers: Option<&HeaderMap>,
) -> Result<AuthResponse> {
    serve(auth, "getOpenIdConfig", request, headers).await
}

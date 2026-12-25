//! Protects an MCP endpoint with access tokens.

use std::future::Future;
use std::sync::Arc;

use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{AsyncCallback, AuthRequest, AuthResponse};
use better_auth_oauth_provider::types::Claims;
use better_auth_oauth_provider::{
    ResourceServerChallengeOptions, create_resource_server_challenge,
};
use better_auth_oauth2::{
    AccessTokenJwtVerifyOptions, DpopReplayStore, DpopRequestOptions, JwksCacheKey, JwksFetchFn,
    OAuth2Error, ScopeMatcherFn, VerifyAccessTokenOptions, VerifyAccessTokenRequestOptions,
    request_to_resource_input, verify_access_token_request,
};
use better_auth_utils::host::is_loopback_host;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue};
use serde_json::json;
use url::Url;

/// How to ask the authorization server about tokens.
pub use better_auth_oauth2::VerifyAccessTokenRemote as McpRemoteVerify;

/// How DPoP proofs are checked.
#[derive(Clone, Default)]
pub struct McpDpopOptions {
    /// How old a proof may be.
    pub proof_max_age_seconds: Option<i64>,
    /// The accepted signature algorithms.
    pub signing_algorithms: Option<Vec<String>>,
    /// Remembers used proofs.
    pub replay_store: Option<Arc<dyn DpopReplayStore>>,
}

/// Options of [`create_mcp_protected_request_handler`].
#[derive(Clone)]
pub struct McpProtectedRequestHandlerOptions {
    /// The issuer of the authorization server.
    pub issuer: String,
    /// The URL of the MCP resource, which tokens must be issued for.
    pub audience: String,
    /// Further checks of the claims. The issuer and audience in it are
    /// ignored.
    pub jwt_verify_options: Option<AccessTokenJwtVerifyOptions>,
    /// Where the authorization server publishes its keys.
    pub jwks_url: Option<String>,
    /// Asks the authorization server about tokens.
    pub remote_verify: Option<McpRemoteVerify>,
    /// The scopes a token needs.
    pub required_scopes: Option<Vec<String>>,
    /// The scopes a client should request. Defaults to `required_scopes`.
    pub challenge_scopes: Option<Vec<String>>,
    /// Decides whether the scopes of a token satisfy a required one.
    pub is_scope_satisfied: Option<ScopeMatcherFn>,
    /// How DPoP proofs are checked.
    pub dpop: Option<McpDpopOptions>,
}

impl McpProtectedRequestHandlerOptions {
    /// Protects `audience` with the tokens of `issuer`.
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            jwt_verify_options: None,
            jwks_url: None,
            remote_verify: None,
            required_scopes: None,
            challenge_scopes: None,
            is_scope_satisfied: None,
            dpop: None,
        }
    }
}

/// Checks the URL of an MCP resource.
///
/// # Errors
///
/// Fails when the URL has credentials, a query, or a fragment, or does not use
/// HTTPS outside of the local machine.
pub fn validate_mcp_resource(resource: &str) -> Result<()> {
    let fail = |message: &str| Err(Error::msg(message.to_owned()));
    let Ok(url) = Url::parse(resource) else {
        return fail("MCP resource must be an absolute URL");
    };
    if !url.username().is_empty() || url.password().is_some_and(|password| !password.is_empty()) {
        return fail("MCP resource URL must not contain credentials");
    }
    if resource.contains('#') {
        return fail("MCP resource URL must not contain a fragment");
    }
    if resource.contains('?') {
        return fail(
            "MCP resource URL must not contain a query; to protect a query-carrying resource, verify tokens with verifyAccessTokenRequest and build challenges with createResourceServerChallenge",
        );
    }
    let is_local = url.scheme() == "http" && url.host_str().is_some_and(is_loopback_host);
    if url.scheme() != "https" && !is_local {
        return fail(
            "MCP resource URL must use HTTPS, except for localhost or loopback IP development URLs",
        );
    }
    Ok(())
}

/// Serves requests that carry a valid access token.
pub type ProtectedRequestHandler = AsyncCallback<AuthRequest, AuthResponse>;

/// Where the keys of an authorization server in the same process come from.
pub(crate) type LocalJwks = (JwksFetchFn, Option<JwksCacheKey>);

struct Challenge {
    resource: String,
    scopes: Option<Vec<String>>,
    dpop_algorithms: Option<Vec<String>>,
}

impl Challenge {
    /// Tells the client how to authorize. Other errors are passed on.
    fn respond(&self, error: Error, authorization: Option<&str>) -> Result<AuthResponse> {
        let options = ResourceServerChallengeOptions {
            challenge_scopes: self.scopes.as_deref(),
            dpop_signing_algorithms: self.dpop_algorithms.as_deref(),
            authorization: Some(authorization),
            ..ResourceServerChallengeOptions::default()
        };
        let resources = std::slice::from_ref(&self.resource);
        let Some(challenge) = create_resource_server_challenge(&error, resources, &options)? else {
            return Err(error);
        };
        match challenge.as_api_error() {
            Some(challenge) => Ok(to_response(challenge)),
            None => Err(challenge),
        }
    }
}

fn to_response(challenge: &ApiError) -> AuthResponse {
    let body = json!({
        "jsonrpc": "2.0",
        "error": { "code": -32000, "message": challenge.message() },
        "id": null,
    });
    let mut response = AuthResponse::new(Bytes::from(body.to_string()));
    *response.status_mut() = challenge.status;
    let headers = response.headers_mut();
    headers.clone_from(&challenge.headers);
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// The URL a client has to prove it sent its request to. The origin is the one
/// of the resource, since the client of a request chooses its `Host` header and
/// the authority of its target.
fn request_url(request: &AuthRequest, origin: &str) -> String {
    format!("{origin}{}", request.uri().path())
}

fn authorization(headers: &HeaderMap) -> Option<String> {
    better_auth_utils::request::get_joined_header(headers, "authorization")
}

fn is_insufficient_scope(error: &Error) -> bool {
    matches!(
        error.inner().downcast_ref::<OAuth2Error>(),
        Some(OAuth2Error::InsufficientScope { .. })
    )
}

/// Wraps the handler of an MCP endpoint. The wrapper answers requests without
/// a valid access token with a challenge, and passes the claims of the token
/// on otherwise.
///
/// The handler can fail with [`OAuth2Error::InsufficientScope`] to ask for
/// more scopes.
///
/// # Errors
///
/// Fails when the audience is not a valid MCP resource URL.
pub fn create_mcp_protected_request_handler<F, Fut>(
    options: McpProtectedRequestHandlerOptions,
    handler: F,
) -> Result<ProtectedRequestHandler>
where
    F: Fn(AuthRequest, Claims) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<AuthResponse>> + Send + 'static,
{
    let guard = Guard::new(options, None)?;
    let shared = Arc::new((guard, handler));
    Ok(AsyncCallback::from_async(move |request| {
        let shared = shared.clone();
        Box::pin(async move { shared.0.handle(request, &shared.1).await })
    }))
}

/// Verifies requests before a handler runs.
pub(crate) struct Guard {
    /// The origin of the resource.
    origin: String,
    challenge: Challenge,
    verification: VerifyAccessTokenRequestOptions,
}

impl Guard {
    pub fn new(
        options: McpProtectedRequestHandlerOptions,
        jwks: Option<LocalJwks>,
    ) -> Result<Self> {
        validate_mcp_resource(&options.audience)?;
        let resource = Url::parse(&options.audience).map_err(Error::other)?;
        let dpop = options.dpop.unwrap_or_default();
        let mut verify_options = options
            .jwt_verify_options
            .unwrap_or_else(|| AccessTokenJwtVerifyOptions::new(vec![], vec![]));
        verify_options.issuer = vec![options.issuer];
        verify_options.audience = vec![options.audience.clone()];
        let (jwks_fetch, jwks_cache_key) = match jwks {
            Some((fetch, cache_key)) => (Some(fetch), cache_key),
            None => (None, None),
        };
        let challenge_scopes = options.challenge_scopes;
        Ok(Self {
            origin: resource.origin().ascii_serialization(),
            challenge: Challenge {
                resource: options.audience,
                scopes: challenge_scopes.or_else(|| options.required_scopes.clone()),
                dpop_algorithms: dpop.signing_algorithms.clone(),
            },
            verification: VerifyAccessTokenRequestOptions {
                base: VerifyAccessTokenOptions {
                    verify_options,
                    required_scopes: options.required_scopes,
                    is_scope_satisfied: options.is_scope_satisfied,
                    jwks_url: options.jwks_url,
                    jwks_fetch,
                    jwks_cache_key,
                    remote_verify: options.remote_verify,
                    cache: None,
                },
                dpop: Some(DpopRequestOptions {
                    proof_max_age_seconds: dpop.proof_max_age_seconds,
                    replay_store: dpop.replay_store,
                    signing_algorithms: dpop.signing_algorithms,
                    now_seconds: None,
                }),
            },
        })
    }

    pub async fn handle<F, Fut>(&self, request: AuthRequest, handler: &F) -> Result<AuthResponse>
    where
        F: Fn(AuthRequest, Claims) -> Fut,
        Fut: Future<Output = Result<AuthResponse>>,
    {
        let input = request_to_resource_input(
            request.method().as_str(),
            &request_url(&request, &self.origin),
            request.headers(),
        );
        let authorization = authorization(request.headers());
        let verification = verify_access_token_request(&input, &self.verification);
        let claims = match Box::pin(verification).await {
            Ok(claims) => claims,
            Err(error) => {
                return self
                    .challenge
                    .respond(Error::other(error), authorization.as_deref());
            }
        };
        match handler(request, claims).await {
            Err(error) if is_insufficient_scope(&error) => {
                self.challenge.respond(error, authorization.as_deref())
            }
            result => result,
        }
    }
}

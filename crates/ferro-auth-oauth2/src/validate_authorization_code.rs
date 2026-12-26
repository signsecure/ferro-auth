//! Authorization code token exchange and JWKS-backed `validate_token`.
//!
//! Ported from `packages/core/src/oauth2/validate-authorization-code.ts`.

use std::sync::Arc;

use http::Method;
use indexmap::IndexMap;
use serde_json::{Map, Value};
use url::Url;

use crate::client_assertion::ClientAssertionGrantType;
use crate::error::OAuth2Error;
use crate::jws::{JwtVerifyOptions, VerifiedJwt};
use crate::oauth_provider::{OAuth2Tokens, ProviderOptions};
use crate::reject_redirects::{FetchOptions, fetch_refusing_redirects};
use crate::token_endpoint_auth::{
    CaseInsensitiveHeaders, FormBody, PreparedTokenRequest, TokenEndpointAuth,
    TokenEndpointClientOptions, TokenEndpointSecretAuthentication, apply_token_endpoint_auth,
};
use crate::utils::get_oauth2_tokens;
use crate::verify::{
    JwksCache, JwksSource, VerifyJwsTokenOptions, global_jwks_cache, verify_jws_token,
};

/// Parameters for [`authorization_code_request`].
#[derive(Clone, Default)]
pub struct AuthorizationCodeRequestParams {
    pub code: String,
    pub redirect_uri: String,
    pub options: ProviderOptions,
    pub code_verifier: Option<String>,
    pub device_id: Option<String>,
    pub authentication: Option<TokenEndpointSecretAuthentication>,
    pub token_endpoint_auth: Option<TokenEndpointAuth>,
    pub token_endpoint: Option<String>,
    pub headers: Option<IndexMap<String, String>>,
    pub additional_params: IndexMap<String, String>,
    pub resource: Vec<String>,
}

/// Parameters for [`validate_authorization_code`].
#[derive(Clone, Default)]
pub struct ValidateAuthorizationCodeParams {
    pub code: String,
    pub redirect_uri: String,
    pub options: ProviderOptions,
    pub token_endpoint: String,
    pub code_verifier: Option<String>,
    pub device_id: Option<String>,
    pub authentication: Option<TokenEndpointSecretAuthentication>,
    pub token_endpoint_auth: Option<TokenEndpointAuth>,
    pub headers: Option<IndexMap<String, String>>,
    pub additional_params: IndexMap<String, String>,
    pub resource: Vec<String>,
}

/// Builds a token endpoint `authorization_code` request (body + headers) with client auth applied.
pub async fn authorization_code_request(
    input: &AuthorizationCodeRequestParams,
) -> Result<PreparedTokenRequest, OAuth2Error> {
    let mut body = FormBody::new();
    let mut headers = CaseInsensitiveHeaders::new();
    headers.set("content-type", "application/x-www-form-urlencoded");
    headers.set("accept", "application/json");

    if let Some(ref extra) = input.headers {
        for (k, v) in extra {
            headers.set(k, v.clone());
        }
    }

    body.set("grant_type", "authorization_code");
    body.set("code", &input.code);
    if let Some(ref cv) = input.code_verifier
        && !cv.is_empty()
    {
        body.set("code_verifier", cv);
    }
    if let Some(ref ck) = input.options.client_key
        && !ck.is_empty()
    {
        body.set("client_key", ck);
    }
    if let Some(ref dev) = input.device_id
        && !dev.is_empty()
    {
        body.set("device_id", dev);
    }
    let redirect_uri = input
        .options
        .redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&input.redirect_uri);
    body.set("redirect_uri", redirect_uri);

    for r in &input.resource {
        body.append("resource", r);
    }
    for (k, v) in &input.additional_params {
        if !body.has(k) {
            body.append(k, v);
        }
    }

    let client_opts = TokenEndpointClientOptions {
        client_id: input.options.client_id.clone(),
        client_secret: input.options.client_secret.clone(),
    };
    apply_token_endpoint_auth(
        &mut body,
        &mut headers,
        &client_opts,
        input.token_endpoint.as_deref().unwrap_or(""),
        ClientAssertionGrantType::AuthorizationCode,
        input.token_endpoint_auth.as_ref(),
        input.authentication,
    )
    .await?;

    Ok(PreparedTokenRequest { body, headers })
}

/// Exchanges an OAuth2 authorization code at `token_endpoint` (refusing HTTP redirects).
pub async fn validate_authorization_code(
    input: &ValidateAuthorizationCodeParams,
) -> Result<OAuth2Tokens, OAuth2Error> {
    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: input.code.clone(),
        redirect_uri: input.redirect_uri.clone(),
        options: input.options.clone(),
        code_verifier: input.code_verifier.clone(),
        device_id: input.device_id.clone(),
        authentication: input.authentication,
        token_endpoint_auth: input.token_endpoint_auth.clone(),
        token_endpoint: Some(input.token_endpoint.clone()),
        headers: input.headers.clone(),
        additional_params: input.additional_params.clone(),
        resource: input.resource.clone(),
    })
    .await?;

    let res = fetch_refusing_redirects::<Map<String, Value>>(
        &input.token_endpoint,
        FetchOptions {
            method: Method::POST,
            headers: req.headers.into_inner(),
            body: Some(req.body.to_urlencoded()),
            on_error: None,
        },
    )
    .await?;

    if let Some(err) = res.error {
        return Err(err);
    }
    let data = res
        .data
        .ok_or_else(|| OAuth2Error::Http("Empty response from token endpoint".to_string()))?;
    Ok(get_oauth2_tokens(&data))
}

/// Options for [`validate_token`].
#[derive(Debug, Clone, Default)]
pub struct ValidateTokenOptions {
    pub audience: Option<Vec<String>>,
    pub issuer: Option<Vec<String>>,
    pub algorithms: Option<Vec<String>>,
    pub required_claims: Option<Vec<String>>,
    pub clock_tolerance: Option<i64>,
    pub current_time_seconds: Option<i64>,
}

/// Verifies a JWT's signature against the JWKS at `jwks_endpoint` (refusing redirects and
/// sharing the global JWKS cache with `verify_jws_access_token`).
pub async fn validate_token(
    token: &str,
    jwks_endpoint: &str,
    options: Option<ValidateTokenOptions>,
) -> Result<VerifiedJwt, OAuth2Error> {
    validate_token_with_cache(token, jwks_endpoint, options, global_jwks_cache()).await
}

/// Same as [`validate_token`], using an explicit [`JwksCache`] instance.
pub async fn validate_token_with_cache(
    token: &str,
    jwks_endpoint: &str,
    options: Option<ValidateTokenOptions>,
    cache: Arc<JwksCache>,
) -> Result<VerifiedJwt, OAuth2Error> {
    let normalized_url = Url::parse(jwks_endpoint)
        .map_err(|e| OAuth2Error::InvalidConfig(format!("Invalid JWKS URL: {e}")))?
        .to_string();
    let opts = options.unwrap_or_default();
    verify_jws_token(
        token,
        VerifyJwsTokenOptions {
            jwks_source: JwksSource::Url(normalized_url),
            jwks_cache_key: None,
            verify_options: JwtVerifyOptions {
                audience: opts.audience,
                issuer: opts.issuer,
                algorithms: opts.algorithms,
                required_claims: opts.required_claims,
                clock_tolerance: opts.clock_tolerance,
                max_token_age: None,
                typ: None,
                current_time_seconds: opts.current_time_seconds,
                ignore_time_claims: false,
            },
            allow_stale_jwks: false,
            cache,
        },
    )
    .await
}

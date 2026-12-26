//! OAuth2 refresh-token exchange.
//!
//! Ported from `packages/core/src/oauth2/refresh-access-token.ts`.

use chrono::Utc;
use http::Method;
use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::client_assertion::ClientAssertionGrantType;
use crate::error::OAuth2Error;
use crate::oauth_provider::{OAuth2Tokens, ProviderOptions};
use crate::reject_redirects::{FetchOptions, fetch_refusing_redirects};
use crate::token_endpoint_auth::{
    CaseInsensitiveHeaders, FormBody, PreparedTokenRequest, TokenEndpointAuth,
    TokenEndpointClientOptions, TokenEndpointSecretAuthentication, apply_token_endpoint_auth,
};
use crate::utils::{parse_expires_in_at, parse_scope_field};

/// Body keys owned by the refresh-token flow or unsafe to copy from caller input.
const BLOCKED_REFRESH_TOKEN_PARAMS: &[&str] = &[
    "grant_type",
    "refresh_token",
    "__proto__",
    "constructor",
    "prototype",
];

/// Parameters for [`refresh_access_token_request`].
#[derive(Clone, Default)]
pub struct RefreshAccessTokenRequestParams {
    pub refresh_token: String,
    pub options: ProviderOptions,
    pub authentication: Option<TokenEndpointSecretAuthentication>,
    pub token_endpoint_auth: Option<TokenEndpointAuth>,
    pub token_endpoint: Option<String>,
    pub extra_params: Option<IndexMap<String, String>>,
    pub resource: Vec<String>,
    pub headers: Option<IndexMap<String, String>>,
}

/// Parameters for [`refresh_access_token`].
#[derive(Clone, Default)]
pub struct RefreshAccessTokenParams {
    pub refresh_token: String,
    pub options: ProviderOptions,
    pub token_endpoint: String,
    pub authentication: Option<TokenEndpointSecretAuthentication>,
    pub token_endpoint_auth: Option<TokenEndpointAuth>,
    pub extra_params: Option<IndexMap<String, String>>,
    pub resource: Vec<String>,
    pub headers: Option<IndexMap<String, String>>,
}

/// Builds a token endpoint `refresh_token` request with caller headers and client authentication.
pub async fn refresh_access_token_request(
    input: &RefreshAccessTokenRequestParams,
) -> Result<PreparedTokenRequest, OAuth2Error> {
    let mut body = FormBody::new();
    let mut headers = CaseInsensitiveHeaders::new();
    headers.set("content-type", "application/x-www-form-urlencoded");
    headers.set("accept", "application/json");

    if let Some(ref extra_headers) = input.headers {
        for (k, v) in extra_headers {
            headers.set(k, v.clone());
        }
    }

    body.set("grant_type", "refresh_token");
    body.set("refresh_token", &input.refresh_token);

    for r in &input.resource {
        body.append("resource", r);
    }

    if let Some(ref extra) = input.extra_params {
        for (k, v) in extra {
            if BLOCKED_REFRESH_TOKEN_PARAMS.contains(&k.as_str()) {
                continue;
            }
            body.set(k, v);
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
        ClientAssertionGrantType::RefreshToken,
        input.token_endpoint_auth.as_ref(),
        input.authentication,
    )
    .await?;

    Ok(PreparedTokenRequest { body, headers })
}

/// Refreshes an OAuth2 access token at `token_endpoint` (refusing HTTP redirects).
///
/// Rejects HTTP 200 responses that lack a non-empty string `access_token` (e.g. providers
/// returning `{"error": "bad_refresh_token"}` with status 200).
pub async fn refresh_access_token(
    input: &RefreshAccessTokenParams,
) -> Result<OAuth2Tokens, OAuth2Error> {
    let req = refresh_access_token_request(&RefreshAccessTokenRequestParams {
        refresh_token: input.refresh_token.clone(),
        options: input.options.clone(),
        authentication: input.authentication,
        token_endpoint_auth: input.token_endpoint_auth.clone(),
        token_endpoint: Some(input.token_endpoint.clone()),
        extra_params: input.extra_params.clone(),
        resource: input.resource.clone(),
        headers: input.headers.clone(),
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

    let access_token = match data.get("access_token") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => return Err(OAuth2Error::TokenResponse(Value::Object(data))),
    };

    let now = Utc::now();

    Ok(OAuth2Tokens {
        access_token: Some(access_token),
        refresh_token: data
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        token_type: data
            .get("token_type")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        scopes: Some(parse_scope_field(data.get("scope"))),
        id_token: data
            .get("id_token")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        access_token_expires_at: parse_expires_in_at(data.get("expires_in"), now),
        refresh_token_expires_at: parse_expires_in_at(data.get("refresh_token_expires_in"), now),
        raw: None,
    })
}

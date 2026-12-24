//! OAuth2 `client_credentials` token grant.
//!
//! Ported from `packages/core/src/oauth2/client-credentials-token.ts`.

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

/// Parameters for [`client_credentials_token_request`].
#[derive(Clone, Default)]
pub struct ClientCredentialsTokenRequestParams {
    pub options: ProviderOptions,
    pub scope: Option<String>,
    pub authentication: Option<TokenEndpointSecretAuthentication>,
    pub token_endpoint_auth: Option<TokenEndpointAuth>,
    pub token_endpoint: Option<String>,
    pub resource: Vec<String>,
    pub extra_params: Option<IndexMap<String, String>>,
}

/// Parameters for [`client_credentials_token`].
#[derive(Clone, Default)]
pub struct ClientCredentialsTokenParams {
    pub options: ProviderOptions,
    pub token_endpoint: String,
    pub scope: String,
    pub authentication: Option<TokenEndpointSecretAuthentication>,
    pub token_endpoint_auth: Option<TokenEndpointAuth>,
    pub resource: Vec<String>,
}

/// Builds a token endpoint `client_credentials` request with client authentication applied.
pub async fn client_credentials_token_request(
    input: &ClientCredentialsTokenRequestParams,
) -> Result<PreparedTokenRequest, OAuth2Error> {
    let mut body = FormBody::new();
    let mut headers = CaseInsensitiveHeaders::new();
    headers.set("content-type", "application/x-www-form-urlencoded");
    headers.set("accept", "application/json");

    body.set("grant_type", "client_credentials");
    if let Some(ref s) = input.scope
        && !s.is_empty()
    {
        body.set("scope", s);
    }
    for r in &input.resource {
        body.append("resource", r);
    }
    if let Some(ref extra) = input.extra_params {
        for (k, v) in extra {
            if !body.has(k) {
                body.append(k, v);
            }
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
        ClientAssertionGrantType::ClientCredentials,
        input.token_endpoint_auth.as_ref(),
        input.authentication,
    )
    .await?;

    Ok(PreparedTokenRequest { body, headers })
}

/// Requests an access token using the OAuth2 `client_credentials` grant (refusing redirects).
pub async fn client_credentials_token(
    input: &ClientCredentialsTokenParams,
) -> Result<OAuth2Tokens, OAuth2Error> {
    let req = client_credentials_token_request(&ClientCredentialsTokenRequestParams {
        options: input.options.clone(),
        scope: Some(input.scope.clone()),
        authentication: input.authentication,
        token_endpoint_auth: input.token_endpoint_auth.clone(),
        token_endpoint: Some(input.token_endpoint.clone()),
        resource: input.resource.clone(),
        extra_params: None,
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

    let scopes = match data.get("scope") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_scope_field(Some(v))),
    };

    let access_token_expires_at = parse_expires_in_at(data.get("expires_in"), Utc::now());

    Ok(OAuth2Tokens {
        access_token: data
            .get("access_token")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        token_type: data
            .get("token_type")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        scopes,
        access_token_expires_at,
        ..Default::default()
    })
}

//! Validation of tokens, and the introspection endpoint.

use better_auth_core::db::adapter::{FindOneArgs, Where};
use better_auth_core::db::from_record;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::AuthContext;
use better_auth_oauth2::{JwtVerifyOptions, strip_access_token_authorization_scheme};
use http::StatusCode;
use serde_json::{Value, json};

use crate::claims::{AccessTokenClaimsInput, resolve_access_token_claims};
use crate::error::{
    BASIC_CHALLENGE, bad_request, challenge_headers, error_field, oauth_api_error, status_error,
};
use crate::resources::{
    get_resource_custom_claims, is_audience_claim_allowed, is_client_linked_to_any_resource,
};
use crate::token::{confirmation_token_type, decode_refresh_token_for_lookup, find_refresh_token};
use crate::types::{
    Claims, Client, Confirmation, OAuthOpaqueAccessToken, OAuthOptions, Provider, SharedContext,
    StoreTokenType,
};
use crate::utils::jwks::{
    get_token_issuer, is_expired_jwt_error, is_invalid_jwt_error, verify_own_jwt,
};
use crate::utils::{
    ClientRequirements, body_fields, extract_client_credentials, find_active_session_id,
    get_auth_endpoint_url, get_client, resolve_refresh_token_session, resolve_subject_identifier,
    store_token, text, to_audience_claim, validate_client_credentials,
};

const INVALID_ACCESS_TOKEN: &str = "Invalid access token";

/// The claims of a token, and the UserInfo claims it was granted.
pub(crate) struct ValidatedAccessToken {
    pub payload: Claims,
    pub requested_user_info_claims: Vec<String>,
}

fn inactive() -> Claims {
    [("active".to_owned(), Value::Bool(false))]
        .into_iter()
        .collect()
}

fn is_active(payload: &Claims) -> bool {
    payload.get("active") == Some(&Value::Bool(true))
}

/// The audience of tokens for the UserInfo endpoint.
pub(crate) fn user_info_audience(ctx: &AuthContext) -> String {
    format!("{}/oauth2/userinfo", ctx.base_url)
}

/// Verifies a token this server signed. Returns `None` when it has expired.
pub(crate) async fn verify_jwt_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
) -> Result<Option<Claims>> {
    if provider.disable_jwt_plugin {
        return Err(bad_request(
            "invalid_request",
            "JWT access tokens are disabled",
        ));
    }
    let options = JwtVerifyOptions {
        issuer: Some(vec![get_token_issuer(&ctx.context, provider)?]),
        ..JwtVerifyOptions::default()
    };
    match verify_own_jwt(ctx, token, &options).await {
        Ok(verified) => Ok(Some(verified.payload)),
        Err(error) if is_expired_jwt_error(&error) => Ok(None),
        Err(error) if is_invalid_jwt_error(&error) => {
            Err(bad_request("invalid_request", "invalid JWT signature"))
        }
        Err(error) => Err(error),
    }
}

/// Finds a stored access token.
pub(crate) async fn find_opaque_access_token(
    ctx: &SharedContext,
    opts: &OAuthOptions,
    token: &str,
    not_found: &str,
) -> Result<OAuthOpaqueAccessToken> {
    let missing = |code| bad_request(code, "opaque access token not found");
    let prefix = opts.prefix.opaque_access_token.as_deref();
    let token = token
        .strip_prefix(prefix.unwrap_or_default())
        .ok_or_else(|| missing("invalid_request"))?;
    let stored = store_token(opts, token, StoreTokenType::AccessToken).await?;
    ctx.context
        .adapter
        .find_one(FindOneArgs::new(
            "oauthAccessToken",
            [Where::eq("token", stored)],
        ))
        .await?
        .map(from_record)
        .transpose()?
        .ok_or_else(|| missing(not_found))
}

/// Whether a client may see a token. Its own client may, and so may clients
/// linked to a resource the token is for.
async fn is_introspection_authorized(
    ctx: &SharedContext,
    introspecting: Option<&str>,
    issued_to: &str,
    resources: &[String],
) -> Result<bool> {
    match introspecting {
        None => Ok(true),
        Some(client_id) if client_id == issued_to => Ok(true),
        Some(_) if resources.is_empty() => Ok(false),
        Some(client_id) => {
            is_client_linked_to_any_resource(&ctx.context, client_id, resources).await
        }
    }
}

async fn validate_jwt_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: Option<&str>,
) -> Result<Claims> {
    let Some(mut payload) = verify_jwt_access_token(ctx, provider, token).await? else {
        return Ok(inactive());
    };
    let user_info = user_info_audience(&ctx.context);
    let audience = payload.get("aud").filter(|aud| !aud.is_null());
    if !is_audience_claim_allowed(&ctx.context, provider, audience, &user_info).await? {
        return Ok(inactive());
    }
    let issued_to = payload.get("azp").and_then(Value::as_str);
    let Some(issued_to) = issued_to.filter(|azp| !azp.is_empty()).map(str::to_owned) else {
        return Ok(inactive());
    };
    let client = get_client(ctx, provider, &issued_to).await?;
    if client.is_none_or(|client| client.is_disabled()) {
        return Ok(inactive());
    }
    let resources: Vec<String> = match audience {
        Some(Value::Array(values)) => values.iter().collect(),
        value => value.into_iter().collect::<Vec<_>>(),
    }
    .into_iter()
    .filter_map(Value::as_str)
    .filter(|audience| *audience != user_info)
    .map(str::to_owned)
    .collect();
    if !is_introspection_authorized(ctx, client_id, &issued_to, &resources).await? {
        return Ok(inactive());
    }
    let session_id = payload.get("sid").and_then(Value::as_str);
    if let Some(session_id) = session_id.filter(|id| !id.is_empty())
        && find_active_session_id(ctx, Some(session_id))
            .await?
            .is_none()
    {
        return Ok(inactive());
    }
    let confirmation = payload
        .get("cnf")
        .and_then(|cnf| serde_json::from_value::<Confirmation>(cnf.clone()).ok());
    let token_type = confirmation_token_type(confirmation.as_ref());
    payload.insert("client_id".into(), issued_to.into());
    payload.insert("active".into(), true.into());
    payload.insert("token_type".into(), token_type.into());
    Ok(payload)
}

/// Sets the claims that have a value.
fn set_claims(payload: &mut Claims, claims: impl IntoIterator<Item = (&'static str, Value)>) {
    for (name, value) in claims {
        if value.is_null() {
            payload.remove(name);
        } else {
            payload.insert(name.to_owned(), value);
        }
    }
}

async fn validate_opaque_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: Option<&str>,
) -> Result<ValidatedAccessToken> {
    let inactive = || ValidatedAccessToken {
        payload: inactive(),
        requested_user_info_claims: Vec::new(),
    };
    let token = find_opaque_access_token(ctx, provider, token, "invalid_token").await?;
    let Some(expires_at) = token
        .expires_at
        .filter(|expires_at| *expires_at >= chrono::Utc::now())
    else {
        return Ok(inactive());
    };
    if token.revoked.is_some() {
        return Ok(inactive());
    }
    let resources = token.resources.as_deref();
    let client = get_client(ctx, provider, &token.client_id)
        .await?
        .filter(|client| !client.is_disabled());
    let Some(client) = client else {
        return Ok(inactive());
    };
    let requested = resources.unwrap_or_default();
    if !is_introspection_authorized(ctx, client_id, &token.client_id, requested).await? {
        return Ok(inactive());
    }
    let session_id = token.session_id.as_deref().filter(|id| !id.is_empty());
    if session_id.is_some() && find_active_session_id(ctx, session_id).await?.is_none() {
        return Ok(inactive());
    }
    let user = match token.user_id.as_deref().filter(|id| !id.is_empty()) {
        Some(user_id) => {
            let adapter = ctx.context.require_internal_adapter()?;
            adapter.find_user_by_id(user_id).await?
        }
        None => None,
    };
    let user_info = user_info_audience(&ctx.context);
    let mut resource_policy_claims = Claims::new();
    if !requested.is_empty() {
        let audience = Value::from(requested);
        if !is_audience_claim_allowed(&ctx.context, provider, Some(&audience), &user_info).await? {
            return Ok(inactive());
        }
        resource_policy_claims = get_resource_custom_claims(&ctx.context, requested).await?;
    }
    let mut audience = requested.to_vec();
    if !audience.is_empty()
        && token.scopes.iter().any(|scope| scope == "openid")
        && !audience.contains(&user_info)
    {
        audience.push(user_info);
    }
    let mut payload = resolve_access_token_claims(
        ctx,
        provider,
        AccessTokenClaimsInput {
            user: user.as_ref(),
            client: &client,
            scopes: &token.scopes,
            resources,
            reference_id: token.reference_id.as_deref(),
            grant_type: None,
            session_id: None,
            per_request_claims: None,
            resource_policy_claims,
        },
    )
    .await?;
    let token_type = confirmation_token_type(token.confirmation.as_ref());
    set_claims(
        &mut payload,
        [
            ("active", true.into()),
            ("iss", get_token_issuer(&ctx.context, provider)?.into()),
            ("aud", to_audience_claim(&audience).into()),
            ("client_id", token.client_id.as_str().into()),
            ("azp", token.client_id.as_str().into()),
            ("sub", user.map(|user| user.id).into()),
            ("sid", session_id.into()),
            ("exp", expires_at.timestamp().into()),
            ("iat", token.created_at.map(|at| at.timestamp()).into()),
            ("scope", token.scopes.join(" ").into()),
            ("token_type", token_type.into()),
        ],
    );
    if let Some(confirmation) = &token.confirmation {
        payload.insert("cnf".into(), json!(confirmation));
    }
    Ok(ValidatedAccessToken {
        payload,
        requested_user_info_claims: token.requested_user_info_claims.unwrap_or_default(),
    })
}

async fn validate_refresh_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: &str,
) -> Result<Claims> {
    let token = find_refresh_token(ctx, provider, token)
        .await?
        .ok_or_else(|| bad_request("invalid_token", "token not found"))?;
    let expires_at = token
        .expires_at
        .filter(|expires_at| *expires_at >= chrono::Utc::now());
    let is_own = token.client_id.as_deref() == Some(client_id);
    let Some(expires_at) = expires_at.filter(|_| is_own && token.revoked.is_none()) else {
        return Ok(inactive());
    };
    let session = resolve_refresh_token_session(ctx, &token).await?;
    if session.ended {
        return Ok(inactive());
    }
    let adapter = ctx.context.require_internal_adapter()?;
    let user = adapter.find_user_by_id(&token.user_id).await?;
    let token_type = confirmation_token_type(token.confirmation.as_ref());
    let mut payload = Claims::new();
    set_claims(
        &mut payload,
        [
            ("active", true.into()),
            ("client_id", client_id.into()),
            ("iss", get_token_issuer(&ctx.context, provider)?.into()),
            ("sub", user.map(|user| user.id).into()),
            ("sid", session.session_id.into()),
            ("exp", expires_at.timestamp().into()),
            ("iat", token.created_at.map(|at| at.timestamp()).into()),
            ("scope", token.scopes.join(" ").into()),
            ("token_type", token_type.into()),
            ("cnf", token.confirmation.map(|cnf| json!(cnf)).into()),
        ],
    );
    Ok(payload)
}

fn invalid_access_token() -> Error {
    let challenge =
        format!("Bearer error=\"invalid_token\", error_description=\"{INVALID_ACCESS_TOKEN}\"");
    oauth_api_error(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        INVALID_ACCESS_TOKEN,
    )
    .with_headers(challenge_headers(&challenge))
    .into()
}

/// Drops an error that is meant for clients, so that another reading of the
/// token can be tried.
pub(crate) fn skip_api_error<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.as_api_error().is_some() => Ok(None),
        Err(error) => Err(error),
    }
}

async fn resolve_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: Option<&str>,
) -> Result<ValidatedAccessToken> {
    let jwt = validate_jwt_access_token(ctx, provider, token, client_id).await;
    if let Some(payload) = skip_api_error(jwt)? {
        return Ok(ValidatedAccessToken {
            payload,
            requested_user_info_claims: Vec::new(),
        });
    }
    let opaque = validate_opaque_access_token(ctx, provider, token, client_id).await;
    skip_api_error(opaque)?.ok_or_else(invalid_access_token)
}

/// Reads an access token. An expired or revoked one is `{"active": false}`.
///
/// `client_id` is the client that asks, if any.
pub(crate) async fn validate_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: Option<&str>,
) -> Result<Claims> {
    let validated = resolve_access_token(ctx, provider, token, client_id).await?;
    Ok(validated.payload)
}

/// Like [`validate_access_token`], but fails when the token is not active.
pub(crate) async fn require_active_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: Option<&str>,
) -> Result<Claims> {
    let validated =
        require_active_access_token_with_claims(ctx, provider, token, client_id).await?;
    Ok(validated.payload)
}

pub(crate) async fn require_active_access_token_with_claims(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: Option<&str>,
) -> Result<ValidatedAccessToken> {
    let validated = resolve_access_token(ctx, provider, token, client_id).await?;
    if is_active(&validated.payload) {
        Ok(validated)
    } else {
        Err(invalid_access_token())
    }
}

/// Replaces the user id with the subject the client of the token knows.
async fn resolve_introspection_subject(
    ctx: &SharedContext,
    provider: &Provider,
    mut payload: Claims,
    introspecting: &Client,
) -> Result<Claims> {
    let claim = |name: &str| {
        let value = payload.get(name).and_then(Value::as_str);
        value.filter(|value| !value.is_empty())
    };
    let issued_to = claim("client_id").or_else(|| claim("azp"));
    let (true, Some(subject), Some(issued_to)) = (is_active(&payload), claim("sub"), issued_to)
    else {
        return Ok(payload);
    };
    if subject == issued_to {
        return Ok(payload);
    }
    let subject = if issued_to == introspecting.client_id {
        resolve_subject_identifier(subject, introspecting, provider)?
    } else {
        match get_client(ctx, provider, issued_to).await? {
            Some(client) => resolve_subject_identifier(subject, &client, provider)?,
            None => return Ok(payload),
        }
    };
    payload.insert("sub".into(), subject.into());
    Ok(payload)
}

/// Which token a request is about, and the client that sent it.
pub(crate) struct TokenRequest {
    pub token: String,
    /// Whether the token may be an access token.
    pub is_access_token: bool,
    /// Whether the token may be a refresh token.
    pub is_refresh_token: bool,
    pub client: Client,
}

/// Authenticates the client of an introspection or revocation request.
pub(crate) async fn authenticate_token_request(
    ctx: &SharedContext,
    provider: &Provider,
    path: &str,
    allows_public_clients: bool,
) -> Result<TokenRequest> {
    let body = body_fields(ctx);
    let hint = text(&body, "token_type_hint");
    let audience = get_auth_endpoint_url(&ctx.context, path);
    let credentials = extract_client_credentials(ctx, provider, Some(&audience))
        .await?
        .filter(|credentials| {
            !credentials.client_id.is_empty()
                && (allows_public_clients
                    || credentials.client_secret.is_some()
                    || credentials.pre_verified)
        })
        .ok_or_else(|| {
            oauth_api_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "missing required credentials",
            )
            .with_headers(challenge_headers(BASIC_CHALLENGE))
        })?;
    let token = text(&body, "token")
        .map(strip_access_token_authorization_scheme)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| {
            bad_request(
                "invalid_request",
                "missing a required token for introspection",
            )
        })?;
    let requirements = ClientRequirements::default();
    let client = validate_client_credentials(ctx, provider, &credentials, requirements).await?;
    Ok(TokenRequest {
        token,
        is_access_token: hint != Some("refresh_token"),
        is_refresh_token: hint != Some("access_token"),
        client,
    })
}

/// Hides an error that is not meant for clients.
pub(crate) fn to_client_error(ctx: &SharedContext, error: Error) -> Error {
    if error.as_api_error().is_some() {
        return error;
    }
    ctx.context
        .logger
        .error("Introspection error:", &[error.into()]);
    status_error(StatusCode::INTERNAL_SERVER_ERROR)
}

fn is_inactive_token_error(error: &ApiError) -> bool {
    error.status == StatusCode::BAD_REQUEST || error_field(error, "error") == Some("invalid_token")
}

/// Describes a token to a client.
pub(crate) async fn introspect_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let request = authenticate_token_request(ctx, provider, "/oauth2/introspect", false).await?;
    match introspect(ctx, provider, &request).await {
        Ok(payload) => Ok(payload.into()),
        Err(error) if error.as_api_error().is_some_and(is_inactive_token_error) => {
            Ok(inactive().into())
        }
        Err(error) => Err(to_client_error(ctx, error)),
    }
}

async fn introspect(
    ctx: &SharedContext,
    provider: &Provider,
    request: &TokenRequest,
) -> Result<Claims> {
    let TokenRequest { token, client, .. } = request;
    if request.is_access_token {
        let payload = validate_access_token(ctx, provider, token, Some(&client.client_id)).await;
        let payload = if request.is_refresh_token {
            skip_api_error(payload)?
        } else {
            Some(payload?)
        };
        if let Some(payload) = payload {
            return resolve_introspection_subject(ctx, provider, payload, client).await;
        }
    }
    let token = decode_refresh_token_for_lookup(provider, token).await?;
    let payload = validate_refresh_token(ctx, provider, &token.token, &client.client_id).await?;
    resolve_introspection_subject(ctx, provider, payload, client).await
}

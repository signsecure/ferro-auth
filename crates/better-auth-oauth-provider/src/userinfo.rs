//! The UserInfo endpoint.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::User;
use better_auth_core::error::{Error, Result};
use better_auth_oauth2::{
    AccessTokenAuthorization, AccessTokenAuthorizationScheme, DPOP_SIGNING_ALGORITHMS,
    EnforceDpopBindingParams, OAuth2Error, enforce_dpop_binding, get_dpop_jkt_from_payload,
    parse_access_token_authorization,
};
use http::header::{ACCESS_CONTROL_EXPOSE_HEADERS, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::Value;

use crate::dpop::{
    create_dpop_replay_store, get_dpop_proof_jwt, get_endpoint_url, with_exposed_headers,
};
use crate::error::{bad_request, error_field, oauth_api_error};
use crate::extensions::{collect_extension_user_info_claims, has_user_info_claim_extension};
use crate::introspect::{require_active_access_token_with_claims, user_info_audience};
use crate::resource_challenge::build_dpop_challenge_value;
use crate::standard_claims::{STANDARD_CLAIM_NAMES, resolve_standard_claim, standard_claim_scope};
use crate::types::{
    Claims, OAuthOptions, OAuthUserInfoExtensionInput, Provider, SharedContext, UserInfoClaimsInput,
};
use crate::utils::{
    body_fields, get_client, get_pairwise_secret, header, resolve_subject_identifier, text,
};

/// The standard claims a token gives access to.
fn user_normal_claims(user: &User, scopes: &[String], requested: &[String]) -> Claims {
    let mut claims = Claims::new();
    claims.insert("sub".into(), user.id.as_str().into());
    for name in STANDARD_CLAIM_NAMES {
        let has_scope = standard_claim_scope(name)
            .is_some_and(|needed| scopes.iter().any(|scope| scope == needed));
        if (has_scope || requested.iter().any(|claim| claim == name))
            && let Some(value) = resolve_standard_claim(name, user)
        {
            claims.insert(name.to_owned(), value);
        }
    }
    claims
}

fn get_user_info_access_token(
    ctx: &AuthEndpointContext,
) -> Result<Option<AccessTokenAuthorization>> {
    let from_header = parse_access_token_authorization(header(&ctx.headers, "authorization"));
    let is_post = ctx
        .request
        .as_ref()
        .is_some_and(|request| request.method() == Method::POST);
    let from_body = is_post
        .then(|| text(&body_fields(ctx), "access_token").map(str::to_owned))
        .flatten();
    if from_header.is_some() && from_body.is_some() {
        return Err(bad_request(
            "invalid_request",
            "Multiple access token transport methods are not allowed",
        ));
    }
    let from_body = from_body.map(|token| AccessTokenAuthorization {
        scheme: AccessTokenAuthorizationScheme::Bearer,
        token,
    });
    Ok(from_header.or(from_body))
}

/// A `401` that keeps the headers earlier code exposed to browsers.
fn unauthorized(
    ctx: &AuthEndpointContext,
    error: &str,
    description: &str,
    challenge: &str,
) -> Error {
    let exposed = ctx
        .response_headers()
        .get(ACCESS_CONTROL_EXPOSE_HEADERS)
        .and_then(|value| value.to_str().ok().map(str::to_owned))
        .unwrap_or_default();
    let exposed = with_exposed_headers(&exposed, &["WWW-Authenticate"]);
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (WWW_AUTHENTICATE, challenge),
        (ACCESS_CONTROL_EXPOSE_HEADERS, &exposed),
    ] {
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    }
    oauth_api_error(StatusCode::UNAUTHORIZED, error, description)
        .with_headers(headers)
        .into()
}

fn dpop_unauthorized(
    ctx: &AuthEndpointContext,
    opts: &OAuthOptions,
    error: &str,
    description: &str,
) -> Error {
    let algorithms = opts.dpop.signing_algorithms.as_deref();
    match build_dpop_challenge_value(error, Some(description), algorithms, None) {
        Ok(challenge) => unauthorized(ctx, error, description, &challenge),
        Err(error) => error,
    }
}

/// Whether a token is for the UserInfo endpoint. A token without an audience is
/// not bound to a resource.
fn is_user_info_audience(payload: &Claims, user_info: &str) -> bool {
    match payload.get("aud") {
        None | Some(Value::Null) => true,
        Some(Value::Array(audience)) => audience.iter().any(|audience| audience == user_info),
        Some(audience) => audience == user_info,
    }
}

/// Describes the user an access token was issued for.
pub(crate) async fn user_info_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let authorization = get_user_info_access_token(ctx)?.filter(|access| !access.token.is_empty());
    let Some(authorization) = authorization else {
        let algorithms = match &provider.dpop.signing_algorithms {
            Some(algorithms) => algorithms.join(" "),
            None => DPOP_SIGNING_ALGORITHMS.join(" "),
        };
        return Err(unauthorized(
            ctx,
            "invalid_request",
            "access token not found",
            &format!("Bearer, DPoP algs=\"{algorithms}\""),
        ));
    };
    let validated =
        require_active_access_token_with_claims(ctx, provider, &authorization.token, None).await;
    let validated = validated.map_err(|error| {
        let Some(refused) = error
            .as_api_error()
            .filter(|error| error.status == StatusCode::UNAUTHORIZED)
        else {
            return error;
        };
        let code = error_field(refused, "error").unwrap_or("invalid_token");
        let message = refused.to_string();
        let description = error_field(refused, "error_description").unwrap_or(&message);
        if authorization.scheme == AccessTokenAuthorizationScheme::DPoP {
            return dpop_unauthorized(ctx, provider, code, description);
        }
        let challenge = refused
            .headers
            .get(WWW_AUTHENTICATE)
            .and_then(|challenge| challenge.to_str().ok())
            .unwrap_or("Bearer error=\"invalid_token\"");
        unauthorized(ctx, code, description, challenge)
    })?;
    let jwt = validated.payload;
    if get_dpop_jkt_from_payload(&jwt).is_some() && ctx.request.is_none() {
        return Err(dpop_unauthorized(
            ctx,
            provider,
            "invalid_token",
            "DPoP-bound access token requires an HTTP request context",
        ));
    }
    let method = ctx.request.as_ref().map(|request| request.method());
    enforce_dpop_binding(EnforceDpopBindingParams {
        payload: &jwt,
        authorization: &authorization,
        proof_jwt: get_dpop_proof_jwt(ctx),
        method: method.unwrap_or(&Method::GET).as_str(),
        url: &get_endpoint_url(ctx, "/oauth2/userinfo"),
        replay_store: Some(create_dpop_replay_store(&ctx.context)?),
        proof_max_age_seconds: provider.dpop.proof_max_age_seconds,
        signing_algorithms: provider.dpop.signing_algorithms.clone(),
        now_seconds: None,
    })
    .await
    .map_err(|error| match &error {
        OAuth2Error::DpopBinding { code, message } => {
            dpop_unauthorized(ctx, provider, code.as_str(), message)
        }
        _ => Error::other(error),
    })?;

    if !is_user_info_audience(&jwt, &user_info_audience(&ctx.context)) {
        let description = "access token is not intended for the UserInfo endpoint";
        if authorization.scheme == AccessTokenAuthorizationScheme::DPoP {
            return Err(dpop_unauthorized(
                ctx,
                provider,
                "invalid_token",
                description,
            ));
        }
        let challenge =
            format!("Bearer error=\"invalid_token\", error_description=\"{description}\"");
        return Err(unauthorized(ctx, "invalid_token", description, &challenge));
    }

    let claim = |name: &str| jwt.get(name).and_then(Value::as_str);
    let scopes: Vec<String> = claim("scope")
        .map(|scope| scope.split(' ').map(str::to_owned).collect())
        .unwrap_or_default();
    if !scopes.iter().any(|scope| scope == "openid") {
        return Err(bad_request("invalid_scope", "Missing required scope"));
    }
    let user = match claim("sub").filter(|sub| !sub.is_empty()) {
        Some(user_id) => {
            let adapter = ctx.context.require_internal_adapter()?;
            adapter.find_user_by_id(user_id).await?
        }
        None => None,
    };
    let user = user.ok_or_else(|| bad_request("invalid_request", "user not found"))?;
    let requested_claims = validated.requested_user_info_claims;
    let base = user_normal_claims(&user, &scopes, &requested_claims);
    let needs_client =
        get_pairwise_secret(provider).is_some() || has_user_info_claim_extension(provider);
    let client = match claim("client_id").or_else(|| claim("azp")) {
        Some(client_id) if needs_client => get_client(ctx, provider, client_id).await?,
        _ => None,
    };
    let subject = match &client {
        Some(client) => resolve_subject_identifier(&user.id, client, provider)?,
        None => user.id.clone(),
    };
    let extension = collect_extension_user_info_claims(
        provider,
        &OAuthUserInfoExtensionInput {
            ctx: ctx.clone(),
            opts: provider.clone(),
            user: user.clone(),
            scopes: scopes.clone(),
            jwt: jwt.clone(),
            client,
            requested_claims: requested_claims.clone(),
        },
    )
    .await?;
    let mut claims = base.clone();
    claims.extend(
        extension
            .into_iter()
            .filter(|(name, _)| !base.contains_key(name)),
    );
    if let Some(custom) = &provider.custom_user_info_claims {
        let input = UserInfoClaimsInput {
            user,
            scopes,
            jwt: jwt.clone(),
            requested_claims,
        };
        claims.extend(custom(input).await?);
    }
    claims.insert("sub".into(), subject.into());
    Ok(claims.into())
}

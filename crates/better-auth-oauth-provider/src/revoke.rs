//! The revocation endpoint.

use better_auth_core::db::DbValue;
use better_auth_core::db::adapter::{IncrementArgs, Where, WhereArgs};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use indexmap::IndexMap;
use serde_json::Value;

use crate::error::{bad_request, error_field};
use crate::introspect::{
    TokenRequest, authenticate_token_request, find_opaque_access_token, skip_api_error,
    to_client_error, user_info_audience, verify_jwt_access_token,
};
use crate::resources::is_audience_claim_allowed;
use crate::token::{
    decode_refresh_token_for_lookup, find_refresh_token, invalidate_refresh_family,
};
use crate::types::{Provider, SharedContext};
use crate::utils::{from_seconds, now_seconds};

const UNSUPPORTED: &str = "unsupported_token_type";

fn token_not_found() -> Error {
    bad_request("invalid_request", "token not found")
}

fn is_unsupported(error: &Error) -> bool {
    let code = error
        .as_api_error()
        .and_then(|error| error_field(error, "error"));
    code == Some(UNSUPPORTED)
}

/// Fails with `unsupported_token_type` for a valid JWT, since resource servers
/// accept it until it expires.
///
/// The token of another client is ignored, as an opaque one is.
async fn revoke_jwt_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: &str,
) -> Result<()> {
    let Some(payload) = verify_jwt_access_token(ctx, provider, token).await? else {
        return Ok(());
    };
    let is_own = payload.get("azp").and_then(Value::as_str) == Some(client_id);
    let audience = payload.get("aud").filter(|aud| !aud.is_null());
    let user_info = user_info_audience(&ctx.context);
    if !is_own || !is_audience_claim_allowed(&ctx.context, provider, audience, &user_info).await? {
        return Ok(());
    }
    Err(bad_request(
        UNSUPPORTED,
        "JWT access tokens are self-contained and cannot be revoked server-side",
    ))
}

async fn revoke_opaque_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: &str,
) -> Result<()> {
    let token = find_opaque_access_token(ctx, provider, token, "invalid_request").await?;
    if token.client_id == client_id {
        let args = WhereArgs::new("oauthAccessToken", [Where::eq("id", token.id)]);
        ctx.context.adapter.delete(args).await?;
    }
    Ok(())
}

async fn revoke_access_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: &str,
) -> Result<()> {
    match revoke_jwt_access_token(ctx, provider, token, client_id).await {
        Err(error) if error.as_api_error().is_some() && !is_unsupported(&error) => {}
        result => return result,
    }
    let opaque = revoke_opaque_access_token(ctx, provider, token, client_id).await;
    skip_api_error(opaque)?.ok_or_else(|| bad_request("invalid_request", "Invalid access token"))
}

async fn revoke_refresh_token(
    ctx: &SharedContext,
    provider: &Provider,
    token: &str,
    client_id: &str,
) -> Result<()> {
    let already_revoked = || bad_request("invalid_request", "refresh token revoked");
    let token = find_refresh_token(ctx, provider, token)
        .await?
        .ok_or_else(token_not_found)?;
    let is_own = token.client_id.as_deref() == Some(client_id);
    if token.revoked.is_some() {
        if is_own {
            invalidate_refresh_family(ctx, client_id, &token.user_id).await?;
        }
        return Err(already_revoked());
    }
    if !is_own {
        return Ok(());
    }
    let adapter = &ctx.context.adapter;
    let revoked = adapter
        .increment_one(IncrementArgs {
            model: "oauthRefreshToken".into(),
            where_clause: vec![
                Where::eq("id", token.id.as_str()),
                Where::eq("revoked", DbValue::Null),
            ],
            increment: IndexMap::new(),
            set: Some(record! { "revoked" => from_seconds(now_seconds()) }),
        })
        .await?;
    if revoked.is_none() {
        // Another request rotated it first.
        invalidate_refresh_family(ctx, client_id, &token.user_id).await?;
        return Err(already_revoked());
    }
    let access_tokens = WhereArgs::new("oauthAccessToken", [Where::eq("refreshId", token.id)]);
    adapter.delete_many(access_tokens).await?;
    Ok(())
}

async fn revoke(ctx: &SharedContext, provider: &Provider, request: &TokenRequest) -> Result<()> {
    let TokenRequest { token, client, .. } = request;
    if request.is_access_token {
        match revoke_access_token(ctx, provider, token, &client.client_id).await {
            Err(error)
                if request.is_refresh_token
                    && error.as_api_error().is_some()
                    && !is_unsupported(&error) => {}
            result => return result,
        }
    }
    let revoked = async {
        let token = decode_refresh_token_for_lookup(provider, token).await?;
        revoke_refresh_token(ctx, provider, &token.token, &client.client_id).await
    };
    let revoked = revoked.await;
    if !request.is_access_token {
        return revoked;
    }
    skip_api_error(revoked)?.ok_or_else(token_not_found)
}

/// Revokes a token of a client. A token that is unknown or already revoked is a
/// bad request.
pub(crate) async fn revoke_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let request = authenticate_token_request(ctx, provider, "/oauth2/revoke", true).await?;
    match revoke(ctx, provider, &request).await {
        Ok(()) => Ok(Value::Null),
        Err(error) => Err(to_client_error(ctx, error)),
    }
}

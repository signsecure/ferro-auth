//! The endpoints to manage consents.

use better_auth_core::db::adapter::{FindOneArgs, UpdateArgs, Where, WhereArgs};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{Error, Result};
use http::StatusCode;
use serde_json::Value;

use crate::error::{bad_request, oauth_error, unauthorized};
use crate::register::string_list;
use crate::types::{Provider, SharedContext};
use crate::utils::{
    body_fields, current_session, find_all, from_seconds, get_client, now_seconds, record_to_json,
    text,
};

const CONSENT: &str = "oauthConsent";

fn not_found(description: &str) -> Error {
    oauth_error(StatusCode::NOT_FOUND, "not_found", description)
}

/// Finds a consent of the signed-in user.
async fn get_own_consent(ctx: &SharedContext, id: Option<&str>) -> Result<DbRecord> {
    let session = current_session(ctx).await.ok_or_else(unauthorized)?;
    let id = id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| not_found("missing id parameter"))?;
    let consent = ctx
        .context
        .adapter
        .find_one(FindOneArgs::new(CONSENT, [Where::eq("id", id)]))
        .await?
        .ok_or_else(|| not_found("no consent"))?;
    let is_own = match consent.get("userId") {
        Some(DbValue::Integer(user_id)) => user_id.to_string() == session.user.id,
        user_id => user_id.and_then(DbValue::as_str) == Some(session.user.id.as_str()),
    };
    if is_own {
        Ok(consent)
    } else {
        Err(unauthorized())
    }
}

pub(crate) async fn get_consent_endpoint(ctx: &SharedContext) -> Result<Value> {
    let id = ctx.query.get("id").and_then(Value::as_str);
    get_own_consent(ctx, id).await.map(record_to_json)
}

pub(crate) async fn get_consents_endpoint(ctx: &SharedContext) -> Result<Value> {
    let session = current_session(ctx).await.ok_or_else(unauthorized)?;
    let filter = [Where::eq("userId", session.user.id)];
    let consents = ctx
        .context
        .adapter
        .find_many(find_all(CONSENT, filter))
        .await?;
    Ok(consents.into_iter().map(record_to_json).collect())
}

pub(crate) async fn delete_consent_endpoint(ctx: &SharedContext) -> Result<Value> {
    let body = body_fields(ctx);
    let id = text(&body, "id");
    get_own_consent(ctx, id).await?;
    let args = WhereArgs::new(CONSENT, [Where::eq("id", id.unwrap_or_default())]);
    ctx.context.adapter.delete(args).await?;
    Ok(Value::Null)
}

pub(crate) async fn update_consent_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let body = body_fields(ctx);
    let id = text(&body, "id");
    let consent = get_own_consent(ctx, id).await?;
    let client_id = consent.get("clientId").and_then(DbValue::as_str);
    let client = get_client(ctx, provider, client_id.unwrap_or_default())
        .await?
        .ok_or_else(|| not_found("client not found"))?;
    let allowed = client.scopes.as_ref().or(provider.scopes.as_ref());
    let updates = body.get("update").and_then(Value::as_object);
    let scopes = updates.and_then(|updates| string_list(updates.get("scopes")));
    let is_allowed = |scope: &String| allowed.is_some_and(|allowed| allowed.contains(scope));
    if scopes.is_some_and(|scopes| !scopes.iter().all(is_allowed)) {
        let owner = client.reference_id.or(client.user_id).unwrap_or_default();
        return Err(bad_request(
            "invalid_request",
            format!("unable to provide scopes to {owner}"),
        ));
    }
    let mut update: DbRecord = updates
        .into_iter()
        .flatten()
        .map(|(name, value)| (name.clone(), value.clone().into()))
        .collect();
    update.insert("updatedAt".into(), from_seconds(now_seconds()).into());
    let filter = [Where::eq("id", id.unwrap_or_default())];
    let updated = ctx
        .context
        .adapter
        .update(UpdateArgs::new(CONSENT, filter, update))
        .await?;
    Ok(updated.map_or(Value::Null, record_to_json))
}

//! The endpoints to manage resources.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{CreateArgs, FindOneArgs, UpdateArgs, Where, WhereArgs};
use better_auth_core::db::{DbRecord, DbValue, is_unique_violation};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use chrono::Utc;
use http::StatusCode;
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};

use super::privileges::assert_resource_privileges;
use crate::error::{bad_request, oauth_error};
use crate::resources::{
    assert_identifier_valid, client_resource_row, invalidate_resource_cache, resource_row,
};
use crate::types::{OAuthResourceInput, Provider, ResourceAction, SharedContext};
use crate::utils::{body_fields, find_all, record_to_json};

const RESOURCE: &str = "oauthResource";
const LINK: &str = "oauthClientResource";
const UPDATABLE: [&str; 10] = [
    "name",
    "accessTokenTtl",
    "refreshTokenTtl",
    "signingAlgorithm",
    "signingKeyId",
    "allowedScopes",
    "customClaims",
    "dpopBoundAccessTokensRequired",
    "disabled",
    "metadata",
];

/// Decodes a value like `decodeURIComponent`. A value with a malformed escape
/// stays the same.
fn decode_component(value: &str) -> String {
    let is_valid = value.split('%').skip(1).all(|part| {
        let digits = part.as_bytes().get(..2);
        digits.is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    });
    match percent_decode_str(value).decode_utf8() {
        Ok(decoded) if is_valid => decoded.into_owned(),
        _ => value.to_owned(),
    }
}

fn path_param(ctx: &AuthEndpointContext, name: &str) -> String {
    decode_component(ctx.params.get(name).map(String::as_str).unwrap_or_default())
}

fn not_found(kind: &str, id: &str) -> Error {
    oauth_error(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("{kind} {id} not found"),
    )
}

async fn find_resource(ctx: &AuthEndpointContext, identifier: &str) -> Result<DbRecord> {
    ctx.context
        .adapter
        .find_one(FindOneArgs::new(
            RESOURCE,
            [Where::eq("identifier", identifier)],
        ))
        .await?
        .ok_or_else(|| not_found("resource", identifier))
}

pub(crate) async fn create_resource_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    assert_resource_privileges(ctx, provider, ResourceAction::Create, None).await?;
    let input: OAuthResourceInput = serde_json::from_value(body_fields(ctx).into())
        .map_err(|error| bad_request("invalid_request", format!("invalid resource: {error}")))?;
    if input.identifier.is_empty() {
        return Err(bad_request("invalid_request", "identifier is required"));
    }
    assert_identifier_valid(provider, &input.identifier).await?;
    let created = ctx
        .context
        .adapter
        .create(CreateArgs::new(RESOURCE, resource_row(&input)?))
        .await
        .map_err(|error| {
            if is_unique_violation(&error) {
                let description = format!("resource {} already exists", input.identifier);
                return bad_request("invalid_request", description);
            }
            error
        })?;
    invalidate_resource_cache(provider, &input.identifier);
    ctx.set_status(StatusCode::CREATED);
    Ok(record_to_json(created))
}

pub(crate) async fn list_resources_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    assert_resource_privileges(ctx, provider, ResourceAction::List, None).await?;
    let resources = ctx
        .context
        .adapter
        .find_many(find_all(RESOURCE, []))
        .await?;
    Ok(resources.into_iter().map(record_to_json).collect())
}

pub(crate) async fn get_resource_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let identifier = path_param(ctx, "identifier");
    assert_resource_privileges(ctx, provider, ResourceAction::Read, Some(&identifier)).await?;
    find_resource(ctx, &identifier).await.map(record_to_json)
}

pub(crate) async fn update_resource_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let identifier = path_param(ctx, "identifier");
    assert_resource_privileges(ctx, provider, ResourceAction::Update, Some(&identifier)).await?;
    find_resource(ctx, &identifier).await?;
    let mut update = record! { "updatedAt" => Utc::now() };
    for (name, value) in body_fields(ctx) {
        if UPDATABLE.contains(&name.as_str()) {
            update.insert(name, DbValue::from(value));
        }
    }
    let filter = [Where::eq("identifier", identifier.as_str())];
    ctx.context
        .adapter
        .update(UpdateArgs::new(RESOURCE, filter, update))
        .await?;
    invalidate_resource_cache(provider, &identifier);
    find_resource(ctx, &identifier).await.map(record_to_json)
}

pub(crate) async fn delete_resource_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let identifier = path_param(ctx, "identifier");
    assert_resource_privileges(ctx, provider, ResourceAction::Delete, Some(&identifier)).await?;
    find_resource(ctx, &identifier).await?;
    let filter = [Where::eq("identifier", identifier.as_str())];
    ctx.context
        .adapter
        .delete(WhereArgs::new(RESOURCE, filter))
        .await?;
    invalidate_resource_cache(provider, &identifier);
    Ok(json!({ "deleted": true }))
}

pub(crate) async fn link_client_resource_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let resource_id = path_param(ctx, "identifier");
    let client_id = path_param(ctx, "client_id");
    assert_resource_privileges(ctx, provider, ResourceAction::Link, Some(&resource_id)).await?;
    find_resource(ctx, &resource_id).await?;
    let adapter = &ctx.context.adapter;
    let filter = [Where::eq("clientId", client_id.as_str())];
    if adapter
        .find_one(FindOneArgs::new("oauthClient", filter))
        .await?
        .is_none()
    {
        return Err(not_found("client", &client_id));
    }
    let link = client_resource_row(&client_id, &resource_id);
    match adapter.create(CreateArgs::new(LINK, link)).await {
        Ok(_) => Ok(json!({ "linked": true })),
        Err(error) if is_unique_violation(&error) => {
            Ok(json!({ "linked": true, "alreadyLinked": true }))
        }
        Err(error) => Err(error),
    }
}

pub(crate) async fn unlink_client_resource_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let resource_id = path_param(ctx, "identifier");
    let client_id = path_param(ctx, "client_id");
    assert_resource_privileges(ctx, provider, ResourceAction::Unlink, Some(&resource_id)).await?;
    let filter = [
        Where::eq("clientId", client_id),
        Where::eq("resourceId", resource_id),
    ];
    ctx.context
        .adapter
        .delete_many(WhereArgs::new(LINK, filter))
        .await?;
    Ok(json!({ "unlinked": true }))
}

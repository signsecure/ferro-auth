//! The endpoints to manage clients.

use better_auth_core::db::adapter::{IncrementArgs, UpdateArgs, Where, WhereArgs};
use better_auth_core::db::{DbRecord, DbValue, from_record};
use better_auth_core::error::Result;
use better_auth_core::record;
use better_auth_core::types::SessionWithUser;
use chrono::{DateTime, Utc};
use http::StatusCode;
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::client_credentials::{
    normalize_client_credentials_scopes, validate_client_credentials_scopes,
};
use super::privileges::{assert_client_privileges, get_client_reference, owns_client};
use crate::client_jwks::assert_valid_client_jwks;
use crate::error::{bad_request, oauth_error, unauthorized};
use crate::register::{
    RegistrationSource, check_oauth_client, generate_client_secret, oauth_to_schema,
    parse_secret_expiration, schema_to_oauth, string_list,
};
use crate::types::oauth::CLIENT_CREDENTIALS;
use crate::types::{Claims, Client, ClientAction, OAuthOptions, Provider, SharedContext};
use crate::utils::client_assertion::{VerifyClientAssertion, verify_client_assertion};
use crate::utils::{
    assert_not_trusted_client, body_fields, find_all, from_seconds, get_auth_endpoint_url,
    get_client, now_seconds, store_client_secret, text,
};

const CLIENT: &str = "oauthClient";

fn not_found() -> better_auth_core::error::Error {
    oauth_error(StatusCode::NOT_FOUND, "not_found", "client not found")
}

/// The registration of a client without its secret.
fn describe(client: &Client) -> Claims {
    let mut client = schema_to_oauth(client);
    client.remove("client_secret");
    client
}

fn describe_with_scopes(client: &Client) -> Claims {
    let mut description = describe(client);
    let scopes = client.client_credentials_scopes.clone().unwrap_or_default();
    description.insert("client_credentials_scopes".into(), scopes.into());
    description
}

fn body_client_id(ctx: &SharedContext) -> String {
    text(&body_fields(ctx), "client_id")
        .unwrap_or_default()
        .to_owned()
}

/// Finds a client its user may change.
async fn get_managed_client(
    ctx: &SharedContext,
    provider: &Provider,
    session: &SessionWithUser,
    client_id: &str,
) -> Result<Client> {
    assert_not_trusted_client(provider, client_id)?;
    let client = get_client(ctx, provider, client_id)
        .await?
        .ok_or_else(not_found)?;
    if owns_client(provider, session, &client).await? {
        Ok(client)
    } else {
        Err(unauthorized())
    }
}

pub(crate) async fn get_client_endpoint(ctx: &SharedContext, provider: &Provider) -> Result<Value> {
    let client_id = ctx.query.get("client_id").and_then(Value::as_str);
    let client_id = client_id.unwrap_or_default();
    let session =
        assert_client_privileges(ctx, provider, ClientAction::Read, Some(client_id)).await?;
    let client = get_client(ctx, provider, client_id)
        .await?
        .ok_or_else(not_found)?;
    if !owns_client(provider, &session, &client).await? {
        return Err(unauthorized());
    }
    Ok(describe(&client).into())
}

/// Describes a client to a user who decides about it.
pub(crate) async fn get_client_public_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
    client_id: &str,
) -> Result<Value> {
    let client = get_client(ctx, provider, client_id)
        .await?
        .filter(|client| !client.is_disabled())
        .ok_or_else(not_found)?;
    let public = Client {
        client_id: client.client_id,
        name: client.name,
        uri: client.uri,
        contacts: client.contacts,
        icon: client.icon,
        tos: client.tos,
        policy: client.policy,
        ..Client::default()
    };
    Ok(schema_to_oauth(&public).into())
}

pub(crate) async fn get_clients_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let session = assert_client_privileges(ctx, provider, ClientAction::List, None).await?;
    let owner = match get_client_reference(provider, &session).await? {
        Some(reference) => Where::eq("referenceId", reference),
        None => Where::eq("userId", session.user.id),
    };
    let clients = ctx
        .context
        .adapter
        .find_many(find_all(CLIENT, [owner]))
        .await?;
    let clients = clients
        .into_iter()
        .map(|client| Ok(describe(&from_record(client)?).into()))
        .collect::<Result<Vec<Value>>>()?;
    Ok(clients.into())
}

pub(crate) async fn delete_client_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let client_id = body_client_id(ctx);
    let session =
        assert_client_privileges(ctx, provider, ClientAction::Delete, Some(&client_id)).await?;
    get_managed_client(ctx, provider, &session, &client_id).await?;
    let args = WhereArgs::new(CLIENT, [Where::eq("clientId", client_id)]);
    ctx.context.adapter.delete(args).await?;
    Ok(Value::Null)
}

/// Stores changes of a client.
async fn update_client(ctx: &SharedContext, client_id: &str, update: DbRecord) -> Result<Client> {
    ctx.context
        .adapter
        .update(UpdateArgs::new(
            CLIENT,
            [Where::eq("clientId", client_id)],
            update,
        ))
        .await?
        .map(from_record)
        .transpose()?
        .ok_or_else(|| {
            oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_client",
                "unable to update client",
            )
        })
}

/// Changes a client. An admin can also change what it may request for itself,
/// even for clients of others.
pub(crate) async fn update_client_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
    is_admin: bool,
) -> Result<Value> {
    let client_id = body_client_id(ctx);
    let session =
        assert_client_privileges(ctx, provider, ClientAction::Update, Some(&client_id)).await?;
    assert_not_trusted_client(provider, &client_id)?;
    let client = get_client(ctx, provider, &client_id)
        .await?
        .ok_or_else(not_found)?;
    let mut updates = match body_fields(ctx).remove("update") {
        Some(Value::Object(updates)) => updates,
        _ => Claims::new(),
    };
    let requested_scopes = string_list(updates.remove("client_credentials_scopes").as_ref());
    let secret_expires_at = match updates.get("client_secret_expires_at") {
        Some(value) if is_admin => Some(parse_secret_expiration(value)?),
        _ => None,
    };
    if !is_admin {
        updates.remove("client_secret_expires_at");
    }
    let configures_other_owner = !owns_client(provider, &session, &client).await?;
    let assert_can_configure = async || {
        let action = ClientAction::ConfigureClientCredentialsScopes;
        assert_client_privileges(ctx, provider, action, Some(&client_id)).await
    };
    if configures_other_owner {
        if !is_admin || requested_scopes.is_none() || !updates.is_empty() {
            return Err(unauthorized());
        }
        assert_can_configure().await?;
    }
    let describe = if is_admin {
        describe_with_scopes
    } else {
        describe
    };
    if updates.is_empty() && requested_scopes.is_none() {
        return Ok(describe(&client).into());
    }

    let new_method = text(&updates, "token_endpoint_auth_method");
    let method = new_method.or(client.token_endpoint_auth_method.as_deref());
    let grant_types = string_list(updates.get("grant_types"))
        .or_else(|| client.grant_types.clone())
        .unwrap_or_default();
    let scopes = requested_scopes.map(|scopes| normalize_client_credentials_scopes(&scopes));
    if let Some(scopes) = &scopes {
        validate_client_credentials_scopes(scopes, &grant_types, method, provider)?;
        if !scopes.is_empty() && !configures_other_owner {
            assert_can_configure().await?;
        }
    }
    let mut merged = schema_to_oauth(&client);
    merged.extend(updates.clone());
    let source = match &client.client_discovery_id {
        Some(id) if !id.is_empty() => RegistrationSource::ClientMetadataDocument {
            client_discovery_id: id.clone(),
        },
        _ => RegistrationSource::Managed,
    };
    check_oauth_client(Some(ctx), provider, &merged, &source).await?;

    let mut update = oauth_to_schema(&updates)?;
    if let Some(expires_at) = secret_expires_at {
        update.insert("expiresAt".into(), expires_at.into());
    }
    if !grant_types.iter().any(|grant| grant == CLIENT_CREDENTIALS) || method == Some("none") {
        update.insert(
            "clientCredentialsScopes".into(),
            Vec::<String>::new().into(),
        );
    } else if let Some(scopes) = scopes {
        update.insert("clientCredentialsScopes".into(), scopes.into());
    }
    match new_method {
        None => {}
        Some("private_key_jwt") => {
            update.insert("clientSecret".into(), DbValue::Null);
            update.insert("expiresAt".into(), DbValue::Null);
        }
        Some(_) => {
            update.insert("jwks".into(), DbValue::Null);
            update.insert("jwksUri".into(), DbValue::Null);
            let has_secret = update
                .get("clientSecret")
                .and_then(DbValue::as_str)
                .is_some_and(|secret| !secret.is_empty());
            if !has_secret {
                let secret = generate_client_secret(provider);
                let stored = store_client_secret(ctx, provider, &secret).await?;
                update.insert("clientSecret".into(), stored.into());
                if secret_expires_at.is_none() {
                    let expires_at = renew_secret_expiration(provider, client.expires_at)?;
                    update.insert("expiresAt".into(), expires_at.into());
                }
            }
        }
    }
    if source == RegistrationSource::Managed {
        update.insert("updatedAt".into(), from_seconds(now_seconds()).into());
    }
    let client = update_client(ctx, &client_id, update).await?;
    Ok(describe(&client).into())
}

/// When the next secret of a client expires. A client whose secret expires
/// keeps having one that does: for as long as the registration of clients
/// configures, or else until the same date.
fn renew_secret_expiration(
    opts: &OAuthOptions,
    current: Option<DateTime<Utc>>,
) -> Result<Option<DateTime<Utc>>> {
    let Some(current) = current else {
        return Ok(None);
    };
    let expires_at = match &opts.client_registration_client_secret_expiration {
        Some(expiration) => from_seconds(expiration.resolve(now_seconds())?),
        None => current,
    };
    if expires_at <= Utc::now() {
        return Err(bad_request(
            "invalid_client",
            "client secrets of this client have expired; an administrator has to set a later client_secret_expires_at",
        ));
    }
    Ok(Some(expires_at))
}

pub(crate) async fn rotate_client_secret_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    let client_id = body_client_id(ctx);
    let session =
        assert_client_privileges(ctx, provider, ClientAction::Rotate, Some(&client_id)).await?;
    let client = get_managed_client(ctx, provider, &session, &client_id).await?;
    let has_secret = client.client_secret.as_ref().is_some_and(|s| !s.is_empty());
    if client.is_public() || !has_secret {
        return Err(bad_request(
            "invalid_client",
            "secret rotation is only available for clients using client_secret authentication",
        ));
    }
    let secret = generate_client_secret(provider);
    let update = record! {
        "clientSecret" => store_client_secret(ctx, provider, &secret).await?,
        "expiresAt" => renew_secret_expiration(provider, client.expires_at)?,
        "updatedAt" => from_seconds(now_seconds()),
    };
    let client = update_client(ctx, &client_id, update).await?;
    let prefix = provider.prefix.client_secret.as_deref().unwrap_or_default();
    let client = Client {
        client_secret: Some(format!("{prefix}{secret}")),
        ..client
    };
    Ok(schema_to_oauth(&client).into())
}

fn assert_rotatable(opts: &OAuthOptions, client: &Client) -> Result<()> {
    if opts.cached_trusted_clients.contains(&client.client_id) {
        return Err(bad_request(
            "invalid_client",
            "trusted clients must be updated manually",
        ));
    }
    let is_set = |value: &Option<String>| value.as_ref().is_some_and(|value| !value.is_empty());
    if is_set(&client.client_discovery_id) || is_set(&client.jwks_uri) || !is_set(&client.jwks) {
        return Err(bad_request(
            "invalid_client",
            "client keys are not stored inline; rotate them where the client publishes them",
        ));
    }
    Ok(())
}

/// Replaces the keys of a client, which proves that it holds a current one.
pub(crate) async fn rotate_client_keys_endpoint(
    ctx: &SharedContext,
    provider: &Provider,
) -> Result<Value> {
    if !provider.allow_client_key_rotation {
        return Err(oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "Client key rotation is disabled",
        ));
    }
    let body = body_fields(ctx);
    let jwks = body.get("jwks").unwrap_or(&Value::Null);
    assert_valid_client_jwks(jwks)?;
    let audience = get_auth_endpoint_url(&ctx.context, "/oauth2/client/rotate-keys");
    let options = provider.clone();
    let client = verify_client_assertion(
        ctx,
        provider,
        VerifyClientAssertion {
            assertion: text(&body, "client_assertion").unwrap_or_default(),
            assertion_type: text(&body, "client_assertion_type").unwrap_or_default(),
            client_id_hint: None,
            expected_audience: Some(&audience),
            endpoint_audience_only: true,
            assert_client: Some(&|client| assert_rotatable(&options, client)),
        },
    )
    .await?;
    // Only replaces the keys the assertion was verified with.
    let updated = ctx
        .context
        .adapter
        .increment_one(IncrementArgs {
            model: CLIENT.into(),
            where_clause: vec![
                Where::eq("clientId", client.client_id.as_str()),
                Where::eq("jwks", client.jwks.unwrap_or_default()),
            ],
            increment: IndexMap::new(),
            set: Some(record! { "jwks" => jwks.to_string(), "updatedAt" => Utc::now() }),
        })
        .await?;
    if updated.is_none() {
        return Err(oauth_error(
            StatusCode::CONFLICT,
            "invalid_request",
            "client keys changed while rotating; retry with a fresh client assertion",
        ));
    }
    Ok(json!({ "client_id": client.client_id, "jwks": jwks }))
}

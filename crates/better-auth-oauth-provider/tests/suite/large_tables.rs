//! More rows than a query without a limit returns.

use better_auth::api::ApiInput;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{FindManyArgs, Where};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth_provider::{
    RegisterClientMetadataDocumentInput, oauth_provider, register_client_metadata_document,
};
use better_auth_plugins_auth::jwt::JwtPlugin;
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use std::sync::Arc;

use super::common::http::{MockFetch, status};
use super::common::*;

const ROWS: usize = 101;
const API: &str = "https://api.example.com";

fn resource(index: usize) -> String {
    format!("{API}/{index:03}")
}

async fn add_resources(server: &Server) {
    for index in 0..ROWS {
        let id = resource(index);
        let claims = json!({ format!("claim_{index}"): index });
        let row = json!({ "identifier": id, "name": id, "customClaims": claims });
        server.insert("oauthResource", row).await;
    }
}

async fn count(server: &Server, model: &str, field: &str, value: &str) -> usize {
    let mut args = FindManyArgs::new(model, [Where::eq(field, value)]);
    args.limit = Some(1000);
    server.db().await.find_many(args).await.unwrap().len()
}

async fn list(server: &Server, name: &str) -> usize {
    let input = ApiInput::new().headers(server.headers());
    let rows = server.api(name, input).await.unwrap();
    rows.as_array().unwrap().len()
}

#[tokio::test]
async fn lists_every_client_consent_and_resource() {
    let server = Server::new(options()).await;
    let user = server.user_id();
    let now = Utc::now();
    for index in 0..ROWS {
        let client = json!({
            "clientId": format!("client-{index}"),
            "userId": user,
            "redirectUris": [],
            "createdAt": now,
        });
        server.insert("oauthClient", client).await;
        let consent = json!({
            "clientId": format!("client-{index}"),
            "userId": user,
            "scopes": ["openid"],
            "createdAt": now,
            "updatedAt": now,
        });
        server.insert("oauthConsent", consent).await;
    }
    add_resources(&server).await;
    assert_eq!(list(&server, "getOAuthClients").await, ROWS);
    assert_eq!(list(&server, "getOAuthConsents").await, ROWS);
    assert_eq!(list(&server, "adminListOAuthResources").await, ROWS);
}

#[tokio::test]
async fn finds_the_links_of_a_client_with_many() {
    let server = Server::new(options()).await;
    add_resources(&server).await;
    let client = server.client(true).await;
    for index in 0..ROWS {
        server.link(&client, &resource(index)).await;
    }
    for index in [0, ROWS - 1] {
        let id = resource(index);
        let tokens = server.tokens(&client, "email", &[("resource", &id)]).await;
        assert_eq!(claims(text(&tokens, "access_token"))["aud"], id);
    }
}

#[tokio::test]
async fn refreshes_a_client_with_many_links() {
    let resources: Vec<_> = (0..ROWS).map(resource).collect();
    let plugin = oauth_provider(OAuthOptions {
        resources: resources.iter().map(|id| id.as_str().into()).collect(),
        client_registration_default_resources: Some(resources),
        ..options()
    })
    .unwrap();
    let provider = plugin.provider().clone();
    let server = Server::with_plugins(vec![Arc::new(plugin), Arc::new(JwtPlugin::default())]).await;
    let ctx = Arc::new(AuthEndpointContext::new(
        server.auth.context().await.unwrap(),
    ));
    let id = "https://client.example/client.json";
    let mut existing_client = None;
    for name in ["First", "Second"] {
        let input = RegisterClientMetadataDocumentInput {
            metadata: object(json!({
                "client_name": name,
                "redirect_uris": ["https://client.example/callback"],
            })),
            client_id: id.into(),
            client_discovery_id: "test".into(),
            existing_client,
        };
        let result = register_client_metadata_document(&ctx, &provider, input).await;
        let client = result.unwrap().client;
        assert_eq!(client.name.as_deref(), Some(name));
        existing_client = Some(client);
        assert_eq!(
            count(&server, "oauthClientResource", "clientId", id).await,
            ROWS
        );
    }
}

#[tokio::test]
async fn ends_every_token_and_tells_every_client_at_logout() {
    let fetch = MockFetch::new(|_| Ok(status(200)));
    let server = Server::new(OAuthOptions {
        fetch: fetch.shared(),
        ..options()
    })
    .await;
    let session = server.api("getSession", ApiInput::new().headers(server.headers()));
    let session = session.await.unwrap()["session"]["id"].clone();
    let now = Utc::now();
    for index in 0..ROWS {
        let id = format!("client-{index}");
        let client = json!({
            "clientId": id,
            "redirectUris": [],
            "backchannelLogoutUri": format!("https://rp-{index}.example.com/logout"),
            "createdAt": now,
        });
        server.insert("oauthClient", client).await;
        for model in ["oauthAccessToken", "oauthRefreshToken"] {
            let token = json!({
                "token": format!("{model}-{index}"),
                "clientId": id,
                "sessionId": session,
                "userId": server.user_id(),
                "scopes": ["openid"],
                "expiresAt": now + Duration::hours(1),
                "createdAt": now,
            });
            server.insert(model, token).await;
        }
    }
    let response = server
        .post("/sign-out", json!({}))
        .headers(&server.headers());
    assert_ok(&response.await);
    let mut urls = fetch.urls();
    urls.sort();
    urls.dedup();
    assert_eq!(urls.len(), ROWS);
    for model in ["oauthAccessToken", "oauthRefreshToken"] {
        let mut args = FindManyArgs::new(model, []);
        args.limit = Some(1000);
        let tokens = server.db().await.find_many(args).await.unwrap();
        let tokens: Vec<Value> = tokens
            .into_iter()
            .map(|token| serde_json::to_value(token).unwrap())
            .collect();
        assert_eq!(tokens.len(), ROWS);
        assert!(tokens.iter().all(|token| !token["revoked"].is_null()));
    }
}

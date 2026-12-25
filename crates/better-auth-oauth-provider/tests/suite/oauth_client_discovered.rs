//! `oauthClient/endpoints-discovered-client.test.ts`

use std::sync::{Arc, Mutex};

use better_auth_core::error::Result;
use better_auth_core::types::AsyncCallback;
use better_auth_oauth_provider::types::{
    Client, ClientDiscovery, OAuthOptions, OAuthProviderExtension, Provider, SharedContext,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::common::*;

const DISCOVERY: &str = "update-discovery";

/// Allows cross-origin keys as configured and records the questions.
#[derive(Clone, Default)]
struct Discovery {
    is_allowed: bool,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

#[async_trait::async_trait]
impl ClientDiscovery for Discovery {
    fn id(&self) -> &str {
        DISCOVERY
    }

    fn matches(&self, client_id: &str) -> bool {
        client_id.starts_with("https://client.example/")
    }

    async fn resolve(
        &self,
        _ctx: &SharedContext,
        _provider: &Provider,
        _client_id: &str,
        existing: Option<Client>,
    ) -> Result<Option<Client>> {
        Ok(existing)
    }

    async fn is_cross_origin_jwks_uri_allowed(
        &self,
        _ctx: &SharedContext,
        client_id: &str,
        jwks_uri: &str,
    ) -> Result<bool> {
        let call = (client_id.to_owned(), jwks_uri.to_owned());
        self.calls.lock().unwrap().push(call);
        Ok(self.is_allowed)
    }
}

async fn server(discovery: &Discovery) -> Server {
    let extension = OAuthProviderExtension {
        client_discovery: vec![Arc::new(discovery.clone())],
        ..Default::default()
    };
    Server::new(OAuthOptions {
        scopes: Some(strings(&["openid", "read"])),
        client_privileges: Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) })),
        extensions: vec![Arc::new(extension)],
        ..options()
    })
    .await
}

async fn store(server: &Server, client_id: &str, jwks_uri: &str, discovery: Option<&str>) {
    let mut client = json!({
        "clientId": client_id,
        "redirectUris": [],
        "tokenEndpointAuthMethod": "private_key_jwt",
        "grantTypes": ["client_credentials"],
        "clientCredentialsScopes": [],
        "jwksUri": jwks_uri,
        "createdAt": Utc::now(),
        "updatedAt": Utc::now(),
    });
    if let Some(discovery) = discovery {
        client["clientDiscoveryId"] = discovery.into();
    }
    server.insert("oauthClient", client).await;
}

async fn set_scopes(server: &Server, client_id: &str) -> Result<Value, Failure> {
    let update = json!({ "client_credentials_scopes": ["read"] });
    let body = json!({ "client_id": client_id, "update": update });
    server.as_user("adminUpdateOAuthClient", body).await
}

async fn stored(server: &Server, client_id: &str) -> Value {
    let matching = [("clientId", client_id)];
    server.record("oauthClient", &matching).await.unwrap()
}

#[tokio::test]
async fn updates_a_discovered_client_with_keys_at_its_own_origin() {
    let discovery = Discovery::default();
    let server = server(&discovery).await;
    let id = "https://client.example/same-origin/client.json";
    let jwks_uri = "https://client.example/same-origin/jwks.json";
    store(&server, id, jwks_uri, Some(DISCOVERY)).await;
    let validated_at: DateTime<Utc> = "2026-01-01T00:00:00Z".parse().unwrap();
    let update = json!({ "updatedAt": validated_at });
    server
        .update("oauthClient", &[("clientId", id)], update)
        .await;

    let updated = set_scopes(&server, id).await.unwrap();
    assert_eq!(updated["client_credentials_scopes"], json!(["read"]));
    let stored = stored(&server, id).await;
    assert_eq!(stored["clientCredentialsScopes"], json!(["read"]));
    let updated_at: DateTime<Utc> = text(&stored, "updatedAt").parse().unwrap();
    assert_eq!(updated_at, validated_at);
    assert!(discovery.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn updates_a_client_whose_discovery_allows_the_origin_of_its_keys() {
    let discovery = Discovery {
        is_allowed: true,
        ..Default::default()
    };
    let server = server(&discovery).await;
    let id = "https://client.example/allowed/client.json";
    let jwks_uri = "https://keys.example/allowed/jwks.json";
    store(&server, id, jwks_uri, Some(DISCOVERY)).await;
    let updated = set_scopes(&server, id).await.unwrap();
    assert_eq!(updated["client_credentials_scopes"], json!(["read"]));
    let stored = stored(&server, id).await;
    assert_eq!(stored["clientCredentialsScopes"], json!(["read"]));
    let calls = discovery.calls.lock().unwrap().clone();
    assert!(calls.contains(&(id.into(), jwks_uri.into())));
}

#[tokio::test]
async fn refuses_updates_with_keys_at_an_untrusted_origin() {
    for (id, discovery_id) in [
        (
            "https://client.example/revoked/client.json",
            Some(DISCOVERY),
        ),
        ("managed-untrusted-jwks-uri", None),
    ] {
        let discovery = Discovery {
            // Only asked about its own clients.
            is_allowed: discovery_id.is_none(),
            ..Default::default()
        };
        let server = server(&discovery).await;
        store(&server, id, "https://keys.example/jwks.json", discovery_id).await;
        let failure = set_scopes(&server, id).await.unwrap_err();
        assert_eq!(failure.status, 400);
        assert_eq!(failure.error(), "invalid_client_metadata");
        assert_eq!(
            failure.description(),
            "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin"
        );
        let was_asked = !discovery.calls.lock().unwrap().is_empty();
        assert_eq!(was_asked, discovery_id.is_some());
        let stored = stored(&server, id).await;
        assert_eq!(stored["clientCredentialsScopes"], json!([]));
    }
}

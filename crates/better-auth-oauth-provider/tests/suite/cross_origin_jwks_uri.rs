//! `cross-origin-jwks-uri.test.ts`

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{BetterAuthOptions, TrustedOrigins};
use better_auth_oauth_provider::types::{
    Client, ClientDiscovery, ClientMetadataResourceFetch, OAuthOptions, OAuthProviderExtension,
    Provider, SharedContext,
};
use better_auth_oauth2::CLIENT_ASSERTION_TYPE;
use chrono::Utc;
use serde_json::{Value, json};

use super::common::http::MockFetch;
use super::common::keys::Key;
use super::common::*;

const DISCOVERY: &str = "cross-origin-discovery";

#[derive(Clone, Copy)]
enum Policy {
    Allow,
    Deny,
    Fail,
}

struct Discovery {
    fetch: MockFetch,
    policy: Mutex<Policy>,
    calls: Mutex<Vec<(String, String, String)>>,
}

#[async_trait]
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

    fn metadata_resource_fetch(&self) -> Option<Arc<dyn ClientMetadataResourceFetch>> {
        self.fetch.shared()
    }

    async fn is_cross_origin_jwks_uri_allowed(
        &self,
        ctx: &SharedContext,
        client_id: &str,
        jwks_uri: &str,
    ) -> Result<bool> {
        let call = (client_id.into(), jwks_uri.into(), ctx.path.clone());
        self.calls.lock().unwrap().push(call);
        match *self.policy.lock().unwrap() {
            Policy::Allow => Ok(true),
            Policy::Deny => Ok(false),
            Policy::Fail => Err(Error::msg("policy unavailable")),
        }
    }
}

struct Setup {
    server: Server,
    discovery: Arc<Discovery>,
    key: Key,
}

async fn setup(policy: Policy) -> Setup {
    let key = Key::with_kid("ES256", "key-1");
    let discovery = Arc::new(Discovery {
        fetch: MockFetch::json(key.jwks()),
        policy: Mutex::new(policy),
        calls: Mutex::default(),
    });
    let server = Server::with(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(strings(&[
            "https://trusted-keys.example",
        ]))),
        plugins: plugins(OAuthOptions {
            scopes: Some(strings(&["openid", "read"])),
            extensions: vec![Arc::new(OAuthProviderExtension {
                client_discovery: vec![discovery.clone()],
                ..Default::default()
            })],
            ..options()
        }),
        ..Default::default()
    })
    .await;
    Setup {
        server,
        discovery,
        key,
    }
}

impl Setup {
    async fn store(&self, client_id: &str, jwks_uri: &str, discovery: Option<&str>) {
        let client = json!({
            "clientId": client_id,
            "clientDiscoveryId": discovery,
            "name": "Stored private_key_jwt client",
            "redirectUris": [],
            "tokenEndpointAuthMethod": "private_key_jwt",
            "grantTypes": ["client_credentials"],
            "clientCredentialsScopes": ["read"],
            "jwksUri": jwks_uri,
            "createdAt": Utc::now(),
            "updatedAt": Utc::now(),
        });
        self.server.insert("oauthClient", client).await;
    }

    async fn token(&self, client_id: &str) -> (u16, Value) {
        let assertion = self
            .key
            .assertion(client_id, &format!("{ISSUER}/oauth2/token"));
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "read"),
            ("client_id", client_id),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE),
            ("client_assertion", &assertion),
        ];
        let response = self.server.token(&form).await;
        (response.status(), response.json())
    }

    fn calls(&self) -> Vec<(String, String, String)> {
        self.discovery.calls.lock().unwrap().clone()
    }
}

fn not_trusted() -> Value {
    json!({
        "error": "invalid_client",
        "error_description": "client jwks_uri is not trusted",
    })
}

#[tokio::test]
async fn authenticates_a_client_whose_key_url_the_discovery_allows() {
    let setup = setup(Policy::Allow).await;
    let client_id = "https://client.example/allowed/client.json";
    let jwks_uri = "https://keys.example/allowed/jwks.json";
    setup.store(client_id, jwks_uri, Some(DISCOVERY)).await;
    let (status, body) = setup.token(client_id).await;
    assert_eq!(status, 200, "{body}");
    assert!(body["access_token"].is_string());
    let call = (client_id.into(), jwks_uri.into(), "/oauth2/token".into());
    assert!(setup.calls().contains(&call), "{:?}", setup.calls());
    assert_eq!(setup.discovery.fetch.urls(), [jwks_uri]);
}

#[tokio::test]
async fn refuses_the_assertion_when_the_discovery_does_not_allow_the_url() {
    for (policy, slug) in [(Policy::Deny, "denies"), (Policy::Fail, "fails")] {
        let setup = setup(policy).await;
        let client_id = format!("https://client.example/{slug}/client.json");
        let jwks_uri = format!("https://keys.example/{slug}/jwks.json");
        setup.store(&client_id, &jwks_uri, Some(DISCOVERY)).await;
        assert_eq!(setup.token(&client_id).await, (400, not_trusted()));
        assert!(!setup.calls().is_empty());
        assert_eq!(setup.discovery.fetch.count(), 0);
    }
}

#[tokio::test]
async fn does_not_ask_about_the_client_origin_or_a_trusted_origin() {
    let setup = setup(Policy::Deny).await;
    for (client_id, jwks_uri) in [
        (
            "https://client.example/same-origin/client.json",
            "https://client.example/same-origin/jwks.json",
        ),
        (
            "https://client.example/trusted/client.json",
            "https://trusted-keys.example/jwks.json",
        ),
    ] {
        setup.store(client_id, jwks_uri, Some(DISCOVERY)).await;
        let (status, body) = setup.token(client_id).await;
        assert_eq!(status, 200, "{body}");
    }
    assert!(setup.calls().is_empty());
}

#[tokio::test]
async fn refuses_a_private_host_even_when_the_discovery_allows_it() {
    let setup = setup(Policy::Allow).await;
    let client_id = "https://client.example/private-host/client.json";
    let jwks_uri = "https://169.254.169.254/jwks.json";
    setup.store(client_id, jwks_uri, Some(DISCOVERY)).await;
    let expected = json!({
        "error": "invalid_client",
        "error_description": "jwks_uri must not point to a private or reserved address",
    });
    assert_eq!(setup.token(client_id).await, (400, expected));
    assert!(setup.calls().is_empty());
    assert_eq!(setup.discovery.fetch.count(), 0);
}

#[tokio::test]
async fn managed_clients_need_a_trusted_origin_to_register() {
    let setup = setup(Policy::Allow).await;
    let error = setup
        .server
        .as_user(
            "adminCreateOAuthClient",
            json!({
                "redirect_uris": ["https://client.example/callback"],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks_uri": "https://keys.example/managed/jwks.json",
            }),
        )
        .await
        .unwrap_err();
    assert_eq!(error.status, 400);
    assert_eq!(
        error.body,
        json!({
            "error": "invalid_client_metadata",
            "error_description": "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin",
        })
    );
    assert!(setup.calls().is_empty());
}

#[tokio::test]
async fn managed_clients_need_a_trusted_origin_to_authenticate() {
    let setup = setup(Policy::Allow).await;
    let client_id = "managed-cross-origin-client";
    setup
        .store(client_id, "https://keys.example/managed/jwks.json", None)
        .await;
    assert_eq!(setup.token(client_id).await, (400, not_trusted()));
    assert!(setup.calls().is_empty());
}

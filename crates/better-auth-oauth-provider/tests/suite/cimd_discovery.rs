//! The discovery of clients that publish a metadata document, against a real
//! key server.

use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ::http::{HeaderMap, Method, StatusCode};
use async_trait::async_trait;
use axum::Router;
use axum::routing::any;
use better_auth_cimd::{CimdOptions, cimd};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{BetterAuthOptions, TrustedOrigins};
use better_auth_oauth_provider::types::{
    Client, ClientDiscovery, ClientMetadataResourceFetch, FetchFailure, FetchedResource,
    OAuthOptions, OAuthProviderExtension, Provider, ResourceFetchRequest, SharedContext,
};
use better_auth_oauth_provider::{
    CimdClientDiscovery, RegisterClientMetadataDocumentInput, cimd_client_discovery,
    oauth_provider, register_client_metadata_document,
};
use better_auth_oauth2::CLIENT_ASSERTION_TYPE;
use serde_json::{Value, json};
use url::Url;

use super::common::http::serve;
use super::common::keys::Key;
use super::common::*;

const CLIENT: &str = "https://client.example/client.json";
/// Where the clients say their keys are. The test server has them.
const KEYS: &str = "https://keys.example/jwks";

/// A key server whose keys and status can change.
#[derive(Clone)]
struct KeyServer {
    origin: String,
    keys: Arc<Mutex<Value>>,
    status: Arc<AtomicU16>,
    requests: Arc<AtomicUsize>,
}

impl KeyServer {
    async fn new(keys: Value) -> Self {
        let mut server = Self {
            origin: String::new(),
            keys: Arc::new(Mutex::new(keys)),
            status: Arc::new(AtomicU16::new(200)),
            requests: Arc::default(),
        };
        let it = server.clone();
        let router = Router::new().fallback(any(move || {
            it.requests.fetch_add(1, Ordering::SeqCst);
            let body = it.keys.lock().unwrap().to_string();
            let status = StatusCode::from_u16(it.status.load(Ordering::SeqCst)).unwrap();
            async move { (status, [("content-type", "application/json")], body) }
        }));
        server.origin = serve(router).await;
        server
    }

    fn publish(&self, key: &Key) {
        *self.keys.lock().unwrap() = key.jwks();
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

fn cimd_options() -> CimdOptions {
    CimdOptions {
        allow_http_loopback: true,
        allowed_hosts: strings(&["127.0.0.1"]),
        metadata_stale_if_error: Some(Duration::from_secs(3600)),
        is_cross_origin_jwks_uri_allowed: Some(Arc::new(|_, uri| {
            uri.starts_with("https://keys.example/")
        })),
        ..Default::default()
    }
}

/// The real discovery, except that clients are already stored and their keys
/// are read from the test server.
struct Discovery {
    inner: CimdClientDiscovery,
    keys: KeyServer,
}

struct Redirected {
    inner: Arc<dyn ClientMetadataResourceFetch>,
    origin: String,
}

#[async_trait]
impl ClientMetadataResourceFetch for Redirected {
    async fn fetch(
        &self,
        mut request: ResourceFetchRequest,
    ) -> Result<FetchedResource, FetchFailure> {
        assert_eq!(request.url.as_str(), KEYS);
        request.url = Url::parse(&format!("{}/jwks", self.origin)).unwrap();
        self.inner.fetch(request).await
    }
}

#[async_trait]
impl ClientDiscovery for Discovery {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn matches(&self, client_id: &str) -> bool {
        self.inner.matches(client_id)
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
        Some(Arc::new(Redirected {
            inner: self.inner.metadata_resource_fetch()?,
            origin: self.keys.origin.clone(),
        }))
    }

    async fn is_cross_origin_jwks_uri_allowed(
        &self,
        ctx: &SharedContext,
        client_id: &str,
        jwks_uri: &str,
    ) -> Result<bool> {
        let policy = self
            .inner
            .is_cross_origin_jwks_uri_allowed(ctx, client_id, jwks_uri);
        policy.await
    }

    fn jwks_stale_if_error(&self) -> Option<f64> {
        self.inner.jwks_stale_if_error()
    }
}

struct Setup {
    server: Server,
    keys: KeyServer,
    provider: Provider,
}

async fn setup(key: &Key) -> Setup {
    let keys = KeyServer::new(key.jwks()).await;
    let discovery = Discovery {
        inner: cimd_client_discovery(cimd_options()).unwrap(),
        keys: keys.clone(),
    };
    let plugin = oauth_provider(OAuthOptions {
        scopes: Some(strings(&["openid", "read"])),
        client_privileges: everyone(),
        extensions: vec![Arc::new(OAuthProviderExtension {
            client_discovery: vec![Arc::new(discovery)],
            ..Default::default()
        })],
        ..options()
    })
    .unwrap();
    let provider = plugin.provider().clone();
    let jwt = better_auth_plugins_auth::jwt::JwtPlugin::default();
    let server = Server::with_plugins(vec![Arc::new(plugin), Arc::new(jwt)]).await;
    Setup {
        server,
        keys,
        provider,
    }
}

async fn context(server: &Server) -> SharedContext {
    let context = server.auth.context().await.unwrap();
    Arc::new(AuthEndpointContext::new(context))
}

impl Setup {
    async fn register(&self, jwks_uri: &str) -> Result<Client> {
        let input = RegisterClientMetadataDocumentInput {
            metadata: object(json!({
                "client_id": CLIENT,
                "client_name": "Published client",
                "redirect_uris": ["https://client.example/callback"],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks_uri": jwks_uri,
            })),
            client_id: CLIENT.into(),
            client_discovery_id: "cimd".into(),
            existing_client: None,
        };
        let ctx = context(&self.server).await;
        let result = register_client_metadata_document(&ctx, &self.provider, input).await?;
        Ok(result.client)
    }

    async fn token(&self, key: &Key) -> (u16, Value) {
        let assertion = key.assertion(CLIENT, &format!("{ISSUER}/oauth2/token"));
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", "read"),
            ("client_id", CLIENT),
            ("client_assertion_type", CLIENT_ASSERTION_TYPE),
            ("client_assertion", &assertion),
        ];
        let response = self.server.token(&form).await;
        (response.status(), response.json())
    }
}

#[tokio::test]
async fn reads_no_keys_to_register_or_update_a_client() {
    let it = setup(&Key::with_kid("ES256", "key-1")).await;
    it.register(KEYS).await.unwrap();
    let grants = json!({ "grantTypes": ["authorization_code", "client_credentials"] });
    let stored = [("clientId", CLIENT)];
    it.server.update("oauthClient", &stored, grants).await;
    let update = json!({ "client_credentials_scopes": ["read"] });
    let body = json!({ "client_id": CLIENT, "update": update });
    let updated = it.server.as_user("adminUpdateOAuthClient", body).await;
    let scopes = updated.unwrap()["client_credentials_scopes"].clone();
    assert_eq!(scopes, json!(["read"]));
    assert_eq!(it.keys.requests(), 0);

    // An address the service could read is not read to decide about it.
    let discovery = cimd_client_discovery(CimdOptions {
        is_cross_origin_jwks_uri_allowed: Some(Arc::new(|_, _| true)),
        ..cimd_options()
    })
    .unwrap();
    let ctx = context(&it.server).await;
    let reachable = format!("{}/jwks", it.keys.origin);
    let allowed = discovery.is_cross_origin_jwks_uri_allowed(&ctx, CLIENT, &reachable);
    assert!(allowed.await.unwrap());
    assert_eq!(it.keys.requests(), 0);
}

#[tokio::test]
async fn reads_rotated_keys_at_once() {
    let first = Key::with_kid("ES256", "key-1");
    let it = setup(&first).await;
    it.register(KEYS).await.unwrap();
    let grants = json!({
        "grantTypes": ["client_credentials"],
        "clientCredentialsScopes": ["read"],
    });
    let stored = [("clientId", CLIENT)];
    it.server.update("oauthClient", &stored, grants).await;
    let (status, body) = it.token(&first).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(it.token(&first).await.0, 200);
    assert_eq!(it.keys.requests(), 1);
    // Each rotation takes effect although the last request was just now.
    for (index, kid) in ["key-2", "key-3", "key-4"].into_iter().enumerate() {
        let key = Key::with_kid("ES256", kid);
        it.keys.publish(&key);
        let (status, body) = it.token(&key).await;
        assert_eq!(status, 200, "{kid}: {body}");
        assert_eq!(it.keys.requests(), index + 2);
    }
}

#[tokio::test]
async fn refuses_every_key_url_the_policy_does_not_approve() {
    let it = setup(&Key::with_kid("ES256", "key-1")).await;
    let ctx = context(&it.server).await;
    let discovery = cimd_client_discovery(cimd_options()).unwrap();
    for (jwks_uri, is_allowed) in [
        (KEYS, true),
        ("https://client.example/jwks", true),
        ("https://other.example/jwks", false),
        // The service has another error for these.
        ("not a url", false),
        ("", false),
        ("data:application/json,{}", false),
    ] {
        let allowed = discovery.is_cross_origin_jwks_uri_allowed(&ctx, CLIENT, jwks_uri);
        assert_eq!(allowed.await.unwrap(), is_allowed, "{jwks_uri:?}");
    }
    let unusable = discovery.is_cross_origin_jwks_uri_allowed(&ctx, "not a url", KEYS);
    assert!(!unusable.await.unwrap());
    let panicking = cimd_client_discovery(CimdOptions {
        is_cross_origin_jwks_uri_allowed: Some(Arc::new(|_, _| panic!("policy failed"))),
        ..cimd_options()
    })
    .unwrap();
    let allowed = panicking.is_cross_origin_jwks_uri_allowed(&ctx, CLIENT, KEYS);
    assert!(!allowed.await.unwrap());

    assert!(it.register("https://other.example/jwks").await.is_err());
    assert_eq!(it.keys.requests(), 0);
}

#[tokio::test]
async fn follows_the_policy_of_an_installed_plugin() {
    let plugin = cimd(CimdOptions {
        is_cross_origin_jwks_uri_allowed: None,
        ..cimd_options()
    })
    .unwrap();
    let oauth = Arc::new(oauth_provider(options()).unwrap());
    let server = Server::with(BetterAuthOptions {
        trusted_origins: Some(TrustedOrigins::Static(strings(&["https://keys.example"]))),
        plugins: vec![
            Arc::new(plugin),
            oauth.clone(),
            Arc::new(better_auth_plugins_auth::jwt::JwtPlugin::default()),
        ],
        ..Default::default()
    })
    .await;
    let ctx = context(&server).await;
    let extensions = oauth.provider().extensions();
    let mut discoveries = extensions.iter().flat_map(|it| &it.client_discovery);
    let discovery = discoveries.next().expect("the plugin adds a discovery");
    for (jwks_uri, is_allowed) in [
        // Only the context knows the origins the server trusts.
        (KEYS, true),
        ("https://other.example/jwks", false),
        ("not a url", false),
    ] {
        let allowed = discovery.is_cross_origin_jwks_uri_allowed(&ctx, CLIENT, jwks_uri);
        assert_eq!(allowed.await.unwrap(), is_allowed, "{jwks_uri}");
    }
    assert_eq!(discovery.jwks_stale_if_error(), Some(3600.0));
}

#[tokio::test]
async fn passes_on_how_a_key_server_failed() {
    let keys = KeyServer::new(json!("no key set")).await;
    let discovery = cimd_client_discovery(cimd_options()).unwrap();
    assert_eq!(discovery.jwks_stale_if_error(), Some(3600.0));
    let default = cimd_client_discovery(CimdOptions::default()).unwrap();
    assert_eq!(default.jwks_stale_if_error(), None);

    let fetch = discovery.metadata_resource_fetch().unwrap();
    let read = async || {
        let request = ResourceFetchRequest {
            url: Url::parse(&format!("{}/jwks", keys.origin)).unwrap(),
            method: Method::GET,
            headers: HeaderMap::new(),
            body: None,
            max_bytes: 65536,
        };
        fetch.fetch(request).await
    };
    // Not a key set, so cached keys must not outlive it.
    let response = read().await.unwrap();
    assert_eq!((response.status, response.body), (200, vec![]));
    for status in [404, 503] {
        keys.status.store(status, Ordering::SeqCst);
        assert_eq!(read().await.unwrap().status, status);
    }
    // Every call sends a request: only the caller caches.
    keys.status.store(200, Ordering::SeqCst);
    keys.publish(&Key::with_kid("ES256", "key-1"));
    let before = keys.requests();
    for _ in 0..3 {
        assert!(!read().await.unwrap().body.is_empty());
    }
    assert_eq!(keys.requests(), before + 3);
}

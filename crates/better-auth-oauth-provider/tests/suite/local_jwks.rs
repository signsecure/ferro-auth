//! `local-jwks.test.ts`

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ::http::HeaderMap;
use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_core::context::try_current_endpoint_context;
use better_auth_core::db::DbRecord;
use better_auth_core::db::adapter::FindManyArgs;
use better_auth_core::types::{AdvancedOptions, AsyncCallback, BetterAuthOptions};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth_provider::{ResourceVerifyOptions, oauth_provider_resource_client};
use better_auth_oauth2::AccessTokenJwtVerifyOptions;
use better_auth_plugins_auth::jwt::JwtPlugin;
use serde_json::{Value, json};

use super::common::http::serve_json;
use super::common::*;

// Nothing answers at this origin, so a server that asks itself fails.
const BASE_URL: &str = "https://local-jwks.example.test/api/auth";
const RESOURCE: &str = "https://api.example.test";
const TENANT: &str = "x-tenant";

struct Setup {
    server: Server,
    client: Value,
}

async fn setup(jwt: Arc<JwtPlugin>) -> Setup {
    let server = Server::with(BetterAuthOptions {
        base_url: Some("https://local-jwks.example.test".into()),
        advanced: AdvancedOptions {
            use_secure_cookies: Some(false),
            ..Default::default()
        },
        plugins: vec![
            jwt,
            provider(OAuthOptions {
                resources: vec![RESOURCE.into()],
                enforce_per_client_resources: Some(false),
                scopes: Some(strings(&["read:posts"])),
                client_privileges: Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) })),
                ..options()
            }),
        ],
        ..Default::default()
    })
    .await;
    let client = server
        .admin_client(json!({
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials"],
            "redirect_uris": ["https://rp.example.test/callback"],
            "client_credentials_scopes": ["read:posts"],
            "enable_end_session": true,
        }))
        .await;
    Setup { server, client }
}

fn tenant(name: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(TENANT, name.parse().unwrap());
    headers
}

impl Setup {
    async fn issue(&self, headers: HeaderMap) -> String {
        let body = json!({
            "grant_type": "client_credentials",
            "client_id": self.client["client_id"],
            "client_secret": self.client["client_secret"],
            "scope": "read:posts",
            "resource": RESOURCE,
        });
        let input = ApiInput::new().body(body).headers(headers);
        let tokens = self.server.api("oauth2Token", input).await.unwrap();
        text(&tokens, "access_token").to_owned()
    }

    async fn post(&self, path: &str, token: &str, headers: &HeaderMap) -> TestResponse {
        let form = [
            ("token", token),
            ("token_type_hint", "access_token"),
            ("client_id", text(&self.client, "client_id")),
            ("client_secret", text(&self.client, "client_secret")),
        ];
        self.server.form_with(path, headers, &form).await
    }

    async fn is_active(&self, token: &str, headers: &HeaderMap) -> bool {
        let response = self.post("/oauth2/introspect", token, headers).await;
        assert_eq!(response.status(), 200);
        response.json()["active"] == true
    }

    async fn hint(&self) -> String {
        let input = ApiInput::new().headers(self.server.headers());
        let session = self.server.api("getSession", input).await.unwrap();
        let payload = json!({
            "iss": BASE_URL,
            "aud": self.client["client_id"],
            "sub": session["user"]["id"],
            "sid": session["session"]["id"],
        });
        let input = ApiInput::new().body(json!({ "payload": payload }));
        let signed = self.server.api("signJWT", input).await.unwrap();
        text(&signed, "token").to_owned()
    }

    async fn end_session(&self, hint: &str, headers: &HeaderMap) {
        self.server
            .get("/oauth2/end-session")
            .query("id_token_hint", hint)
            .headers(headers)
            .await;
    }
}

fn verify_options() -> ResourceVerifyOptions {
    ResourceVerifyOptions {
        verify_options: AccessTokenJwtVerifyOptions::new(vec![], vec![RESOURCE.into()]),
        ..Default::default()
    }
}

#[tokio::test]
async fn instances_that_share_a_plugin_keep_their_own_keys() {
    let shared = Arc::new(JwtPlugin::default());
    let first = setup(shared.clone()).await;
    let second = setup(shared).await;
    let none = HeaderMap::new();
    let first_token = first.issue(none.clone()).await;
    let second_token = second.issue(none.clone()).await;
    assert!(first.is_active(&first_token, &none).await);
    assert!(second.is_active(&second_token, &none).await);
    assert!(first.is_active(&first_token, &none).await);
}

#[tokio::test]
async fn end_session_verifies_the_hint_in_process() {
    let setup = setup(Arc::default()).await;
    let hint = setup.hint().await;
    setup.end_session(&hint, &HeaderMap::new()).await;
    assert!(!setup.server.has_session().await);
}

#[tokio::test]
async fn the_resource_client_verifies_a_token_in_process() {
    let setup = setup(Arc::default()).await;
    let token = setup.issue(HeaderMap::new()).await;
    let actions = oauth_provider_resource_client(Some(setup.server.auth.clone()));
    let claims = actions
        .verify_bearer_token(Some(&token), verify_options())
        .await
        .unwrap();
    assert_eq!(claims["iss"], BASE_URL);
    assert_eq!(claims["aud"], RESOURCE);
}

#[tokio::test]
async fn the_resource_client_fetches_an_explicit_key_url() {
    let setup = setup(Arc::default()).await;
    let token = setup.issue(HeaderMap::new()).await;
    let actions = oauth_provider_resource_client(Some(setup.server.auth.clone()));
    let verify = async |keys: Value| {
        let options = ResourceVerifyOptions {
            jwks_url: Some(format!("{}/jwks", serve_json(keys).await)),
            ..verify_options()
        };
        actions.verify_bearer_token(Some(&token), options).await
    };
    let keys = setup.server.get("/jwks").await.json();
    assert!(verify(keys).await.is_ok());
    // The keys of the instance are not used instead.
    assert!(verify(json!({ "keys": [] })).await.is_err());
}

fn current_tenant() -> Option<String> {
    let endpoint = try_current_endpoint_context()?;
    let tenant = endpoint.headers.get(TENANT)?;
    Some(tenant.to_str().unwrap().to_owned())
}

type Tenants = Arc<Mutex<Vec<Option<String>>>>;

/// A plugin with a custom key store, and the tenants that read keys.
fn tenant_key_store() -> (Arc<JwtPlugin>, Tenants) {
    let seen = Tenants::default();
    let sink = seen.clone();
    let get_jwks = AsyncCallback::from_async(move |()| {
        let sink = sink.clone();
        async move {
            sink.lock().unwrap().push(current_tenant());
            let endpoint = try_current_endpoint_context().unwrap();
            let args = FindManyArgs::new("jwks", vec![]);
            endpoint.context.adapter.find_many(args).await
        }
    });
    let plugin = JwtPlugin {
        get_jwks: Some(get_jwks),
        ..Default::default()
    };
    (Arc::new(plugin), seen)
}

fn acme() -> Vec<Option<String>> {
    vec![Some("acme".to_owned())]
}

#[tokio::test]
async fn a_custom_key_store_receives_the_introspection_request() {
    let (plugin, seen) = tenant_key_store();
    let setup = setup(plugin).await;
    let token = setup.issue(HeaderMap::new()).await;
    seen.lock().unwrap().clear();
    assert!(setup.is_active(&token, &tenant("acme")).await);
    assert_eq!(*seen.lock().unwrap(), acme());
}

#[tokio::test]
async fn a_custom_key_store_receives_the_revocation_request() {
    let (plugin, seen) = tenant_key_store();
    let setup = setup(plugin).await;
    let token = setup.issue(HeaderMap::new()).await;
    seen.lock().unwrap().clear();
    let response = setup.post("/oauth2/revoke", &token, &tenant("acme")).await;
    assert_eq!(response.json()["error"], "unsupported_token_type");
    assert_eq!(*seen.lock().unwrap(), acme());
}

#[tokio::test]
async fn a_custom_key_store_receives_the_end_session_request() {
    let (plugin, seen) = tenant_key_store();
    let setup = setup(plugin).await;
    let hint = setup.hint().await;
    seen.lock().unwrap().clear();
    setup.end_session(&hint, &tenant("acme")).await;
    assert_eq!(*seen.lock().unwrap(), acme());
    assert!(!setup.server.has_session().await);
}

#[tokio::test]
async fn a_custom_key_store_is_asked_for_every_verification() {
    let keys: Arc<Mutex<HashMap<String, Vec<DbRecord>>>> = Arc::default();
    let current = || current_tenant().unwrap_or_else(|| "none".into());
    let store = keys.clone();
    let get_jwks = AsyncCallback::from_async(move |()| {
        let found = store.lock().unwrap().get(&current()).cloned();
        async move { Ok(found.unwrap_or_default()) }
    });
    let store = keys.clone();
    let create_jwk = AsyncCallback::from_async(move |mut key: DbRecord| {
        key.insert("id".into(), random(16).into());
        let mut store = store.lock().unwrap();
        store.entry(current()).or_default().push(key.clone());
        async move { Ok(key) }
    });
    let setup = setup(Arc::new(JwtPlugin {
        get_jwks: Some(get_jwks),
        create_jwk: Some(create_jwk),
        ..Default::default()
    }))
    .await;
    let token = setup.issue(tenant("acme")).await;
    setup.issue(tenant("globex")).await;
    assert!(setup.is_active(&token, &tenant("acme")).await);
    assert!(!setup.is_active(&token, &tenant("globex")).await);
}

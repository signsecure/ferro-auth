//! `jwt-verification-errors.test.ts`

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::TestResponse;
use better_auth_core::db::adapter::AdapterAction;
use better_auth_core::types::{AsyncCallback, Plugin};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_plugins_auth::jwt::JwtPlugin;
use chrono::Utc;
use serde_json::{Value, json};

use super::common::http::{closed_origin, serve_json};
use super::common::keys::Key;
use super::common::storage::Watch;
use super::common::*;

const RESOURCE: &str = "https://myapi.example.com";
const ALG_NONE_TOKEN: &str = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.";
const INACTIVE: &str = "{\"active\":false}";

fn sign(key: &Key) -> String {
    let now = Utc::now().timestamp();
    key.sign(json!({
        "sub": "x",
        "azp": "x",
        "iss": ORIGIN,
        "aud": RESOURCE,
        "iat": now,
        "exp": now + 3600,
    }))
}

fn sign_with_unknown_key(kid: &str) -> String {
    sign(&Key::with_kid("EdDSA", kid))
}

fn tamper(token: &str) -> String {
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { "B" } else { "A" };
    format!("{signed}.{first}{}", &signature[1..])
}

fn with_resource(options: OAuthOptions) -> OAuthOptions {
    OAuthOptions {
        resources: vec![RESOURCE.into()],
        enforce_per_client_resources: Some(false),
        ..options
    }
}

fn jwt(remote_url: Option<String>) -> Arc<dyn Plugin> {
    Arc::new(JwtPlugin {
        issuer: Some(ORIGIN.into()),
        remote_url,
        algorithm: Some(better_auth_plugins_auth::jwt::Algorithm::EdDSA),
        ..Default::default()
    })
}

struct Setup {
    server: Server,
    client: Value,
}

async fn setup(plugins: Vec<Arc<dyn Plugin>>) -> Setup {
    let server = Server::with_plugins(plugins).await;
    let client = post_client(&server).await;
    Setup { server, client }
}

async fn post_client(server: &Server) -> Value {
    server
        .admin_client(json!({
            "redirect_uris": [CALLBACK],
            "application_type": "native",
            "token_endpoint_auth_method": "client_secret_post",
            "scope": "openid profile email offline_access",
            "skip_consent": true,
        }))
        .await
}

async fn local() -> Setup {
    setup(vec![jwt(None), provider(with_resource(options()))]).await
}

impl Setup {
    async fn access_token(&self, resource: Option<&str>) -> String {
        let scope = "openid profile email offline_access";
        let grant = self.server.code_for(&self.client, scope, &[]).await;
        let extra: Vec<_> = resource.map(|it| ("resource", it)).into_iter().collect();
        let tokens = self.server.redeem(&self.client, &grant, &extra).await;
        assert!(tokens.is_ok(), "{}", tokens.text());
        text(&tokens.json(), "access_token").to_owned()
    }

    async fn introspect(&self, token: &str) -> TestResponse {
        self.server.introspect(&self.client, token).await
    }

    async fn revoke(&self, token: &str, hint: Option<&str>) -> TestResponse {
        let mut form = vec![("token", token)];
        form.extend(hint.map(|hint| ("token_type_hint", hint)));
        self.server
            .form_as(&self.client, "/oauth2/revoke", &form)
            .await
    }

    async fn userinfo(&self, token: &str) -> TestResponse {
        self.server.userinfo(token).await
    }

    async fn invalid_tokens(&self) -> Vec<(&'static str, String)> {
        let payload = json!({
            "sub": "x",
            "azp": "x",
            "iss": "https://wrong-issuer.example.com",
            "aud": RESOURCE,
        });
        let input = ApiInput::new().body(json!({ "payload": payload }));
        let wrong_issuer = self.server.api("signJWT", input).await.unwrap();
        let valid = self.access_token(Some(RESOURCE)).await;
        vec![
            ("alg:none", ALG_NONE_TOKEN.into()),
            ("tampered signature", tamper(&valid)),
            ("unknown kid", sign_with_unknown_key("unknown-kid")),
            ("wrong issuer", text(&wrong_issuer, "token").into()),
        ]
    }
}

#[tokio::test]
async fn verifies_an_untampered_jwt() {
    let setup = local().await;
    let token = setup.access_token(Some(RESOURCE)).await;
    assert_eq!(token.split('.').count(), 3);
    assert_eq!(setup.introspect(&token).await.json()["active"], true);
    let info = setup.userinfo(&token).await;
    assert!(info.is_ok(), "{}", info.text());
    assert!(info.json()["sub"].is_string());
}

#[tokio::test]
async fn falls_through_to_opaque_tokens() {
    let setup = local().await;
    let token = setup.access_token(None).await;
    assert_ne!(token.split('.').count(), 3);
    assert_eq!(setup.introspect(&token).await.json()["active"], true);
    let info = setup.userinfo(&token).await;
    assert!(info.is_ok(), "{}", info.text());
    assert!(info.json()["sub"].is_string());
}

#[tokio::test]
async fn introspects_invalid_jwts_as_inactive() {
    let setup = local().await;
    for (name, token) in setup.invalid_tokens().await {
        let response = setup.introspect(&token).await;
        assert_eq!(response.status(), 200, "{name}");
        assert_eq!(response.text(), INACTIVE, "{name}");
    }
}

#[tokio::test]
async fn userinfo_rejects_invalid_jwts() {
    let setup = local().await;
    for (name, token) in setup.invalid_tokens().await {
        let response = setup.userinfo(&token).await;
        assert_eq!(response.status(), 401, "{name}");
        assert_eq!(response.json()["error"], "invalid_token", "{name}");
        assert_eq!(
            response.header("www-authenticate"),
            Some("Bearer error=\"invalid_token\", error_description=\"Invalid access token\""),
            "{name}"
        );
    }
}

#[tokio::test]
async fn revocation_answers_invalid_jwts_like_unknown_tokens() {
    let setup = local().await;
    let unknown = setup.revoke("unknown-opaque-token", None).await;
    assert_ne!(unknown.status(), 500);
    for (name, token) in setup.invalid_tokens().await {
        let response = setup.revoke(&token, None).await;
        assert_eq!(response.status(), unknown.status(), "{name}");
        assert_eq!(response.text(), unknown.text(), "{name}");
    }
}

#[tokio::test]
async fn surfaces_a_database_failure_of_the_revocation_audience_check() {
    let watch = Watch::default();
    let mut options = better_auth_core::types::BetterAuthOptions {
        plugins: vec![jwt(None), provider(with_resource(options()))],
        ..Default::default()
    };
    options.database = Some(watch.sqlite(&options).await);
    let server = Server::with(options).await;
    let client = post_client(&server).await;
    let setup = Setup { server, client };
    let token = setup.access_token(Some(RESOURCE)).await;
    watch.fail(|action, model| action == AdapterAction::FindOne && model == "oauthResource");
    assert_eq!(setup.revoke(&token, None).await.status(), 500);
}

#[tokio::test]
async fn answers_jwts_as_unknown_without_the_jwt_plugin() {
    let setup = setup(vec![provider(with_resource(OAuthOptions {
        disable_jwt_plugin: true,
        ..options()
    }))])
    .await;
    let unknown = setup.revoke("unknown-opaque-token", None).await;
    for token in [ALG_NONE_TOKEN.into(), sign_with_unknown_key("any-kid")] {
        assert_eq!(setup.introspect(&token).await.text(), INACTIVE);
        let info = setup.userinfo(&token).await;
        assert_eq!(info.status(), 401);
        assert_eq!(info.json()["error"], "invalid_token");
        let revoked = setup.revoke(&token, None).await;
        assert_eq!(revoked.status(), unknown.status());
        assert_eq!(revoked.text(), unknown.text());
    }
}

#[tokio::test]
async fn validates_and_revokes_opaque_tokens_that_look_like_jwts() {
    let generate = AsyncCallback::from_async(|()| async { Ok(sign_with_unknown_key("custom")) });
    let setup = setup(vec![
        jwt(None),
        provider(with_resource(OAuthOptions {
            generate_opaque_access_token: Some(generate),
            ..options()
        })),
    ])
    .await;
    let token = setup.access_token(None).await;
    assert_eq!(token.split('.').count(), 3);
    assert_eq!(setup.introspect(&token).await.json()["active"], true);
    assert!(setup.userinfo(&token).await.json()["sub"].is_string());
    let revoked = setup.revoke(&token, Some("access_token")).await;
    assert_eq!(revoked.status(), 200, "{}", revoked.text());
    assert_eq!(setup.introspect(&token).await.json()["active"], false);
}

/// A server whose keys are elsewhere.
async fn remote(jwks_url: String) -> Setup {
    setup(vec![
        jwt(Some(jwks_url)),
        provider(with_resource(options())),
    ])
    .await
}

async fn expect_failures(setup: &Setup, token: &str) {
    assert_eq!(setup.introspect(token).await.status(), 500);
    assert_eq!(setup.userinfo(token).await.status(), 500);
    assert_eq!(setup.revoke(token, None).await.status(), 500);
}

#[tokio::test]
async fn surfaces_an_ambiguous_key_set() {
    let key = Key::with_kid("EdDSA", "duplicated-kid");
    let origin = serve_json(json!({ "keys": [key.jwk(), key.jwk()] })).await;
    let setup = remote(format!("{origin}/jwks")).await;
    expect_failures(&setup, &sign(&key)).await;
}

#[tokio::test]
async fn surfaces_an_unreachable_key_set() {
    let setup = remote(format!("{}/jwks", closed_origin().await)).await;
    expect_failures(&setup, &sign_with_unknown_key("remote-kid")).await;
}

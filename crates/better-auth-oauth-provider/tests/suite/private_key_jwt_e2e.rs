//! `private-key-jwt-e2e.test.ts`

use better_auth_core::types::{BetterAuthOptions, TrustedOrigins};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth2::{
    PrivateKeyJwtClientAssertionGetterOptions, TokenEndpointAuth,
    create_private_key_jwt_client_assertion_getter,
};
use better_auth_plugins_web::generic_oauth::GenericOAuthConfig;
use serde_json::{Value, json};

use super::common::http::MockFetch;
use super::common::keys::Key;
use super::common::relying_party::RelyingParty;
use super::common::*;

const PROVIDER: &str = "jwt-assertion-provider";
const RP: &str = "http://localhost:5002";
const JWKS_URI: &str = "https://trusted.example.com/.well-known/jwks.json";

async fn authorization_server(fetch: &MockFetch) -> Server {
    let options = OAuthOptions {
        assertion_max_lifetime: Some(300),
        fetch: fetch.shared(),
        ..options()
    };
    let trusted = strings(&["https://trusted.example.com"]);
    http_server(
        plugins(options),
        BetterAuthOptions {
            trusted_origins: Some(TrustedOrigins::Static(trusted)),
            ..Default::default()
        },
    )
    .await
}

async fn register(server: &Server, keys: Value) -> Value {
    let mut body = json!({
        "redirect_uris": [format!("{RP}/api/auth/callback/{PROVIDER}")],
        "application_type": "native",
        "skip_consent": true,
        "token_endpoint_auth_method": "private_key_jwt",
    });
    let keys = keys.as_object().unwrap().clone();
    body.as_object_mut().unwrap().extend(keys);
    let client = server.admin_client(body).await;
    assert!(client.get("client_secret").is_none());
    client
}

/// Signs in to another app with this server as its OAuth provider.
async fn sign_in(server: &Server, client: &Value, key: &Key) {
    let getter = PrivateKeyJwtClientAssertionGetterOptions {
        private_key_jwk: Some(key.private.clone()),
        kid: Some(key.kid.clone()),
        algorithm: Some("RS256".into()),
        private_key_pem: None,
        expires_in: None,
    };
    let getter = create_private_key_jwt_client_assertion_getter(getter).unwrap();
    let discovery = format!("{}/.well-known/openid-configuration", server.base_url);
    let config = GenericOAuthConfig {
        redirect_uri: Some(format!("{RP}/api/auth/callback/{PROVIDER}")),
        discovery_url: Some(discovery),
        scopes: strings(&["openid", "profile", "email"]),
        pkce: Some(true),
        token_endpoint_auth: Some(TokenEndpointAuth::PrivateKeyJwt {
            get_client_assertion: getter,
        }),
        ..GenericOAuthConfig::new(PROVIDER, text(client, "client_id"))
    };
    let mut rp = RelyingParty::new(config).await;
    let url = &rp.start(PROVIDER).await;
    let endpoint = format!("{}/oauth2/authorize", server.base_url);
    assert!(url.starts_with(&endpoint), "{url}");
    assert!(url.contains(&format!("client_id={}", text(client, "client_id"))));

    let login = Location(server.get(url).await.location().into());
    assert_eq!(login.path(), "/login");
    let user = &server.test_user;
    let body = json!({
        "email": user.email,
        "password": user.password,
        "oauth_query": login.query(),
    });
    let signed_in = server.post("/sign-in/email", body).await.json();
    assert_eq!(signed_in["redirect"], true, "{signed_in}");
    let url = text(&signed_in, "url");
    assert!(url.starts_with(RP), "{url}");

    rp.finish(&Location(url.into())).await;
}

#[tokio::test]
async fn signs_in_with_private_key_jwt() {
    let key = Key::with_kid("RS256", "e2e-key-1");
    let fetch = MockFetch::json(json!({}));
    let server = authorization_server(&fetch).await;
    let client = register(&server, json!({ "jwks": key.jwks() })).await;
    sign_in(&server, &client, &key).await;
}

#[tokio::test]
async fn signs_in_with_the_keys_of_a_trusted_jwks_uri() {
    let key = Key::with_kid("RS256", "e2e-key-1");
    let fetch = MockFetch::json(key.jwks());
    let server = authorization_server(&fetch).await;
    let client = register(&server, json!({ "jwks_uri": JWKS_URI })).await;
    sign_in(&server, &client, &key).await;
    let requests = fetch.requests();
    assert_eq!(requests[0].url.as_str(), JWKS_URI);
    assert_eq!(requests[0].headers["accept"], "application/json");
}

//! `pkce-optional.test.ts`

use better_auth::test_utils::TestResponse;
use better_auth_oauth_provider::types::OAuthOptions;
use serde_json::{Value, json};

use super::common::*;

const REDIRECT_URI: &str = "https://rp.example.com/api/auth/callback/test";
const PUBLIC_NEEDS_PKCE: &str = "pkce is required for public clients";
const OFFLINE_NEEDS_PKCE: &str =
    "pkce or OIDC nonce is required when requesting offline_access scope";

/// A client with a secret, or a public one.
async fn client(server: &Server, method: &str, require_pkce: Option<bool>) -> Value {
    let mut body = json!({
        "redirect_uris": [REDIRECT_URI],
        "application_type": "native",
        "token_endpoint_auth_method": method,
        "skip_consent": true,
    });
    if let Some(required) = require_pkce {
        body["require_pkce"] = required.into();
    }
    server.admin_client(body).await
}

async fn optional() -> (Server, Value) {
    let server = Server::new(options()).await;
    let client = client(&server, "client_secret_post", Some(false)).await;
    (server, client)
}

fn without_pkce(client: &Value, scope: &str) -> Params {
    Params::new(client, scope, "123")
        .set("redirect_uri", REDIRECT_URI)
        .without("code_challenge")
        .without("code_challenge_method")
}

fn with_pkce(client: &Value, scope: &str) -> (String, Params) {
    let (verifier, challenge) = pkce();
    let params = Params::new(client, scope, "123").set("redirect_uri", REDIRECT_URI);
    (verifier, params.set("code_challenge", &challenge))
}

#[track_caller]
fn assert_refused(location: &Location, description: &str) {
    assert_eq!(location.error().as_deref(), Some("invalid_request"));
    let received = location.param("error_description");
    assert_eq!(received.as_deref(), Some(description));
    assert_eq!(location.param("code"), None);
}

#[track_caller]
fn code_of(location: &Location) -> String {
    assert!(location.0.starts_with(REDIRECT_URI), "{location:?}");
    assert_eq!(location.error(), None);
    assert_eq!(location.param("state").as_deref(), Some("123"));
    assert!(!location.has("code_challenge="));
    location.code()
}

async fn redeem(
    server: &Server,
    client: &Value,
    code: &str,
    verifier: Option<&str>,
) -> TestResponse {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT_URI),
    ];
    form.extend(verifier.map(|verifier| ("code_verifier", verifier)));
    server.token_as(client, &form).await
}

#[tokio::test]
async fn requires_pkce_by_default() {
    let server = Server::new(options()).await;
    let confidential = client(&server, "client_secret_post", None).await;
    let public = client(&server, "none", None).await;
    let refused = server.authorize(&without_pkce(&public, "openid")).await;
    assert_refused(&refused, PUBLIC_NEEDS_PKCE);
    let refused = server
        .authorize(&without_pkce(&confidential, "openid"))
        .await;
    assert_refused(&refused, "pkce is required for this client");
    let (_, params) = with_pkce(&confidential, "openid");
    code_of(&server.authorize(&params).await);
}

#[tokio::test]
async fn lets_confidential_clients_opt_out() {
    let (server, client) = optional().await;
    let code = code_of(&server.authorize(&without_pkce(&client, "openid")).await);
    let tokens = assert_ok(&redeem(&server, &client, &code, None).await);
    assert!(tokens["access_token"].is_string() && tokens["id_token"].is_string());
}

#[tokio::test]
async fn follows_the_registration_policy() {
    let server = Server::new(OAuthOptions {
        allow_dynamic_client_registration: true,
        allow_unauthenticated_client_registration: true,
        client_registration_require_pkce: Some(false),
        ..options()
    })
    .await;
    let mut body = json!({ "redirect_uris": [REDIRECT_URI], "application_type": "native" });
    let registered = server.post("/oauth2/register", body.clone()).await;
    assert!(registered.is_ok(), "{}", registered.text());
    let client = registered.json();
    assert!(client["client_secret"].is_string());
    assert_eq!(client["token_endpoint_auth_method"], "client_secret_basic");
    assert_eq!(client["require_pkce"], false);
    let page = server.authorize(&without_pkce(&client, "openid")).await;
    assert_eq!((page.path().as_str(), page.error()), ("/consent", None));
    let accepted = server
        .consent(&page, json!({ "accept": true }))
        .await
        .unwrap();
    let code = code_of(&Location(text(&accepted, "url").to_owned()));
    let tokens = assert_ok(&redeem(&server, &client, &code, None).await);
    assert!(tokens["access_token"].is_string() && tokens["id_token"].is_string());

    body["token_endpoint_auth_method"] = "none".into();
    let public = server.post("/oauth2/register", body).await.json();
    assert_eq!(public["token_endpoint_auth_method"], "none");
    assert_eq!(public.get("public"), None);
    let refused = server.authorize(&without_pkce(&public, "openid")).await;
    assert_refused(&refused, PUBLIC_NEEDS_PKCE);
}

#[tokio::test]
async fn binds_offline_access_to_pkce_or_a_nonce() {
    let (server, client) = optional().await;
    let scope = "openid offline_access";
    let refused = server.authorize(&without_pkce(&client, scope)).await;
    assert_refused(&refused, OFFLINE_NEEDS_PKCE);
    let params = without_pkce(&client, "offline_access").set("nonce", "unused-without-openid");
    assert_refused(&server.authorize(&params).await, OFFLINE_NEEDS_PKCE);

    let nonce = "offline-access-nonce";
    let params = without_pkce(&client, scope).set("nonce", nonce);
    let code = code_of(&server.authorize(&params).await);
    let tokens = assert_ok(&redeem(&server, &client, &code, None).await);
    assert!(tokens["refresh_token"].is_string());
    assert_eq!(claims(text(&tokens, "id_token"))["nonce"], nonce);

    let (verifier, params) = with_pkce(&client, scope);
    let code = code_of(&server.authorize(&params).await);
    let tokens = assert_ok(&redeem(&server, &client, &code, Some(&verifier)).await);
    assert!(tokens["access_token"].is_string() && tokens["refresh_token"].is_string());
}

#[tokio::test]
async fn needs_the_verifier_exactly_when_there_was_a_challenge() {
    let (server, client) = optional().await;
    let (_, params) = with_pkce(&client, "openid");
    let code = code_of(&server.authorize(&params).await);
    let response = redeem(&server, &client, &code, None).await;
    let description = assert_error(&response, 400, "invalid_request");
    let expected = "code_verifier required because PKCE was used in authorization";
    assert!(description.contains(expected), "{description}");

    let wrong = random(64);
    let code = code_of(&server.authorize(&without_pkce(&client, "openid")).await);
    let response = redeem(&server, &client, &code, Some(&wrong)).await;
    let description = assert_error(&response, 400, "invalid_request");
    let expected = "code_verifier provided but PKCE was not used in authorization";
    assert!(description.contains(expected), "{description}");

    let (_, params) = with_pkce(&client, "openid");
    let code = code_of(&server.authorize(&params).await);
    let response = redeem(&server, &client, &code, Some(&wrong)).await;
    let description = assert_error(&response, 400, "invalid_grant");
    assert!(
        description.contains("code verification failed"),
        "{description}"
    );
}

#[tokio::test]
async fn lets_only_administrators_change_the_requirement() {
    let server = Server::new(OAuthOptions {
        allow_dynamic_client_registration: true,
        ..options()
    })
    .await;
    for required in [false, true] {
        let created = client(&server, "client_secret_post", Some(required)).await;
        assert_eq!(created["require_pkce"], required);
    }
    let body = json!({
        "redirect_uris": [REDIRECT_URI],
        "application_type": "native",
        "token_endpoint_auth_method": "client_secret_post",
        "require_pkce": false,
    });
    for path in ["/oauth2/register", "/oauth2/create-client"] {
        let request = server.post(path, body.clone());
        let response = request.headers(&server.headers()).await;
        assert!(response.is_ok(), "{path}: {}", response.text());
        let created = response.json();
        assert_ne!(created["require_pkce"], true);
        let refused = server.authorize(&without_pkce(&created, "openid")).await;
        assert_refused(&refused, "pkce is required for this client");
    }
}

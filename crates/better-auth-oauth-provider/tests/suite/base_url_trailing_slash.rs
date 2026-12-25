//! `base-url-trailing-slash.test.ts`

use better_auth::api::ApiInput;
use better_auth_core::types::BetterAuthOptions;
use better_auth_oauth2::CLIENT_ASSERTION_TYPE;
use serde_json::{Value, json};

use super::common::keys::Key;
use super::common::*;

const SLASHED: &str = "http://localhost:3000/api/auth/";

async fn server(base_url: &str, issuer: Option<&str>) -> Server {
    Server::with(BetterAuthOptions {
        base_url: Some(base_url.into()),
        plugins: match issuer {
            Some(issuer) => plugins_for(options(), issuer),
            None => plugins(options()),
        },
        ..Default::default()
    })
    .await
}

#[tokio::test]
async fn advertises_endpoint_urls_that_route() {
    let server = server(SLASHED, None).await;
    let metadata = server
        .api("getOAuthServerConfig", ApiInput::new())
        .await
        .unwrap();
    for name in [
        "authorization_endpoint",
        "token_endpoint",
        "introspection_endpoint",
        "revocation_endpoint",
    ] {
        let url = text(&metadata, name);
        assert!(!url.trim_start_matches("http://").contains("//"), "{url}");
    }
    let form = [("grant_type", "client_credentials")];
    let response = server.form(text(&metadata, "token_endpoint"), &form).await;
    assert_ne!(response.status(), 404);
}

#[tokio::test]
async fn accepts_a_client_assertion_for_the_advertised_token_endpoint() {
    let server = server(SLASHED, None).await;
    let key = Key::new("RS256");
    let client = server
        .admin_client(json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "grant_types": ["client_credentials"],
            "scope": "openid",
            "jwks": key.jwks(),
        }))
        .await;
    let metadata = server
        .api("getOAuthServerConfig", ApiInput::new())
        .await
        .unwrap();
    let endpoint = text(&metadata, "token_endpoint");
    let assertion = key.assertion(text(&client, "client_id"), endpoint);
    let form = [
        ("grant_type", "client_credentials"),
        ("scope", "openid"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", &assertion),
    ];
    let response = server.form(endpoint, &form).await;
    // The client authenticates, but may not request this scope for itself.
    assert_eq!(response.status(), 400);
    assert_eq!(response.json()["error"], "unauthorized_client");
}

async fn issue_id_token(server: &Server) -> (String, Value, Value) {
    let redirect_uri = "https://rp.example.test/callback";
    let client = server
        .admin_client(json!({
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "client_secret_post",
            "skip_consent": true,
            "enable_end_session": true,
        }))
        .await;
    let metadata = server
        .api("getOpenIdConfig", ApiInput::new())
        .await
        .unwrap();
    let (verifier, challenge) = pkce();
    let params = Params::new(&client, "openid", "state")
        .set("redirect_uri", redirect_uri)
        .set("code_challenge", &challenge);
    let url = format!("{}?{}", text(&metadata, "authorization_endpoint"), params.0);
    let response = server.get(&url).headers(&server.headers()).await;
    let code = Location(response.location().into()).code();
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("code_verifier", &verifier),
        ("redirect_uri", redirect_uri),
    ];
    let tokens = server
        .form_as(&client, text(&metadata, "token_endpoint"), &form)
        .await;
    assert_eq!(tokens.status(), 200, "{}", tokens.text());
    (
        text(&tokens.json(), "id_token").to_owned(),
        client,
        metadata,
    )
}

async fn end_session(
    server: &Server,
    metadata: &Value,
    hint: &str,
) -> better_auth::test_utils::TestResponse {
    server
        .get(text(metadata, "end_session_endpoint"))
        .query("id_token_hint", hint)
        .headers(&server.headers())
        .await
}

#[tokio::test]
async fn accepts_a_hint_it_issued_with_a_slash_in_the_base_url() {
    let server = server(SLASHED, None).await;
    let (id_token, _, metadata) = issue_id_token(&server).await;
    assert_eq!(claims(&id_token)["iss"], SLASHED);
    assert_eq!(metadata["issuer"], ISSUER);
    assert_eq!(
        end_session(&server, &metadata, &id_token).await.status(),
        200
    );
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn accepts_a_hint_it_issued_with_a_slash_in_the_jwt_issuer() {
    let server = server(ISSUER, Some(SLASHED)).await;
    let (id_token, _, metadata) = issue_id_token(&server).await;
    assert_eq!(claims(&id_token)["iss"], SLASHED);
    assert_eq!(
        end_session(&server, &metadata, &id_token).await.status(),
        200
    );
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn rejects_a_hint_with_a_foreign_issuer() {
    let server = server(SLASHED, None).await;
    let (id_token, client, metadata) = issue_id_token(&server).await;
    let issued = claims(&id_token);
    let payload = json!({
        "iss": "https://other.example.test/api/auth/",
        "aud": client["client_id"],
        "sub": issued["sub"],
        "sid": issued["sid"],
    });
    let signed = server
        .api(
            "signJWT",
            ApiInput::new().body(json!({ "payload": payload })),
        )
        .await
        .unwrap();
    let response = end_session(&server, &metadata, text(&signed, "token")).await;
    assert_eq!(response.status(), 401);
    assert_eq!(response.json()["error"], "invalid_token");
    assert!(server.has_session().await);
}

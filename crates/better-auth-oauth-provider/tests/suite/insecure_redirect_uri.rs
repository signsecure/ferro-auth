//! `insecure-redirect-uri.test.ts`

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use better_auth::test_utils::{TestResponse, cookie_setter};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions, Callback};
use better_auth_oauth_provider::types::{OAuthOptions, RedirectUriInput, UrlPredicate};
use futures::FutureExt;
use serde_json::{Value, json};
use url::Url;

use super::common::*;

const LAN_CALLBACK: &str = "http://192.168.1.50:8000/auth/callback";
const LAN_LOGOUT: &str = "http://192.168.1.50:8000/logged-out";
const RP_CALLBACK: &str = "https://rp.example.com/callback";
const LOCALHOST_CALLBACK: &str = "http://localhost:5173/auth/callback";

fn predicate(allows: impl Fn(&Url) -> bool + Send + Sync + 'static) -> Option<UrlPredicate> {
    Some(Callback(Arc::new(allows)))
}

fn is_lan(url: &Url) -> bool {
    url.origin().ascii_serialization() == "http://192.168.1.50:8000"
}

async fn server(allow: Option<UrlPredicate>) -> Server {
    Server::new(OAuthOptions {
        allow_insecure_redirect_uri: allow,
        ..options()
    })
    .await
}

async fn create(server: &Server, body: Value) -> Result<Value, Failure> {
    let mut client = json!({
        "token_endpoint_auth_method": "none",
        "skip_consent": true,
        "enable_end_session": true,
    });
    let body = body.as_object().unwrap().clone();
    client.as_object_mut().unwrap().extend(body);
    server.as_user("adminCreateOAuthClient", client).await
}

async fn register(server: &Server, redirect_uri: &str) -> Value {
    create(server, json!({ "redirect_uris": [redirect_uri] }))
        .await
        .unwrap()
}

async fn authorize(server: &Server, client: &Value, redirect_uri: &str) -> (Location, String) {
    let (verifier, challenge) = pkce();
    let params = Params::new(client, "openid", "state")
        .set("redirect_uri", redirect_uri)
        .set("code_challenge", &challenge);
    (server.authorize(&params).await, verifier)
}

async fn exchange(
    server: &Server,
    client: &Value,
    redirect_uri: &str,
    (location, verifier): &(Location, String),
) -> Value {
    let form = [
        ("grant_type", "authorization_code"),
        ("code", &location.code()),
        ("code_verifier", verifier),
        ("redirect_uri", redirect_uri),
    ];
    let response = server.token_as(client, &form).await;
    assert_eq!(response.status(), 200, "{}", response.text());
    response.json()
}

async fn end_session(server: &Server, client: &Value, redirect_uri: &str) -> TestResponse {
    server
        .get("/oauth2/end-session")
        .query("client_id", text(client, "client_id"))
        .query("post_logout_redirect_uri", redirect_uri)
        .headers(&server.headers())
        .header("accept", "text/html")
        .await
}

async fn change(server: &Server, client: &Value, update: Value) {
    let matching = [("clientId", text(client, "client_id"))];
    server.update("oauthClient", &matching, update).await;
}

fn expect_server_error(location: &Location, error: &str) {
    assert_eq!(location.base(), format!("{ISSUER}/error"));
    assert_eq!(location.error().as_deref(), Some(error));
}

#[tokio::test]
async fn rejects_a_non_loopback_http_uri_at_registration() {
    let server = server(None).await;
    let created = create(&server, json!({ "redirect_uris": [LAN_CALLBACK] })).await;
    assert!(created.is_err());
}

#[tokio::test]
async fn does_not_redirect_to_a_registered_uri_the_policy_rejects() {
    let server = server(None).await;
    let client = register(&server, RP_CALLBACK).await;
    change(&server, &client, json!({ "redirectUris": [LAN_CALLBACK] })).await;
    let (location, _) = authorize(&server, &client, LAN_CALLBACK).await;
    expect_server_error(&location, "invalid_request");
}

#[tokio::test]
async fn accepts_an_http_uri_the_predicate_allows() {
    let server = server(predicate(is_lan)).await;
    let client = register(&server, LAN_CALLBACK).await;
    let grant = authorize(&server, &client, LAN_CALLBACK).await;
    assert_eq!(grant.0.base(), LAN_CALLBACK);
    let tokens = exchange(&server, &client, LAN_CALLBACK, &grant).await;
    assert!(tokens["id_token"].is_string());
}

#[tokio::test]
async fn rejects_an_http_origin_the_predicate_does_not_allow() {
    let server = server(predicate(is_lan)).await;
    for client in [
        json!({ "redirect_uris": ["http://10.0.0.5:8000/callback"] }),
        json!({
            "redirect_uris": [RP_CALLBACK],
            "post_logout_redirect_uris": ["http://10.0.0.5:8000/logged-out"],
        }),
    ] {
        assert!(create(&server, client).await.is_err());
    }
}

/// A predicate can only fail by panicking.
#[tokio::test]
async fn fails_closed_when_the_predicate_panics() {
    let server = server(predicate(|_| panic!("policy unavailable"))).await;
    let client = create(&server, json!({ "redirect_uris": [LAN_CALLBACK] }));
    let created = std::panic::AssertUnwindSafe(client).catch_unwind().await;
    assert!(created.is_err());
    assert!(server.records("oauthClient").await.is_empty());
}

fn lan_client() -> Value {
    json!({
        "redirect_uris": [LAN_CALLBACK],
        "post_logout_redirect_uris": [LAN_LOGOUT],
    })
}

#[tokio::test]
async fn accepts_an_http_post_logout_uri_the_predicate_allows() {
    let server = server(predicate(is_lan)).await;
    let client = create(&server, lan_client()).await.unwrap();
    let response = end_session(&server, &client, LAN_LOGOUT).await;
    assert_eq!(response.status(), 200);
    assert!(response.text().contains("data-oidc-logout-confirmation"));
}

#[tokio::test]
async fn rejects_a_registered_post_logout_uri_the_policy_rejects() {
    let server = server(None).await;
    let client = register(&server, RP_CALLBACK).await;
    change(
        &server,
        &client,
        json!({ "postLogoutRedirectUris": [LAN_LOGOUT] }),
    )
    .await;
    let response = end_session(&server, &client, LAN_LOGOUT).await;
    assert_eq!(response.status(), 400);
}

#[tokio::test]
async fn rejects_credentials_in_a_post_logout_uri() {
    let server = server(predicate(is_lan)).await;
    for uri in [
        "http://user:pass@192.168.1.50:8000/logged-out",
        "http://user:pass@localhost:8000/logged-out",
        "https://user:pass@rp.example.com/logged-out",
    ] {
        let client = json!({
            "redirect_uris": [LAN_CALLBACK],
            "post_logout_redirect_uris": [uri],
        });
        let error = create(&server, client).await.unwrap_err();
        assert_eq!(error.error(), "invalid_redirect_uri", "{uri}");
    }
}

#[tokio::test]
async fn reports_a_rejected_post_logout_uri_as_invalid_redirect_uri() {
    let server = server(None).await;
    let client = json!({
        "redirect_uris": [RP_CALLBACK],
        "post_logout_redirect_uris": [LAN_LOGOUT],
    });
    let error = create(&server, client).await.unwrap_err();
    assert_eq!(error.error(), "invalid_redirect_uri");
}

#[tokio::test]
async fn keeps_the_exact_loopback_host_rule_for_native_clients() {
    let is_loopback = |url: &Url| url.origin().ascii_serialization() == "http://127.0.0.1";
    let server = server(predicate(is_loopback)).await;
    let client = json!({
        "redirect_uris": ["http://127.1/callback"],
        "application_type": "native",
    });
    assert!(create(&server, client).await.is_err());
}

#[tokio::test]
async fn does_not_redirect_once_the_predicate_stops_allowing_it() {
    let allowed = Arc::new(AtomicBool::new(true));
    let is_allowed = allowed.clone();
    let allow = predicate(move |url| is_allowed.load(Ordering::SeqCst) && is_lan(url));
    let server = server(allow).await;
    let client = create(&server, lan_client()).await.unwrap();
    let confirmation = end_session(&server, &client, LAN_LOGOUT).await;
    assert_eq!(confirmation.status(), 200);
    allowed.store(false, Ordering::SeqCst);
    let mut headers = server.headers();
    cookie_setter(&mut headers, &confirmation);
    let completed = server
        .request(::http::Method::POST, "/oauth2/end-session/confirm")
        .headers(&headers)
        .header("accept", "text/html")
        .header("origin", ORIGIN)
        .body("application/x-www-form-urlencoded", "action=confirm")
        .await;
    assert_eq!(completed.status(), 200);
    assert_eq!(completed.header("location"), None);
    let message = "The requested post-logout redirect was not registered.";
    assert!(completed.text().contains(message));
}

fn web_client() -> Value {
    json!({ "redirect_uris": [LOCALHOST_CALLBACK], "application_type": "web" })
}

#[tokio::test]
async fn rejects_a_localhost_uri_of_a_web_client() {
    let server = server(None).await;
    assert!(create(&server, web_client()).await.is_err());
}

fn is_localhost(url: &Url) -> bool {
    url.host_str() == Some("localhost")
}

#[tokio::test]
async fn accepts_a_localhost_uri_of_a_web_client_the_predicate_allows() {
    let server = server(predicate(is_localhost)).await;
    let client = create(&server, web_client()).await.unwrap();
    assert_eq!(client["redirect_uris"], json!([LOCALHOST_CALLBACK]));
    let (location, _) = authorize(&server, &client, LOCALHOST_CALLBACK).await;
    assert_eq!(location.base(), LOCALHOST_CALLBACK);
    assert!(!location.code().is_empty());
}

#[tokio::test]
async fn rejects_a_changed_port_for_a_web_client() {
    let server = server(predicate(is_localhost)).await;
    let client = create(&server, web_client()).await.unwrap();
    let (location, _) = authorize(&server, &client, "http://localhost:9999/auth/callback").await;
    assert_eq!(location.base(), format!("{ISSUER}/error"));
    assert_eq!(location.param("code"), None);
}

#[tokio::test]
async fn rejects_a_stored_localhost_uri_of_a_web_client() {
    let server = server(None).await;
    let client = register(&server, RP_CALLBACK).await;
    change(
        &server,
        &client,
        json!({ "redirectUris": [LOCALHOST_CALLBACK] }),
    )
    .await;
    let (location, _) = authorize(&server, &client, LOCALHOST_CALLBACK).await;
    expect_server_error(&location, "invalid_request");
}

#[tokio::test]
async fn uses_the_configured_http_issuer() {
    let server = Server::with(BetterAuthOptions {
        base_url: Some("http://10.0.0.5:3000".into()),
        plugins: plugins(options()),
        ..Default::default()
    })
    .await;
    let issuer = "http://10.0.0.5:3000/api/auth";
    let client = register(&server, RP_CALLBACK).await;
    let discovery = server
        .api("getOpenIdConfig", Default::default())
        .await
        .unwrap();
    let grant = authorize(&server, &client, RP_CALLBACK).await;
    let tokens = exchange(&server, &client, RP_CALLBACK, &grant).await;
    assert_eq!(discovery["issuer"], issuer);
    assert_eq!(grant.0.param("iss").as_deref(), Some(issuer));
    assert_eq!(claims(text(&tokens, "id_token"))["iss"], issuer);
}

// Denied consent.

async fn start_consent(server: &Server, redirect_uri: &str) -> (Value, Location) {
    let client = json!({ "redirect_uris": [redirect_uri], "skip_consent": false });
    let client = create(server, client).await.unwrap();
    let (location, _) = authorize(server, &client, redirect_uri).await;
    assert_eq!(location.path(), "/consent");
    (client, location)
}

async fn deny(server: &Server, page: &Location) -> Location {
    let denied = server
        .consent(page, json!({ "accept": false }))
        .await
        .unwrap();
    assert_eq!(denied["redirect"], true);
    Location(text(&denied, "url").into())
}

#[tokio::test]
async fn redirects_the_denial_to_the_registered_uri() {
    let server = server(None).await;
    let (_, page) = start_consent(&server, RP_CALLBACK).await;
    let location = deny(&server, &page).await;
    assert_eq!(location.base(), RP_CALLBACK);
    assert_eq!(location.error().unwrap(), "access_denied");
    assert_eq!(location.param("state").unwrap(), "state");
    assert_eq!(location.param("iss").unwrap(), ISSUER);
}

#[tokio::test]
async fn shows_the_error_page_once_the_predicate_no_longer_allows_the_uri() {
    let allowed = Arc::new(AtomicBool::new(true));
    let is_allowed = allowed.clone();
    let allow = predicate(move |url| is_allowed.load(Ordering::SeqCst) && is_lan(url));
    let server = server(allow).await;
    let (_, page) = start_consent(&server, LAN_CALLBACK).await;
    allowed.store(false, Ordering::SeqCst);
    expect_server_error(&deny(&server, &page).await, "access_denied");
}

#[tokio::test]
async fn redirects_the_denial_to_an_http_uri_the_policy_allows() {
    let server = server(predicate(is_lan)).await;
    let (_, page) = start_consent(&server, LAN_CALLBACK).await;
    let location = deny(&server, &page).await;
    assert_eq!(location.base(), LAN_CALLBACK);
    assert_eq!(location.error().unwrap(), "access_denied");
}

#[tokio::test]
async fn shows_the_error_page_once_the_validator_rejects_the_uri() {
    let accepts = Arc::new(AtomicBool::new(true));
    let is_accepted = accepts.clone();
    let server = Server::new(OAuthOptions {
        validate_redirect_uri: Some(AsyncCallback::from_async(move |it: RedirectUriInput| {
            let accepted = is_accepted.load(Ordering::SeqCst) && it.default_result;
            async move { Ok(accepted) }
        })),
        ..options()
    })
    .await;
    let (_, page) = start_consent(&server, RP_CALLBACK).await;
    accepts.store(false, Ordering::SeqCst);
    expect_server_error(&deny(&server, &page).await, "access_denied");
}

#[tokio::test]
async fn shows_the_error_page_once_the_client_changed() {
    for update in [
        json!({ "disabled": true }),
        json!({ "redirectUris": ["https://rp.example.com/other"] }),
    ] {
        let server = server(None).await;
        let (client, page) = start_consent(&server, RP_CALLBACK).await;
        change(&server, &client, update).await;
        expect_server_error(&deny(&server, &page).await, "access_denied");
    }
}

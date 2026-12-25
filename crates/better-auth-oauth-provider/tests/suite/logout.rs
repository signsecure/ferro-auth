//! `logout.test.ts`

use ::http::{HeaderMap, HeaderValue, Method, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth::api::ApiInput;
use better_auth::test_utils::{TestResponse, cookie_setter};
use better_auth_core::db::adapter::AdapterAction;
use better_auth_core::types::{AdvancedOptions, BetterAuthOptions, Plugin};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth2::{Jwk, JwtHeader, SigningKeyMaterial, sign_jws};
use chrono::Utc;
use serde_json::{Value, json};
use std::sync::Arc;

use super::common::storage::Watch;
use super::common::*;

const SCOPE: &str = "openid email profile offline_access";
const LOGOUT_URI: &str = "http://localhost:5000/api/auth/callback/logout";
const END_SESSION: &str = "/oauth2/end-session";
const CONFIRM: &str = "/oauth2/end-session/confirm";
const ASKS: &str = "data-oidc-logout-confirmation";
const LOGGED_OUT: &str = "data-oidc-logout-state=\"logged-out\"";

fn plugins() -> Vec<Arc<dyn Plugin>> {
    super::common::plugins(OAuthOptions {
        allow_dynamic_client_registration: true,
        ..options()
    })
}

/// A server that checks origins, the way a browser at the server sees it.
async fn setup() -> (Server, Value) {
    let mut server = Server::with(BetterAuthOptions {
        advanced: AdvancedOptions {
            disable_origin_check: Some(false),
            ..Default::default()
        },
        plugins: plugins(),
        ..Default::default()
    })
    .await;
    let origin = HeaderValue::from_static(ORIGIN);
    server.user.headers.insert(header::ORIGIN, origin);
    let client = client(&server, json!({ "enable_end_session": true })).await;
    (server, client)
}

async fn client(server: &Server, extra: Value) -> Value {
    let mut body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "token_endpoint_auth_method": "client_secret_post",
        "skip_consent": true,
    });
    let fields = body.as_object_mut().unwrap();
    fields.extend(extra.as_object().unwrap().clone());
    server.admin_client(body).await
}

async fn redirect_client(server: &Server) -> Value {
    let extra = json!({
        "enable_end_session": true,
        "post_logout_redirect_uris": [LOGOUT_URI],
    });
    client(server, extra).await
}

async fn id_token(server: &Server, client: &Value) -> String {
    let tokens = server.tokens(client, SCOPE, &[]).await;
    text(&tokens, "id_token").to_owned()
}

/// Opens the endpoint in the browser of the user.
async fn open(server: &Server, query: &[(&str, &str)]) -> TestResponse {
    let request = server.get(END_SESSION).headers(&server.headers());
    let request = request.header("accept", "text/html");
    let query = query.iter();
    query
        .fold(request, |request, (name, value)| request.query(name, value))
        .await
}

/// Posts a form with the browser of the user.
async fn post(server: &Server, path: &str, form: &[(&str, &str)]) -> TestResponse {
    let mut headers = server.headers();
    headers.insert(header::ACCEPT, HeaderValue::from_static("text/html"));
    server.form_with(path, &headers, form).await
}

async fn confirm(server: &Server) -> TestResponse {
    post(server, CONFIRM, &[("action", "confirm")]).await
}

/// Calls the endpoint without a browser.
async fn call(server: &Server, query: &[(&str, &str)]) -> TestResponse {
    let request = server.get(END_SESSION).header("accept", "application/json");
    let query = query.iter();
    query
        .fold(request, |request, (name, value)| request.query(name, value))
        .await
}

fn keep_cookies(server: &mut Server, response: &TestResponse) {
    cookie_setter(&mut server.user.headers, response);
}

#[track_caller]
fn assert_page(response: &TestResponse, contains: &str) {
    assert_eq!(response.status(), 200, "{}", response.text());
    assert_eq!(response.header("location"), None);
    assert_eq!(response.header("cache-control"), Some("no-store"));
    let body = response.text();
    assert!(body.contains(contains), "{body}");
    let policy = response.header("content-security-policy").unwrap();
    // The confirmation may redirect the form elsewhere.
    let expected = match contains == ASKS {
        true => "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        false => "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    };
    assert_eq!(policy, expected);
}

#[track_caller]
fn assert_client_error(response: &TestResponse) {
    let status = response.status();
    assert!(
        (400..500).contains(&status),
        "{status}: {}",
        response.text()
    );
}

#[tokio::test]
async fn refuses_unusable_hints() {
    let (server, client) = setup().await;
    let unsecured = |claims: Value| {
        use base64::Engine;
        let encode = |value: Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string())
        };
        format!("{}.{}.", encode(json!({ "alg": "none" })), encode(claims))
    };
    let unsigned = unsecured(json!({
        "sid": "not-a-session",
        "iss": ORIGIN,
        "aud": client["client_id"],
    }));
    let token = id_token(&server, &client).await;
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { "B" } else { "A" };
    let tampered = format!("{signed}.{first}{}", &signature[1..]);
    for hint in ["", &unsigned, &tampered] {
        assert_client_error(&call(&server, &[("id_token_hint", hint)]).await);
        assert!(server.has_session().await);
    }
}

#[tokio::test]
async fn asks_before_it_logs_out_without_a_hint() {
    let (mut server, _) = setup().await;
    let page = open(&server, &[]).await;
    assert_page(&page, ASKS);
    let body = page.text();
    assert!(body.contains("Confirm logout"));
    assert!(body.contains("<form method=\"post\" data-oidc-logout-confirmation"));
    assert!(body.contains("name=\"action\" value=\"confirm\""));
    assert!(server.has_session().await);

    keep_cookies(&mut server, &page);
    let done = confirm(&server).await;
    assert_page(&done, LOGGED_OUT);
    assert!(done.text().contains("Logged out"));
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn asks_for_posts_and_states_and_redirects_too() {
    let (server, _) = setup().await;
    let state = [("state", "opaque-state")];
    let redirect = [("post_logout_redirect_uri", LOGOUT_URI)];
    for response in [
        post(&server, END_SESSION, &[]).await,
        open(&server, &state).await,
        open(&server, &redirect).await,
    ] {
        assert_page(&response, ASKS);
        assert!(!response.text().contains("opaque-state"));
        assert!(server.has_session().await);
    }
}

#[tokio::test]
async fn confirms_a_post_whose_navigation_omits_the_session_cookie() {
    let (mut server, _) = setup().await;
    let foreign = headers(&[("accept", "text/html"), ("origin", "https://rp.example")]);
    let page = server.form_with(END_SESSION, &foreign, &[]).await;
    assert_page(&page, ASKS);
    assert!(!page.text().contains(LOGGED_OUT));
    assert!(server.has_session().await);
    keep_cookies(&mut server, &page);
    assert_page(&confirm(&server).await, LOGGED_OUT);
    assert!(!server.has_session().await);
}

/// The cookie that remembers what a page asked for.
fn confirmation_cookie(response: &TestResponse) -> (String, String) {
    let cookies = response.cookies();
    let mut cookies = cookies.into_iter();
    let found = cookies.find(|(name, _)| name.ends_with(".oauth_logout_confirmation"));
    let (name, cookie) = found.expect("the confirmation cookie is set");
    (name, cookie.value)
}

#[tokio::test]
async fn refuses_missing_tampered_and_foreign_confirmations() {
    let (mut server, _) = setup().await;
    let page = open(&server, &[]).await;
    assert_page(&page, ASKS);
    let assert_refused = |response: &TestResponse| {
        assert_client_error(response);
        assert_eq!(response.header("cache-control"), Some("no-store"));
        let policy = response.header("content-security-policy").unwrap();
        assert!(policy.contains("form-action 'self'"), "{policy}");
    };
    assert_refused(&confirm(&server).await);
    assert!(server.has_session().await);

    let (name, value) = confirmation_cookie(&page);
    server.user.set_cookie(&name, "tampered");
    assert_refused(&confirm(&server).await);
    assert!(server.has_session().await);

    let mut other = server.sign_in().await;
    other.set_cookie(&name, &value);
    other
        .headers
        .insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    let first = std::mem::replace(&mut server.user, other);
    assert_refused(&confirm(&server).await);
    assert!(server.has_session().await);
    server.user = first;
    assert!(server.has_session().await);
}

#[tokio::test]
async fn refuses_confirmations_of_other_origins() {
    let (mut server, _) = setup().await;
    let page = open(&server, &[]).await;
    keep_cookies(&mut server, &page);
    let mut headers = server.headers();
    let attacker = HeaderValue::from_static("https://attacker.example");
    headers.insert(header::ORIGIN, attacker);
    let form = [("action", "confirm")];
    let response = server.form_with(CONFIRM, &headers, &form).await;
    assert_eq!(response.status(), 403);
    assert!(server.has_session().await);
}

#[tokio::test]
async fn redirects_after_a_confirmation_for_a_known_client() {
    let (mut server, _) = setup().await;
    let client = redirect_client(&server).await;
    let id = text(&client, "client_id");
    let query = [
        ("client_id", id),
        ("post_logout_redirect_uri", LOGOUT_URI),
        ("state", "confirmed-state"),
    ];
    let page = open(&server, &query).await;
    assert_page(&page, ASKS);
    keep_cookies(&mut server, &page);
    let done = confirm(&server).await;
    assert_eq!(done.status(), 302);
    let expected = format!("{LOGOUT_URI}?state=confirmed-state");
    assert_eq!(done.location(), expected);
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn checks_the_redirect_again_at_the_confirmation() {
    let (mut server, _) = setup().await;
    let client = redirect_client(&server).await;
    let id = text(&client, "client_id");
    let query = [
        ("client_id", id),
        ("post_logout_redirect_uri", LOGOUT_URI),
        ("state", "stale-registration-state"),
    ];
    let page = open(&server, &query).await;
    assert_page(&page, ASKS);
    keep_cookies(&mut server, &page);
    let update = json!({ "postLogoutRedirectUris": [] });
    server
        .update("oauthClient", &[("clientId", id)], update)
        .await;
    let done = confirm(&server).await;
    assert_page(&done, LOGGED_OUT);
    let body = done.text();
    assert!(body.contains("The requested post-logout redirect was not registered."));
    assert!(!body.contains("stale-registration-state"));
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn offers_a_confirmation_for_an_invalid_hint() {
    let (server, _) = setup().await;
    let query = [
        ("id_token_hint", "not-a-jwt"),
        ("post_logout_redirect_uri", "https://evil.example/logout"),
    ];
    let page = open(&server, &query).await;
    assert_page(&page, ASKS);
    assert!(!page.text().contains("evil.example"));
    assert!(server.has_session().await);
}

#[tokio::test]
async fn looks_up_no_client_for_an_ambiguous_audience() {
    use base64::Engine;
    let (server, watch) = Server::watched_with(plugins()).await;
    let audiences: Vec<_> = (0..100).map(|it| format!("unknown-client-{it}")).collect();
    let claims = json!({
        "sid": "not-a-session",
        "sub": "test-user",
        "iss": ORIGIN,
        "aud": audiences,
    });
    let encode =
        |value: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
    let hint = format!("{}.{}.", encode(json!({ "alg": "none" })), encode(claims));
    watch.clear();
    assert_page(&open(&server, &[("id_token_hint", &hint)]).await, ASKS);
    assert_eq!(watch.count(AdapterAction::FindOne, "oauthClient"), 0);
}

#[tokio::test]
async fn finds_the_client_of_a_hint_with_several_audiences() {
    let (server, client) = setup().await;
    let mut payload = claims(&id_token(&server, &client).await);
    payload["aud"] = json!([client["client_id"], "https://other-audience.example"]);
    payload["azp"] = client["client_id"].clone();
    let input = ApiInput::new().body(json!({ "payload": payload }));
    let hint = server.api("signJWT", input).await.unwrap();
    let response = open(&server, &[("id_token_hint", text(&hint, "token"))]).await;
    assert_page(&response, LOGGED_OUT);
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn ignores_the_logout_permission_at_registration() {
    let (server, _) = setup().await;
    let body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "post_logout_redirect_uris": [LOGOUT_URI],
        "enable_end_session": true,
    });
    let request = server.post("/oauth2/register", body);
    let response = request.headers(&server.headers()).await;
    assert_eq!(response.status(), 201, "{}", response.text());
    let client = response.json();
    assert!(client["client_id"].is_string() && client["client_secret"].is_string());
    assert_eq!(client["user_id"], server.user_id());
    assert_eq!(client["redirect_uris"], json!([CALLBACK]));
    assert_eq!(client["post_logout_redirect_uris"], json!([LOGOUT_URI]));
    assert_eq!(client.get("enable_end_session"), None);
}

#[tokio::test]
async fn refuses_clients_without_the_permission() {
    let (server, _) = setup().await;
    let client = client(&server, json!({})).await;
    assert_eq!(client.get("enable_end_session"), None);
    let tokens = server.tokens(&client, SCOPE, &[]).await;
    assert_eq!(tokens["scope"], SCOPE);
    assert!(tokens["access_token"].is_string() && tokens["refresh_token"].is_string());
    let hint = text(&tokens, "id_token");
    assert_eq!(claims(hint).get("sid"), None);
    assert_eq!(
        call(&server, &[("id_token_hint", hint)]).await.status(),
        401
    );
    assert!(server.has_session().await);
}

#[tokio::test]
async fn logs_out_for_a_valid_hint() {
    let (mut server, client) = setup().await;
    for transport in ["query", "form", "direct"] {
        server.user = server.sign_in().await;
        let origin = HeaderValue::from_static(ORIGIN);
        server.user.headers.insert(header::ORIGIN, origin);
        let hint = id_token(&server, &client).await;
        let input = ApiInput::new().headers(server.headers());
        let session = server.api("getSession", input).await.unwrap();
        assert_eq!(claims(&hint)["sid"], session["session"]["id"]);
        let form = [("id_token_hint", hint.as_str())];
        match transport {
            "query" => {
                let response = call(&server, &form).await;
                assert_eq!(assert_ok(&response), Value::Null);
            }
            "form" => {
                let mut headers = server.headers();
                let json = HeaderValue::from_static("application/json");
                headers.insert(header::ACCEPT, json);
                let response = server.form_with(END_SESSION, &headers, &form).await;
                assert_eq!(response.status(), 200, "{}", response.text());
                assert_eq!(response.header("location"), None);
            }
            _ => {
                let input = ApiInput::new().query("id_token_hint", hint.as_str());
                let input = input.headers(HeaderMap::new());
                let output = server.api("oauth2EndSession", input).await;
                assert_eq!(output.unwrap(), Value::Null);
            }
        }
        assert!(!server.has_session().await, "{transport}");
    }
}

#[tokio::test]
async fn asks_when_the_hint_is_about_another_session() {
    let (mut server, client) = setup().await;
    let first = server.sign_in().await;
    let second = std::mem::replace(&mut server.user, first);
    let hint = id_token(&server, &client).await;
    let first = std::mem::replace(&mut server.user, second);
    assert_page(&open(&server, &[("id_token_hint", &hint)]).await, ASKS);
    assert!(server.has_session().await);
    server.user = first;
    assert!(server.has_session().await);
}

#[tokio::test]
async fn suppresses_unregistered_redirects() {
    let (mut server, _) = setup().await;
    let client = redirect_client(&server).await;
    let extended = format!("{LOGOUT_URI}?attacker=1");
    for uri in ["https://evil.example/logout", &extended] {
        server.user = server.sign_in().await;
        let hint = id_token(&server, &client).await;
        let query = [("id_token_hint", &*hint), ("post_logout_redirect_uri", uri)];
        let response = open(&server, &query).await;
        assert_page(&response, LOGGED_OUT);
        let body = response.text();
        assert!(body.contains("Logged out"));
        assert!(!body.contains("evil.example") && !body.contains("attacker"));
        assert!(!server.has_session().await);
    }
}

#[tokio::test]
async fn reports_a_session_it_cannot_delete() {
    let watch = Watch::default();
    let mut options = BetterAuthOptions {
        plugins: plugins(),
        ..Default::default()
    };
    options.database = Some(watch.sqlite(&options).await);
    let server = Server::with(options).await;
    let client = client(&server, json!({ "enable_end_session": true })).await;
    let hint = id_token(&server, &client).await;
    watch.fail(|action, model| {
        let deletes = [AdapterAction::Delete, AdapterAction::DeleteMany];
        deletes.contains(&action) && model == "session"
    });
    let response = call(&server, &[("id_token_hint", &hint)]).await;
    assert_eq!(response.status(), 500, "{}", response.text());
    watch.recover();
    assert!(server.has_session().await);
}

#[tokio::test]
async fn redirects_to_a_registered_uri() {
    let (mut server, _) = setup().await;
    let client = redirect_client(&server).await;
    assert_eq!(client["enable_end_session"], true);
    assert_eq!(client["post_logout_redirect_uris"], json!([LOGOUT_URI]));
    for state in [Some("123"), None] {
        server.user = server.sign_in().await;
        let hint = id_token(&server, &client).await;
        let mut query = vec![
            ("id_token_hint", hint.as_str()),
            ("post_logout_redirect_uri", LOGOUT_URI),
        ];
        query.extend(state.map(|state| ("state", state)));
        let response = open(&server, &query).await;
        assert_eq!(response.status(), 302, "{}", response.text());
        let suffix = state.map(|state| format!("?state={state}"));
        let expected = format!("{LOGOUT_URI}{}", suffix.unwrap_or_default());
        assert_eq!(response.location(), expected);
        assert!(!server.has_session().await);
    }
}

#[tokio::test]
async fn follows_a_custom_base_path() {
    let server = Server::with(BetterAuthOptions {
        base_path: Some("/custom/auth".into()),
        plugins: plugins(),
        ..Default::default()
    })
    .await;
    let url = format!("{ORIGIN}/custom/auth{END_SESSION}");
    let request = server.request(Method::GET, &url).headers(&server.headers());
    let page = request.header("accept", "text/html").await;
    assert_page(&page, ASKS);
    let body = page.text();
    assert!(
        body.contains(&format!("action=\"{url}/confirm\"")),
        "{body}"
    );
    let (name, _) = confirmation_cookie(&page);
    let path = page.cookies()[&name].path.clone();
    assert_eq!(
        path.as_deref(),
        Some("/custom/auth/oauth2/end-session/confirm")
    );
}

/// The claims of an ID token that is valid in an hour and expires later.
fn postponed(id_token: &str) -> Value {
    let mut claims = claims(id_token);
    let now = Utc::now().timestamp();
    claims["nbf"] = (now + 3600).into();
    claims["exp"] = (now + 7200).into();
    claims
}

#[tokio::test]
async fn a_hint_can_have_any_time_claims() {
    let (server, _) = setup().await;
    let client = client(&server, json!({ "enable_end_session": true })).await;
    let mut payload = postponed(&id_token(&server, &client).await);
    for expires_at in [payload["exp"].clone(), json!(1)] {
        payload["exp"] = expires_at;
        let input = ApiInput::new().body(json!({ "payload": payload }));
        let signed = server.api("signJWT", input).await.unwrap();
        let hint = text(&signed, "token");
        assert!(claims(hint)["nbf"].as_i64().unwrap() > Utc::now().timestamp());
        let response = call(&server, &[("id_token_hint", hint)]).await;
        assert_eq!(assert_ok(&response), Value::Null);
    }
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn a_hint_signed_with_a_secret_uses_hs256() {
    let server = Server::with_plugins(super::common::plugins(OAuthOptions {
        disable_jwt_plugin: true,
        ..options()
    }))
    .await;
    let client = redirect_client(&server).await;
    let payload = object(postponed(&id_token(&server, &client).await));
    let secret = text(&client, "client_secret");
    let key: Jwk = serde_json::from_value(json!({
        "kty": "oct",
        "k": URL_SAFE_NO_PAD.encode(secret),
    }))
    .unwrap();
    let hint = |alg: &str| {
        let header: JwtHeader = serde_json::from_value(json!({ "alg": alg })).unwrap();
        sign_jws(&header, &payload, SigningKeyMaterial::Jwk(&key)).unwrap()
    };
    for alg in ["HS384", "HS512"] {
        let response = call(&server, &[("id_token_hint", &hint(alg))]).await;
        assert_client_error(&response);
        assert!(server.has_session().await, "{alg}");
    }
    let response = call(&server, &[("id_token_hint", &hint("HS256"))]).await;
    assert_eq!(assert_ok(&response), Value::Null);
    assert!(!server.has_session().await);
}

#[tokio::test]
async fn logs_out_without_the_jwt_plugin() {
    let mut server = Server::with_plugins(super::common::plugins(OAuthOptions {
        disable_jwt_plugin: true,
        ..options()
    }))
    .await;
    let client = redirect_client(&server).await;
    let hint = id_token(&server, &client).await;
    assert!(claims(&hint)["sid"].is_string());
    let response = call(&server, &[("id_token_hint", &hint)]).await;
    assert_eq!(assert_ok(&response), Value::Null);
    assert!(!server.has_session().await);

    server.user = server.sign_in().await;
    let hint = id_token(&server, &client).await;
    let query = [
        ("id_token_hint", &*hint),
        ("post_logout_redirect_uri", LOGOUT_URI),
    ];
    let response = open(&server, &query).await;
    assert_eq!((response.status(), response.location()), (302, LOGOUT_URI));
}

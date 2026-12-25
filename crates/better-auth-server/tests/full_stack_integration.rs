//! Cross-plugin integration tests for `better-auth-server` running against real
//! bound Axum TCP listeners and real migrated SQLite databases.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use better_auth_server::plugins::stripe::sign_stripe_webhook_payload;
use better_auth_server::{AppState, DEFAULT_TEST_STRIPE_WEBHOOK_SECRET, ServerConfig, bind_server};
use reqwest::Client;
use reqwest::header::{COOKIE, HeaderMap, SET_COOKIE};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use url::Url;

struct TestServer {
    base_url: String,
    _state: AppState,
    handle: JoinHandle<()>,
}

impl TestServer {
    async fn spawn(config: ServerConfig) -> Self {
        let (listener, _addr, base_url, router, state) =
            Box::pin(bind_server(config)).await.expect("bind server");
        let app = router.into_make_service_with_connect_info::<SocketAddr>();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            base_url,
            _state: state,
            handle,
        }
    }

    async fn spawn_test_mode() -> Self {
        let mut config = ServerConfig::test_defaults("");
        config.base_url = None;
        config.port = 0;
        Self::spawn(config).await
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Minimal in-memory browser cookie jar that tracks `Set-Cookie` headers across requests
/// without needing `reqwest`'s optional `cookies` feature.
#[derive(Default, Clone)]
struct CookieJar {
    cookies: HashMap<String, String>,
}

impl CookieJar {
    fn update_from(&mut self, headers: &HeaderMap) {
        for raw in headers.get_all(SET_COOKIE) {
            let Ok(text) = raw.to_str() else {
                continue;
            };
            let mut parts = text.split(';');
            let Some(nv) = parts.next() else {
                continue;
            };
            let Some((name, val)) = nv.split_once('=') else {
                continue;
            };
            let name = name.trim().to_owned();
            let val = val.trim().to_owned();
            let expired = val.is_empty()
                || parts.any(|attr| {
                    let attr = attr.trim();
                    attr.eq_ignore_ascii_case("Max-Age=0")
                        || attr.starts_with("Max-Age=-")
                        || attr.starts_with("max-age=0")
                });
            if expired {
                self.cookies.remove(&name);
            } else {
                self.cookies.insert(name, val);
            }
        }
    }

    fn header_value(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

fn http_client() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .expect("build reqwest client")
}

async fn post_json(
    client: &Client,
    jar: &mut CookieJar,
    url: &str,
    body: Value,
) -> (reqwest::StatusCode, HeaderMap, Value) {
    let origin = Url::parse(url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_default();
    let mut req = client.post(url).header("origin", origin).json(&body);
    let cookie = jar.header_value();
    if !cookie.is_empty() {
        req = req.header(COOKIE, cookie);
    }
    let resp = req.send().await.expect("POST request");
    let status = resp.status();
    let headers = resp.headers().clone();
    jar.update_from(&headers);
    let text = resp.text().await.expect("read body");
    let json = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (status, headers, json)
}

async fn get_json(
    client: &Client,
    jar: &mut CookieJar,
    url: &str,
) -> (reqwest::StatusCode, HeaderMap, Value) {
    let mut req = client.get(url);
    let cookie = jar.header_value();
    if !cookie.is_empty() {
        req = req.header(COOKIE, cookie);
    }
    let resp = req.send().await.expect("GET request");
    let status = resp.status();
    let headers = resp.headers().clone();
    jar.update_from(&headers);
    let text = resp.text().await.expect("read body");
    let json = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "_raw": text }));
    (status, headers, json)
}

#[tokio::test]
async fn unified_full_stack_boot_and_discovery() {
    let server = TestServer::spawn_test_mode().await;
    let client = http_client();

    // 1. /__test/health reports all mounted plugins
    let resp = client
        .get(server.url("/__test/health"))
        .send()
        .await
        .expect("health");
    assert_eq!(resp.status(), 200);
    let health: Value = resp.json().await.expect("health json");
    assert_eq!(health["ok"], true);
    assert_eq!(health["baseUrl"], server.base_url);
    let plugins: Vec<&str> = health["plugins"]
        .as_array()
        .expect("plugins array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [
        "two-factor",
        "jwt",
        "bearer",
        "multi-session",
        "email-otp",
        "magic-link",
        "one-time-token",
        "username",
        "phone-number",
        "organization",
        "admin",
        "anonymous",
        "device-authorization",
        "last-login-method",
        "open-api",
        "siwe",
        "i18n",
        "cimd",
        "api-key",
        "passkey",
        "oauth-provider",
        "sso",
        "scim",
        "stripe",
    ] {
        assert!(
            plugins.contains(&expected),
            "expected plugin `{expected}` in mounted list: {plugins:?}"
        );
    }

    // 2. /api/auth/ok
    let resp = client.get(server.url("/api/auth/ok")).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let ok_body: Value = resp.json().await.unwrap();
    assert_eq!(ok_body["ok"], true);

    // 3. /api/auth/reference (OpenAPI Scalar HTML)
    let resp = client
        .get(server.url("/api/auth/reference"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let html = resp.text().await.unwrap();
    assert!(
        html.contains("scalar") || html.contains("Scalar") || html.contains("<html"),
        "expected Scalar HTML reference, got: {html}"
    );

    // 4. /api/auth/open-api/generate-schema
    let resp = client
        .get(server.url("/api/auth/open-api/generate-schema"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let schema: Value = resp.json().await.unwrap();
    assert!(schema["openapi"].as_str().is_some());
    assert!(schema["paths"].as_object().is_some_and(|p| !p.is_empty()));

    // 5. /.well-known/openid-configuration and /api/auth/.well-known/openid-configuration
    for path in [
        "/.well-known/openid-configuration",
        "/api/auth/.well-known/openid-configuration",
    ] {
        let resp = client.get(server.url(path)).send().await.unwrap();
        assert_eq!(resp.status(), 200, "path={path}");
        let oidc: Value = resp.json().await.unwrap();
        assert_eq!(oidc["issuer"], format!("{}/api/auth", server.base_url));
        assert!(oidc["authorization_endpoint"].as_str().is_some());
        assert!(oidc["token_endpoint"].as_str().is_some());
        assert!(oidc["jwks_uri"].as_str().is_some());
    }

    // 6. /.well-known/oauth-authorization-server
    let resp = client
        .get(server.url("/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let as_meta: Value = resp.json().await.unwrap();
    assert_eq!(as_meta["issuer"], format!("{}/api/auth", server.base_url));

    // 7. /.well-known/oauth-protected-resource (and /api/auth alias)
    for path in [
        "/.well-known/oauth-protected-resource",
        "/api/auth/.well-known/oauth-protected-resource",
    ] {
        let resp = client.get(server.url(path)).send().await.unwrap();
        assert_eq!(resp.status(), 200, "path={path}");
        let prm: Value = resp.json().await.unwrap();
        assert_eq!(prm["resource"], format!("{}/mcp", server.base_url));
        assert!(
            prm["authorization_servers"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
    }

    // 8. /api/auth/jwks
    let resp = client
        .get(server.url("/api/auth/jwks"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let jwks: Value = resp.json().await.unwrap();
    assert!(jwks["keys"].is_array());

    // 9. /api/auth/scim/v2/ServiceProviderConfig
    let resp = client
        .get(server.url("/api/auth/scim/v2/ServiceProviderConfig"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let scim_cfg: Value = resp.json().await.unwrap();
    assert_eq!(scim_cfg["patch"]["supported"], true);
}

#[tokio::test]
async fn flow_signup_verify_username_org_team_invitation_and_admin() {
    let server = TestServer::spawn_test_mode().await;
    let client = http_client();
    let mut alice_jar = CookieJar::default();

    // 1. Alice signs up with email + password + username
    let (status, _, signup) = post_json(
        &client,
        &mut alice_jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "alice@example.com",
            "password": "Password123!",
            "name": "Alice Smith",
            "username": "alicesmith"
        }),
    )
    .await;
    assert_eq!(status, 200, "signup failed: {signup}");
    let alice_id = signup["user"]["id"].as_str().expect("alice id").to_owned();
    assert_eq!(signup["user"]["emailVerified"], false);

    // 2. Request verification email -> read token from /__test/outbox -> verify email
    let (status, _, send_ver) = post_json(
        &client,
        &mut alice_jar,
        &server.url("/api/auth/send-verification-email"),
        json!({ "email": "alice@example.com" }),
    )
    .await;
    assert_eq!(status, 200, "send verification failed: {send_ver}");

    let outbox: Value = client
        .get(server.url("/__test/outbox"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ver_msg = outbox["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["kind"] == "verification" && m["to"] == "alice@example.com")
        .expect("verification outbox message");
    let ver_token = ver_msg["token"].as_str().expect("verification token");

    let (status, _, ver_res) = get_json(
        &client,
        &mut alice_jar,
        &server.url(&format!("/api/auth/verify-email?token={ver_token}")),
    )
    .await;
    assert_eq!(status, 200, "verify email failed: {ver_res}");
    assert_eq!(ver_res["status"], true);

    // 3. Username sign-in into a fresh jar
    let mut username_jar = CookieJar::default();
    let (status, _, uname_signin) = post_json(
        &client,
        &mut username_jar,
        &server.url("/api/auth/sign-in/username"),
        json!({
            "username": "alicesmith",
            "password": "Password123!"
        }),
    )
    .await;
    assert_eq!(status, 200, "username sign-in failed: {uname_signin}");
    assert_eq!(uname_signin["user"]["id"], alice_id);
    assert_eq!(uname_signin["user"]["emailVerified"], true);

    // 4. Organization creation + team creation + invitation
    let (status, _, org) = post_json(
        &client,
        &mut username_jar,
        &server.url("/api/auth/organization/create"),
        json!({
            "name": "Acme Corp",
            "slug": "acme-corp"
        }),
    )
    .await;
    assert_eq!(status, 200, "org create failed: {org}");
    let org_id = org["id"].as_str().expect("org id").to_owned();

    let (status, _, team) = post_json(
        &client,
        &mut username_jar,
        &server.url("/api/auth/organization/create-team"),
        json!({
            "name": "Platform",
            "organizationId": org_id
        }),
    )
    .await;
    assert_eq!(status, 200, "team create failed: {team}");
    assert_eq!(team["name"], "Platform");

    let (status, _, invite) = post_json(
        &client,
        &mut username_jar,
        &server.url("/api/auth/organization/invite-member"),
        json!({
            "email": "bob@example.com",
            "role": "member",
            "organizationId": org_id
        }),
    )
    .await;
    assert_eq!(status, 200, "invite failed: {invite}");

    // Verify org-invitation was captured in outbox
    let outbox: Value = client
        .get(server.url("/__test/outbox"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inv_msg = outbox["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["kind"] == "org-invitation" && m["to"] == "bob@example.com")
        .expect("org-invitation outbox message");
    let invitation_id = inv_msg["token"].as_str().expect("invitation id").to_owned();
    assert_eq!(inv_msg["extra"]["organizationId"], org_id);
    assert_eq!(inv_msg["extra"]["role"], "member");

    // 5. Bob signs up and accepts invitation
    let mut bob_jar = CookieJar::default();
    let (status, _, bob_signup) = post_json(
        &client,
        &mut bob_jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "bob@example.com",
            "password": "BobPassword123!",
            "name": "Bob Jones"
        }),
    )
    .await;
    assert_eq!(status, 200, "bob signup failed: {bob_signup}");
    let bob_id = bob_signup["user"]["id"]
        .as_str()
        .expect("bob id")
        .to_owned();

    let (status, _, accepted) = post_json(
        &client,
        &mut bob_jar,
        &server.url("/api/auth/organization/accept-invitation"),
        json!({ "invitationId": invitation_id }),
    )
    .await;
    assert_eq!(status, 200, "accept invitation failed: {accepted}");
    assert_eq!(accepted["member"]["userId"], bob_id);
    assert_eq!(accepted["member"]["organizationId"], org_id);

    // 6. Promote Alice to admin via /__test/promote-admin and refresh session
    let promote_resp = client
        .post(server.url("/__test/promote-admin"))
        .json(&json!({ "email": "alice@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(promote_resp.status(), 200);
    let promote_body: Value = promote_resp.json().await.unwrap();
    assert_eq!(promote_body["ok"], true);
    assert_eq!(promote_body["userId"], alice_id);
    assert_eq!(promote_body["role"], "admin");

    // Re-sign-in Alice so cookie cache reflects the newly promoted admin role
    let mut admin_jar = CookieJar::default();
    let (status, _, admin_signin) = post_json(
        &client,
        &mut admin_jar,
        &server.url("/api/auth/sign-in/email"),
        json!({
            "email": "alice@example.com",
            "password": "Password123!"
        }),
    )
    .await;
    assert_eq!(status, 200, "admin re-signin failed: {admin_signin}");

    // 7. Admin bans Bob -> Bob cannot sign in -> Admin unbans Bob
    let (status, _, ban_res) = post_json(
        &client,
        &mut admin_jar,
        &server.url("/api/auth/admin/ban-user"),
        json!({ "userId": bob_id, "banReason": "policy violation" }),
    )
    .await;
    assert_eq!(status, 200, "ban user failed: {ban_res}");
    assert_eq!(ban_res["user"]["banned"], true);

    let mut banned_jar = CookieJar::default();
    let (status, _, banned_signin) = post_json(
        &client,
        &mut banned_jar,
        &server.url("/api/auth/sign-in/email"),
        json!({
            "email": "bob@example.com",
            "password": "BobPassword123!"
        }),
    )
    .await;
    assert_eq!(status, 403, "expected 403 for banned user: {banned_signin}");
    assert_eq!(banned_signin["code"], "BANNED_USER");

    let (status, _, unban_res) = post_json(
        &client,
        &mut admin_jar,
        &server.url("/api/auth/admin/unban-user"),
        json!({ "userId": bob_id }),
    )
    .await;
    assert_eq!(status, 200, "unban user failed: {unban_res}");

    // 8. Admin impersonates Bob -> get-session shows Bob -> stop impersonating restores Alice
    let (status, _, imp_res) = post_json(
        &client,
        &mut admin_jar,
        &server.url("/api/auth/admin/impersonate-user"),
        json!({ "userId": bob_id }),
    )
    .await;
    assert_eq!(status, 200, "impersonate failed: {imp_res}");

    let (status, _, imp_session) = get_json(
        &client,
        &mut admin_jar,
        &server.url("/api/auth/get-session"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(imp_session["user"]["id"], bob_id);
    assert_eq!(imp_session["session"]["impersonatedBy"], alice_id);

    let (status, _, stop_res) = post_json(
        &client,
        &mut admin_jar,
        &server.url("/api/auth/admin/stop-impersonating"),
        json!({}),
    )
    .await;
    assert_eq!(status, 200, "stop impersonating failed: {stop_res}");

    let (status, _, restored) = get_json(
        &client,
        &mut admin_jar,
        &server.url("/api/auth/get-session"),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(restored["user"]["id"], alice_id);
}

#[tokio::test]
async fn flow_jwt_jwks_bearer_apikey_multisession_and_i18n() {
    let server = TestServer::spawn_test_mode().await;
    let client = http_client();
    let mut jar = CookieJar::default();

    // 1. User 1 signs up
    let (status, headers, u1) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "user1@example.com",
            "password": "Password123!",
            "name": "User One"
        }),
    )
    .await;
    assert_eq!(status, 200, "u1 signup failed: {u1}");
    let u1_id = u1["user"]["id"].as_str().unwrap().to_owned();
    let bearer_token = headers
        .get("set-auth-token")
        .and_then(|v| v.to_str().ok())
        .expect("bearer plugin exposes set-auth-token header")
        .to_owned();

    // 2. JWT + JWKS
    let (status, _, token_res) = get_json(&client, &mut jar, &server.url("/api/auth/token")).await;
    assert_eq!(status, 200, "jwt token endpoint failed: {token_res}");
    let jwt = token_res["token"].as_str().expect("jwt token string");
    let jwt_parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(jwt_parts.len(), 3, "expected 3-segment JWS");
    let jwt_header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt_parts[0])
            .expect("decode jwt header"),
    )
    .unwrap();
    let kid = jwt_header["kid"].as_str().expect("jwt kid");

    let jwks: Value = client
        .get(server.url("/api/auth/jwks"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let keys = jwks["keys"].as_array().expect("jwks keys array");
    assert!(
        keys.iter().any(|k| k["kid"].as_str() == Some(kid)),
        "JWKS should include signing key kid={kid}: {jwks}"
    );

    // 3. Bearer auth without cookies
    let bearer_session: Value = client
        .get(server.url("/api/auth/get-session"))
        .header("authorization", format!("Bearer {bearer_token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bearer_session["user"]["id"], u1_id);

    // 4. API key creation + session emulation via x-api-key header (no cookies)
    let (status, _, key_res) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/api-key/create"),
        json!({ "name": "ci-runner" }),
    )
    .await;
    assert_eq!(status, 200, "api-key create failed: {key_res}");
    let api_key = key_res["key"].as_str().expect("plaintext api key");

    let api_key_session: Value = client
        .get(server.url("/api/auth/get-session"))
        .header("x-api-key", api_key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(api_key_session["user"]["id"], u1_id);

    // 5. Multi-session: sign up User 2 on the same browser cookie jar
    let (status, _, u2) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "user2@example.com",
            "password": "Password123!",
            "name": "User Two"
        }),
    )
    .await;
    assert_eq!(status, 200, "u2 signup failed: {u2}");
    let u2_id = u2["user"]["id"].as_str().unwrap().to_owned();

    let (status, _, sessions_val) = get_json(
        &client,
        &mut jar,
        &server.url("/api/auth/multi-session/list-device-sessions"),
    )
    .await;
    assert_eq!(status, 200, "list-device-sessions failed: {sessions_val}");
    let sessions = sessions_val.as_array().expect("device sessions array");
    assert_eq!(
        sessions.len(),
        2,
        "expected 2 device sessions: {sessions_val}"
    );

    let u1_session_token = sessions
        .iter()
        .find(|s| s["user"]["id"] == u1_id)
        .and_then(|s| s["session"]["token"].as_str())
        .expect("u1 session token in device sessions")
        .to_owned();
    assert!(sessions.iter().any(|s| s["user"]["id"] == u2_id));

    let (status, _, switched) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/multi-session/set-active"),
        json!({ "sessionToken": u1_session_token }),
    )
    .await;
    assert_eq!(status, 200, "set-active failed: {switched}");
    assert_eq!(switched["user"]["id"], u1_id);

    // 6. i18n localized errors across es, fr, ja
    let mut messages = HashMap::new();
    for lang in ["en", "es", "fr", "ja"] {
        let resp = client
            .post(server.url("/api/auth/sign-in/email"))
            .header("accept-language", lang)
            .json(&json!({
                "email": "user1@example.com",
                "password": "WrongPassword999!"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 401, "expected 401 for bad password ({lang})");
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "INVALID_EMAIL_OR_PASSWORD");
        let msg = body["message"].as_str().expect("error message").to_owned();
        messages.insert(lang, msg);
    }
    assert_ne!(messages["es"], messages["en"], "es should differ from en");
    assert_ne!(messages["fr"], messages["en"], "fr should differ from en");
    assert_ne!(messages["ja"], messages["en"], "ja should differ from en");
}

#[tokio::test]
async fn flow_oauth2_dcr_pkce_userinfo_and_mcp_protected_resource() {
    let server = TestServer::spawn_test_mode().await;
    let client = http_client();
    let mcp_resource = format!("{}/mcp", server.base_url);

    // 1. Unauthenticated /mcp returns 401 with WWW-Authenticate challenge
    let unauth_mcp = client.get(server.url("/mcp")).send().await.unwrap();
    assert_eq!(unauth_mcp.status(), 401);
    let www_auth = unauth_mcp
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .expect("WWW-Authenticate header on 401 /mcp");
    assert!(
        www_auth.contains("Bearer"),
        "expected Bearer challenge, got: {www_auth}"
    );

    // 2. Sign up a user to authorize the OAuth client
    let mut user_jar = CookieJar::default();
    let (status, _, signup) = post_json(
        &client,
        &mut user_jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "oauth-user@example.com",
            "password": "Password123!",
            "name": "OAuth User"
        }),
    )
    .await;
    assert_eq!(status, 200, "signup failed: {signup}");
    let user_id = signup["user"]["id"].as_str().unwrap().to_owned();

    // 3. Dynamic Client Registration (public native PKCE client per RFC 8252)
    let redirect_uri = "http://127.0.0.1:9999/callback";
    let dcr_resp = client
        .post(server.url("/api/auth/oauth2/register"))
        .json(&json!({
            "client_name": "MCP CLI Test",
            "application_type": "native",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"]
        }))
        .send()
        .await
        .unwrap();
    let dcr_status = dcr_resp.status();
    let dcr: Value = dcr_resp.json().await.unwrap();
    assert_eq!(dcr_status, 201, "DCR failed: {dcr}");
    let client_id = dcr["client_id"].as_str().expect("registered client_id");

    // 4. PKCE authorization request (targeting /mcp resource)
    let code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-better-auth-pkce";
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));

    let mut authz_url = Url::parse(&server.url("/api/auth/oauth2/authorize")).unwrap();
    authz_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", "openid profile email")
        .append_pair("state", "state-123")
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("resource", &mcp_resource);

    let authz_resp = client
        .get(authz_url.as_str())
        .header(COOKIE, user_jar.header_value())
        .send()
        .await
        .unwrap();
    assert_eq!(
        authz_resp.status(),
        302,
        "expected redirect to consent page"
    );
    let consent_location = authz_resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .expect("Location header to consent page");
    assert!(
        consent_location.contains("/consent?"),
        "expected /consent redirect, got: {consent_location}"
    );
    let oauth_query = consent_location
        .split_once('?')
        .map(|(_, q)| q.to_owned())
        .expect("signed oauth query");

    // 5. Submit consent -> receive authorization code redirect
    let (status, _, consent_body) = post_json(
        &client,
        &mut user_jar,
        &server.url("/api/auth/oauth2/consent"),
        json!({
            "accept": true,
            "oauth_query": oauth_query
        }),
    )
    .await;
    assert_eq!(status, 200, "consent failed: {consent_body}");
    let callback_url = Url::parse(consent_body["url"].as_str().expect("callback url")).unwrap();
    let code = callback_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("authorization code in callback url");

    // 6. Exchange code for tokens bound to /mcp resource
    let token_resp = client
        .post(server.url("/api/auth/oauth2/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", redirect_uri),
            ("client_id", client_id),
            ("code_verifier", code_verifier),
            ("resource", mcp_resource.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(token_resp.status(), 200);
    let token_body: Value = token_resp.json().await.unwrap();
    let access_token = token_body["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned();
    assert!(token_body["id_token"].as_str().is_some());

    // 7. Call /api/auth/oauth2/userinfo with Bearer access token
    let userinfo_resp = client
        .get(server.url("/api/auth/oauth2/userinfo"))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(userinfo_resp.status(), 200);
    let userinfo: Value = userinfo_resp.json().await.unwrap();
    assert_eq!(userinfo["sub"], user_id);
    assert_eq!(userinfo["email"], "oauth-user@example.com");

    // 8. Access /mcp protected resource with the verified OAuth/MCP access token
    let mcp_resp = client
        .get(server.url("/mcp"))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_resp.status(), 200);
    let mcp_body: Value = mcp_resp.json().await.unwrap();
    assert_eq!(mcp_body["ok"], true);
    assert_eq!(mcp_body["subject"], user_id);
    assert_eq!(mcp_body["clientId"], client_id);
}

#[tokio::test]
async fn flow_stripe_signed_webhook_updates_local_subscription() {
    let server = TestServer::spawn_test_mode().await;
    let client = http_client();
    let mut jar = CookieJar::default();

    // 1. Sign up user (Stripe plugin auto-creates in-memory Stripe customer and saves stripeCustomerId)
    let (status, _, signup) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "billing@example.com",
            "password": "Password123!",
            "name": "Billing User"
        }),
    )
    .await;
    assert_eq!(status, 200, "signup failed: {signup}");
    let user_id = signup["user"]["id"].as_str().unwrap().to_owned();

    // Fetch fresh session bypassing cookie cache to confirm stripeCustomerId was persisted on user
    let (status, _, session) = get_json(
        &client,
        &mut jar,
        &server.url("/api/auth/get-session?disableCookieCache=true"),
    )
    .await;
    assert_eq!(status, 200);
    let stripe_customer_id = session["user"]["stripeCustomerId"]
        .as_str()
        .unwrap_or_else(|| panic!("stripeCustomerId missing in session: {session}"))
        .to_owned();

    // 2. Build a signed customer.subscription.created webhook payload for plan "pro"
    let now = chrono::Utc::now().timestamp();
    let event_payload = json!({
        "id": "evt_test_sub_created_1",
        "type": "customer.subscription.created",
        "created": now,
        "data": {
            "object": {
                "id": "sub_test_pro_1",
                "customer": stripe_customer_id,
                "status": "active",
                "cancel_at_period_end": false,
                "items": {
                    "data": [{
                        "id": "si_test_1",
                        "price": {
                            "id": "price_pro",
                            "recurring": { "interval": "month" }
                        },
                        "quantity": 1,
                        "current_period_start": now,
                        "current_period_end": now + 2_592_000
                    }]
                },
                "metadata": {
                    "referenceId": user_id,
                    "customerType": "user"
                }
            }
        }
    })
    .to_string();

    // Reject invalid signature first
    let bad_resp = client
        .post(server.url("/api/auth/stripe/webhook"))
        .header("content-type", "application/json")
        .header("stripe-signature", "t=123,v1=deadbeef")
        .body(event_payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), 400);

    // Deliver validly signed HMAC-SHA256 webhook
    let sig_header = sign_stripe_webhook_payload(
        event_payload.as_bytes(),
        DEFAULT_TEST_STRIPE_WEBHOOK_SECRET,
        now,
    );
    let ok_resp = client
        .post(server.url("/api/auth/stripe/webhook"))
        .header("content-type", "application/json")
        .header("stripe-signature", sig_header)
        .body(event_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);

    // 3. Verify local subscription was created and is visible via /api/auth/subscription/list
    let (status, _, subs) = get_json(
        &client,
        &mut jar,
        &server.url("/api/auth/subscription/list"),
    )
    .await;
    assert_eq!(status, 200, "subscription list failed: {subs}");
    let list = subs.as_array().expect("subscriptions array");
    assert_eq!(list.len(), 1, "expected 1 local subscription: {subs}");
    assert_eq!(list[0]["plan"], "pro");
    assert_eq!(list[0]["status"], "active");
    assert_eq!(list[0]["stripeSubscriptionId"], "sub_test_pro_1");
}

#[tokio::test]
async fn flow_outbox_email_otp_magic_link_and_reset_password() {
    let server = TestServer::spawn_test_mode().await;
    let client = http_client();
    let mut jar = CookieJar::default();

    // Sign up user
    let (status, _, _) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "outbox@example.com",
            "password": "Password123!",
            "name": "Outbox User"
        }),
    )
    .await;
    assert_eq!(status, 200);

    // 1. Email OTP send + sign-in
    let (status, _, res) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/email-otp/send-verification-otp"),
        json!({ "email": "outbox@example.com", "type": "sign-in" }),
    )
    .await;
    assert_eq!(status, 200, "send email-otp failed: {res}");

    // 2. Magic link send
    let (status, _, res) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/sign-in/magic-link"),
        json!({ "email": "outbox@example.com" }),
    )
    .await;
    assert_eq!(status, 200, "send magic-link failed: {res}");

    // 3. Password reset request
    let (status, _, res) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/request-password-reset"),
        json!({ "email": "outbox@example.com" }),
    )
    .await;
    assert_eq!(status, 200, "request-password-reset failed: {res}");

    // Check all three messages were recorded in /__test/outbox
    let outbox: Value = client
        .get(server.url("/__test/outbox"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let messages = outbox["messages"].as_array().expect("messages array");

    let email_otp = messages
        .iter()
        .find(|m| m["kind"] == "email-otp" && m["to"] == "outbox@example.com")
        .expect("email-otp outbox entry");
    assert_eq!(email_otp["extra"]["type"], "sign-in");
    let otp = email_otp["otp"].as_str().expect("otp code").to_owned();

    let magic = messages
        .iter()
        .find(|m| m["kind"] == "magic-link" && m["to"] == "outbox@example.com")
        .expect("magic-link outbox entry");
    assert!(magic["url"].as_str().is_some());
    assert!(magic["token"].as_str().is_some());

    let reset = messages
        .iter()
        .find(|m| m["kind"] == "reset-password" && m["to"] == "outbox@example.com")
        .expect("reset-password outbox entry");
    assert!(reset["token"].as_str().is_some());

    // Complete email-otp sign-in with the captured OTP
    let mut otp_jar = CookieJar::default();
    let (status, _, otp_signin) = post_json(
        &client,
        &mut otp_jar,
        &server.url("/api/auth/sign-in/email-otp"),
        json!({ "email": "outbox@example.com", "otp": otp }),
    )
    .await;
    assert_eq!(status, 200, "email-otp sign-in failed: {otp_signin}");
    assert_eq!(otp_signin["user"]["email"], "outbox@example.com");

    // DELETE /__test/outbox clears outbox
    let del_resp = client
        .delete(server.url("/__test/outbox"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 200);
    let after_del: Value = client
        .get(server.url("/__test/outbox"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(after_del["messages"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn flow_test_reset_isolates_state_and_non_test_mode_hides_test_routes() {
    // 1. Test-mode reset isolates DB and outbox
    let server = TestServer::spawn_test_mode().await;
    let client = http_client();
    let mut jar = CookieJar::default();

    let (status, _, _) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/sign-up/email"),
        json!({
            "email": "ephemeral@example.com",
            "password": "Password123!",
            "name": "Ephemeral"
        }),
    )
    .await;
    assert_eq!(status, 200);

    let (status, _, _) = post_json(
        &client,
        &mut jar,
        &server.url("/api/auth/send-verification-email"),
        json!({ "email": "ephemeral@example.com" }),
    )
    .await;
    assert_eq!(status, 200);

    let reset_resp = client
        .post(server.url("/__test/reset"))
        .send()
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), 200);

    // Outbox is cleared
    let outbox: Value = client
        .get(server.url("/__test/outbox"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(outbox["messages"].as_array().unwrap().is_empty());

    // Previously signed-up user no longer exists in fresh DB
    let mut fresh_jar = CookieJar::default();
    let (status, _, _) = post_json(
        &client,
        &mut fresh_jar,
        &server.url("/api/auth/sign-in/email"),
        json!({
            "email": "ephemeral@example.com",
            "password": "Password123!"
        }),
    )
    .await;
    assert_eq!(status, 401);

    // 2. Non-test mode must NOT expose /__test/* endpoints (all 404)
    let mut prod_cfg = ServerConfig::test_defaults("");
    prod_cfg.base_url = None;
    prod_cfg.port = 0;
    prod_cfg.test_mode = false;
    let prod_server = TestServer::spawn(prod_cfg).await;

    let ok = client
        .get(prod_server.url("/api/auth/ok"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);

    for (method, path) in [
        ("GET", "/__test/health"),
        ("GET", "/__test/outbox"),
        ("DELETE", "/__test/outbox"),
        ("POST", "/__test/promote-admin"),
        ("POST", "/__test/reset"),
    ] {
        let req = match method {
            "GET" => client.get(prod_server.url(path)),
            "DELETE" => client.delete(prod_server.url(path)),
            "POST" => client.post(prod_server.url(path)).json(&json!({})),
            _ => unreachable!(),
        };
        let resp = req.send().await.unwrap();
        assert_eq!(
            resp.status(),
            404,
            "expected 404 for {method} {path} when test_mode=false"
        );
    }
}

#[tokio::test]
async fn binary_emits_ready_line_on_ephemeral_port() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_better-auth-server");
    let mut child = Command::new(bin)
        .env("BETTER_AUTH_HOST", "127.0.0.1")
        .env("BETTER_AUTH_PORT", "0")
        .env("BETTER_AUTH_TEST_MODE", "1")
        .env_remove("BETTER_AUTH_URL")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn better-auth-server binary");

    let stdout = child.stdout.take().expect("child stdout");
    let ready_line = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY line");
        line
    })
    .await
    .expect("join read_line");

    let trimmed = ready_line.trim();
    let base_url = trimmed
        .strip_prefix("READY http://127.0.0.1:")
        .map(|port| format!("http://127.0.0.1:{port}"))
        .unwrap_or_else(|| panic!("expected `READY http://127.0.0.1:<port>`, got `{trimmed}`"));

    let client = http_client();
    let ok_resp = client
        .get(format!("{base_url}/api/auth/ok"))
        .send()
        .await
        .expect("GET /api/auth/ok on spawned binary");
    assert_eq!(ok_resp.status(), 200);
    let body: Value = ok_resp.json().await.unwrap();
    assert_eq!(body["ok"], true);

    let _ = child.kill();
    let _ = child.wait();
}

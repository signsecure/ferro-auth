//! `mcp.test.ts`
//!
//! Upstream runs the official MCP client. Here the test takes its steps: it
//! follows the challenge to the metadata, registers, authorizes, and calls a
//! tool.

use std::sync::Arc;

use better_auth::test_utils::TestResponse;
use better_auth_core::context::try_current_endpoint_context;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, AuthRequest};
use better_auth_mcp::{
    McpProtectedRequestHandlerOptions, RequireMcpAuthOptions, create_mcp_protected_request_handler,
    require_mcp_auth,
};
use better_auth_oauth_provider::types::{Claims, OAuthOptions};
use better_auth_oauth_provider::{
    ResourceVerifyOptions, create_resource_server_challenge, oauth_provider_resource_client,
};
use better_auth_oauth2::AccessTokenJwtVerifyOptions;
use better_auth_plugins_auth::jwt::{Algorithm, JwtPlugin};
use serde_json::{Value, json};

use super::common::*;

const AUTHORIZATION_SERVER: &str = "https://auth.example.test";
const RESOURCE: &str = "https://resource.example.test/mcp";
const REDIRECT: &str = "https://client.example.test/oauth/callback";

// What an MCP SDK learns about a request.

#[derive(Debug, PartialEq)]
struct AuthInfo {
    token: String,
    client_id: String,
    scopes: Vec<String>,
    expires_at: Option<i64>,
}

fn client_id(claims: &Claims) -> Result<String> {
    let id = claims.get("client_id").and_then(Value::as_str);
    match id.filter(|id| !id.trim().is_empty()) {
        Some(id) => Ok(id.to_owned()),
        None => Err(Error::msg(
            "MCP access token client_id must be a non-empty string",
        )),
    }
}

fn presented_token(request: &AuthRequest) -> Result<String> {
    let header = request.headers().get("authorization");
    let header = header.and_then(|header| header.to_str().ok());
    let token = header.and_then(|header| header.split_once(' '));
    let token = token.filter(|(scheme, token)| {
        let is_known = ["bearer", "dpop"].contains(&scheme.to_lowercase().as_str());
        is_known && !token.is_empty() && !token.contains(char::is_whitespace)
    });
    match token {
        Some((_, token)) => Ok(token.to_owned()),
        None => Err(Error::msg("the request has no Bearer or DPoP access token")),
    }
}

fn granted_scopes(scope: Option<&Value>) -> Vec<String> {
    let mut scopes = Vec::new();
    for scope in scope.and_then(Value::as_str).unwrap_or_default().split(' ') {
        if !scope.is_empty() && !scopes.iter().any(|known| known == scope) {
            scopes.push(scope.to_owned());
        }
    }
    scopes
}

fn auth_info(request: &AuthRequest, claims: &Claims) -> Result<AuthInfo> {
    Ok(AuthInfo {
        token: presented_token(request)?,
        client_id: client_id(claims)?,
        scopes: granted_scopes(claims.get("scope")),
        expires_at: claims.get("exp").and_then(Value::as_i64),
    })
}

#[test]
fn maps_verified_requests_to_the_vocabulary_of_an_sdk() {
    for claims in [
        json!({}),
        json!({ "client_id": "" }),
        json!({ "client_id": "   " }),
        json!({ "client_id": 42 }),
    ] {
        assert!(client_id(&object(claims.clone())).is_err(), "{claims}");
    }
    assert!(presented_token(&request(RESOURCE, &[])).is_err());
    for authorization in [
        "Basic access-token",
        "Bearer",
        "Bearer ",
        "Bearer access-token trailing",
        "DPoP ",
    ] {
        let request = request(RESOURCE, &[("authorization", authorization)]);
        assert!(presented_token(&request).is_err(), "{authorization}");
    }
    assert_eq!(granted_scopes(None), Vec::<String>::new());
    assert_eq!(
        granted_scopes(Some(&json!(["mcp:base"]))),
        Vec::<String>::new()
    );
    let scopes = granted_scopes(Some(&json!("mcp:base greeting mcp:base")));
    assert_eq!(scopes, ["mcp:base", "greeting"]);

    let claims = json!({
        "client_id": "mcp-client",
        "scope": "mcp:base mcp:base",
        "exp": 1_800_000_000,
    });
    for scheme in ["Bearer", "DPoP"] {
        let authorization = format!("{scheme} actual-token");
        let request = request(RESOURCE, &[("authorization", &authorization)]);
        let expected = AuthInfo {
            token: "actual-token".into(),
            client_id: "mcp-client".into(),
            scopes: strings(&["mcp:base"]),
            expires_at: Some(1_800_000_000),
        };
        assert_eq!(
            auth_info(&request, &object(claims.clone())).unwrap(),
            expected
        );
    }
}

// Challenges.

#[tokio::test]
async fn challenges_with_the_metadata_of_the_resource() {
    let origin = "http://localhost:5000";
    for path in ["", "/resource1"] {
        let resource = format!("{origin}{path}");
        let options = ResourceVerifyOptions {
            verify_options: AccessTokenJwtVerifyOptions::new(
                strings(&[AUTHORIZATION_SERVER]),
                vec![resource.clone()],
            ),
            jwks_url: Some(format!("{AUTHORIZATION_SERVER}/api/auth/jwks")),
            ..Default::default()
        };
        let client = oauth_provider_resource_client(None);
        let error = client
            .verify_bearer_token(Some("bad_access_token"), options)
            .await;
        let error = error.unwrap_err();
        let challenge = create_resource_server_challenge(&error, &[resource], &Default::default());
        let challenge = challenge.unwrap().unwrap();
        let challenge = challenge.as_api_error().unwrap();
        assert_eq!(challenge.status, 401);
        let expected = format!(
            r#"Bearer error="invalid_token", error_description="no token payload", resource_metadata="{origin}/.well-known/oauth-protected-resource{path}""#
        );
        assert_eq!(challenge.headers["www-authenticate"], expected);
    }

    let options = McpProtectedRequestHandlerOptions::new(AUTHORIZATION_SERVER, RESOURCE);
    let handler = create_mcp_protected_request_handler(options, unreachable).unwrap();
    let response = send(&handler, request(RESOURCE, &[])).await;
    let expected = r#"Bearer resource_metadata="https://resource.example.test/.well-known/oauth-protected-resource/mcp""#;
    assert_eq!(challenge(&response), (401, expected.into()));
}

// A client that knows only the URL of the resource.

struct App {
    server: Server,
    jwks_url: String,
}

/// A parameter of a challenge.
fn parameter(challenge: &str, name: &str) -> Option<String> {
    let (_, value) = challenge.split_once(&format!("{name}=\""))?;
    Some(value.split_once('"')?.0.to_owned())
}

impl App {
    async fn new() -> Self {
        let oauth = OAuthOptions {
            enforce_per_client_resources: Some(true),
            allow_dynamic_client_registration: true,
            allow_unauthenticated_client_registration: true,
            scopes: Some(strings(&[
                "openid",
                "offline_access",
                "mcp:base",
                "greeting",
            ])),
            ..oauth()
        };
        let jwt = JwtPlugin {
            issuer: Some(AUTHORIZATION_SERVER.into()),
            ..Default::default()
        };
        let server = Server::with_jwt(AUTHORIZATION_SERVER, RESOURCE, oauth, Arc::new(jwt)).await;
        let jwks_url = server.serve_keys().await;
        Self { server, jwks_url }
    }

    /// Calls a method of the resource, which has a tool with its own scope.
    async fn call(&self, token: Option<&str>, method: &str) -> TestResponse {
        let is_tool = method == "tools/call";
        let options = McpProtectedRequestHandlerOptions {
            jwks_url: Some(self.jwks_url.clone()),
            required_scopes: Some(strings(&[if is_tool { "greeting" } else { "mcp:base" }])),
            ..McpProtectedRequestHandlerOptions::new(AUTHORIZATION_SERVER, RESOURCE)
        };
        let handler = async |request: AuthRequest, claims: Claims| {
            let info = auth_info(&request, &claims)?;
            json_response(json!({
                "text": "hello from protected MCP",
                "client_id": info.client_id,
                "scopes": info.scopes,
            }))
        };
        let handler = move |request, claims| Box::pin(handler(request, claims));
        let handler = create_mcp_protected_request_handler(options, handler).unwrap();
        let request = match token {
            Some(token) => bearer(RESOURCE, token),
            None => request(RESOURCE, &[]),
        };
        send(&handler, request).await
    }

    async fn document(&self, url: &str) -> Value {
        let response = self.server.get(url).await;
        assert_eq!(response.status(), 200, "{url}");
        response.json()
    }

    async fn token(&self, client_id: &str, form: &[(&str, &str)]) -> Value {
        let mut form = form.to_vec();
        form.extend([("client_id", client_id), ("resource", RESOURCE)]);
        let response = self.server.form("/oauth2/token", None, &form).await;
        assert_eq!(response.status(), 200, "{}", response.text());
        response.json()
    }

    async fn authorize(&self, client_id: &str, scope: &str) -> Value {
        let params = [
            ("redirect_uri", REDIRECT),
            ("scope", scope),
            ("resource", RESOURCE),
        ];
        let grant = self.server.authorize(client_id, &params).await;
        assert_eq!(grant.param("iss"), AUTHORIZATION_SERVER);
        let form = [
            ("grant_type", "authorization_code"),
            ("code", &grant.param("code")),
            ("code_verifier", &grant.verifier),
            ("redirect_uri", REDIRECT),
        ];
        self.token(client_id, &form).await
    }
}

#[tokio::test]
async fn registers_authorizes_steps_up_and_refreshes() {
    let app = App::new().await;
    let (status, header) = challenge(&app.call(None, "initialize").await);
    assert_eq!(status, 401);
    assert_eq!(parameter(&header, "scope").unwrap(), "mcp:base");
    let resource = parameter(&header, "resource_metadata").unwrap();
    let resource = app.document(&resource).await;
    assert_eq!(resource["resource"], RESOURCE);
    assert_eq!(
        resource["authorization_servers"],
        json!([AUTHORIZATION_SERVER])
    );
    assert_eq!(
        resource["scopes_supported"],
        json!(["mcp:base", "greeting"])
    );

    let url = format!("{AUTHORIZATION_SERVER}/.well-known/oauth-authorization-server");
    let metadata = app.document(&url).await;
    assert_eq!(metadata["issuer"], AUTHORIZATION_SERVER);
    assert_eq!(
        metadata["authorization_response_iss_parameter_supported"],
        true
    );

    // The client does not know that it has to ask for the resource.
    let body = json!({
        "client_name": "Better Auth MCP client",
        "redirect_uris": [REDIRECT],
        "application_type": "native",
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    let registered = app
        .server
        .post(text(&metadata, "registration_endpoint"), body)
        .await;
    assert_eq!(registered.status(), 201);
    let client = registered.json();
    assert_eq!(client["scope"], "openid offline_access mcp:base greeting");
    let id = text(&client, "client_id");

    let tokens = app.authorize(id, "mcp:base offline_access").await;
    assert_eq!(tokens["scope"], "mcp:base offline_access");
    assert!(tokens["refresh_token"].is_string());
    let access = text(&tokens, "access_token");
    assert_eq!(app.call(Some(access), "initialize").await.status(), 200);

    let (status, header) = challenge(&app.call(Some(access), "tools/call").await);
    assert_eq!(status, 403);
    assert_eq!(parameter(&header, "error").unwrap(), "insufficient_scope");
    assert_eq!(parameter(&header, "scope").unwrap(), "greeting");
    let tokens = app.authorize(id, "mcp:base offline_access greeting").await;
    let access = text(&tokens, "access_token");
    let response = app.call(Some(access), "tools/call").await;
    assert_eq!(response.status(), 200);
    let expected = json!({
        "text": "hello from protected MCP",
        "client_id": id,
        "scopes": ["mcp:base", "offline_access", "greeting"],
    });
    assert_eq!(response.json(), expected);

    let refresh = text(&tokens, "refresh_token");
    let form = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
    let refreshed = app.token(id, &form).await;
    assert_ne!(refreshed["access_token"], access);
    assert!(refreshed["refresh_token"].is_string());
    let refreshed = text(&refreshed, "access_token");
    let seen = app.call(Some(refreshed), "tools/call").await;
    assert_eq!(seen.status(), 200);
    let options = McpProtectedRequestHandlerOptions {
        jwks_url: Some(app.jwks_url.clone()),
        ..McpProtectedRequestHandlerOptions::new(AUTHORIZATION_SERVER, RESOURCE)
    };
    let handler = create_mcp_protected_request_handler(options, echo).unwrap();
    let claims = send(&handler, bearer(RESOURCE, refreshed)).await.json();
    assert_eq!(claims["aud"], RESOURCE);
}

// An endpoint in the process of the authorization server.

const ORIGIN: &str = "https://colocated.example.test";
const BASE: &str = "https://colocated.example.test/api/auth";

async fn colocated(jwt: Arc<JwtPlugin>) -> Server {
    let oauth = OAuthOptions {
        scopes: Some(strings(&["mcp:base"])),
        client_privileges: Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) })),
        ..oauth()
    };
    Server::with_jwt(ORIGIN, BASE, oauth, jwt).await
}

/// An access token the server issues to a client.
async fn issue(server: &Server) -> String {
    let body = json!({
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "client_secret_post",
        "redirect_uris": [REDIRECT],
        "client_credentials_scopes": ["mcp:base"],
    });
    let client = server.api("adminCreateOAuthClient", body).await;
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", text(&client, "client_id")),
        ("client_secret", text(&client, "client_secret")),
        ("scope", "mcp:base"),
        ("resource", BASE),
    ];
    let response = server.form("/oauth2/token", None, &form).await;
    assert_eq!(response.status(), 200, "{}", response.text());
    text(&response.json(), "access_token").to_owned()
}

/// The status of a request with a token.
async fn verify(server: &Server, options: RequireMcpAuthOptions, token: &str) -> u16 {
    let handler = require_mcp_auth(server.auth.clone(), echo, options).unwrap();
    send(&handler, bearer(&format!("{ORIGIN}/mcp"), token))
        .await
        .status()
}

#[tokio::test]
async fn accepts_access_tokens_but_no_session_tokens() {
    // Both kinds have the same issuer, audience and keys.
    let jwt = JwtPlugin {
        issuer: Some(BASE.into()),
        audience: Some(BASE.into()),
        ..Default::default()
    };
    let server = colocated(Arc::new(jwt)).await;
    let access = issue(&server).await;
    assert_eq!(verify(&server, Default::default(), &access).await, 200);
    let session = server.get("/token").headers(&server.headers).await.json();
    let session = text(&session, "token");
    assert_eq!(session.split('.').count(), 3);
    assert_eq!(verify(&server, Default::default(), session).await, 401);
}

#[tokio::test]
async fn reads_its_own_keys_without_a_request() {
    // Nothing answers at the URL of this server.
    let jwt = Arc::new(JwtPlugin::default());
    let (first, second) = (colocated(jwt.clone()).await, colocated(jwt).await);
    let (one, two) = (issue(&first).await, issue(&second).await);
    // Servers that share a plugin do not share keys.
    for (server, token, status) in [
        (&first, &one, 200),
        (&second, &two, 200),
        (&first, &one, 200),
        (&first, &two, 401),
    ] {
        assert_eq!(verify(server, Default::default(), token).await, status);
    }
}

#[tokio::test]
async fn a_custom_key_store_sees_the_request() {
    let keys = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (stored, tenants) = (keys.clone(), seen.clone());
    let get_jwks = AsyncCallback::from_async(move |()| {
        let tenant = try_current_endpoint_context().and_then(|endpoint| {
            let tenant = endpoint.headers.get("x-tenant")?;
            Some(tenant.to_str().ok()?.to_owned())
        });
        tenants.lock().unwrap().push(tenant);
        let keys = stored.lock().unwrap().clone();
        async move { Ok(keys) }
    });
    let stored = keys.clone();
    let create_jwk = AsyncCallback::from_async(move |mut key: better_auth_core::db::DbRecord| {
        key.insert("id".into(), "tenant-key".into());
        stored.lock().unwrap().push(key.clone());
        async move { Ok(key) }
    });
    let jwt = JwtPlugin {
        get_jwks: Some(get_jwks),
        create_jwk: Some(create_jwk),
        ..Default::default()
    };
    let server = colocated(Arc::new(jwt)).await;
    let token = issue(&server).await;
    seen.lock().unwrap().clear();
    let options = RequireMcpAuthOptions::default();
    let handler = require_mcp_auth(server.auth.clone(), echo, options).unwrap();
    let mut request = bearer(&format!("{ORIGIN}/mcp"), &token);
    request
        .headers_mut()
        .insert("x-tenant", "acme".parse().unwrap());
    assert_eq!(send(&handler, request).await.status(), 200);
    assert_eq!(*seen.lock().unwrap(), [Some("acme".to_owned())]);
}

#[tokio::test]
async fn requests_keys_from_a_configured_url() {
    let server = colocated(Arc::new(JwtPlugin::default())).await;
    let token = issue(&server).await;
    let keys = KeyServer::new(server.api("getJwks", json!({})).await).await;
    let options = RequireMcpAuthOptions {
        jwks_url: Some(keys.url.clone()),
        ..Default::default()
    };
    assert_eq!(verify(&server, options, &token).await, 200);
    assert_eq!(keys.requests(), 1);

    let keys = KeyServer::new(json!({ "keys": [] })).await;
    let jwt = JwtPlugin {
        remote_url: Some(keys.url.clone()),
        algorithm: Some(Algorithm::EdDSA),
        ..Default::default()
    };
    let server = colocated(Arc::new(jwt)).await;
    let token = issue(&server).await;
    assert_eq!(verify(&server, Default::default(), &token).await, 401);
    assert!(keys.requests() > 0);
}

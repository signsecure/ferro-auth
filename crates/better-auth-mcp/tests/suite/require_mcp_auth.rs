//! `require-mcp-auth.test.ts`
//!
//! Instead of a mocked verifier these tests use tokens of a real server.

use std::sync::Arc;

use axum::http::StatusCode;
use better_auth::test_utils::TestResponse;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::AuthResponse;
use better_auth_mcp::{
    McpDpopOptions, McpProtectedRequestHandlerOptions, RequireMcpAuthOptions,
    create_mcp_protected_request_handler, require_mcp_auth,
};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth_provider::{ResourceVerifyOptions, oauth_provider_resource_client};
use better_auth_oauth2::{
    AccessTokenJwtVerifyOptions, create_insufficient_scope_error, decode_protected_header,
};
use better_auth_plugins_auth::jwt::{Algorithm, JwtPlugin};
use serde_json::{Value, json};

use super::common::*;

const ORIGIN: &str = "https://app.example.com";
const BASE: &str = "https://app.example.com/api/auth";
const ENDPOINT: &str = "https://app.example.com/mcp";
const METADATA: &str =
    r#"resource_metadata="https://app.example.com/.well-known/oauth-protected-resource/api/auth""#;

async fn server() -> Server {
    Server::new(ORIGIN, BASE, oauth()).await
}

/// The claims of an access token for the server itself.
fn claims(changes: Value) -> Value {
    let mut claims = json!({ "sub": "user-1", "azp": "client", "aud": BASE, "iss": BASE });
    claims.as_object_mut().unwrap().extend(object(changes));
    claims
}

async fn send_token(
    server: &Server,
    options: RequireMcpAuthOptions,
    claims: Value,
) -> TestResponse {
    let handler = require_mcp_auth(server.auth.clone(), echo, options).unwrap();
    send(&handler, bearer(ENDPOINT, &server.sign(claims).await)).await
}

/// The answer to a request without a token.
async fn send_nothing(server: &Server, options: RequireMcpAuthOptions) -> (u16, String) {
    let handler = require_mcp_auth(server.auth.clone(), unreachable, options).unwrap();
    challenge(&send(&handler, request(ENDPOINT, &[])).await)
}

/// The answer to a request when the handler fails.
async fn fail_with(options: RequireMcpAuthOptions, error: Error) -> Result<AuthResponse> {
    let server = server().await;
    let failure = move |_, _| {
        let error = error.clone();
        async move { Err(error) }
    };
    let handler = require_mcp_auth(server.auth.clone(), failure, options).unwrap();
    let token = server.sign(claims(json!({ "scope": "mcp:read" }))).await;
    handler(bearer(ENDPOINT, &token)).await
}

#[tokio::test]
async fn expects_tokens_for_the_base_url() {
    let server = server().await;
    let response = send_token(&server, Default::default(), claims(json!({}))).await;
    assert_eq!(
        (response.status(), &response.json()["sub"]),
        (200, &json!("user-1"))
    );
    for wrong in [json!({ "aud": ORIGIN }), json!({ "iss": ORIGIN })] {
        let response = send_token(&server, Default::default(), claims(wrong)).await;
        assert_eq!(response.status(), 401);
    }
}

/// A token an authorization server signs with `ES512` works everywhere.
#[tokio::test]
async fn accepts_issued_es512_tokens() {
    let oauth = OAuthOptions {
        enforce_per_client_resources: Some(false),
        ..oauth()
    };
    let jwt = Arc::new(JwtPlugin {
        algorithm: Some(Algorithm::ES512),
        ..Default::default()
    });
    let server = Server::with_jwt(ORIGIN, ENDPOINT, oauth, jwt).await;
    let body = json!({
        "redirect_uris": [CALLBACK],
        "application_type": "native",
        "token_endpoint_auth_method": "none",
    });
    let client = server.api("adminCreateOAuthClient", body).await;
    let id = text(&client, "client_id");
    let params = [
        ("redirect_uri", CALLBACK),
        ("scope", "openid email"),
        ("resource", ENDPOINT),
    ];
    let grant = server.authorize(id, &params).await;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", id),
        ("code", &*grant.param("code")),
        ("code_verifier", &*grant.verifier),
        ("redirect_uri", CALLBACK),
        ("resource", ENDPOINT),
    ];
    let response = server.form("/oauth2/token", None, &form).await;
    let tokens = response.json();
    assert_eq!(response.status(), 200, "{tokens}");
    let token = text(&tokens, "access_token");
    let header = decode_protected_header(token).unwrap();
    assert_eq!(header.alg.as_deref(), Some("ES512"));
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let first = if signature.starts_with('A') { "B" } else { "A" };
    let tampered = format!("{signed}.{first}{}", &signature[1..]);

    // The resource client.
    let resource = oauth_provider_resource_client(Some(server.auth.clone()));
    let options = || ResourceVerifyOptions {
        verify_options: AccessTokenJwtVerifyOptions::new(vec![], vec![ENDPOINT.into()]),
        ..Default::default()
    };
    let verified = resource.verify_bearer_token(Some(token), options()).await;
    let verified = verified.unwrap();
    assert_eq!(verified["azp"], id);
    let refused = resource.verify_bearer_token(Some(&tampered), options());
    assert!(refused.await.is_err());

    // An endpoint in the same process, and one that runs elsewhere.
    let local = RequireMcpAuthOptions {
        resource: Some(ENDPOINT.into()),
        ..Default::default()
    };
    let remote = McpProtectedRequestHandlerOptions {
        jwks_url: Some(server.serve_keys().await),
        ..McpProtectedRequestHandlerOptions::new(BASE, ENDPOINT)
    };
    for handler in [
        require_mcp_auth(server.auth.clone(), echo, local).unwrap(),
        create_mcp_protected_request_handler(remote, echo).unwrap(),
    ] {
        let response = send(&handler, bearer(ENDPOINT, token)).await;
        assert_eq!(response.status(), 200, "{}", response.text());
        assert_eq!(response.json()["sub"], verified["sub"]);
        let refused = send(&handler, bearer(ENDPOINT, &tampered)).await;
        assert_eq!(refused.status(), 401);
    }
}

#[tokio::test]
async fn challenges_requests_without_a_token() {
    let server = server().await;
    let scopes = |scopes: &[&str]| Some(strings(scopes));
    for (options, hint) in [
        (RequireMcpAuthOptions::default(), ""),
        (
            RequireMcpAuthOptions {
                challenge_scopes: scopes(&["openid", "profile"]),
                ..Default::default()
            },
            ", scope=\"openid profile\"",
        ),
        // The hint defaults to the required scopes.
        (
            RequireMcpAuthOptions {
                required_scopes: scopes(&["mcp:read", "mcp:write"]),
                ..Default::default()
            },
            ", scope=\"mcp:read mcp:write\"",
        ),
    ] {
        let expected = format!("Bearer {METADATA}{hint}");
        assert_eq!(send_nothing(&server, options).await, (401, expected));
    }
}

#[tokio::test]
async fn answers_dpop_requests_with_a_dpop_challenge() {
    let server = server().await;
    let token = server.sign(claims(json!({}))).await;
    let authorization = format!("DPoP {token}");
    let send_with = async |options| {
        let handler = require_mcp_auth(server.auth.clone(), unreachable, options).unwrap();
        let request = request(ENDPOINT, &[("authorization", &authorization)]);
        challenge(&send(&handler, request).await)
    };
    let (status, header) = send_with(RequireMcpAuthOptions::default()).await;
    assert_eq!(status, 401);
    assert!(header.starts_with("DPoP "), "{header}");
    let (status, header) = send_with(RequireMcpAuthOptions {
        dpop: Some(McpDpopOptions {
            signing_algorithms: Some(strings(&["ES256"])),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await;
    assert_eq!(status, 401);
    assert!(header.contains("algs=\"ES256\""), "{header}");
}

#[tokio::test]
async fn expects_tokens_for_an_explicit_resource() {
    let server = server().await;
    let resource = "https://mcp.example.com/mcp";
    let options = || RequireMcpAuthOptions {
        resource: Some(resource.into()),
        ..Default::default()
    };
    let response = send_token(&server, options(), claims(json!({ "aud": resource }))).await;
    assert_eq!(response.status(), 200);
    let response = send_token(&server, options(), claims(json!({}))).await;
    assert_eq!(response.status(), 401);
}

#[tokio::test]
async fn enforces_scopes() {
    let server = server().await;
    let token = || claims(json!({ "scope": "mcp:read mcp:write" }));
    let options = |scope: &str| RequireMcpAuthOptions {
        required_scopes: Some(strings(&[scope])),
        ..Default::default()
    };
    let response = send_token(&server, options("mcp:read"), token()).await;
    assert_eq!(response.status(), 200);
    let only_read = claims(json!({ "scope": "mcp:read" }));
    let response = send_token(&server, options("mcp:write"), only_read).await;
    let expected = format!(
        r#"Bearer error="insufficient_scope", scope="mcp:write", {METADATA}, error_description="access token is missing required scope: mcp:write""#
    );
    assert_eq!(challenge(&response), (403, expected));
}

#[tokio::test]
async fn a_handler_can_ask_for_the_scope_of_a_tool() {
    let options = RequireMcpAuthOptions {
        challenge_scopes: Some(strings(&["mcp:read"])),
        ..Default::default()
    };
    let scopes = strings(&["mcp:admin"]);
    let error = create_insufficient_scope_error(&scopes, Some("tool requires mcp:admin"));
    let response = fail_with(options, Error::other(error.unwrap()))
        .await
        .unwrap();
    let expected = format!(
        r#"Bearer error="insufficient_scope", scope="mcp:admin", {METADATA}, error_description="tool requires mcp:admin""#
    );
    assert_eq!(challenge(&TestResponse(response)), (403, expected));
}

#[tokio::test]
async fn passes_on_the_errors_of_a_handler() {
    // A new authorization does not make the user a member.
    let body = json!({ "message": "user is not a member of this organization" });
    let denial = ApiError::from_status(StatusCode::FORBIDDEN, Some(body.clone()));
    let options = RequireMcpAuthOptions {
        required_scopes: Some(strings(&["mcp:read"])),
        ..Default::default()
    };
    let passed = fail_with(options, denial.into()).await.unwrap_err();
    let passed = passed.as_api_error().unwrap();
    assert_eq!(passed.status, StatusCode::FORBIDDEN);
    assert_eq!(passed.body.as_ref(), Some(&body));

    for error in [
        Error::other(std::io::Error::other("database connection lost")),
        Error::msg("primitive failure"),
    ] {
        let passed = fail_with(Default::default(), error.clone())
            .await
            .unwrap_err();
        assert!(passed.ptr_eq(&error), "{passed}");
    }
}

#[tokio::test]
async fn needs_the_canonical_url_of_a_resource() {
    let server = server().await;
    for resource in ["urn:example:mcp", "https://mcp.example.com/mcp?tenant=a"] {
        let options = RequireMcpAuthOptions {
            resource: Some(resource.into()),
            ..Default::default()
        };
        let error = require_mcp_auth(server.auth.clone(), unreachable, options);
        let error = error.map(|_| ()).unwrap_err().to_string();
        assert!(error.contains("MCP resource"), "{error}");
    }
}

#[tokio::test]
async fn does_not_put_unsafe_scopes_in_a_header() {
    let options = RequireMcpAuthOptions {
        challenge_scopes: Some(strings(&["mcp:read\r\nX-Test: injected"])),
        ..Default::default()
    };
    let server = server().await;
    let handler = require_mcp_auth(server.auth.clone(), unreachable, options).unwrap();
    let error = handler(request(ENDPOINT, &[])).await.unwrap_err();
    assert!(
        error.to_string().contains("invalid challenge scope"),
        "{error}"
    );
}

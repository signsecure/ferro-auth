//! `handler.test.ts`
//!
//! Instead of a mocked verifier these tests use tokens that are valid or not.

use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::StatusCode;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_mcp::{
    McpDpopOptions, McpProtectedRequestHandlerOptions, create_mcp_protected_request_handler,
};
use better_auth_oauth2::{AccessTokenJwtVerifyOptions, create_insufficient_scope_error};
use serde_json::{Value, json};

use super::common::*;

const ISSUER: &str = "https://app.example.com";
const RESOURCE: &str = "https://app.example.com/mcp";

struct Resource {
    key: Key,
    keys: KeyServer,
}

impl Resource {
    async fn new(alg: &'static str) -> Self {
        let key = Key::new(alg);
        let keys = key.publish().await;
        Self { key, keys }
    }

    fn options(&self) -> McpProtectedRequestHandlerOptions {
        McpProtectedRequestHandlerOptions {
            jwks_url: Some(self.keys.url.clone()),
            ..McpProtectedRequestHandlerOptions::new(ISSUER, RESOURCE)
        }
    }

    fn token(&self, claims: Value) -> String {
        let mut payload = json!({ "iss": ISSUER, "aud": RESOURCE, "sub": "user-1" });
        payload.as_object_mut().unwrap().extend(object(claims));
        self.key.sign(payload)
    }
}

fn dpop(algorithms: &[&str]) -> Option<McpDpopOptions> {
    Some(McpDpopOptions {
        signing_algorithms: Some(strings(algorithms)),
        ..Default::default()
    })
}

fn insufficient_scope(scopes: &[&str]) -> Error {
    Error::other(create_insufficient_scope_error(&strings(scopes), None).unwrap())
}

#[tokio::test]
async fn challenges_for_a_missing_scope() {
    let it = Resource::new("EdDSA").await;
    let options = McpProtectedRequestHandlerOptions {
        required_scopes: Some(strings(&["mcp:write"])),
        ..it.options()
    };
    let handler = create_mcp_protected_request_handler(options, unreachable).unwrap();
    let response = send(&handler, bearer(RESOURCE, &it.token(json!({})))).await;
    let expected = r#"Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="https://app.example.com/.well-known/oauth-protected-resource/mcp", error_description="access token is missing required scope: mcp:write""#;
    assert_eq!(challenge(&response), (403, expected.into()));
}

#[tokio::test]
async fn checks_tokens_with_the_configured_options() {
    let options = |it: &Resource| McpProtectedRequestHandlerOptions {
        // The issuer and the audience are those of the resource.
        jwt_verify_options: Some(AccessTokenJwtVerifyOptions {
            algorithms: Some(strings(&["ES256"])),
            ..AccessTokenJwtVerifyOptions::new(strings(&["ignored"]), strings(&["ignored"]))
        }),
        challenge_scopes: Some(strings(&["mcp:read"])),
        ..it.options()
    };
    let it = Resource::new("EdDSA").await;
    let handler = create_mcp_protected_request_handler(options(&it), unreachable).unwrap();
    let response = send(&handler, bearer(RESOURCE, &it.token(json!({})))).await;
    let (status, header) = challenge(&response);
    assert_eq!(status, 401);
    assert!(header.contains("error=\"invalid_token\""), "{header}");
    assert!(header.contains("scope=\"mcp:read\""), "{header}");

    let it = Resource::new("ES256").await;
    let handler = create_mcp_protected_request_handler(options(&it), echo).unwrap();
    let response = send(&handler, bearer(RESOURCE, &it.token(json!({})))).await;
    assert_eq!(
        (response.status(), &response.json()["sub"]),
        (200, &json!("user-1"))
    );
    for claims in [
        json!({ "iss": "https://other.example.com" }),
        json!({ "aud": ISSUER }),
    ] {
        let response = send(&handler, bearer(RESOURCE, &it.token(claims))).await;
        assert_eq!(response.status(), 401);
    }
}

#[tokio::test]
async fn exposes_the_challenge_to_scripts() {
    let options = McpProtectedRequestHandlerOptions::new(ISSUER, RESOURCE);
    let handler = create_mcp_protected_request_handler(options, unreachable).unwrap();
    let response = send(&handler, request(RESOURCE, &[])).await;
    let (status, header) = challenge(&response);
    assert_eq!(status, 401);
    assert!(header.starts_with("Bearer "), "{header}");
    let exposed = response.header("access-control-expose-headers");
    assert_eq!(exposed, Some("WWW-Authenticate"));
}

/// A client cannot choose which URL its proof is checked against.
#[tokio::test]
async fn binds_proofs_to_the_origin_of_the_resource() {
    let it = Resource::new("EdDSA").await;
    let proof_key = Key::new("ES256");
    let handler = create_mcp_protected_request_handler(it.options(), echo).unwrap();
    let token = it.token(json!({ "cnf": proof_key.confirmation() }));
    let authorization = format!("DPoP {token}");
    let forged = "https://other.example/mcp";
    for (proven, target, host, is_accepted) in [
        // Servers pass on only the path.
        (RESOURCE, "/mcp", Some("app.example.com"), true),
        (RESOURCE, "/mcp?cursor=1", None, true),
        // A proxy may use its own host.
        (RESOURCE, "/mcp", Some("internal:8080"), true),
        (RESOURCE, "http://internal:8080/mcp", None, true),
        (forged, "/mcp", Some("other.example"), false),
        (forged, forged, None, false),
        (forged, forged, Some("other.example"), false),
        (
            "http://localhost/mcp",
            "http://localhost/mcp",
            Some("localhost"),
            false,
        ),
        // The path is the one of the request.
        (RESOURCE, "/other", None, false),
    ] {
        let proof = proof_key.proof(proven, &token);
        let mut headers = vec![("authorization", &*authorization), ("dpop", &*proof)];
        headers.extend(host.map(|host| ("host", host)));
        let response = send(&handler, request(target, &headers)).await;
        let expected = if is_accepted { 200 } else { 401 };
        assert_eq!(response.status(), expected, "{proven} {target} {host:?}");
        if !is_accepted {
            let (_, challenge) = challenge(&response);
            assert!(challenge.contains("invalid_dpop_proof"), "{challenge}");
        }
    }
}

#[tokio::test]
async fn answers_dpop_requests_with_a_dpop_challenge() {
    let it = Resource::new("EdDSA").await;
    let proof_key = Key::new("ES256");
    let send_with = async |claims: Value| {
        let options = McpProtectedRequestHandlerOptions {
            dpop: dpop(&["ES256"]),
            ..it.options()
        };
        let handler = create_mcp_protected_request_handler(options, |_, _| async {
            Err(insufficient_scope(&["mcp:admin"]))
        });
        let mut payload = json!({ "cnf": proof_key.confirmation() });
        payload.as_object_mut().unwrap().extend(object(claims));
        let token = it.token(payload);
        let headers = [
            ("authorization", format!("DPoP {token}")),
            ("dpop", proof_key.proof(RESOURCE, &token)),
        ];
        let headers = headers
            .each_ref()
            .map(|(name, value)| (*name, value.as_str()));
        challenge(&send(&handler.unwrap(), request(RESOURCE, &headers)).await)
    };

    let (status, header) = send_with(json!({ "exp": 1_000_000_000 })).await;
    assert_eq!(status, 401);
    assert!(
        header.starts_with("DPoP error=\"invalid_token\", error_description="),
        "{header}"
    );
    assert!(header.ends_with(", algs=\"ES256\""), "{header}");
    assert!(!header.contains("resource_metadata"), "{header}");

    let expected = r#"DPoP error="insufficient_scope", scope="mcp:admin", error_description="access token is missing required scope: mcp:admin", algs="ES256""#;
    assert_eq!(send_with(json!({})).await, (403, expected.into()));
}

/// What a handler that fails with an error answers.
async fn fail_with(error: Error) -> Result<(u16, String)> {
    let it = Resource::new("EdDSA").await;
    let failure = move |_, _| {
        let error = error.clone();
        async move { Err(error) }
    };
    let handler = create_mcp_protected_request_handler(it.options(), failure)?;
    let response = handler(bearer(RESOURCE, &it.token(json!({})))).await?;
    Ok(challenge(&better_auth::test_utils::TestResponse(response)))
}

#[tokio::test]
async fn passes_on_the_errors_of_a_handler() {
    for error in [
        Error::other(std::io::Error::other("database connection lost")),
        Error::msg("primitive failure"),
    ] {
        let passed = fail_with(error.clone()).await.unwrap_err();
        assert!(passed.ptr_eq(&error), "{passed}");
    }

    let message = |message: &str| json!({ "message": message });
    for (status, body) in [
        (
            StatusCode::FORBIDDEN,
            message("user is not a member of this organization"),
        ),
        (StatusCode::UNAUTHORIZED, message("handler denial")),
        (StatusCode::FORBIDDEN, message("handler denial")),
        // This only looks like the error that asks for a scope.
        (
            StatusCode::FORBIDDEN,
            json!({ "error": "insufficient_scope", "scope": "mcp:admin" }),
        ),
    ] {
        let denial = ApiError::from_status(status, Some(body.clone()));
        let passed = fail_with(denial.into()).await.unwrap_err();
        let passed = passed.as_api_error().unwrap();
        assert_eq!((passed.status, passed.body.as_ref()), (status, Some(&body)));
        assert!(!passed.headers.contains_key("www-authenticate"));
    }
}

#[tokio::test]
async fn a_handler_can_ask_for_a_scope() {
    let (status, header) = fail_with(insufficient_scope(&["mcp:admin"])).await.unwrap();
    assert_eq!(status, 403);
    assert!(header.contains("scope=\"mcp:admin\""), "{header}");
}

#[tokio::test]
async fn keeps_keys_between_requests_and_runs_the_handler_once() {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let it = Resource::new("EdDSA").await;
    let handler = create_mcp_protected_request_handler(it.options(), |request, claims| {
        CALLS.fetch_add(1, Ordering::SeqCst);
        echo(request, claims)
    })
    .unwrap();
    for count in 1..=2 {
        let response = send(&handler, bearer(RESOURCE, &it.token(json!({})))).await;
        assert_eq!(response.status(), 200);
        assert_eq!(CALLS.load(Ordering::SeqCst), count);
    }
    assert_eq!(it.keys.requests(), 1);
}

#[test]
fn needs_the_canonical_url_of_a_resource() {
    let create = |resource: &str| {
        let options = McpProtectedRequestHandlerOptions::new(ISSUER, resource);
        create_mcp_protected_request_handler(options, unreachable).map(|_| ())
    };
    for resource in INVALID_RESOURCES {
        let error = create(resource).unwrap_err().to_string();
        assert!(error.contains("MCP resource"), "{resource}: {error}");
    }
    for resource in VALID_RESOURCES {
        create(resource).unwrap();
    }
}

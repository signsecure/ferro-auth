//! `client-resource.test.ts`

use better_auth::api::ApiInput;
use better_auth_core::error::{ApiError, Error};
use better_auth_core::types::{AsyncCallback, BetterAuthOptions};
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth_provider::{ResourceVerifyOptions, oauth_provider_resource_client};
use better_auth_oauth2::{
    AccessTokenJwtVerifyOptions, DPOP_SIGNING_ALGORITHMS, ResourceRequestInput,
};
use serde_json::{Value, json};

use super::common::keys::Key;
use super::common::*;

const RESOURCE: &str = "https://api.example.com";

async fn server() -> Server {
    Server::with(BetterAuthOptions {
        base_url: Some("http://localhost:4123".into()),
        plugins: plugins(OAuthOptions {
            resources: vec![RESOURCE.into()],
            enforce_per_client_resources: Some(false),
            scopes: Some(strings(&["read:posts"])),
            client_privileges: Some(AsyncCallback::from_async(|_| async { Ok(Some(true)) })),
            ..options()
        }),
        ..Default::default()
    })
    .await
}

async fn machine_client(server: &Server) -> Value {
    server
        .admin_client(json!({
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials"],
            "client_credentials_scopes": ["read:posts"],
        }))
        .await
}

fn verify_options() -> ResourceVerifyOptions {
    ResourceVerifyOptions {
        verify_options: AccessTokenJwtVerifyOptions::new(vec![], vec![RESOURCE.into()]),
        ..Default::default()
    }
}

fn api_error(error: &Error) -> &ApiError {
    error.as_api_error().expect("the error has a challenge")
}

fn challenge(error: &Error) -> &str {
    let headers = &api_error(error).headers;
    headers["www-authenticate"].to_str().unwrap()
}

#[tokio::test]
async fn accepts_an_instance_without_a_base_url() {
    let instance = better_auth::BetterAuthBuilder::new(BetterAuthOptions::default()).build();
    let _ = oauth_provider_resource_client(Some(instance));
}

#[tokio::test]
async fn verifies_a_token_with_the_default_issuer_and_keys() {
    let server = server().await;
    let client = machine_client(&server).await;
    let body = json!({
        "grant_type": "client_credentials",
        "client_id": client["client_id"],
        "client_secret": client["client_secret"],
        "scope": "read:posts",
        "resource": RESOURCE,
    });
    let tokens = server
        .api("oauth2Token", ApiInput::new().body(body))
        .await
        .unwrap();
    let actions = oauth_provider_resource_client(Some(server.auth.clone()));
    let claims = actions
        .verify_bearer_token(tokens["access_token"].as_str(), verify_options())
        .await
        .unwrap();
    assert_eq!(claims["iss"], "http://localhost:4123/api/auth");
    assert_eq!(claims["aud"], RESOURCE);
}

#[tokio::test]
async fn answers_a_failed_dpop_request_with_a_dpop_challenge() {
    let server = server().await;
    let actions = oauth_provider_resource_client(Some(server.auth.clone()));
    let request = ResourceRequestInput {
        authorization_header: Some("DPoP not-a-valid-token".into()),
        dpop_proof_jwt: None,
        method: "GET".into(),
        url: RESOURCE.into(),
    };
    let error = actions
        .verify_access_token_request(&request, verify_options())
        .await
        .unwrap_err();
    assert_eq!(api_error(&error).status_code(), 401);
    let challenge = challenge(&error);
    let prefix = "DPoP error=\"invalid_token\", error_description=\"";
    let suffix = format!("\", algs=\"{}\"", DPOP_SIGNING_ALGORITHMS.join(" "));
    let description = challenge
        .strip_prefix(prefix)
        .and_then(|it| it.strip_suffix(&suffix));
    let description = description.unwrap_or_else(|| panic!("{challenge}"));
    assert!(
        !description.is_empty() && !description.contains('"'),
        "{challenge}"
    );
}

#[tokio::test]
async fn answers_a_dpop_token_without_a_scope_with_a_dpop_challenge() {
    let server = server().await;
    let client = machine_client(&server).await;
    let key = Key::new("ES256");
    let endpoint = "http://localhost:4123/api/auth/oauth2/token";
    let proof = key.proof("POST", endpoint, None);
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", text(&client, "client_id")),
        ("client_secret", text(&client, "client_secret")),
        ("scope", "read:posts"),
        ("resource", RESOURCE),
    ];
    let response = server
        .request(::http::Method::POST, endpoint)
        .header("dpop", &proof)
        .body("application/x-www-form-urlencoded", form_body(&form))
        .await;
    let tokens = response.json();
    assert_eq!(tokens["token_type"], "DPoP", "{tokens}");
    let access_token = text(&tokens, "access_token");

    let actions = oauth_provider_resource_client(Some(server.auth.clone()));
    let request = ResourceRequestInput {
        authorization_header: Some(format!("DPoP {access_token}")),
        dpop_proof_jwt: Some(key.proof("GET", RESOURCE, Some(access_token))),
        method: "GET".into(),
        url: RESOURCE.into(),
    };
    let options = ResourceVerifyOptions {
        required_scopes: Some(strings(&["write:posts"])),
        ..verify_options()
    };
    let error = actions
        .verify_access_token_request(&request, options)
        .await
        .unwrap_err();
    assert_eq!(api_error(&error).status_code(), 403);
    let challenge = challenge(&error);
    let prefix = "DPoP error=\"insufficient_scope\", scope=\"write:posts\", ";
    assert!(challenge.starts_with(prefix), "{challenge}");
    assert!(challenge.contains("algs=\""), "{challenge}");
}

#[tokio::test]
async fn refuses_an_unusable_resource() {
    let server = server().await;
    let actions = oauth_provider_resource_client(Some(server.auth.clone()));
    let describe =
        |overrides: Value| actions.get_protected_resource_metadata(object(overrides), None);
    for resource in [json!(""), json!(null), json!(5), json!([RESOURCE])] {
        let refused = describe(json!({ "resource": resource })).await;
        let message = refused.unwrap_err().to_string();
        assert_eq!(message, "resource must be a non-empty string", "{resource}");
    }
    let metadata = describe(json!({})).await.unwrap();
    assert_eq!(metadata["resource"], server.base_url);
}

#[tokio::test]
async fn advertises_the_resolved_issuer_as_the_authorization_server() {
    let server = server().await;
    let actions = oauth_provider_resource_client(Some(server.auth.clone()));
    let overrides = json!({ "resource": RESOURCE }).as_object().unwrap().clone();
    let metadata = actions
        .get_protected_resource_metadata(overrides, None)
        .await
        .unwrap();
    assert_eq!(
        metadata["authorization_servers"],
        json!(["http://localhost:4123/api/auth"])
    );
}

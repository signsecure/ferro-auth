//! Complete port of `packages/core/src/oauth2/validate-authorization-code.test.ts`.

use std::sync::Arc;

use better_auth_oauth2::oauth_provider::{ClientIdConfig, ProviderOptions};
use better_auth_oauth2::token_endpoint_auth::{
    TokenEndpointAuth, TokenEndpointSecretAuthentication,
};
use better_auth_oauth2::validate_authorization_code::{
    AuthorizationCodeRequestParams, authorization_code_request,
};
use indexmap::IndexMap;

#[tokio::test]
async fn sends_caller_headers_and_keeps_client_authentication_on_top() {
    let mut extra_headers = IndexMap::new();
    extra_headers.insert("X-Custom-Header".to_string(), "test-value".to_string());
    extra_headers.insert("Authorization".to_string(), "spoofed".to_string());

    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("test-client")),
            client_secret: Some("test-secret".to_string()),
            ..Default::default()
        },
        authentication: Some(TokenEndpointSecretAuthentication::Basic),
        headers: Some(extra_headers),
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(req.headers.get("x-custom-header"), Some("test-value"));
    assert!(
        req.headers
            .get("authorization")
            .unwrap()
            .starts_with("Basic ")
    );
}

#[tokio::test]
async fn lets_custom_auth_hook_replace_caller_header_in_any_casing() {
    let mut extra_headers = IndexMap::new();
    extra_headers.insert("Authorization".to_string(), "Bearer caller".to_string());

    let req = authorization_code_request(&AuthorizationCodeRequestParams {
        code: "auth-code".to_string(),
        redirect_uri: "https://rp.example.com/callback".to_string(),
        options: ProviderOptions {
            client_id: Some(ClientIdConfig::from("test-client")),
            ..Default::default()
        },
        headers: Some(extra_headers),
        token_endpoint_auth: Some(TokenEndpointAuth::Custom {
            customize_request: Arc::new(|ctx| {
                Box::pin(async move {
                    assert!(ctx.headers.contains_key("Authorization"));
                    assert_eq!(ctx.headers.get("Authorization"), Some("Bearer caller"));
                    ctx.headers.set("Authorization", "first");
                    ctx.headers.set("authorization", "Custom hook");
                    Ok(())
                })
            }),
        }),
        ..Default::default()
    })
    .await
    .unwrap();

    assert_eq!(req.headers.get("authorization"), Some("Custom hook"));
}

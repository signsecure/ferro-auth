//! `apple.test.ts`

use std::sync::{Arc, Mutex};

use better_auth_core::context::{AuthEndpointContext, current_endpoint_context};
use better_auth_core::types::{AuthContext, BetterAuthOptions, SocialProvider};
use better_auth_oauth2::generate_code_challenge;
use better_auth_social_providers::ProviderBridge;
use better_auth_social_providers::providers::{Apple, AppleOptions};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::common::{MockServer, SigningKey, verifies};
use super::{ProviderAuthUrlInput, auth_input, authorize};

const CLIENT_ID: &str = "service.example.app";

fn input(code_verifier: &str) -> ProviderAuthUrlInput {
    ProviderAuthUrlInput {
        code_verifier: code_verifier.into(),
        redirect_uri: "https://example.com/api/auth/callback/apple".into(),
        ..auth_input()
    }
}

#[tokio::test]
async fn sends_a_pkce_code_challenge_when_a_code_verifier_is_provided() {
    let verifier = "apple-code-verifier";
    let provider = Apple::new(AppleOptions::new(CLIENT_ID, "test-secret"));

    let (_, query) = authorize(&provider, input(verifier)).await;

    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(query["code_challenge"], generate_code_challenge(verifier));
    assert!(!query.contains_key("code_verifier"));
}

#[tokio::test]
async fn omits_pkce_parameters_when_no_code_verifier_is_provided() {
    let provider = Apple::new(AppleOptions::new(CLIENT_ID, "test-secret"));

    let (_, query) = authorize(&provider, input("")).await;

    assert!(!query.contains_key("code_challenge_method"));
    assert!(!query.contains_key("code_challenge"));
}

/// Whether a token with one nonce is accepted for a request with another.
async fn accepts_nonce(token_nonce: &str, request_nonce: &str) -> bool {
    let server = MockServer::start().await;
    let key = SigningKey::shared();
    server.publish(std::slice::from_ref(&key.public));
    let token = key.sign(json!({
        "sub": "apple-user-123",
        "email": "user@example.com",
        "email_verified": true,
        "nonce": token_nonce,
        "iss": "https://appleid.apple.com",
        "aud": "com.example.app",
    }));
    let provider = Apple::new(AppleOptions {
        app_bundle_identifier: Some("com.example.app".into()),
        endpoints: server.endpoints(),
        ..AppleOptions::new(CLIENT_ID, "test-secret")
    });

    let accepted = verifies(&provider, &token, Some(request_nonce)).await;

    assert_eq!(server.paths(), ["/jwks"]);
    accepted
}

fn hashed(nonce: &str) -> String {
    hex::encode(Sha256::digest(nonce))
}

#[tokio::test]
async fn accepts_a_matching_raw_nonce() {
    assert!(accepts_nonce("raw-nonce", "raw-nonce").await);
}

#[tokio::test]
async fn accepts_a_hashed_token_nonce_when_the_request_provides_the_raw_native_ios_nonce() {
    let raw = "raw-native-ios-nonce";
    assert!(accepts_nonce(&hashed(raw), raw).await);
}

#[tokio::test]
async fn rejects_a_mismatched_nonce() {
    assert!(!accepts_nonce(&hashed("raw-native-ios-nonce"), "different-nonce").await);
}

/// See <https://github.com/better-auth/better-auth/issues/1214>.
#[tokio::test]
async fn forwards_request_ctx_to_a_custom_verify_id_token_option() {
    let seen = Arc::new(Mutex::new(None));
    let mut options = AppleOptions::new(CLIENT_ID, "test-secret");
    let platform = seen.clone();
    options.provider.verify_id_token = Some(Arc::new(move |_, _| {
        let platform = platform.clone();
        Box::pin(async move {
            let headers = &current_endpoint_context().unwrap().headers;
            let header = headers.get("x-platform").unwrap().to_str().unwrap();
            *platform.lock().unwrap() = Some(header.to_owned());
            Ok(header == "ios")
        })
    }));
    let provider = ProviderBridge::built_in(Arc::new(Apple::new(options)));
    let options = Arc::new(BetterAuthOptions::default());
    let adapter = better_auth_adapters::MemoryDb::default();
    let adapter = adapter.adapter(options.clone()).unwrap();
    let context = AuthContext::new(options, adapter).unwrap();
    let mut context = AuthEndpointContext::new(Arc::new(context));
    let platform = "ios".parse().unwrap();
    context.headers.insert("x-platform", platform);

    let verified = provider
        .verify_id_token("token", Some("nonce"), Some(&context))
        .await
        .unwrap();

    assert!(verified);
    assert_eq!(seen.lock().unwrap().as_deref(), Some("ios"));
}

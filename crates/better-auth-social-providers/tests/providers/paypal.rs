//! `paypal.test.ts`

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use better_auth_crypto::sign_jwt;
use better_auth_oauth2::OAuthProvider;
use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{PayPal, PayPalEnvironment, PayPalOptions};
use serde_json::json;

use super::common::{MockServer, Recorded};
use super::{ProviderUserInfo, code_input, form, subject, user_info};

fn options() -> PayPalOptions {
    PayPalOptions {
        environment: PayPalEnvironment::Live,
        ..PayPalOptions::new("paypal-client-id", "paypal-client-secret")
    }
}

fn provider(server: &MockServer) -> PayPal {
    PayPal::new(PayPalOptions {
        endpoints: server.endpoints(),
        ..options()
    })
}

fn assert_basic_form_request(request: &Recorded) {
    let production = PayPal::new(options());
    assert_eq!(
        production.endpoints().token.as_deref(),
        Some("https://api-m.paypal.com/v1/oauth2/token")
    );
    assert_eq!(request.path, "/token");
    assert_eq!(request.header("accept"), Some("application/json"));
    let credentials = STANDARD.encode("paypal-client-id:paypal-client-secret");
    assert_eq!(
        request.header("authorization"),
        Some(format!("Basic {credentials}").as_str())
    );
    assert_eq!(
        request.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
}

#[tokio::test]
async fn exchanges_an_authorization_code_with_basic_authentication() {
    let server = MockServer::issuing("access-token").await;
    let redirect_uri = "https://app.example.com/api/auth/callback/paypal";

    let tokens = provider(&server)
        .validate_authorization_code(code_input(redirect_uri, Some("code-verifier")))
        .await;

    let tokens = tokens.unwrap().unwrap();
    assert_eq!(tokens.access_token.as_deref(), Some("access-token"));
    let request = server.request();
    assert_basic_form_request(&request);
    assert_eq!(
        request.form(),
        form(&[
            ("code", "authorization-code"),
            ("code_verifier", "code-verifier"),
            ("grant_type", "authorization_code"),
            ("redirect_uri", redirect_uri),
        ])
    );
}

#[tokio::test]
async fn refreshes_an_access_token_with_basic_authentication() {
    let server = MockServer::issuing("refreshed-access-token").await;

    let tokens = provider(&server)
        .refresh_access_token("refresh-token", None)
        .await;

    let access_token = tokens.unwrap().access_token;
    assert_eq!(access_token.as_deref(), Some("refreshed-access-token"));
    let request = server.request();
    assert_basic_form_request(&request);
    assert_eq!(
        request.form(),
        form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "refresh-token"),
        ])
    );
}

/// Loads the user `paypal-user-123`, optionally with a `sub`, next to an ID
/// token for `id_token_subject`.
async fn load(
    profile_sub: Option<&str>,
    id_token_subject: &str,
) -> (PayPal, Option<ProviderUserInfo>) {
    let server = MockServer::start().await;
    let mut profile = json!({
        "user_id": "paypal-user-123",
        "name": "PayPal User",
        "given_name": "PayPal",
        "family_name": "User",
        "email": "paypal-user@example.com",
        "email_verified": true,
        "picture": "https://example.com/avatar.png",
    });
    if let Some(sub) = profile_sub {
        profile["sub"] = sub.into();
    }
    server.reply("/userinfo", profile);
    let claims = json!({ "sub": id_token_subject });
    let id_token = sign_jwt(&claims, "test-secret", 3600).unwrap();
    let provider = provider(&server);
    let info = user_info(&provider, Some("paypal-access-token"), Some(&id_token)).await;
    (provider, info)
}

#[tokio::test]
async fn returns_user_info_when_the_id_token_subject_matches_the_profile() {
    let (provider, info) = load(None, "paypal-user-123").await;
    let info = info.unwrap();
    assert_eq!(info.user.email.as_deref(), Some("paypal-user@example.com"));
    assert_eq!(subject(&provider, &info.data).await, "paypal-user-123");
}

#[tokio::test]
async fn keeps_the_paypal_user_id_when_the_profile_subject_matches() {
    let (provider, info) = load(Some("paypal-subject-123"), "paypal-subject-123").await;
    assert_eq!(
        subject(&provider, &info.unwrap().data).await,
        "paypal-user-123"
    );
}

#[tokio::test]
async fn returns_null_when_the_id_token_subject_does_not_match_the_profile() {
    let (_, info) = load(None, "paypal-user-456").await;
    assert!(info.is_none());
}

#[tokio::test]
async fn prefers_the_profile_subject_over_user_id_when_validating_the_id_token() {
    let (_, info) = load(Some("paypal-user-456"), "paypal-user-123").await;
    assert!(info.is_none());
}

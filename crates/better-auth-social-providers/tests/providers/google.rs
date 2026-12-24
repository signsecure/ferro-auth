//! `google.test.ts`

use better_auth_crypto::sign_jwt;
use better_auth_oauth2::{OAuthIdTokenConfig, OAuthProvider, VerifyClaimsFn};
use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{
    Google, GoogleOptions, VerifyGoogleIdTokenOptions, verify_google_id_token,
};
use serde_json::{Value, json};

use super::common::{MockServer, SigningKey};
use super::user_info;

const CLIENT_ID: &str = "google-client-id";

fn provider(hd: Option<&str>) -> Google {
    Google::new(GoogleOptions {
        hd: hd.map(Into::into),
        ..GoogleOptions::new(CLIENT_ID, "google-client-secret")
    })
}

fn claims(extra: Value) -> Value {
    let mut claims = json!({
        "sub": "google-user-123",
        "email": "user@example.com",
        "email_verified": true,
        "name": "Workspace User",
        "picture": "https://example.com/avatar.png",
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
    });
    let extra = extra.as_object().unwrap().clone();
    claims.as_object_mut().unwrap().extend(extra);
    claims
}

fn verifier(provider: &Google) -> Option<&VerifyClaimsFn> {
    match provider.id_token_config().unwrap() {
        OAuthIdTokenConfig::Jwks(config) => config.verify_claims.as_ref(),
        OAuthIdTokenConfig::CustomVerify(_) => panic!("expected keys"),
    }
}

fn accepts_claims(hd: &str, claims: Value) -> bool {
    let provider = provider(Some(hd));
    verifier(&provider).unwrap()(claims.as_object().unwrap())
}

#[test]
fn accepts_a_token_whose_hd_claim_matches_the_configured_hd() {
    assert!(accepts_claims(
        "example.com",
        json!({ "hd": "example.com" })
    ));
}

#[test]
fn rejects_a_token_whose_hd_claim_does_not_match() {
    assert!(!accepts_claims("example.com", json!({ "hd": "other.com" })));
}

#[test]
fn rejects_a_token_missing_the_hd_claim_when_hd_is_configured() {
    assert!(!accepts_claims("example.com", json!({})));
}

#[test]
fn accepts_any_workspace_hd_when_hd_is_configured_as_a_wildcard() {
    assert!(accepts_claims("*", json!({ "hd": "example.com" })));
}

#[test]
fn rejects_a_token_missing_the_hd_claim_when_hd_is_configured_as_a_wildcard() {
    assert!(!accepts_claims("*", json!({})));
}

#[test]
fn does_not_define_an_hd_claim_verifier_when_hd_is_not_configured() {
    assert!(verifier(&provider(None)).is_none());
}

/// The email of the user behind a token, if there is one.
async fn email(hd: Option<&str>, extra: Value) -> Option<String> {
    let token = SigningKey::shared().sign(claims(extra));
    let info = user_info(&provider(hd), Some("access"), Some(&token)).await;
    info.map(|info| info.user.email.unwrap())
}

#[tokio::test]
async fn returns_the_user_when_the_hd_claim_matches() {
    let email = email(Some("example.com"), json!({ "hd": "example.com" })).await;
    assert_eq!(email.as_deref(), Some("user@example.com"));
}

#[tokio::test]
async fn returns_null_when_the_hd_claim_does_not_match() {
    let email = email(Some("example.com"), json!({ "hd": "other.com" })).await;
    assert_eq!(email, None);
}

#[tokio::test]
async fn returns_null_when_the_hd_claim_is_missing_and_hd_is_configured() {
    assert_eq!(email(Some("example.com"), json!({})).await, None);
}

#[tokio::test]
async fn returns_the_user_for_any_workspace_hd_when_hd_is_configured_as_a_wildcard() {
    let email = email(Some("*"), json!({ "hd": "example.com" })).await;
    assert_eq!(email.as_deref(), Some("user@example.com"));
}

#[tokio::test]
async fn returns_null_when_the_hd_claim_is_missing_and_hd_is_configured_as_a_wildcard() {
    assert_eq!(email(Some("*"), json!({})).await, None);
}

#[tokio::test]
async fn returns_the_user_regardless_of_hd_when_hd_is_not_configured() {
    let email = email(None, json!({ "hd": "anything.com" })).await;
    assert_eq!(email.as_deref(), Some("user@example.com"));
}

/// The subject of a token, if it verifies against the published keys.
async fn verified_subject(server: &MockServer, token: String) -> Option<Value> {
    let options = VerifyGoogleIdTokenOptions {
        token,
        audience: vec![CLIENT_ID.into()],
        nonce: None,
        jwks_url: server.endpoints().jwks,
    };
    let payload = verify_google_id_token(&options).await?;
    Some(payload["sub"].clone())
}

#[tokio::test]
async fn verifies_an_id_token_without_requiring_a_kid_header() {
    assert_eq!(
        provider(None).endpoints().jwks.as_deref(),
        Some("https://www.googleapis.com/oauth2/v3/certs")
    );
    let server = MockServer::start().await;
    let key = SigningKey::shared();
    server.publish(std::slice::from_ref(&key.public));
    let token = key.sign_with_kid(None, claims(json!({})));

    let subject = verified_subject(&server, token).await;

    assert_eq!(subject.unwrap(), "google-user-123");
}

/// See <https://github.com/better-auth/better-auth/issues/11636>.
#[tokio::test]
async fn accepts_a_token_whose_nbf_is_a_few_seconds_ahead_of_the_server_clock() {
    let server = MockServer::start().await;
    let key = SigningKey::shared();
    server.publish(std::slice::from_ref(&key.public));
    let not_before = chrono::Utc::now().timestamp() + 5;
    let token = key.sign(claims(json!({ "nbf": not_before })));

    let subject = verified_subject(&server, token).await;

    assert_eq!(subject.unwrap(), "google-user-123");
}

#[tokio::test]
async fn rejects_tokens_signed_with_symmetric_algorithms_before_fetching_google_keys() {
    let server = MockServer::start().await;
    let token = sign_jwt(&claims(json!({})), "a-symmetric-secret", 3600).unwrap();

    assert_eq!(verified_subject(&server, token).await, None);
    assert!(server.requests().is_empty());
}

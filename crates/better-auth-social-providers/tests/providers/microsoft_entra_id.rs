//! `microsoft-entra-id.test.ts`

use better_auth_social_providers::SocialOAuthProvider;
use better_auth_social_providers::providers::{Microsoft, MicrosoftOptions};
use serde_json::{Value, json};

use super::common::{MockServer, SigningKey, unsecured_jwt, verifies};
use super::{mapping, subject, user_info};

const CLIENT_ID: &str = "ms-app";
const AUTHORITY: &str = "https://login.microsoftonline.com";
const CONSUMER_TENANT_ID: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const WORK_TENANT_ID: &str = "11111111-2222-3333-4444-555555555555";

/// A public client of a tenant.
fn options(server: &MockServer, tenant: &str) -> MicrosoftOptions {
    let mut options = MicrosoftOptions {
        tenant_id: Some(tenant.into()),
        endpoints: server.endpoints(),
        ..MicrosoftOptions::new(CLIENT_ID, "")
    };
    options.provider.client_secret = None;
    options
}

/// Publishes the shared key the way Microsoft does, without its algorithm.
async fn microsoft() -> MockServer {
    let server = MockServer::start().await;
    let mut key = SigningKey::shared().public.clone();
    key.alg = None;
    server.publish(&[key]);
    server
}

fn tenant_token(tenant: &str) -> String {
    token(json!({ "tid": tenant, "iss": format!("{AUTHORITY}/{tenant}/v2.0") }))
}

fn token(claims: Value) -> String {
    let mut token = json!({ "sub": "ms-user-1", "aud": CLIENT_ID });
    let claims = claims.as_object().unwrap().clone();
    token.as_object_mut().unwrap().extend(claims);
    SigningKey::shared().sign(token)
}

async fn accepts(tenant: &str, token: &str) -> bool {
    let server = microsoft().await;
    let provider = Microsoft::new(options(&server, tenant)).unwrap();
    verifies(&provider, token, None).await
}

#[tokio::test]
async fn rejects_a_consumer_tenant_token_when_restricted_to_organizations() {
    assert!(!accepts("organizations", &tenant_token(CONSUMER_TENANT_ID)).await);
}

#[tokio::test]
async fn rejects_a_work_tenant_token_when_restricted_to_consumers() {
    assert!(!accepts("consumers", &tenant_token(WORK_TENANT_ID)).await);
}

#[tokio::test]
async fn accepts_a_work_tenant_token_under_organizations() {
    assert!(accepts("organizations", &tenant_token(WORK_TENANT_ID)).await);
}

#[tokio::test]
async fn accepts_a_consumer_tenant_token_under_consumers() {
    assert!(accepts("consumers", &tenant_token(CONSUMER_TENANT_ID)).await);
}

#[tokio::test]
async fn accepts_any_tenant_under_common() {
    assert!(accepts("common", &tenant_token(WORK_TENANT_ID)).await);
    assert!(accepts("common", &tenant_token(CONSUMER_TENANT_ID)).await);
}

#[tokio::test]
async fn rejects_a_token_whose_issuer_does_not_name_its_own_tenant() {
    // The signature and audience are valid, but Microsoft never issues a token
    // for one tenant in the name of another.
    let token = token(json!({
        "tid": WORK_TENANT_ID,
        "iss": format!("{AUTHORITY}/{CONSUMER_TENANT_ID}/v2.0"),
    }));
    assert!(!accepts("common", &token).await);
}

#[tokio::test]
async fn accepts_a_valid_token_when_the_authority_is_configured_with_a_trailing_slash() {
    let server = microsoft().await;
    let provider = Microsoft::new(MicrosoftOptions {
        authority: Some(format!("{AUTHORITY}/")),
        ..options(&server, "common")
    });
    let token = tenant_token(WORK_TENANT_ID);
    assert!(verifies(&provider.unwrap(), &token, None).await);
}

#[tokio::test]
async fn rejects_a_token_with_a_non_string_tid() {
    let token = token(json!({ "iss": format!("{AUTHORITY}/{WORK_TENANT_ID}/v2.0") }));
    assert!(!accepts("common", &token).await);
}

/// An ID token with a profile. The optional claims win over the common ones,
/// and `null` removes a claim.
fn profile_token(claims: Value) -> String {
    let mut profile = json!({
        "sub": "ms-pairwise-sub",
        "oid": "ms-stable-oid",
        "tid": WORK_TENANT_ID,
        "email": "user@example.com",
        "name": "Microsoft User",
    });
    let profile_claims = profile.as_object_mut().unwrap();
    profile_claims.extend(claims.as_object().unwrap().clone());
    profile_claims.retain(|_, claim| !claim.is_null());
    unsecured_jwt(&profile)
}

async fn reads_email_verified(claim: Value, verified: bool) {
    let server = MockServer::start().await;
    let provider = Microsoft::new(options(&server, "common")).unwrap();
    let id_token = profile_token(json!({ "email_verified": claim }));

    let info = user_info(&provider, None, Some(&id_token)).await;

    assert_eq!(info.unwrap().user.email_verified, verified);
}

#[tokio::test]
async fn reads_email_verified_true_as_verified() {
    reads_email_verified(json!(true), true).await;
}

#[tokio::test]
async fn reads_email_verified_true_text_as_verified() {
    reads_email_verified(json!("true"), true).await;
}

#[tokio::test]
async fn reads_email_verified_false_as_unverified() {
    reads_email_verified(json!(false), false).await;
}

#[tokio::test]
async fn reads_email_verified_uppercase_text_as_unverified() {
    reads_email_verified(json!("TRUE"), false).await;
}

#[tokio::test]
async fn reads_email_verified_list_as_unverified() {
    reads_email_verified(json!(["true"]), false).await;
}

/// See <https://github.com/better-auth/better-auth/issues/10194>.
#[tokio::test]
async fn uses_the_stable_oid_claim_instead_of_the_pairwise_sub_claim() {
    let server = MockServer::start().await;
    let provider = Microsoft::new(options(&server, "common")).unwrap();
    let id_token = profile_token(json!({}));

    let info = user_info(&provider, Some("ms-access-token"), Some(&id_token)).await;

    let info = info.unwrap();
    assert_eq!(subject(&provider, &info.data).await, "ms-stable-oid");
    assert_eq!(info.data["oid"], "ms-stable-oid");
    assert_eq!(info.data["sub"], "ms-pairwise-sub");
    // The photo is requested, in the default size.
    assert_eq!(server.paths(), ["/photo/48"]);
}

#[tokio::test]
async fn does_not_fetch_a_photo_when_profile_photos_are_disabled_and_still_maps_the_profile() {
    let server = MockServer::start().await;
    let mut options = MicrosoftOptions {
        disable_profile_photo: true,
        ..options(&server, "common")
    };
    options.provider.map_profile_to_user = mapping(json!({ "name": "Mapped User" }));
    let provider = Microsoft::new(options).unwrap();
    let id_token = profile_token(json!({}));

    let info = user_info(&provider, Some("ms-access-token"), Some(&id_token)).await;

    assert_eq!(info.unwrap().user.name.as_deref(), Some("Mapped User"));
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn does_not_fetch_a_photo_when_access_token_is_missing_and_still_maps_the_profile() {
    let server = MockServer::start().await;
    let mut options = options(&server, "common");
    options.provider.map_profile_to_user = mapping(json!({ "name": "Mapped User" }));
    let provider = Microsoft::new(options).unwrap();

    let info = user_info(&provider, None, Some(&profile_token(json!({})))).await;

    assert_eq!(info.unwrap().user.name.as_deref(), Some("Mapped User"));
    assert!(server.requests().is_empty());
}

async fn returns_none_without_a_photo(oid: Value) {
    let server = MockServer::start().await;
    let provider = Microsoft::new(options(&server, "common")).unwrap();
    let id_token = profile_token(json!({ "oid": oid }));

    let info = user_info(&provider, Some("ms-access-token"), Some(&id_token)).await;

    assert!(info.is_none());
    assert!(server.requests().is_empty());
}

#[tokio::test]
async fn returns_null_without_fetching_a_photo_when_oid_is_missing() {
    returns_none_without_a_photo(Value::Null).await;
}

#[tokio::test]
async fn returns_null_when_the_oid_claim_is_not_a_string() {
    returns_none_without_a_photo(json!(123)).await;
}

/// A confidential client without a configured tenant.
fn confidential(server: &MockServer) -> Microsoft {
    let options = MicrosoftOptions {
        endpoints: server.endpoints(),
        ..MicrosoftOptions::new(CLIENT_ID, "ms-secret")
    };
    Microsoft::new(options).unwrap()
}

/// See <https://github.com/better-auth/better-auth/issues/11652>.
#[tokio::test]
async fn verifies_a_token_when_microsofts_jwks_keys_omit_alg() {
    let production = Microsoft::new(MicrosoftOptions::new(CLIENT_ID, "ms-secret"));
    assert_eq!(
        production.unwrap().endpoints().jwks.as_deref(),
        Some("https://login.microsoftonline.com/common/discovery/v2.0/keys")
    );
    let server = microsoft().await;
    let token = tenant_token(WORK_TENANT_ID);
    assert!(verifies(&confidential(&server), &token, None).await);
}

#[tokio::test]
async fn rejects_a_token_signed_with_an_algorithm_other_than_rs256() {
    let server = MockServer::start().await;
    let key = SigningKey::generate("ES256", "ms-test-es256-key");
    server.publish(std::slice::from_ref(&key.public));
    let token = key.sign(json!({
        "sub": "user-123",
        "email": "user@example.com",
        "tid": WORK_TENANT_ID,
        "iss": format!("{AUTHORITY}/{WORK_TENANT_ID}/v2.0"),
        "aud": CLIENT_ID,
    }));
    assert!(!verifies(&confidential(&server), &token, None).await);
}

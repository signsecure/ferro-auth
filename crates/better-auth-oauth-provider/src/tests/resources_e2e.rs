//! The unit tests of `resources-e2e.test.ts`.

use better_auth_core::record;
use chrono::Utc;

use super::validation_flow::{Boot, failure};
use crate::types::OAuthResourceInput;

const STORED: &str = "https://api.example.com/stored";
const DISABLED: &str = "https://api.example.com/stored-disabled";

#[tokio::test]
async fn finds_resources_that_are_only_stored() {
    let boot = Boot::new(false, vec![]).await;
    for (identifier, is_disabled) in [(STORED, false), (DISABLED, true)] {
        let now = Utc::now();
        let resource = record! {
            "identifier" => identifier,
            "name" => identifier,
            "accessTokenTtl" => 120,
            "disabled" => is_disabled,
            "policyVersion" => 1,
            "createdAt" => now,
            "updatedAt" => now,
        };
        boot.insert("oauthResource", resource).await;
    }
    let policy = boot
        .resolve(&[STORED], "client-x", &["read"])
        .await
        .unwrap();
    assert_eq!(policy.audience, [STORED]);
    assert_eq!(policy.access_token_ttl, Some(120));
    for refused in ["https://api.example.com/unknown", DISABLED] {
        let outcome = boot.resolve(&[refused], "client-x", &[]).await;
        assert_eq!(failure(outcome).0, "invalid_target");
    }
}

#[tokio::test]
async fn uses_the_shortest_refresh_token_lifetime() {
    let resource = |identifier: &str, lifetime| OAuthResourceInput {
        refresh_token_ttl: Some(lifetime),
        ..identifier.into()
    };
    let (a, b) = ("https://api.example.com/a", "https://api.example.com/b");
    let boot = Boot::new(false, vec![resource(a, 600), resource(b, 120)]).await;
    let policy = boot.resolve(&[a], "client-x", &[]).await.unwrap();
    assert_eq!(policy.refresh_token_ttl, Some(600));
    let policy = boot.resolve(&[a, b], "client-x", &[]).await.unwrap();
    assert_eq!(policy.refresh_token_ttl, Some(120));
}

//! `paybin.test.ts`

use better_auth_social_providers::providers::{Paybin, PaybinOptions};
use serde_json::json;

use super::common::unsecured_jwt;
use super::{user, user_info};

/// See <https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse>.
#[tokio::test]
async fn maps_the_profile_from_a_stored_id_token_after_it_expires() {
    let id_token = unsecured_jwt(&json!({
        "sub": "provider-user",
        "name": "Provider User",
        "email": "user@example.com",
        "email_verified": true,
        "picture": "https://example.com/avatar.png",
        "exp": chrono::Utc::now().timestamp() - 3600,
    }));
    let provider = Paybin::new(PaybinOptions::new("paybin-client", "client-secret"));

    let info = user_info(&provider, Some("refreshed-access-token"), Some(&id_token)).await;

    let image = Some("https://example.com/avatar.png");
    let expected = user(Some("Provider User"), "user@example.com", image, true);
    assert_eq!(info.unwrap().user, expected);
}

//! `twitch.test.ts`

use better_auth_social_providers::providers::{Twitch, TwitchOptions};
use serde_json::json;

use super::common::unsecured_jwt;
use super::{user, user_info};

/// See <https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse>
/// and <https://dev.twitch.tv/docs/authentication/refresh-tokens/>.
#[tokio::test]
async fn maps_the_profile_from_a_stored_id_token_after_it_expires() {
    let id_token = unsecured_jwt(&json!({
        "sub": "provider-user",
        "preferred_username": "Provider User",
        "email": "user@example.com",
        "email_verified": true,
        "picture": "https://example.com/avatar.png",
        "exp": chrono::Utc::now().timestamp() - 3600,
    }));
    let provider = Twitch::new(TwitchOptions::new("twitch-client", "client-secret"));

    let info = user_info(&provider, Some("refreshed-access-token"), Some(&id_token)).await;

    let image = Some("https://example.com/avatar.png");
    let expected = user(Some("Provider User"), "user@example.com", image, true);
    assert_eq!(info.unwrap().user, expected);
}

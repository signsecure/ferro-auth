//! Spotify.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, provider_options, social_provider,
    text,
};

provider_options! {
    /// Options of [`Spotify`].
    pub struct SpotifyOptions {}
}

/// Spotify.
#[derive(Clone)]
pub struct Spotify {
    core: ProviderCore,
}

impl Spotify {
    /// Creates the provider.
    pub fn new(options: SpotifyOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("spotify", "Spotify"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://accounts.spotify.com/authorize",
                    "https://accounts.spotify.com/api/token",
                    "https://api.spotify.com/v1/me",
                ),
                Flow {
                    scopes: &["user-read-email"],
                    pkce: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Spotify {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "display_name"),
            email: text(profile, "email"),
            image: text(&profile["images"][0], "url"),
            email_verified: false,
        }))
    }
}

social_provider!(Spotify);

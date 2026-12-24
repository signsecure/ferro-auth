//! Twitch.

use better_auth_oauth2::{CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, flag, provider_options,
    social_provider, text,
};

provider_options! {
    /// Options of [`Twitch`].
    pub struct TwitchOptions {
        /// The claims to request for the ID token. Defaults to `email`,
        /// `email_verified`, `preferred_username`, and `picture`.
        pub claims: Option<Vec<String>>,
    }
}

/// Twitch. The profile comes from the ID token.
#[derive(Clone)]
pub struct Twitch {
    core: ProviderCore,
    claims: Vec<String>,
}

impl Twitch {
    /// Creates the provider.
    pub fn new(options: TwitchOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("twitch", "Twitch"),
                options.provider,
                options.endpoints,
                ProviderEndpoints {
                    authorization: Some("https://id.twitch.tv/oauth2/authorize".into()),
                    token: Some("https://id.twitch.tv/oauth2/token".into()),
                    ..Default::default()
                },
                Flow {
                    scopes: &["user:read:email", "openid"],
                    ..Default::default()
                },
            ),
            claims: options.claims.unwrap_or_else(|| {
                ["email", "email_verified", "preferred_username", "picture"]
                    .map(str::to_owned)
                    .into()
            }),
        }
    }
}

impl ProviderSpec for Twitch {
    const SUBJECT: &'static str = "/sub";
    const PROFILE_IN_ID_TOKEN: bool = true;

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        params.claims = Some(self.claims.clone());
        Ok(())
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "preferred_username"),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(Twitch);

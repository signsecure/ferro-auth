//! Polar.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, first_text, flag,
    provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Polar`].
    pub struct PolarOptions {}
}

/// Polar.
#[derive(Clone)]
pub struct Polar {
    core: ProviderCore,
}

impl Polar {
    /// Creates the provider.
    pub fn new(options: PolarOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("polar", "Polar"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://polar.sh/oauth2/authorize",
                    "https://api.polar.sh/v1/oauth2/token",
                    "https://api.polar.sh/v1/oauth2/userinfo",
                ),
                Flow {
                    scopes: &["openid", "profile", "email"],
                    pkce: true,
                    prompt: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Polar {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["public_name", "username"]),
            email: text(profile, "email"),
            image: text(profile, "avatar_url"),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(Polar);

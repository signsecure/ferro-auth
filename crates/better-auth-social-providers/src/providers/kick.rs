//! Kick.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, provider_options, social_provider,
    text,
};

provider_options! {
    /// Options of [`Kick`].
    pub struct KickOptions {}
}

/// Kick.
#[derive(Clone)]
pub struct Kick {
    core: ProviderCore,
}

impl Kick {
    /// Creates the provider.
    pub fn new(options: KickOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("kick", "Kick"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://id.kick.com/oauth/authorize",
                    "https://id.kick.com/oauth/token",
                    "https://api.kick.com/public/v1/users",
                ),
                Flow {
                    scopes: &["user:read"],
                    pkce: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Kick {
    const SUBJECT: &'static str = "/user_id";

    fn profile(&self, mut response: Value) -> Option<Value> {
        let profile = response.pointer_mut("/data/0")?.take();
        profile.is_object().then_some(profile)
    }

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: text(profile, "profile_picture"), // Kick does not say whether the email is verified.
            email_verified: false,
        }))
    }
}

social_provider!(Kick);

//! Hugging Face.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, first_text, flag,
    provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`HuggingFace`].
    pub struct HuggingFaceOptions {}
}

/// Hugging Face.
#[derive(Clone)]
pub struct HuggingFace {
    core: ProviderCore,
}

impl HuggingFace {
    /// Creates the provider.
    pub fn new(options: HuggingFaceOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("huggingface", "Hugging Face"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://huggingface.co/oauth/authorize",
                    "https://huggingface.co/oauth/token",
                    "https://huggingface.co/oauth/userinfo",
                ),
                Flow {
                    scopes: &["openid", "profile", "email"],
                    pkce: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for HuggingFace {
    const SUBJECT: &'static str = "/sub";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["name", "preferred_username"]),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(HuggingFace);

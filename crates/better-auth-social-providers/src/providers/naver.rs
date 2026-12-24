//! Naver.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, first_text, provider_options,
    social_provider, text,
};

provider_options! {
    /// Options of [`Naver`].
    pub struct NaverOptions {}
}

/// Naver.
#[derive(Clone)]
pub struct Naver {
    core: ProviderCore,
}

impl Naver {
    /// Creates the provider.
    pub fn new(options: NaverOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("naver", "Naver"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://nid.naver.com/oauth2.0/authorize",
                    "https://nid.naver.com/oauth2.0/token",
                    "https://openapi.naver.com/v1/nid/me",
                ),
                Flow {
                    scopes: &["profile", "email"],
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Naver {
    const SUBJECT: &'static str = "/response/id";

    fn profile(&self, response: Value) -> Option<Value> {
        (response["resultcode"] == "00").then_some(response)
    }

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let user = &profile["response"];
        Ok(Some(OAuth2UserInfo {
            name: first_text(user, &["name", "nickname"]),
            email: text(user, "email"),
            image: text(user, "profile_image"),
            email_verified: false,
        }))
    }
}

social_provider!(Naver);

//! Slack.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, first_text, flag,
    provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Slack`].
    pub struct SlackOptions {}
}

/// Slack.
#[derive(Clone)]
pub struct Slack {
    core: ProviderCore,
}

impl Slack {
    /// Creates the provider.
    pub fn new(options: SlackOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("slack", "Slack"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://slack.com/openid/connect/authorize",
                    "https://slack.com/api/openid.connect.token",
                    "https://slack.com/api/openid.connect.userInfo",
                ),
                Flow {
                    scopes: &["openid", "profile", "email"],
                    request_scopes_first: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Slack {
    const SUBJECT: &'static str = "/https:~1~1slack.com~1user_id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["name"]),
            email: text(profile, "email"),
            image: text(profile, "picture")
                .filter(|url| !url.is_empty())
                .or_else(|| text(profile, "https://slack.com/user_image_512")),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(Slack);

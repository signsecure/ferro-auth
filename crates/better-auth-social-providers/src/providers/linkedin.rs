//! LinkedIn.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, flag, provider_options,
    social_provider, text,
};

provider_options! {
    /// Options of [`LinkedIn`].
    pub struct LinkedInOptions {}
}

/// LinkedIn.
#[derive(Clone)]
pub struct LinkedIn {
    core: ProviderCore,
}

impl LinkedIn {
    /// Creates the provider.
    pub fn new(options: LinkedInOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("linkedin", "Linkedin"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://www.linkedin.com/oauth/v2/authorization",
                    "https://www.linkedin.com/oauth/v2/accessToken",
                    "https://api.linkedin.com/v2/userinfo",
                ),
                Flow {
                    scopes: &["profile", "email", "openid"],
                    login_hint: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for LinkedIn {
    const SUBJECT: &'static str = "/sub";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(LinkedIn);

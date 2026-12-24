//! Paybin.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, first_text, flag, non_empty,
    provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Paybin`].
    pub struct PaybinOptions {
        /// The URL of the identity provider. Defaults to
        /// `https://idp.paybin.io`.
        pub issuer: Option<String>,
    }
}

/// Paybin.
#[derive(Clone)]
pub struct Paybin {
    core: ProviderCore,
}

impl Paybin {
    /// Creates the provider.
    pub fn new(options: PaybinOptions) -> Self {
        let issuer = non_empty(options.issuer.as_deref()).unwrap_or("https://idp.paybin.io");
        Self {
            core: ProviderCore::new(
                ("paybin", "Paybin"),
                options.provider,
                options.endpoints,
                ProviderEndpoints {
                    authorization: Some(format!("{issuer}/oauth2/authorize")),
                    token: Some(format!("{issuer}/oauth2/token")),
                    ..Default::default()
                },
                Flow {
                    scopes: &["openid", "email", "profile"],
                    pkce: true,
                    login_hint: true,
                    prompt: true,
                    requires_credentials: true,
                    requires_code_verifier: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Paybin {
    const SUBJECT: &'static str = "/sub";
    const PROFILE_IN_ID_TOKEN: bool = true;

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

social_provider!(Paybin);

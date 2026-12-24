//! Salesforce.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, flag, non_empty, provider_options,
    social_provider, text,
};

/// The Salesforce environment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SalesforceEnvironment {
    /// `test.salesforce.com`.
    Sandbox,
    /// `login.salesforce.com`.
    #[default]
    Production,
}

provider_options! {
    /// Options of [`Salesforce`].
    pub struct SalesforceOptions {
        /// Defaults to [`SalesforceEnvironment::Production`].
        pub environment: SalesforceEnvironment,
        /// The host of a custom domain, such as `mycompany.my.salesforce.com`.
        /// Takes precedence over the environment.
        pub login_url: Option<String>,
    }
}

/// Salesforce.
#[derive(Clone)]
pub struct Salesforce {
    core: ProviderCore,
}

impl Salesforce {
    /// Creates the provider.
    pub fn new(options: SalesforceOptions) -> Self {
        let host = non_empty(options.login_url.as_deref()).unwrap_or(match options.environment {
            SalesforceEnvironment::Sandbox => "test.salesforce.com",
            SalesforceEnvironment::Production => "login.salesforce.com",
        });
        Self {
            core: ProviderCore::new(
                ("salesforce", "Salesforce"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    format!("https://{host}/services/oauth2/authorize"),
                    format!("https://{host}/services/oauth2/token"),
                    format!("https://{host}/services/oauth2/userinfo"),
                ),
                Flow {
                    scopes: &["openid", "email", "profile"],
                    pkce: true,
                    requires_credentials: true,
                    requires_code_verifier: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Salesforce {
    const SUBJECT: &'static str = "/user_id";
    const LOGS_USER_INFO_ERRORS: bool = true;

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let photo = |key| text(&profile["photos"], key).filter(|url| !url.is_empty());
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: photo("picture").or_else(|| photo("thumbnail")),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(Salesforce);

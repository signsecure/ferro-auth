//! Dropbox.

use better_auth_oauth2::{CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, default_param, endpoint,
    flag, provider_options, social_provider, text,
};

/// How long the access of [`Dropbox`] lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropboxAccessType {
    /// Short-lived access tokens with a refresh token.
    Offline,
    /// Short-lived access tokens only.
    Online,
    /// Long-lived access tokens.
    Legacy,
}

impl DropboxAccessType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Online => "online",
            Self::Legacy => "legacy",
        }
    }
}

provider_options! {
    /// Options of [`Dropbox`].
    pub struct DropboxOptions {
        /// Sent as `token_access_type`.
        pub access_type: Option<DropboxAccessType>,
    }
}

/// Dropbox.
#[derive(Clone)]
pub struct Dropbox {
    core: ProviderCore,
    access_type: Option<DropboxAccessType>,
}

impl Dropbox {
    /// Creates the provider.
    pub fn new(options: DropboxOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("dropbox", "Dropbox"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://www.dropbox.com/oauth2/authorize",
                    "https://api.dropboxapi.com/oauth2/token",
                    "https://api.dropboxapi.com/2/users/get_current_account",
                ),
                Flow {
                    scopes: &["account_info.read"],
                    pkce: true,
                    ..Default::default()
                },
            ),
            access_type: options.access_type,
        }
    }
}

impl ProviderSpec for Dropbox {
    const SUBJECT: &'static str = "/account_id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        if let Some(access_type) = self.access_type {
            default_param(params, "token_access_type", access_type.as_str());
        }
        Ok(())
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(&profile["name"], "display_name"),
            email: text(profile, "email"),
            image: text(profile, "profile_photo_url"),
            email_verified: flag(profile, "email_verified"),
        }))
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        Request::post(endpoint(&self.core.endpoints.user_info)).bearer(access_token)
    }
}

social_provider!(Dropbox);

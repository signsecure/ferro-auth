//! X, formerly Twitter.

use async_trait::async_trait;
use better_auth_oauth2::{GetUserInfoInput, OAuth2UserInfo, TokenEndpointSecretAuthentication};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUserInfo, endpoint,
    placeholder_email, provider_options, social_provider, subject_text, text,
};

provider_options! {
    /// Options of [`Twitter`].
    pub struct TwitterOptions {}
}

/// X, formerly Twitter.
///
/// Users without a confirmed email get a placeholder that cannot receive mail.
#[derive(Clone)]
pub struct Twitter {
    core: ProviderCore,
}

impl Twitter {
    /// Creates the provider.
    pub fn new(options: TwitterOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("twitter", "Twitter"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://x.com/i/oauth2/authorize",
                    "https://api.x.com/2/oauth2/token",
                    "https://api.x.com/2/users/me",
                ),
                Flow {
                    scopes: &["users.read", "tweet.read", "offline.access", "users.email"],
                    pkce: true,
                    code_auth: Some(TokenEndpointSecretAuthentication::Basic),
                    refresh_auth: Some(TokenEndpointSecretAuthentication::Basic),
                    ..Default::default()
                },
            ),
        }
    }

    fn request(&self, field: &str, access_token: &str) -> Request {
        let url = endpoint(&self.core.endpoints.user_info);
        Request::get(&format!("{url}?user.fields={field}")).bearer(access_token)
    }
}

#[async_trait]
impl ProviderSpec for Twitter {
    const SUBJECT: &'static str = "/data/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        self.request("profile_image_url", access_token)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let user = &profile["data"];
        let email = match text(user, "email").filter(|email| !email.is_empty()) {
            Some(email) => email,
            None => placeholder_email(&subject_text(user.get("id"))?, "twitter")?,
        };
        Ok(Some(OAuth2UserInfo {
            name: text(user, "name"),
            email: Some(email),
            image: text(user, "profile_image_url"),
            email_verified: false,
        }))
    }

    /// The email needs its own request, since an application without access to
    /// it would otherwise not get the profile either.
    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let Some(mut profile) = self.fetch_user_info(&input.tokens).await? else {
            return Ok(None);
        };
        let access_token = input.tokens.access_token.as_deref().unwrap_or_default();
        let request = self.request("confirmed_email", access_token);
        let email = request
            .json()
            .await?
            .and_then(|response| text(&response["data"], "confirmed_email"))
            .filter(|email| !email.is_empty());
        let is_confirmed = email.is_some();
        if let (Some(email), Some(user)) = (email, profile["data"].as_object_mut()) {
            user.insert("email".into(), email.into());
        }
        let Some(mut user) = self.user(&profile)? else {
            return Ok(None);
        };
        user.email_verified = is_confirmed;
        self.core.mapped(user.into(), profile).await.map(Some)
    }
}

social_provider!(Twitter);

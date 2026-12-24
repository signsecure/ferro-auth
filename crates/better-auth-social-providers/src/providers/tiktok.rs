//! TikTok.

use async_trait::async_trait;
use better_auth_oauth2::{
    OAuth2UserInfo, ProviderAuthUrlInput, ProviderOptions, ProviderValidateCodeInput,
    RefreshAccessTokenParams, TokenEndpointAuth, ValidateAuthorizationCodeParams,
    is_reserved_authorization_param,
};
use serde_json::Value;
use std::sync::Arc;
use url::Url;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUserInfo,
    config_error, endpoint, first_text, placeholder_email, provider_options, social_provider,
    sorted_params, subject_text, text,
};

provider_options! {
    /// Options of [`TikTok`]. The client is identified by `client_key`, not by
    /// `client_id`. See [`with_client_key`](Self::with_client_key).
    pub struct TikTokOptions {}
}

impl TikTokOptions {
    /// Creates options from the client key and secret.
    pub fn with_client_key(
        client_key: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Self {
        ProviderOptions {
            client_key: Some(client_key.into()),
            client_secret: Some(client_secret.into()),
            ..Default::default()
        }
        .into()
    }
}

/// TikTok.
///
/// TikTok does not share the email of the user, who gets a placeholder that
/// cannot receive mail. `map_profile_to_user` is not called.
#[derive(Clone)]
pub struct TikTok {
    core: ProviderCore,
}

impl TikTok {
    /// Creates the provider.
    pub fn new(options: TikTokOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("tiktok", "TikTok"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://www.tiktok.com/v2/auth/authorize",
                    "https://open.tiktokapis.com/v2/oauth/token/",
                    "https://open.tiktokapis.com/v2/user/info/",
                ),
                Flow {
                    scopes: &["user.info.profile"],
                    pkce: true,
                    ..Default::default()
                },
            ),
        }
    }

    fn client_key(&self) -> &str {
        self.core.options.client_key.as_deref().unwrap_or_default()
    }

    /// Sends the credentials under the names TikTok expects.
    fn token_endpoint_auth(&self) -> Option<TokenEndpointAuth> {
        let key = self.client_key().to_owned();
        let secret = self.core.client_secret().to_owned();
        Some(TokenEndpointAuth::Custom {
            customize_request: Arc::new(move |request| {
                request.body.set("client_key", key.as_str());
                request.body.set("client_secret", secret.as_str());
                Box::pin(async { Ok(()) })
            }),
        })
    }
}

#[async_trait]
impl ProviderSpec for TikTok {
    const SUBJECT: &'static str = "/data/user/open_id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    /// Scopes are separated by commas, and PKCE is not used.
    fn authorize(&self, data: &ProviderAuthUrlInput) -> Result<Url> {
        let mut url = Url::parse(endpoint(&self.core.endpoints.authorization))
            .map_err(|error| config_error(format!("Invalid URL: {error}")))?;
        let scopes = self.core.scopes(data.scopes.as_ref()).join(",");
        let redirect_uri = self.core.redirect_uri(&data.redirect_uri);
        let mut query = url.query_pairs_mut();
        query
            .append_pair("scope", &scopes)
            .append_pair("response_type", "code")
            .append_pair("client_key", self.client_key())
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("state", &data.state);
        for (key, value) in sorted_params(data) {
            if !is_reserved_authorization_param(&key) && key != "client_key" {
                query.append_pair(&key, &value);
            }
        }
        drop(query);
        Ok(url)
    }

    fn customize_exchange(
        &self,
        data: &ProviderValidateCodeInput,
        params: &mut ValidateAuthorizationCodeParams,
    ) {
        params.redirect_uri = self.core.redirect_uri(&data.redirect_uri);
        params.options = ProviderOptions::default();
        params.token_endpoint_auth = self.token_endpoint_auth();
    }

    fn customize_refresh(&self, params: &mut RefreshAccessTokenParams) {
        params.options = ProviderOptions::default();
        params.token_endpoint_auth = self.token_endpoint_auth();
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        let url = endpoint(&self.core.endpoints.user_info);
        let fields = "open_id,avatar_large_url,display_name,username";
        Request::get(&format!("{url}?fields={fields}")).bearer(access_token)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let user = &profile["data"]["user"];
        let email = match text(user, "email").filter(|email| !email.is_empty()) {
            Some(email) => email,
            None => placeholder_email(&subject_text(user.get("open_id"))?, "tiktok")?,
        };
        Ok(Some(OAuth2UserInfo {
            name: first_text(user, &["display_name", "username"]),
            email: Some(email),
            image: text(user, "avatar_large_url"),
            email_verified: false,
        }))
    }

    async fn mapped(&self, profile: Value) -> Result<Option<SocialUserInfo>> {
        Ok(self.user(&profile)?.map(|user| SocialUserInfo {
            user: user.into(),
            data: profile,
        }))
    }
}

social_provider!(TikTok);

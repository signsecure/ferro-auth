//! PayPal.

use async_trait::async_trait;
use better_auth_core::env::logger;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, GetUserInfoInput, OAuth2Tokens, OAuth2UserInfo,
    ProviderAuthUrlInput, ProviderValidateCodeInput, RefreshAccessTokenParams, TokenEndpointAuth,
    ValidateAuthorizationCodeParams, refresh_access_token, validate_authorization_code,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUserInfo,
    config_error, decode_id_token, endpoint, flag, log_error, non_empty, provider_options,
    social_provider, text,
};

/// The PayPal environment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PayPalEnvironment {
    /// Test accounts.
    #[default]
    Sandbox,
    /// Real accounts.
    Live,
}

provider_options! {
    /// Options of [`PayPal`].
    pub struct PayPalOptions {
        /// Defaults to [`PayPalEnvironment::Sandbox`].
        pub environment: PayPalEnvironment,
        /// Whether the application needs the shipping address.
        pub request_shipping_address: bool,
    }
}

/// PayPal.
///
/// PayPal signs ID tokens with the client secret, so clients cannot sign in
/// with one. The scopes are set in the PayPal dashboard.
#[derive(Clone)]
pub struct PayPal {
    core: ProviderCore,
}

impl PayPal {
    /// Creates the provider.
    pub fn new(options: PayPalOptions) -> Self {
        let sandbox = match options.environment {
            PayPalEnvironment::Sandbox => "sandbox.",
            PayPalEnvironment::Live => "",
        };
        Self {
            core: ProviderCore::new(
                ("paypal", "PayPal"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    format!("https://www.{sandbox}paypal.com/signin/authorize"),
                    format!("https://api-m.{sandbox}paypal.com/v1/oauth2/token"),
                    format!("https://api-m.{sandbox}paypal.com/v1/identity/oauth2/userinfo"),
                ),
                Flow {
                    pkce: true,
                    prompt: true,
                    requires_credentials: true,
                    ..Default::default()
                },
            ),
        }
    }
}

#[async_trait]
impl ProviderSpec for PayPal {
    const SUBJECT: &'static str = "/user_id";
    const LOGS_USER_INFO_ERRORS: bool = true;

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        params.scopes = None;
        Ok(())
    }

    fn customize_exchange(
        &self,
        data: &ProviderValidateCodeInput,
        params: &mut ValidateAuthorizationCodeParams,
    ) {
        params.redirect_uri = self.core.redirect_uri(&data.redirect_uri);
        params.options = self.core.credentials();
        params.token_endpoint_auth = Some(TokenEndpointAuth::ClientSecretBasic);
    }

    async fn exchange(&self, data: &ProviderValidateCodeInput) -> Result<Option<OAuth2Tokens>> {
        let mut params = self.core.exchange_params(data);
        self.customize_exchange(data, &mut params);
        let tokens = validate_authorization_code(&params).await;
        tokens.map(Some).map_err(|error| {
            log_error("PayPal token exchange failed:", error);
            config_error("FAILED_TO_GET_ACCESS_TOKEN")
        })
    }

    fn customize_refresh(&self, params: &mut RefreshAccessTokenParams) {
        params.token_endpoint_auth = Some(TokenEndpointAuth::ClientSecretBasic);
    }

    async fn refresh(&self, refresh_token: &str) -> Result<OAuth2Tokens> {
        let mut params = self.core.refresh_params(refresh_token);
        self.customize_refresh(&mut params);
        refresh_access_token(&params).await.map_err(|error| {
            log_error("PayPal token refresh failed:", error);
            config_error("FAILED_TO_REFRESH_ACCESS_TOKEN")
        })
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        let url = endpoint(&self.core.endpoints.user_info);
        Request::get(&format!("{url}?schema=paypalv1.1"))
            .bearer(access_token)
            .header("accept", "application/json")
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            email_verified: flag(profile, "email_verified"),
        }))
    }

    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        if non_empty(input.tokens.access_token.as_deref()).is_none() {
            logger().error("Access token is required to fetch PayPal user info", &[]);
            return Ok(None);
        }
        let Some(profile) = self.fetch_user_info(&input.tokens).await? else {
            logger().error("Failed to fetch user info from PayPal", &[]);
            return Ok(None);
        };
        if let Some(id_token) = &input.tokens.id_token {
            let claims = match decode_id_token(id_token) {
                Ok(claims) => claims,
                Err(error) => {
                    log_error("Failed to decode PayPal ID token:", error);
                    return Ok(None);
                }
            };
            // OIDC binds the profile to the ID token with `sub`. The account
            // keeps using `user_id`, which existing accounts were created with.
            let subject = text(&claims, "sub").filter(|subject| !subject.is_empty());
            let profile_subject = text(&profile, "sub").or_else(|| text(&profile, "user_id"));
            if subject.is_none() || subject != profile_subject {
                logger().error(
                    "PayPal user info subject does not match ID token subject",
                    &[],
                );
                return Ok(None);
            }
        }
        self.mapped(profile).await
    }
}

social_provider!(PayPal);

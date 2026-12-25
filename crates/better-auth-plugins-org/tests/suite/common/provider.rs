use async_trait::async_trait;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{
    GetUserInfoInput, OAuth2Tokens, OAuth2UserInfo, OAuthAccountKeyContext, ProviderAuthUrlInput,
    ProviderUserInfo, ProviderValidateCodeInput, SocialProvider,
};
use serde_json::json;
use url::Url;

/// Signs in a user with this email address, whatever the code or token is.
pub struct FakeProvider(pub &'static str);

#[async_trait]
impl SocialProvider for FakeProvider {
    fn id(&self) -> &str {
        "google"
    }

    fn name(&self) -> &str {
        "Google"
    }

    fn supports_id_token_sign_in(&self) -> bool {
        true
    }

    async fn create_authorization_url(&self, input: ProviderAuthUrlInput) -> Result<Url> {
        let query = [("state", input.state.as_str())];
        Ok(Url::parse_with_params("https://accounts.google.com/authorize", query).unwrap())
    }

    async fn validate_authorization_code(
        &self,
        _input: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>> {
        Ok(Some(OAuth2Tokens {
            access_token: Some("test".into()),
            ..Default::default()
        }))
    }

    async fn get_user_info(&self, _input: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>> {
        Ok(Some(ProviderUserInfo {
            user: OAuth2UserInfo {
                name: Some("First Last".into()),
                email: Some(self.0.into()),
                image: None,
                email_verified: true,
            },
            data: json!({ "sub": "1234567890", "email": self.0 }),
        }))
    }

    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String> {
        Ok(context.profile["sub"].as_str().unwrap().to_owned())
    }

    async fn verify_id_token(
        &self,
        _id_token: &str,
        _nonce: Option<&str>,
        _context: Option<&AuthEndpointContext>,
    ) -> Result<bool> {
        Ok(true)
    }
}

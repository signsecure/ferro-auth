//! Sign in with Apple.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, GetUserInfoInput, IdTokenJwksConfig, JwksResolver, MaxTokenAge,
    NonceComparison, OAuth2UserInfo, OAuthIdTokenConfig, ProviderAuthUrlInput,
};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, SocialUserInfo, decode_id_token,
    endpoint, fetch_public_key, first_text, flag, provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Apple`].
    pub struct AppleOptions {
        /// The bundle ID of a native app. ID tokens issued to it are accepted
        /// in place of those issued to the client ID.
        pub app_bundle_identifier: Option<String>,
        /// The accepted audiences of ID tokens. Takes precedence over the
        /// bundle ID and the client ID.
        pub audience: Vec<String>,
    }
}

/// Sign in with Apple.
///
/// Apple sends the name of the user only on the first sign-in, in the `user`
/// field of the callback. The rest of the profile comes from the ID token.
#[derive(Clone)]
pub struct Apple {
    core: ProviderCore,
    id_token: OAuthIdTokenConfig,
}

impl Apple {
    /// Creates the provider.
    pub fn new(options: AppleOptions) -> Self {
        let core = ProviderCore::new(
            ("apple", "Apple"),
            options.provider,
            options.endpoints,
            ProviderEndpoints {
                authorization: Some("https://appleid.apple.com/auth/authorize".into()),
                token: Some("https://appleid.apple.com/auth/token".into()),
                jwks: Some("https://appleid.apple.com/auth/keys".into()),
                ..Default::default()
            },
            Flow {
                scopes: &["email", "name"],
                pkce: true,
                requires_credentials: true,
                ..Default::default()
            },
        );
        let bundle = options
            .app_bundle_identifier
            .filter(|bundle| !bundle.is_empty());
        let audience = if !options.audience.is_empty() {
            options.audience
        } else if let Some(bundle) = bundle {
            vec![bundle]
        } else {
            core.audience()
        };
        let jwks = endpoint(&core.endpoints.jwks).to_owned();
        let id_token = OAuthIdTokenConfig::Jwks(IdTokenJwksConfig {
            jwks: JwksResolver::Custom(Arc::new(move |header| {
                let (jwks, kid) = (jwks.clone(), header.kid.clone());
                Box::pin(async move { fetch_public_key(&jwks, kid.as_deref()).await })
            })),
            issuer: Some(vec!["https://appleid.apple.com".into()]),
            audience,
            algorithms: Some(vec!["RS256".into()]),
            max_token_age: Some(MaxTokenAge::Duration("1h".into())),
            nonce_comparison: NonceComparison::ExactOrSha256,
            allow_opaque_token: false,
            verify_claims: None,
        });
        Self { core, id_token }
    }
}

#[async_trait]
impl ProviderSpec for Apple {
    const SUBJECT: &'static str = "/sub";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        Some(&self.id_token)
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        params.response_mode = Some("form_post".into());
        params.response_type = Some("code id_token".into());
        Ok(())
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: None,
            email_verified: flag(profile, "email_verified"),
        }))
    }

    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let Some(id_token) = &input.tokens.id_token else {
            return Ok(None);
        };
        let mut profile = decode_id_token(id_token)?;
        let name = match input.user.as_ref().and_then(|user| user.name.as_ref()) {
            Some(name) => format!(
                "{} {}",
                name.first_name.as_deref().unwrap_or_default(),
                name.last_name.as_deref().unwrap_or_default()
            )
            .trim()
            .to_owned(),
            None => first_text(&profile, &["name"]).unwrap_or_default(),
        };
        profile["name"] = name.into();
        self.mapped(profile).await
    }
}

social_provider!(Apple);

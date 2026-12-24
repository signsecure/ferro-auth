//! LINE.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth_oauth2::{
    FetchOptions, GetUserInfoInput, OAuth2UserInfo, OAuthIdTokenConfig, fetch_refusing_redirects,
};
use http::Method;
use indexmap::IndexMap;
use serde_json::Value;
use url::form_urlencoded::Serializer;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, SocialUserInfo, decode_id_token,
    endpoint, first_text, non_empty, provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Line`].
    pub struct LineOptions {}
}

/// LINE. Its own endpoint verifies ID tokens.
#[derive(Clone)]
pub struct Line {
    core: ProviderCore,
    id_token: OAuthIdTokenConfig,
}

async fn verify_id_token(
    url: &str,
    client_id: &str,
    token: &str,
    nonce: Option<&str>,
) -> Result<bool> {
    let nonce = non_empty(nonce);
    let body = Serializer::new(String::new())
        .append_pair("id_token", token)
        .append_pair("client_id", client_id)
        .extend_pairs(nonce.map(|nonce| ("nonce", nonce)))
        .finish();
    let response = fetch_refusing_redirects::<Value>(
        url,
        FetchOptions {
            method: Method::POST,
            headers: IndexMap::from([(
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            )]),
            body: Some(body),
            on_error: None,
        },
    )
    .await?;
    let Some(claims) = response.data else {
        return Ok(false);
    };
    let claimed_nonce = non_empty(claims["nonce"].as_str());
    Ok(claims["aud"] == client_id && (claimed_nonce.is_none() || claimed_nonce == nonce))
}

impl Line {
    /// Creates the provider.
    pub fn new(options: LineOptions) -> Self {
        let core = ProviderCore::new(
            ("line", "LINE"),
            options.provider,
            options.endpoints,
            ProviderEndpoints {
                verify_token: Some("https://api.line.me/oauth2/v2.1/verify".into()),
                ..ProviderEndpoints::defaults(
                    "https://access.line.me/oauth2/v2.1/authorize",
                    "https://api.line.me/oauth2/v2.1/token",
                    "https://api.line.me/oauth2/v2.1/userinfo",
                )
            },
            Flow {
                scopes: &["openid", "profile", "email"],
                pkce: true,
                login_hint: true,
                ..Default::default()
            },
        );
        let url = endpoint(&core.endpoints.verify_token).to_owned();
        let client_id = core.client_id().to_owned();
        let id_token = OAuthIdTokenConfig::CustomVerify(Arc::new(move |token, nonce| {
            let (url, client_id) = (url.clone(), client_id.clone());
            let (token, nonce) = (token.to_owned(), nonce.map(str::to_owned));
            Box::pin(
                async move { verify_id_token(&url, &client_id, &token, nonce.as_deref()).await },
            )
        }));
        Self { core, id_token }
    }
}

#[async_trait]
impl ProviderSpec for Line {
    const SUBJECT: &'static str = "/sub";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        Some(&self.id_token)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["name"]),
            email: text(profile, "email"),
            image: text(profile, "picture"),
            // LINE does not say whether the email is verified.
            email_verified: false,
        }))
    }

    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let id_token = input.tokens.id_token.as_deref();
        let claims = id_token.and_then(|token| decode_id_token(token).ok());
        let profile = match claims {
            Some(claims) => Some(claims),
            None => self.fetch_user_info(&input.tokens).await?,
        };
        match profile {
            Some(profile) => self.mapped(profile).await,
            None => Ok(None),
        }
    }
}

social_provider!(Line);

//! Facebook.

use async_trait::async_trait;
use better_auth_oauth2::{
    CreateAuthorizationUrlParams, FetchOptions, GetUserInfoInput, IdTokenJwksConfig, JwksResolver,
    NonceComparison, OAuth2Tokens, OAuth2UserInfo, OAuthIdTokenConfig, ProviderAuthUrlInput,
    fetch_refusing_redirects,
};
use serde_json::Value;
use url::Url;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, SocialUserInfo,
    config_error, decode_id_token, default_param, endpoint, flag, non_empty, provider_options,
    social_provider, text,
};

provider_options! {
    /// Options of [`Facebook`].
    pub struct FacebookOptions {
        /// Profile fields to request besides the ID, name, email, and picture.
        pub fields: Vec<String>,
        /// The ID of a Facebook Login for Business configuration.
        pub config_id: Option<String>,
    }
}

/// Facebook.
///
/// Clients can sign in with an OIDC token of Limited Login, or with an access
/// token. The Graph API answers for access tokens of any app, so each one is
/// first checked to belong to this app.
#[derive(Clone)]
pub struct Facebook {
    core: ProviderCore,
    id_token: OAuthIdTokenConfig,
    fields: Vec<String>,
    config_id: Option<String>,
}

fn is_jws(token: &str) -> bool {
    token.split('.').count() == 3
}

impl Facebook {
    /// Creates the provider.
    pub fn new(options: FacebookOptions) -> Self {
        let defaults = ProviderEndpoints {
            jwks: Some("https://limited.facebook.com/.well-known/oauth/openid/jwks/".into()),
            verify_token: Some("https://graph.facebook.com/debug_token".into()),
            ..ProviderEndpoints::defaults(
                "https://www.facebook.com/v24.0/dialog/oauth",
                "https://graph.facebook.com/v24.0/oauth/access_token",
                "https://graph.facebook.com/me",
            )
        };
        let core = ProviderCore::new(
            ("facebook", "Facebook"),
            options.provider,
            options.endpoints,
            defaults,
            Flow {
                scopes: &["email", "public_profile"],
                login_hint: true,
                requires_credentials: true,
                ..Default::default()
            },
        );
        let id_token = OAuthIdTokenConfig::Jwks(IdTokenJwksConfig {
            jwks: JwksResolver::RemoteUrl(endpoint(&core.endpoints.jwks).into()),
            issuer: Some(vec!["https://www.facebook.com".into()]),
            audience: core.audience(),
            algorithms: Some(vec!["RS256".into()]),
            max_token_age: None,
            nonce_comparison: NonceComparison::Exact,
            // Clients may also submit an access token here. `load_user_info`
            // validates it before it trusts the profile.
            allow_opaque_token: true,
            verify_claims: None,
        });
        Self {
            core,
            id_token,
            fields: options.fields,
            config_id: options.config_id,
        }
    }

    /// The user an access token was issued to, if it was issued to this app.
    async fn verify_access_token(&self, access_token: &str) -> Result<Option<String>> {
        let (client_id, secret) = (self.core.client_id(), self.core.client_secret());
        if client_id.is_empty() || secret.is_empty() {
            return Ok(None);
        }
        let mut url = Url::parse(endpoint(&self.core.endpoints.verify_token))
            .map_err(|error| config_error(format!("Invalid URL: {error}")))?;
        url.query_pairs_mut()
            .append_pair("input_token", access_token)
            .append_pair("access_token", &format!("{client_id}|{secret}"));
        let response =
            fetch_refusing_redirects::<Value>(url.as_str(), FetchOptions::default()).await?;
        let Some(token) = response.data.as_ref().and_then(|body| body.get("data")) else {
            return Ok(None);
        };
        let is_ours = token["is_valid"] == true
            && text(token, "app_id").is_some_and(|app| self.core.audience().contains(&app));
        Ok(text(token, "user_id").filter(|user| is_ours && !user.is_empty()))
    }
}

#[async_trait]
impl ProviderSpec for Facebook {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn id_token(&self) -> Option<&OAuthIdTokenConfig> {
        Some(&self.id_token)
    }

    fn subject<'a>(&self, profile: &'a Value) -> Option<&'a Value> {
        profile.get("sub").or_else(|| profile.get("id"))
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        if let Some(config_id) = non_empty(self.config_id.as_deref()) {
            default_param(params, "config_id", config_id);
        }
        Ok(())
    }

    /// Reads both the claims of an ID token and a Graph API profile.
    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let is_id_token = profile.get("sub").is_some();
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: if is_id_token {
                text(profile, "picture")
            } else {
                text(&profile["picture"]["data"], "url")
            },
            // ID tokens do not say whether the email is verified.
            email_verified: !is_id_token && flag(profile, "email_verified"),
        }))
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        let mut fields = vec!["id", "name", "email", "picture"];
        fields.extend(self.fields.iter().map(String::as_str));
        let url = endpoint(&self.core.endpoints.user_info);
        Request::get(&format!("{url}?fields={}", fields.join(","))).bearer(access_token)
    }

    async fn load_user_info(&self, input: &GetUserInfoInput) -> Result<Option<SocialUserInfo>> {
        let tokens = &input.tokens;
        if let Some(id_token) = tokens.id_token.as_deref().filter(|token| is_jws(token)) {
            return self.mapped(decode_id_token(id_token)?).await;
        }
        let Some(access_token) = non_empty(tokens.access_token.as_deref()) else {
            return Ok(None);
        };
        let Some(user_id) = self.verify_access_token(access_token).await? else {
            return Ok(None);
        };
        match self.fetch_user_info(tokens).await? {
            // The profile must be that of the user the token was issued to.
            Some(profile) if profile["id"] == user_id.as_str() => self.mapped(profile).await,
            _ => Ok(None),
        }
    }

    /// Tokens a client submits arrive here unverified.
    async fn trusts_tokens(&self, tokens: &OAuth2Tokens) -> Result<bool> {
        let id_token = tokens.id_token.as_deref();
        let token = non_empty(tokens.access_token.as_deref())
            .or_else(|| non_empty(id_token.filter(|token| !is_jws(token))));
        match token {
            Some(token) => Ok(self.verify_access_token(token).await?.is_some()),
            None => Ok(true),
        }
    }
}

social_provider!(Facebook);

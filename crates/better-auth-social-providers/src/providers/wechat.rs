//! WeChat.

use async_trait::async_trait;
use better_auth_oauth2::{
    FetchOptions, OAuth2Error, OAuth2Tokens, OAuth2UserInfo, ProviderAuthUrlInput,
    ProviderValidateCodeInput, fetch_refusing_redirects, is_reserved_authorization_param,
};
use chrono::{TimeDelta, Utc};
use serde_json::{Map, Value};
use url::Url;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, config_error, endpoint,
    non_empty, placeholder_email, provider_options, social_provider, sorted_params, text, truthy,
};

/// The kind of WeChat application.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WeChatPlatform {
    /// A website that shows a QR code.
    #[default]
    WebsiteApp,
}

/// The language of the WeChat sign-in page.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WeChatLang {
    /// Chinese.
    #[default]
    Cn,
    /// English.
    En,
}

provider_options! {
    /// Options of [`WeChat`].
    pub struct WeChatOptions {
        /// The kind of application.
        pub platform_type: WeChatPlatform,
        /// The language of the sign-in page.
        pub lang: WeChatLang,
    }
}

/// WeChat.
///
/// WeChat names the client `appid` and answers token requests over GET. The
/// `openid` it returns with the tokens is needed to load the profile and is
/// kept in [`OAuth2Tokens::raw`]. Users get a placeholder email that cannot
/// receive mail unless `map_profile_to_user` returns an email.
#[derive(Clone)]
pub struct WeChat {
    core: ProviderCore,
    lang: WeChatLang,
}

impl WeChat {
    /// Creates the provider.
    pub fn new(options: WeChatOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("wechat", "WeChat"),
                options.provider,
                options.endpoints,
                ProviderEndpoints {
                    refresh: Some("https://api.weixin.qq.com/sns/oauth2/refresh_token".into()),
                    ..ProviderEndpoints::defaults(
                        "https://open.weixin.qq.com/connect/qrconnect",
                        "https://api.weixin.qq.com/sns/oauth2/access_token",
                        "https://api.weixin.qq.com/sns/userinfo",
                    )
                },
                Flow {
                    scopes: &["snsapi_login"],
                    ..Default::default()
                },
            ),
            lang: options.lang,
        }
    }

    /// Requests tokens. WeChat reports failures with status 200 and an
    /// `errcode`.
    async fn request_tokens(
        &self,
        url: &Option<String>,
        query: &[(&str, &str)],
        action: &str,
    ) -> Result<OAuth2Tokens> {
        let mut url = parse(url)?;
        url.query_pairs_mut().extend_pairs(query);
        let response =
            fetch_refusing_redirects::<Map<String, Value>>(url.as_str(), FetchOptions::default())
                .await?;
        let failed = |reason: &str| OAuth2Error::Http(format!("Failed to {action}: {reason}"));
        let Some(raw) = response.data else {
            let reason = response.error.map(|error| match error {
                OAuth2Error::HttpStatus { message, .. } => message,
                error => error.to_string(),
            });
            return Err(failed(reason.as_deref().unwrap_or("Unknown error")));
        };
        let field = |key: &str| raw.get(key).and_then(Value::as_str);
        if truthy(raw.get("errcode")) {
            let reason = non_empty(field("errmsg"));
            return Err(failed(reason.unwrap_or("Unknown error")));
        }
        let expires_in = raw.get("expires_in").and_then(Value::as_i64);
        Ok(OAuth2Tokens {
            token_type: Some("Bearer".into()),
            access_token: field("access_token").map(str::to_owned),
            refresh_token: field("refresh_token").map(str::to_owned),
            access_token_expires_at: expires_in
                .and_then(TimeDelta::try_seconds)
                .and_then(|lifetime| Utc::now().checked_add_signed(lifetime)),
            scopes: field("scope").map(|scope| scope.split(',').map(str::to_owned).collect()),
            raw: Some(raw),
            ..Default::default()
        })
    }
}

fn parse(url: &Option<String>) -> Result<Url> {
    Url::parse(endpoint(url)).map_err(|error| config_error(format!("Invalid URL: {error}")))
}

#[async_trait]
impl ProviderSpec for WeChat {
    const SUBJECT: &'static str = "/openid";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    /// The `unionid` is shared by all applications of a developer account, and
    /// the `openid` belongs to one application.
    fn subject<'a>(&self, profile: &'a Value) -> Option<&'a Value> {
        let unionid = profile.get("unionid").filter(|id| truthy(Some(id)));
        unionid.or_else(|| profile.get("openid"))
    }

    fn authorize(&self, data: &ProviderAuthUrlInput) -> Result<Url> {
        let mut url = parse(&self.core.endpoints.authorization)?;
        let scopes = self.core.scopes(data.scopes.as_ref()).join(",");
        let redirect_uri = self.core.redirect_uri(&data.redirect_uri);
        let lang = match self.lang {
            WeChatLang::Cn => "cn",
            WeChatLang::En => "en",
        };
        let mut params = sorted_params(data);
        let lang = params.shift_remove("lang").unwrap_or_else(|| lang.into());
        let mut query = url.query_pairs_mut();
        query
            .append_pair("scope", &scopes)
            .append_pair("response_type", "code")
            .append_pair("appid", self.core.client_id())
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("state", &data.state)
            .append_pair("lang", &lang);
        for (key, value) in params {
            if !is_reserved_authorization_param(&key) && key != "appid" {
                query.append_pair(&key, &value);
            }
        }
        drop(query);
        url.set_fragment(Some("wechat_redirect"));
        Ok(url)
    }

    async fn exchange(&self, data: &ProviderValidateCodeInput) -> Result<Option<OAuth2Tokens>> {
        let query = [
            ("appid", self.core.client_id()),
            ("secret", self.core.client_secret()),
            ("code", &data.code),
            ("grant_type", "authorization_code"),
        ];
        self.request_tokens(
            &self.core.endpoints.token,
            &query,
            "validate authorization code",
        )
        .await
        .map(Some)
    }

    async fn refresh(&self, refresh_token: &str) -> Result<OAuth2Tokens> {
        let query = [
            ("appid", self.core.client_id()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ];
        self.request_tokens(&self.core.endpoints.refresh, &query, "refresh access token")
            .await
    }

    async fn fetch_user_info(&self, tokens: &OAuth2Tokens) -> Result<Option<Value>> {
        let openid = tokens.raw.as_ref().and_then(|raw| raw.get("openid"));
        let Some(openid) = non_empty(openid.and_then(Value::as_str)) else {
            return Ok(None);
        };
        let mut url = parse(&self.core.endpoints.user_info)?;
        url.query_pairs_mut()
            .append_pair(
                "access_token",
                tokens.access_token.as_deref().unwrap_or_default(),
            )
            .append_pair("openid", openid)
            .append_pair("lang", "zh_CN");
        let profile = Request::get(url.as_str()).json().await?;
        Ok(profile.filter(|profile| !truthy(profile.get("errcode"))))
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        let field = |key| text(profile, key).filter(|text| !text.is_empty());
        let email = match field("email") {
            Some(email) => email,
            None => {
                let id = field("unionid").or_else(|| field("openid"));
                placeholder_email(&id.unwrap_or_default(), "wechat")?
            }
        };
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "nickname"),
            email: Some(email),
            image: text(profile, "headimgurl"),
            email_verified: false,
        }))
    }
}

social_provider!(WeChat);

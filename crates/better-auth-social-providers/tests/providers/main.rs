//! The provider tests of `packages/core/src/social-providers`, against a local
//! server.

#[path = "../common/mod.rs"]
mod common;

mod apple;
mod cloudflare;
mod facebook;
mod google;
mod microsoft_entra_id;
mod paybin;
mod paypal;
mod reddit;
mod roblox;
mod social_providers;
mod tiktok;
mod twitch;
mod twitter;
mod vercel;
mod verify_id_token;
mod wechat;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth_oauth2::{
    GetUserInfoInput, MapProfileToUserFn, OAuth2Error, OAuth2Tokens, OAuth2UserInfo,
    OAuthAccountKeyContext, OAuthProvider, ProviderAuthUrlInput, ProviderGetUserInfoFn,
    ProviderUserInfo, ProviderValidateCodeInput,
};
use serde_json::Value;
use url::Url;

fn tokens(access_token: Option<&str>, id_token: Option<&str>) -> GetUserInfoInput {
    GetUserInfoInput {
        tokens: OAuth2Tokens {
            access_token: access_token.map(Into::into),
            id_token: id_token.map(Into::into),
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn user_info(
    provider: &dyn OAuthProvider,
    access_token: Option<&str>,
    id_token: Option<&str>,
) -> Option<ProviderUserInfo> {
    let input = tokens(access_token, id_token);
    provider.get_user_info(&input).await.unwrap()
}

async fn subject(provider: &dyn OAuthProvider, profile: &Value) -> String {
    let context = OAuthAccountKeyContext {
        tokens: OAuth2Tokens::default(),
        profile: profile.clone(),
    };
    provider.account_subject(&context).await.unwrap()
}

fn auth_input() -> ProviderAuthUrlInput {
    ProviderAuthUrlInput {
        state: "state-xyz".into(),
        code_verifier: "v".repeat(64),
        scopes: None,
        redirect_uri: "https://app.example/callback".into(),
        display: None,
        login_hint: None,
        id_token_nonce: None,
        additional_params: None,
    }
}

fn additional(params: &[(&str, &str)]) -> ProviderAuthUrlInput {
    let params = params
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()));
    ProviderAuthUrlInput {
        additional_params: Some(params.collect()),
        ..auth_input()
    }
}

/// An authorization URL split into the address and the parameters.
async fn authorize(
    provider: &dyn OAuthProvider,
    input: ProviderAuthUrlInput,
) -> (String, BTreeMap<String, String>) {
    let mut url: Url = provider.create_authorization_url(input).await.unwrap();
    let query = url.query_pairs().into_owned().collect();
    url.set_query(None);
    (url.into(), query)
}

fn code_input(redirect_uri: &str, code_verifier: Option<&str>) -> ProviderValidateCodeInput {
    ProviderValidateCodeInput {
        code: "authorization-code".into(),
        redirect_uri: redirect_uri.into(),
        code_verifier: code_verifier.map(Into::into),
        device_id: None,
    }
}

fn form(fields: &[(&str, &str)]) -> BTreeMap<String, String> {
    let fields = fields
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()));
    fields.collect()
}

/// A `map_profile_to_user` that returns the same fields for every profile.
fn mapping(fields: Value) -> Option<MapProfileToUserFn> {
    let fields = fields.as_object().unwrap().clone();
    Some(Arc::new(move |_| {
        let fields = fields.clone();
        Box::pin(async move { Ok::<_, OAuth2Error>(fields) })
    }))
}

/// Counts the calls of a hook.
#[derive(Clone, Default)]
struct Calls(Arc<AtomicUsize>);

impl Calls {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    fn record(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    /// A custom `get_user_info` that counts its calls.
    fn get_user_info(&self, info: Option<ProviderUserInfo>) -> Option<ProviderGetUserInfoFn> {
        let calls = self.clone();
        Some(Arc::new(move |_| {
            calls.record();
            let info = info.clone();
            Box::pin(async move { Ok(info) })
        }))
    }
}

fn user(name: Option<&str>, email: &str, image: Option<&str>, verified: bool) -> OAuth2UserInfo {
    OAuth2UserInfo {
        name: name.map(Into::into),
        email: Some(email.into()),
        image: image.map(Into::into),
        email_verified: verified,
    }
}

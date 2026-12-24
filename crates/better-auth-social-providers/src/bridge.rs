//! Connects the providers of `better-auth-oauth2` to the auth context.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::context::{
    AuthEndpointContext, run_with_endpoint_context, try_current_endpoint_context,
};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{self as core, SocialProvider};
use better_auth_oauth2::{
    self as oauth2, OAuthProvider, ProviderIdTokenDescriptor, ProviderOptions,
    supports_id_token_sign_in, verify_provider_id_token,
};
use serde_json::Value;
use url::Url;

use crate::provider::{SocialOAuthProvider, SocialUserInfo};

/// An [`OAuthProvider`] as a [`SocialProvider`], the form in which
/// [`AuthContext`](core::AuthContext) stores providers.
///
/// ```
/// use std::sync::Arc;
/// use better_auth_core::types::SocialProvider;
/// use better_auth_social_providers::{ProviderBridge, providers::{GitHub, GitHubOptions}};
///
/// let github = GitHub::new(GitHubOptions::new("client-id", "client-secret"));
/// let provider: Arc<dyn SocialProvider> = Arc::new(ProviderBridge::built_in(Arc::new(github)));
/// assert_eq!(provider.id(), "github");
/// ```
#[derive(Clone)]
pub struct ProviderBridge {
    provider: Arc<dyn OAuthProvider>,
    built_in: Option<Arc<dyn SocialOAuthProvider>>,
    callback_path: Option<String>,
    refreshes_tokens: bool,
    revokes_tokens: bool,
}

impl ProviderBridge {
    /// Wraps a custom provider.
    ///
    /// The trait does not say whether the provider refreshes or revokes
    /// tokens. Unless told by [`with_token_refresh`](Self::with_token_refresh)
    /// and [`with_token_revocation`](Self::with_token_revocation), the bridge
    /// assumes that it refreshes only with the hook in its options, and that
    /// it does not revoke.
    pub fn new(provider: Arc<dyn OAuthProvider>) -> Self {
        Self {
            callback_path: provider.callback_path().map(absolute_path),
            refreshes_tokens: provider
                .options()
                .is_some_and(|options| options.refresh_access_token.is_some()),
            revokes_tokens: false,
            built_in: None,
            provider,
        }
    }

    /// Wraps a built-in provider.
    pub fn built_in(provider: Arc<dyn SocialOAuthProvider>) -> Self {
        Self {
            refreshes_tokens: provider.supports_token_refresh(),
            built_in: Some(provider.clone()),
            ..Self::new(provider)
        }
    }

    /// Declares whether the provider refreshes tokens.
    #[must_use]
    pub fn with_token_refresh(mut self, supported: bool) -> Self {
        self.refreshes_tokens = supported;
        self
    }

    /// Declares whether the provider revokes tokens.
    #[must_use]
    pub fn with_token_revocation(mut self, supported: bool) -> Self {
        self.revokes_tokens = supported;
        self
    }

    /// The bridge behind a provider of the auth context, if it is one.
    pub fn of(provider: &dyn SocialProvider) -> Option<&Self> {
        let provider: &dyn Any = provider;
        provider.downcast_ref()
    }

    /// The wrapped provider.
    pub fn provider(&self) -> &Arc<dyn OAuthProvider> {
        &self.provider
    }

    /// The wrapped provider, if it is a built-in one.
    pub fn built_in_provider(&self) -> Option<&Arc<dyn SocialOAuthProvider>> {
        self.built_in.as_ref()
    }

    /// The options of the wrapped provider.
    pub fn options(&self) -> Option<&ProviderOptions> {
        self.provider.options()
    }

    fn option(&self, get: impl Fn(&ProviderOptions) -> bool) -> bool {
        self.options().is_some_and(get)
    }

    fn id_token_descriptor(&self) -> ProviderIdTokenDescriptor {
        ProviderIdTokenDescriptor {
            id: self.provider.id().to_owned(),
            id_token: self.provider.id_token_config().cloned(),
            options: self.options().cloned().unwrap_or_default(),
        }
    }
}

impl fmt::Debug for ProviderBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderBridge")
            .field("id", &self.provider.id())
            .finish_non_exhaustive()
    }
}

fn absolute_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

/// Like [`SocialProvider::get_user_info`], keeping the fields that
/// `map_profile_to_user` added to those of a built-in provider.
pub async fn get_social_user_info(
    provider: &dyn SocialProvider,
    input: &core::GetUserInfoInput,
) -> Result<Option<SocialUserInfo>> {
    match ProviderBridge::of(provider).and_then(ProviderBridge::built_in_provider) {
        Some(provider) => {
            let info = provider.get_social_user_info(&input_to_oauth2(input)).await;
            info.map_err(Error::other)
        }
        None => {
            let info = provider.get_user_info(input).await?;
            Ok(info.map(user_info_to_oauth2).map(Into::into))
        }
    }
}

/// Like [`SocialProvider::get_user_info_from_id_token`], keeping the fields
/// that `map_profile_to_user` added to those of a built-in provider.
pub async fn get_social_user_info_from_id_token(
    provider: &dyn SocialProvider,
    id_token: &str,
) -> Result<Option<SocialUserInfo>> {
    match ProviderBridge::of(provider).and_then(ProviderBridge::built_in_provider) {
        Some(provider) => {
            let info = provider.get_social_user_info_from_id_token(id_token).await;
            info.map_err(Error::other)
        }
        None => {
            let info = provider.get_user_info_from_id_token(id_token).await?;
            Ok(info.map(user_info_to_oauth2).map(Into::into))
        }
    }
}

/// A copy that a hook can hold on to. Response headers set on it are lost.
fn snapshot(context: &AuthEndpointContext) -> Arc<AuthEndpointContext> {
    let mut copy = AuthEndpointContext::new(context.context.clone());
    copy.path.clone_from(&context.path);
    copy.method.clone_from(&context.method);
    copy.headers.clone_from(&context.headers);
    copy.query.clone_from(&context.query);
    copy.params.clone_from(&context.params);
    copy.body.clone_from(&context.body);
    copy.request.clone_from(&context.request);
    copy.set_session(context.session());
    copy.set_new_session(context.new_session());
    Arc::new(copy)
}

#[async_trait]
impl SocialProvider for ProviderBridge {
    fn id(&self) -> &str {
        self.provider.id()
    }

    fn name(&self) -> &str {
        self.provider.name()
    }

    fn callback_path(&self) -> Option<&str> {
        self.callback_path.as_deref()
    }

    fn issuer(&self) -> Option<&str> {
        self.provider.issuer()
    }

    fn requires_id_token_nonce(&self) -> bool {
        self.provider.requires_id_token_nonce()
    }

    fn disable_implicit_sign_up(&self) -> bool {
        self.provider.disable_implicit_sign_up()
            || self.option(|options| options.disable_implicit_sign_up)
    }

    fn disable_sign_up(&self) -> bool {
        self.provider.disable_sign_up() || self.option(|options| options.disable_sign_up)
    }

    fn allow_idp_initiated(&self) -> bool {
        self.provider.allow_idp_initiated()
    }

    fn override_user_info_on_sign_in(&self) -> bool {
        self.option(|options| options.override_user_info_on_sign_in)
    }

    fn require_email_verification(&self) -> bool {
        self.option(|options| options.require_email_verification)
    }

    fn supports_id_token_sign_in(&self) -> bool {
        supports_id_token_sign_in(&self.id_token_descriptor())
    }

    async fn create_authorization_url(&self, input: core::ProviderAuthUrlInput) -> Result<Url> {
        let input = oauth2::ProviderAuthUrlInput {
            state: input.state,
            code_verifier: input.code_verifier,
            scopes: input.scopes,
            redirect_uri: input.redirect_uri,
            display: input.display,
            login_hint: input.login_hint,
            id_token_nonce: input.id_token_nonce,
            additional_params: input.additional_params,
        };
        let url = self.provider.create_authorization_url(input).await;
        url.map_err(Error::other)
    }

    async fn validate_authorization_code(
        &self,
        input: core::ProviderValidateCodeInput,
    ) -> Result<Option<core::OAuth2Tokens>> {
        let input = oauth2::ProviderValidateCodeInput {
            code: input.code,
            redirect_uri: input.redirect_uri,
            code_verifier: input.code_verifier,
            device_id: input.device_id,
        };
        let tokens = self.provider.validate_authorization_code(input).await;
        Ok(tokens.map_err(Error::other)?.map(tokens_to_core))
    }

    async fn get_user_info(
        &self,
        input: &core::GetUserInfoInput,
    ) -> Result<Option<core::ProviderUserInfo>> {
        let info = self.provider.get_user_info(&input_to_oauth2(input)).await;
        Ok(info.map_err(Error::other)?.map(user_info_to_core))
    }

    async fn account_subject(&self, context: &core::OAuthAccountKeyContext) -> Result<String> {
        let context = oauth2::OAuthAccountKeyContext::<Value> {
            tokens: tokens_to_oauth2(&context.tokens),
            profile: context.profile.clone(),
        };
        let subject = self.provider.account_subject(&context).await;
        subject.map_err(Error::other)
    }

    async fn get_user_info_from_id_token(
        &self,
        id_token: &str,
    ) -> Result<Option<core::ProviderUserInfo>> {
        let info = self.provider.get_user_info_from_id_token(id_token).await;
        Ok(info.map_err(Error::other)?.map(user_info_to_core))
    }

    /// A custom `verify_id_token` hook finds `context` with
    /// [`current_endpoint_context`](better_auth_core::context::current_endpoint_context),
    /// for example to read the headers of the request.
    async fn verify_id_token(
        &self,
        id_token: &str,
        nonce: Option<&str>,
        context: Option<&AuthEndpointContext>,
    ) -> Result<bool> {
        let descriptor = self.id_token_descriptor();
        let verified = verify_provider_id_token(&descriptor, id_token, nonce);
        Ok(match context {
            Some(context) if try_current_endpoint_context().is_none() => {
                run_with_endpoint_context(snapshot(context), verified).await
            }
            _ => verified.await,
        })
    }

    fn supports_token_refresh(&self) -> bool {
        self.refreshes_tokens
    }

    async fn refresh_access_token(
        &self,
        refresh_token: &str,
        context: Option<&core::OAuthRefreshContext>,
    ) -> Result<core::OAuth2Tokens> {
        let context = context.map(|context| oauth2::OAuthRefreshContext {
            headers: context.headers.clone(),
            request_url: context
                .request
                .as_ref()
                .map(|request| request.uri().to_string()),
        });
        let tokens = self
            .provider
            .refresh_access_token(refresh_token, context.as_ref())
            .await;
        tokens.map(tokens_to_core).map_err(Error::other)
    }

    fn supports_token_revocation(&self) -> bool {
        self.revokes_tokens
    }

    async fn revoke_token(&self, token: &str) -> Result<()> {
        self.provider
            .revoke_token(token)
            .await
            .map_err(Error::other)
    }

    async fn create_end_session_url(&self, input: core::EndSessionUrlInput) -> Result<Option<Url>> {
        let input = oauth2::EndSessionUrlInput {
            id_token: input.id_token,
            post_logout_redirect_uri: input.post_logout_redirect_uri,
            state: input.state,
        };
        let url = self.provider.create_end_session_url(input).await;
        url.map_err(Error::other)
    }
}

pub(crate) fn tokens_to_core(tokens: oauth2::OAuth2Tokens) -> core::OAuth2Tokens {
    core::OAuth2Tokens {
        token_type: tokens.token_type,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        access_token_expires_at: tokens.access_token_expires_at,
        refresh_token_expires_at: tokens.refresh_token_expires_at,
        scopes: tokens.scopes,
        id_token: tokens.id_token,
        raw: tokens.raw,
    }
}

pub(crate) fn tokens_to_oauth2(tokens: &core::OAuth2Tokens) -> oauth2::OAuth2Tokens {
    let tokens = tokens.clone();
    oauth2::OAuth2Tokens {
        token_type: tokens.token_type,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        access_token_expires_at: tokens.access_token_expires_at,
        refresh_token_expires_at: tokens.refresh_token_expires_at,
        scopes: tokens.scopes,
        id_token: tokens.id_token,
        raw: tokens.raw,
    }
}

fn input_to_oauth2(input: &core::GetUserInfoInput) -> oauth2::GetUserInfoInput {
    oauth2::GetUserInfoInput {
        tokens: tokens_to_oauth2(&input.tokens),
        expected_id_token_nonce: input.expected_id_token_nonce.clone(),
        user: input
            .user
            .clone()
            .map(|user| oauth2::oauth_provider::ProviderUserPayload {
                name: user
                    .name
                    .map(|name| oauth2::oauth_provider::ProviderUserName {
                        first_name: name.first_name,
                        last_name: name.last_name,
                    }),
                email: user.email,
            }),
    }
}

fn user_info_to_core(info: oauth2::ProviderUserInfo) -> core::ProviderUserInfo {
    core::ProviderUserInfo {
        user: core::OAuth2UserInfo {
            name: info.user.name,
            email: info.user.email,
            image: info.user.image,
            email_verified: info.user.email_verified,
        },
        data: info.data,
    }
}

fn user_info_to_oauth2(info: core::ProviderUserInfo) -> oauth2::ProviderUserInfo {
    oauth2::ProviderUserInfo {
        user: oauth2::OAuth2UserInfo {
            name: info.user.name,
            email: info.user.email,
            image: info.user.image,
            email_verified: info.user.email_verified,
        },
        data: info.data,
    }
}

//! The interface between endpoints and OAuth providers.
//!
//! Ported from `packages/core/src/oauth2/oauth-provider.ts`.

use std::any::Any;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde_json::{Map, Value};
use url::Url;

use super::AuthRequest;
use crate::context::AuthEndpointContext;
use crate::error::{BetterAuthError, Result};
use crate::utils::redact::{
    Redacted, RequestSummary, header_names, names, redacted, redacted_debug,
};

/// What a provider returned from its token endpoint.
#[derive(Clone, PartialEq, Default)]
pub struct OAuth2Tokens {
    /// The type of the access token, such as `Bearer`.
    pub token_type: Option<String>,
    /// The access token.
    pub access_token: Option<String>,
    /// The refresh token.
    pub refresh_token: Option<String>,
    /// When the access token expires.
    pub access_token_expires_at: Option<DateTime<Utc>>,
    /// When the refresh token expires.
    pub refresh_token_expires_at: Option<DateTime<Utc>>,
    /// The granted scopes.
    pub scopes: Option<Vec<String>>,
    /// The ID token.
    pub id_token: Option<String>,
    /// The whole response, for fields only this provider returns.
    pub raw: Option<Map<String, Value>>,
}

redacted_debug!(OAuth2Tokens {
    token_type,
    access_token => redacted(access_token),
    refresh_token => redacted(refresh_token),
    access_token_expires_at,
    refresh_token_expires_at,
    scopes,
    id_token => redacted(id_token),
    raw => raw.as_ref().map(names),
});

/// The attributes of a local user, taken from a provider profile.
///
/// It has no id, since [`SocialProvider::account_subject`] identifies the
/// account.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OAuth2UserInfo {
    /// The display name.
    pub name: Option<String>,
    /// The email address.
    pub email: Option<String>,
    /// The URL of the profile picture.
    pub image: Option<String>,
    /// Whether the provider verified the email address.
    pub email_verified: bool,
}

/// A user as reported by a provider.
#[derive(Clone, PartialEq)]
pub struct ProviderUserInfo {
    /// The attributes for the local user.
    pub user: OAuth2UserInfo,
    /// The raw profile.
    pub data: Value,
}

redacted_debug!(ProviderUserInfo {
    user,
    data => data.as_object().map(names),
});

/// What identifies the account at the provider. It never includes the mapped
/// local user, so mapping a profile cannot change whose account it is.
#[derive(Clone, PartialEq)]
pub struct OAuthAccountKeyContext {
    /// The verified tokens.
    pub tokens: OAuth2Tokens,
    /// The raw profile.
    pub profile: Value,
}

redacted_debug!(OAuthAccountKeyContext {
    tokens,
    profile => profile.as_object().map(names),
});

/// The request that led to a token refresh.
#[derive(Clone, Default)]
pub struct OAuthRefreshContext {
    /// The headers.
    pub headers: Option<HeaderMap>,
    /// The request.
    pub request: Option<Arc<AuthRequest>>,
}

redacted_debug!(OAuthRefreshContext {
    headers => headers.as_ref().map(header_names),
    request => request.as_deref().map(RequestSummary),
});

/// Input of [`SocialProvider::create_authorization_url`].
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ProviderAuthUrlInput {
    /// Identifies the flow when the provider redirects back.
    pub state: String,
    /// The PKCE verifier.
    pub code_verifier: String,
    /// Scopes to request on top of those the provider is configured with.
    pub scopes: Option<Vec<String>>,
    /// Where the provider redirects to.
    /// [`SocialProvider::redirect_uri`] returns it.
    pub redirect_uri: String,
    /// How the provider shows its page, such as `popup`.
    pub display: Option<String>,
    /// The account the user is expected to choose.
    pub login_hint: Option<String>,
    /// The nonce the ID token has to contain. Providers for which
    /// [`requires_id_token_nonce`](SocialProvider::requires_id_token_nonce)
    /// holds must add it to the URL.
    pub id_token_nonce: Option<String>,
    /// Further query parameters. Reserved ones are ignored.
    pub additional_params: Option<HashMap<String, String>>,
}

redacted_debug!(ProviderAuthUrlInput {
    state => Redacted,
    code_verifier => Redacted,
    scopes,
    redirect_uri,
    display,
    login_hint,
    id_token_nonce => redacted(id_token_nonce),
    additional_params => additional_params.as_ref().map(names),
});

/// Input of [`SocialProvider::validate_authorization_code`].
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ProviderValidateCodeInput {
    /// The code from the callback.
    pub code: String,
    /// The redirect URI of the authorization request.
    pub redirect_uri: String,
    /// The PKCE verifier.
    pub code_verifier: Option<String>,
    /// The device id some providers add to the callback.
    pub device_id: Option<String>,
}

redacted_debug!(ProviderValidateCodeInput {
    code => Redacted,
    redirect_uri,
    code_verifier => redacted(code_verifier),
    device_id,
});

/// The name in a [`ProviderUserPayload`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct ProviderUserName {
    pub first_name: Option<String>,
    pub last_name: Option<String>,
}

/// The user some providers, such as Apple, add to the callback.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[allow(missing_docs)]
pub struct ProviderUserPayload {
    pub name: Option<ProviderUserName>,
    pub email: Option<String>,
}

/// Input of [`SocialProvider::get_user_info`].
#[derive(Clone, PartialEq, Default)]
pub struct GetUserInfoInput {
    /// The tokens.
    pub tokens: OAuth2Tokens,
    /// The nonce the ID token has to contain before its claims are trusted.
    pub expected_id_token_nonce: Option<String>,
    /// The user from the callback.
    pub user: Option<ProviderUserPayload>,
}

redacted_debug!(GetUserInfoInput {
    tokens,
    expected_id_token_nonce => redacted(expected_id_token_nonce),
    user => redacted(user),
});

/// Input of [`SocialProvider::create_end_session_url`].
#[derive(Clone, PartialEq, Eq, Default)]
pub struct EndSessionUrlInput {
    /// The ID token of the session to end.
    pub id_token: Option<String>,
    /// Where the provider redirects to afterwards.
    pub post_logout_redirect_uri: Option<String>,
    /// Passed back with the redirect.
    pub state: Option<String>,
}

redacted_debug!(EndSessionUrlInput {
    id_token => redacted(id_token),
    post_logout_redirect_uri,
    state => redacted(state),
});

/// A social sign-in provider.
#[async_trait]
pub trait SocialProvider: Any + Send + Sync {
    /// The unique id, such as `google`.
    fn id(&self) -> &str;

    /// The display name.
    fn name(&self) -> &str;

    /// The path of the callback below the base URL. It starts with a slash.
    /// Defaults to `/callback/<id>`.
    fn callback_path(&self) -> Option<&str> {
        None
    }

    /// The redirect URI for a base URL, which may differ per request.
    fn redirect_uri(&self, base_url: &str) -> String {
        match self.callback_path() {
            Some(path) => format!("{base_url}{path}"),
            None => format!("{base_url}/callback/{}", self.id()),
        }
    }

    /// The expected `iss` parameter of the callback (RFC 9207). Checking it
    /// prevents mixing up authorization servers.
    fn issuer(&self) -> Option<&str> {
        None
    }

    /// Whether the ID token has to contain a nonce of the authorization
    /// request.
    fn requires_id_token_nonce(&self) -> bool {
        false
    }

    /// Whether new users can only sign up by asking for it.
    fn disable_implicit_sign_up(&self) -> bool {
        false
    }

    /// Whether new users are rejected.
    fn disable_sign_up(&self) -> bool {
        false
    }

    /// Whether a callback without `state` restarts the flow instead of failing.
    fn allow_idp_initiated(&self) -> bool {
        false
    }

    /// Whether a sign-in overwrites the user with the provider profile.
    fn override_user_info_on_sign_in(&self) -> bool {
        false
    }

    /// Whether a session requires a verified email.
    fn require_email_verification(&self) -> bool {
        false
    }

    /// Whether clients can sign in with an ID token they already have. Needs
    /// [`verify_id_token`](Self::verify_id_token).
    fn supports_id_token_sign_in(&self) -> bool {
        false
    }

    /// The URL to send the user to.
    async fn create_authorization_url(&self, input: ProviderAuthUrlInput) -> Result<Url>;

    /// Exchanges an authorization code for tokens. Returns `None` when the
    /// provider rejects it.
    async fn validate_authorization_code(
        &self,
        input: ProviderValidateCodeInput,
    ) -> Result<Option<OAuth2Tokens>>;

    /// The user the tokens belong to, or `None` when it cannot be verified.
    async fn get_user_info(&self, input: &GetUserInfoInput) -> Result<Option<ProviderUserInfo>>;

    /// The stable id of the account at the provider.
    ///
    /// Read it from the raw profile, such as the `sub` claim, and never from
    /// mapped user attributes.
    async fn account_subject(&self, context: &OAuthAccountKeyContext) -> Result<String>;

    /// The user of an ID token that [`verify_id_token`](Self::verify_id_token)
    /// accepted. Asks [`get_user_info`](Self::get_user_info) by default.
    async fn get_user_info_from_id_token(
        &self,
        id_token: &str,
    ) -> Result<Option<ProviderUserInfo>> {
        self.get_user_info(&GetUserInfoInput {
            tokens: OAuth2Tokens {
                id_token: Some(id_token.to_owned()),
                ..Default::default()
            },
            ..Default::default()
        })
        .await
    }

    /// Verifies an ID token a client sent. Rejects every token by default.
    async fn verify_id_token(
        &self,
        _id_token: &str,
        _nonce: Option<&str>,
        _context: Option<&AuthEndpointContext>,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Whether [`refresh_access_token`](Self::refresh_access_token) works.
    fn supports_token_refresh(&self) -> bool {
        false
    }

    /// Exchanges a refresh token for new tokens.
    ///
    /// # Errors
    ///
    /// Fails by default, since not every provider supports it.
    async fn refresh_access_token(
        &self,
        _refresh_token: &str,
        _context: Option<&OAuthRefreshContext>,
    ) -> Result<OAuth2Tokens> {
        Err(self.unsupported("refreshing tokens"))
    }

    /// Whether [`revoke_token`](Self::revoke_token) works.
    fn supports_token_revocation(&self) -> bool {
        false
    }

    /// Revokes a token.
    ///
    /// # Errors
    ///
    /// Fails by default, since not every provider supports it.
    async fn revoke_token(&self, _token: &str) -> Result<()> {
        Err(self.unsupported("revoking tokens"))
    }

    /// The URL that signs the user out at the provider, or `None` when it has
    /// no such URL.
    async fn create_end_session_url(&self, _input: EndSessionUrlInput) -> Result<Option<Url>> {
        Ok(None)
    }

    /// The error of an operation the provider does not implement.
    #[doc(hidden)]
    fn unsupported(&self, operation: &str) -> crate::error::Error {
        BetterAuthError::new(format!(
            "The provider `{}` does not support {operation}.",
            self.id()
        ))
        .into()
    }
}

impl fmt::Debug for dyn SocialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SocialProvider").field(&self.id()).finish()
    }
}

#[cfg(test)]
#[path = "oauth_tests.rs"]
mod tests;

//! Stores the state of a flow while the user is at the provider, in the
//! database or in an encrypted cookie.

use std::error::Error as StdError;
use std::fmt;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{Error, Result, SharedError};
use better_auth_core::record;
use better_auth_core::types::StoreStateStrategy;
use better_auth_crypto::{
    Alphabet, EncryptionPurpose, SecretKey, derive_purpose_key, generate_random_string,
    symmetric_decrypt, symmetric_encrypt,
};
use better_auth_utils::state::get_auth_state_verification_identifier;
use chrono::{Duration, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use super::cookies;
use super::utils::secret_key;

/// The user to link an account to.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateLink {
    /// The email of the user.
    pub email: String,
    /// The id of the user.
    #[serde(deserialize_with = "text_or_number")]
    pub user_id: String,
    /// The token of the session that started the link, from
    /// [`encrypt_link_session_token`](super::encrypt_link_session_token). The
    /// link is refused when that session is gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_session_token: Option<String>,
}

impl fmt::Debug for StateLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateLink")
            .field("email", &self.email)
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

fn text_or_number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    match Value::deserialize(deserializer)? {
        Value::String(text) => Ok(text),
        Value::Number(number) => Ok(number.to_string()),
        _ => Err(serde::de::Error::custom("expected a string")),
    }
}

/// What has to survive the redirect to the provider.
#[derive(Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateData {
    /// Where to go after signing in.
    #[serde(rename = "callbackURL")]
    pub callback_url: String,
    /// The PKCE verifier.
    pub code_verifier: String,
    /// Where to go after a failure.
    #[serde(rename = "errorURL", default, skip_serializing_if = "Option::is_none")]
    pub error_url: Option<String>,
    /// Where new users go after signing up.
    #[serde(
        rename = "newUserURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub new_user_url: Option<String>,
    /// When the state expires, in milliseconds since the epoch.
    pub expires_at: i64,
    /// The `state` parameter this data belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_state: Option<String>,
    /// The user to link the account to, instead of signing in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<StateLink>,
    /// Whether the client asked to sign up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sign_up: Option<bool>,
    /// The nonce the ID token has to contain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_nonce: Option<String>,
    /// Trusted values from
    /// [`add_oauth_server_context`](super::add_oauth_server_context). They
    /// never come from the request body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_context: Option<Map<String, Value>>,
    /// Values the client added. They are not trusted.
    #[serde(flatten)]
    pub additional: Map<String, Value>,
}

impl fmt::Debug for StateData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateData")
            .field("callback_url", &self.callback_url)
            .field("error_url", &self.error_url)
            .field("new_user_url", &self.new_user_url)
            .field("expires_at", &self.expires_at)
            .field("link", &self.link)
            .field("request_sign_up", &self.request_sign_up)
            .finish_non_exhaustive()
    }
}

/// The keys of [`StateData`] that additional data cannot use.
pub const INTERNAL_STATE_KEYS: &[&str] = &[
    "callbackURL",
    "codeVerifier",
    "errorURL",
    "newUserURL",
    "expiresAt",
    "oauthState",
    "link",
    "requestSignUp",
    "idTokenNonce",
    "serverContext",
];

/// Why a [`StateError`] occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateErrorCode {
    /// The state could not be stored.
    GenerationError,
    /// The callback has no state.
    NotFound,
    /// The stored state cannot be read.
    Invalid,
    /// There is no stored state for the one of the callback, or it expired.
    Mismatch,
    /// The state belongs to another browser.
    SecurityMismatch,
}

impl StateErrorCode {
    /// The code as text, such as `state_mismatch`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenerationError => "state_generation_error",
            Self::NotFound => "state_not_found",
            Self::Invalid => "state_invalid",
            Self::Mismatch => "state_mismatch",
            Self::SecurityMismatch => "state_security_mismatch",
        }
    }
}

/// A failure to store or read the state of a flow. Functions return it as an
/// [`Error`], where [`StateError::of`] finds it.
#[derive(Debug, Clone)]
pub struct StateError {
    /// Describes the failure for developers.
    pub message: String,
    /// The kind of failure.
    pub code: StateErrorCode,
    /// The error page of this flow, when the state could be read but was
    /// refused. It was checked when the flow started, so the callback can
    /// redirect there.
    pub error_url: Option<String>,
    /// The underlying failure.
    pub cause: Option<SharedError>,
}

impl StateError {
    /// Creates an error without an error page.
    pub fn new(code: StateErrorCode, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code,
            error_url: None,
            cause: None,
        }
    }

    /// Sets the error page of the flow.
    #[must_use]
    pub fn with_error_url(mut self, error_url: Option<String>) -> Self {
        self.error_url = error_url;
        self
    }

    /// The state error `error` holds, if any.
    pub fn of(error: &Error) -> Option<&Self> {
        error.inner().downcast_ref()
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for StateError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.cause.as_ref().map(|cause| cause.as_ref() as _)
    }
}

impl From<StateError> for Error {
    fn from(error: StateError) -> Self {
        Self::other(error)
    }
}

/// What the authorization URL needs.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedState {
    /// The `state` parameter.
    pub state: String,
    /// The PKCE verifier.
    pub code_verifier: String,
}

impl fmt::Debug for GeneratedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedState").finish_non_exhaustive()
    }
}

/// Departures from the configuration, for flows with a state of their own.
#[derive(Debug, Clone, Copy, Default)]
pub struct StateSettings<'a> {
    /// The cookie to use instead of `state` or `oauth_state`.
    pub cookie_name: Option<&'a str>,
    /// Overrides
    /// [`skip_state_cookie_check`](better_auth_core::types::OAuthConfig), for
    /// callbacks from another site that carry no cookies.
    pub skip_state_cookie_check: Option<bool>,
}

fn state_cookie_key(ctx: &AuthEndpointContext) -> SecretKey {
    derive_purpose_key(
        &secret_key(&ctx.context),
        EncryptionPurpose::OAuthStateCookie,
    )
}

/// Stores the state of a flow and returns its `state` parameter.
///
/// # Errors
///
/// Fails when the state cannot be stored.
pub async fn generate_generic_state(
    ctx: &AuthEndpointContext,
    data: &StateData,
    settings: StateSettings<'_>,
) -> Result<GeneratedState> {
    let state = generate_random_string(32, Alphabet::UrlSafe).map_err(Error::other)?;
    let mut stored = data.clone();
    // Serialized next to the fields, these would replace them.
    stored
        .additional
        .retain(|key, _| !INTERNAL_STATE_KEYS.contains(&key.as_str()));
    stored.oauth_state = Some(state.clone());
    let stored = serde_json::to_string(&stored)?;
    let generated = GeneratedState {
        state,
        code_verifier: data.code_verifier.clone(),
    };

    let context = &ctx.context;
    if context.oauth_config.store_state_strategy == StoreStateStrategy::Cookie {
        let encrypted = symmetric_encrypt(&state_cookie_key(ctx), &stored);
        let name = settings.cookie_name.unwrap_or("oauth_state");
        let cookie = cookies::auth_cookie(context, name, Some(10 * 60))?;
        cookies::set_cookie(ctx, &cookie, &encrypted.map_err(Error::other)?)?;
        return Ok(generated);
    }

    let name = settings.cookie_name.unwrap_or("state");
    let cookie = cookies::auth_cookie(context, name, Some(5 * 60))?;
    cookies::set_signed(ctx, &cookie, &generated.state)?;
    let verification = context
        .require_internal_adapter()?
        .create_verification_value(record! {
            "value" => stored,
            "identifier" => get_auth_state_verification_identifier(&generated.state),
            "expiresAt" => Utc::now() + Duration::minutes(10),
        })
        .await?;
    if verification.is_none() {
        return Err(StateError::new(
            StateErrorCode::GenerationError,
            "Unable to create verification. Make sure the database adapter is properly working and there is a verification table in the database",
        )
        .into());
    }
    // The adapter may hash the identifier of the stored row, so the plain
    // state is what the callback has to present.
    Ok(generated)
}

/// Reads and removes the state behind the `state` parameter of a callback.
///
/// # Errors
///
/// Fails with a [`StateError`] when the state is missing, expired, or belongs
/// to another browser.
pub async fn parse_generic_state(
    ctx: &AuthEndpointContext,
    state: Option<&str>,
    settings: StateSettings<'_>,
) -> Result<StateData> {
    let Some(state) = state.filter(|state| !state.is_empty()) else {
        return Err(StateError::new(
            StateErrorCode::NotFound,
            "State not found in OAuth callback",
        )
        .into());
    };
    let data = match ctx.context.oauth_config.store_state_strategy {
        StoreStateStrategy::Cookie => read_from_cookie(ctx, state, settings)?,
        StoreStateStrategy::Database => read_from_database(ctx, state, settings).await?,
    };
    if data.expires_at < Utc::now().timestamp_millis() {
        return Err(
            StateError::new(StateErrorCode::Mismatch, "Invalid state: request expired")
                .with_error_url(data.error_url)
                .into(),
        );
    }
    Ok(data)
}

fn security_mismatch(message: &str, data: StateData) -> Error {
    StateError::new(StateErrorCode::SecurityMismatch, message)
        .with_error_url(data.error_url)
        .into()
}

const OTHER_STATE: &str = "State mismatch: OAuth state parameter does not match stored state";

fn read_from_cookie(
    ctx: &AuthEndpointContext,
    state: &str,
    settings: StateSettings<'_>,
) -> Result<StateData> {
    let name = settings.cookie_name.unwrap_or("oauth_state");
    let cookie = cookies::auth_cookie(&ctx.context, name, None)?;
    let Some(encrypted) = cookies::read(ctx, &cookie) else {
        return Err(StateError::new(
            StateErrorCode::Mismatch,
            "State mismatch: auth state cookie not found",
        )
        .into());
    };
    let data = symmetric_decrypt(&state_cookie_key(ctx), &encrypted)
        .map_err(Error::other)
        .and_then(|data| Ok(serde_json::from_str::<StateData>(&data)?))
        .map_err(|cause| StateError {
            cause: Some(cause.into_shared()),
            ..StateError::new(
                StateErrorCode::Invalid,
                "State invalid: Failed to decrypt or parse auth state",
            )
        })?;
    if data.oauth_state.as_deref() != Some(state) {
        return Err(security_mismatch(OTHER_STATE, data));
    }
    cookies::expire(ctx, &cookie)?;
    Ok(data)
}

async fn read_from_database(
    ctx: &AuthEndpointContext,
    state: &str,
    settings: StateSettings<'_>,
) -> Result<StateData> {
    let context = &ctx.context;
    let adapter = context.require_internal_adapter()?;
    let identifier = get_auth_state_verification_identifier(state);
    let Some(verification) = adapter.find_verification_value(&identifier).await? else {
        return Err(StateError::new(
            StateErrorCode::Mismatch,
            "State mismatch: verification not found",
        )
        .into());
    };
    let data: StateData = serde_json::from_str(&verification.value)?;
    if data
        .oauth_state
        .as_deref()
        .is_some_and(|stored| stored != state)
    {
        return Err(security_mismatch(OTHER_STATE, data));
    }

    let cookie = cookies::auth_cookie(context, settings.cookie_name.unwrap_or("state"), None)?;
    let skips_check = settings
        .skip_state_cookie_check
        .unwrap_or(context.oauth_config.skip_state_cookie_check);
    if !skips_check && cookies::read_signed(ctx, &cookie).as_deref() != Some(state) {
        return Err(security_mismatch(
            "State mismatch: State not persisted correctly",
            data,
        ));
    }
    cookies::expire(ctx, &cookie)?;
    adapter
        .delete_verification_by_identifier(&identifier)
        .await?;
    Ok(data)
}

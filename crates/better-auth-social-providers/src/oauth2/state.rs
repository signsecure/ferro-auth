//! The state of sign-in and link flows.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, Result};
use better_auth_core::types::SocialProvider;
use better_auth_crypto::{
    Alphabet, EncryptionPurpose, derive_purpose_key, generate_random_string, symmetric_encrypt,
};
use chrono::Utc;
use http::StatusCode;
use serde_json::{Map, Value};

use super::errors::{configured_base_url, default_error_url, redirect_on_error};
use super::request_state::{get_oauth_server_context, set_oauth_state};
use super::stored_state::{
    GeneratedState, StateData, StateError, StateErrorCode, StateLink, StateSettings,
    generate_generic_state, parse_generic_state,
};
use super::utils::secret_key;

/// A nonce for the authorization URL, if the provider wants its ID token bound
/// to the flow.
///
/// Pass the same value to [`GenerateStateOptions::id_token_nonce`].
pub fn generate_id_token_nonce(provider: &dyn SocialProvider) -> Result<Option<String>> {
    if !provider.requires_id_token_nonce() {
        return Ok(None);
    }
    let nonce = generate_random_string(32, Alphabet::UrlSafe);
    nonce.map(Some).map_err(Error::other)
}

/// Encrypts the token of the session that starts a link, for
/// [`StateLink::encrypted_session_token`].
pub fn encrypt_link_session_token(ctx: &AuthEndpointContext, token: &str) -> Result<String> {
    let key = derive_purpose_key(
        &secret_key(&ctx.context),
        EncryptionPurpose::OAuthLinkSessionToken,
    );
    symmetric_encrypt(&key, token).map_err(Error::other)
}

/// Input of [`generate_state`].
#[derive(Clone, Default)]
pub struct GenerateStateOptions {
    /// The user to link the account to, instead of signing in.
    pub link: Option<StateLink>,
    /// Values of the client to pass through the flow.
    pub additional_data: Option<Map<String, Value>>,
    /// The PKCE verifier, if the authorization URL was already built with one.
    pub code_verifier: Option<String>,
    /// The nonce sent with the authorization URL.
    pub id_token_nonce: Option<String>,
}

impl std::fmt::Debug for GenerateStateOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateStateOptions")
            .field("link", &self.link)
            .field("additional_data", &self.additional_data)
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "id_token_nonce",
                &self.id_token_nonce.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn body_text(ctx: &AuthEndpointContext, key: &str) -> Option<String> {
    ctx.body.get(key)?.as_str().map(str::to_owned)
}

/// Starts a flow, with the URLs taken from the request body.
///
/// # Errors
///
/// Fails with a `400` error without a callback URL or base URL, and with a
/// `500` error when the state cannot be stored.
pub async fn generate_state(
    ctx: &AuthEndpointContext,
    options: GenerateStateOptions,
) -> Result<GeneratedState> {
    let callback_url = body_text(ctx, "callbackURL")
        .filter(|url| !url.is_empty())
        .or_else(|| configured_base_url(ctx).map(str::to_owned))
        .ok_or_else(|| {
            ApiError::from(
                StatusCode::BAD_REQUEST,
                BASE_ERROR_CODES.CALLBACK_URL_REQUIRED,
            )
        })?;
    let code_verifier = match options.code_verifier {
        Some(code_verifier) => code_verifier,
        None => generate_random_string(128, Alphabet::UrlSafe).map_err(Error::other)?,
    };
    let data = StateData {
        callback_url,
        code_verifier,
        error_url: body_text(ctx, "errorCallbackURL"),
        new_user_url: body_text(ctx, "newUserCallbackURL"),
        expires_at: Utc::now().timestamp_millis() + 10 * 60 * 1000,
        oauth_state: None,
        link: options.link,
        request_sign_up: ctx.body.get("requestSignUp").and_then(Value::as_bool),
        id_token_nonce: options.id_token_nonce,
        server_context: get_oauth_server_context()
            .await?
            .filter(|context| !context.is_empty()),
        additional: options.additional_data.unwrap_or_default(),
    };
    set_oauth_state(Some(data.clone()))?;

    let generated = generate_generic_state(ctx, &data, StateSettings::default()).await;
    generated.map_err(|error| {
        let logger = &ctx.context.logger;
        logger.error("Failed to create verification", &[error.clone().into()]);
        ApiError::with_message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to create verification",
        )
        .with_cause(error.into_shared())
        .into()
    })
}

/// Finishes the flow a callback belongs to.
///
/// The returned data always has an [`error_url`](StateData::error_url).
///
/// # Errors
///
/// Fails with a redirect to the error page when the state is not valid.
pub async fn parse_state(ctx: &AuthEndpointContext) -> Result<StateData> {
    let query = ctx.query.get("state").and_then(Value::as_str);
    let state = query
        .filter(|state| !state.is_empty())
        .or_else(|| ctx.body.get("state").and_then(Value::as_str));
    let mut data = parse_generic_state(ctx, state, StateSettings::default())
        .await
        .map_err(|error| state_redirect(ctx, error))?;
    if data.error_url.as_deref().is_none_or(str::is_empty) {
        data.error_url = Some(default_error_url(ctx));
    }
    set_oauth_state(Some(data.clone()))?;
    Ok(data)
}

/// Logs why a state was refused and redirects to the error page.
pub(super) fn state_redirect(ctx: &AuthEndpointContext, error: Error) -> Error {
    let logger = &ctx.context.logger;
    logger.error("Failed to parse state", &[error.clone().into()]);
    let state_error = StateError::of(&error);
    let code = match state_error.map(|error| error.code) {
        Some(StateErrorCode::SecurityMismatch) => StateErrorCode::Mismatch.as_str(),
        Some(code) => code.as_str(),
        None => "internal_server_error",
    };
    let error_url = state_error
        .and_then(|error| error.error_url.clone())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| default_error_url(ctx));
    redirect_on_error(&error_url, code, None)
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;

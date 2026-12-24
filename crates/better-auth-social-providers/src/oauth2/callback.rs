//! Turns the parameters of a callback into a verified identity.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{
    AccountKey, GetUserInfoInput, OAuth2Tokens, ProviderUserName, ProviderUserPayload,
    ProviderValidateCodeInput, SocialProvider,
};
use better_auth_utils::json::safe_json_parse;
use serde_json::{Map, Value, json};

use super::account_key::resolve_oauth_account_key;
use super::errors::oauth_callback_error_codes as codes;
use super::utils::get_oauth_callback_path;
use crate::bridge::get_social_user_info;
use crate::provider::SocialUser;

/// The parameters of a callback, with what the state remembered.
#[derive(Clone, Default)]
pub struct OAuthCallbackInput {
    /// The authorization code.
    pub code: String,
    /// The PKCE verifier of the state.
    pub code_verifier: String,
    /// The issuer parameter.
    pub iss: Option<String>,
    /// The device id some providers send.
    pub device_id: Option<String>,
    /// The user some providers send, as JSON.
    pub user: Option<String>,
    /// The nonce of the state.
    pub id_token_nonce: Option<String>,
}

/// Who signed in at the provider.
#[derive(Debug, Clone)]
pub struct OAuthIdentity {
    /// The tokens.
    pub tokens: OAuth2Tokens,
    /// The profile as attributes of a local user.
    pub user_info: SocialUser,
    /// The raw profile.
    pub provider_profile: Map<String, Value>,
    /// The account.
    pub account_key: AccountKey,
}

fn parse_user(user: &str) -> Option<ProviderUserPayload> {
    let user: better_auth_oauth2::oauth_provider::ProviderUserPayload = safe_json_parse(user)?;
    Some(ProviderUserPayload {
        name: user.name.map(|name| ProviderUserName {
            first_name: name.first_name,
            last_name: name.last_name,
        }),
        email: user.email,
    })
}

/// Exchanges the code of a callback and resolves the user and account.
///
/// The inner error is the code to pass to
/// [`redirect_on_error`](super::redirect_on_error). Every route that completes
/// a callback goes through this function, so that all run the same checks.
///
/// # Errors
///
/// Fails when the provider fails to load the user.
pub async fn exchange_oauth_callback(
    ctx: &AuthEndpointContext,
    provider: &dyn SocialProvider,
    callback: OAuthCallbackInput,
) -> Result<std::result::Result<OAuthIdentity, &'static str>> {
    let logger = &ctx.context.logger;

    // RFC 9207. Servers that do not support it leave the parameter out.
    let received = callback.iss.as_deref().filter(|iss| !iss.is_empty());
    let expected = provider.issuer().filter(|issuer| !issuer.is_empty());
    if let (Some(received), Some(expected)) = (received, expected)
        && received != expected
    {
        logger.error(
            "OAuth issuer mismatch",
            &[json!({ "expected": expected, "received": received }).into()],
        );
        return Ok(Err(codes::ISSUER_MISMATCH));
    }

    // Without the nonce the ID token could stem from another flow.
    let nonce = callback.id_token_nonce.filter(|nonce| !nonce.is_empty());
    if provider.requires_id_token_nonce() && nonce.is_none() {
        logger.error(
            "OAuth id_token nonce binding required but no expected nonce was found in state",
            &[json!({ "providerId": provider.id() }).into()],
        );
        return Ok(Err(codes::NONCE_BINDING_MISSING));
    }

    let exchange = ProviderValidateCodeInput {
        code: callback.code,
        redirect_uri: format!(
            "{}{}",
            ctx.context.base_url,
            get_oauth_callback_path(provider)
        ),
        code_verifier: Some(callback.code_verifier),
        device_id: callback.device_id,
    };
    let tokens = match provider.validate_authorization_code(exchange).await {
        Ok(Some(tokens)) => tokens,
        Ok(None) => return Ok(Err(codes::INVALID_CODE)),
        Err(error) => {
            logger.error("Failed to validate authorization code", &[error.into()]);
            return Ok(Err(codes::INVALID_CODE));
        }
    };

    let input = GetUserInfoInput {
        tokens,
        expected_id_token_nonce: nonce,
        user: callback.user.as_deref().and_then(parse_user),
    };
    let Some(info) = Box::pin(get_social_user_info(provider, &input)).await? else {
        logger.error("Unable to get user info", &[]);
        return Ok(Err(codes::UNABLE_TO_GET_USER_INFO));
    };
    let account_key = match resolve_oauth_account_key(provider, &input.tokens, &info.data).await {
        Ok(account_key) => account_key,
        Err(error) => {
            logger.error(
                "Unable to derive provider account identity",
                &[json!({ "providerId": provider.id() }).into(), error.into()],
            );
            return Ok(Err(codes::UNABLE_TO_GET_USER_INFO));
        }
    };
    Ok(Ok(OAuthIdentity {
        tokens: input.tokens,
        user_info: info.user,
        provider_profile: match info.data {
            Value::Object(profile) => profile,
            _ => Map::new(),
        },
        account_key,
    }))
}

//! The application's gate for new and returning users.

use std::sync::Arc;

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::DbRecord;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{
    ProviderInfo, UserProvisioningSource, ValidateUserInfoAction, ValidateUserInfoMethod,
    ValidateUserInfoParams,
};
use http::StatusCode;
use serde_json::json;

fn forbidden(code: &str, message: &str) -> Error {
    let body = json!({ "code": code, "message": message });
    ApiError::from_status(StatusCode::FORBIDDEN, Some(body)).into()
}

/// Checks that a source names its method and provider.
///
/// # Errors
///
/// Fails with `validation_source_missing` otherwise.
pub fn assert_valid_user_info_source(source: &UserProvisioningSource) -> Result<()> {
    let has_provider = |info: &Option<ProviderInfo>| {
        info.as_ref()
            .is_some_and(|provider| !provider.provider_id.is_empty())
    };
    let problem = match &source.method {
        method if method.as_str().is_empty() => "User validation source is required",
        ValidateUserInfoMethod::OAuth if !has_provider(&source.oauth) => {
            "OAuth user validation source requires oauth.providerId"
        }
        ValidateUserInfoMethod::SsoOidc | ValidateUserInfoMethod::SsoSaml
            if !has_provider(&source.sso) =>
        {
            "SSO user validation source requires sso.providerId"
        }
        _ => return Ok(()),
    };
    Err(forbidden("validation_source_missing", problem))
}

/// Asks the `validate_user_info` option whether to go on with a user.
///
/// # Errors
///
/// Fails with a `403` error when the application rejects the user, and also
/// when the callback itself fails.
pub async fn assert_valid_user_info(
    ctx: &Arc<AuthEndpointContext>,
    user: DbRecord,
    action: ValidateUserInfoAction,
    source: &UserProvisioningSource,
) -> Result<()> {
    let Some(validate) = &ctx.context.options.user.validate_user_info else {
        return Ok(());
    };
    assert_valid_user_info_source(source)?;
    let params = ValidateUserInfoParams {
        user,
        action,
        source: source.clone(),
        context: ctx.clone(),
    };
    let rejection = match validate(params).await {
        Ok(rejection) => rejection,
        Err(error) => {
            let logger = &ctx.context.logger;
            logger.error("validateUserInfo callback threw", &[error.into()]);
            return Err(forbidden("validation_failed", "User validation failed"));
        }
    };
    match rejection.filter(|rejection| !rejection.error.is_empty()) {
        Some(rejection) => {
            let description = rejection.error_description.as_deref();
            let message = description.filter(|message| !message.is_empty());
            Err(forbidden(
                &rejection.error,
                message.unwrap_or(&rejection.error),
            ))
        }
        None => Ok(()),
    }
}

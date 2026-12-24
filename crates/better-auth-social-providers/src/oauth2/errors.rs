//! Errors a callback reports by redirecting the browser.

use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, Error};
use better_auth_core::types::BaseUrlConfig;
use better_auth_utils::url::append_query_params;
use http::header::LOCATION;
use http::{HeaderMap, HeaderValue, StatusCode};

/// The `error` codes of callback redirects. They are not API error codes.
#[allow(missing_docs)]
pub mod oauth_callback_error_codes {
    pub const NO_CODE: &str = "no_code";
    pub const PROVIDER_NOT_FOUND: &str = "oauth_provider_not_found";
    pub const ISSUER_MISSING: &str = "issuer_missing";
    pub const ISSUER_MISMATCH: &str = "issuer_mismatch";
    pub const INVALID_CODE: &str = "invalid_code";
    pub const NONCE_BINDING_MISSING: &str = "nonce_binding_missing";
    pub const UNABLE_TO_GET_USER_INFO: &str = "unable_to_get_user_info";
    pub const NO_CALLBACK_URL: &str = "no_callback_url";
    pub const UNABLE_TO_LINK_ACCOUNT: &str = "unable_to_link_account";
    pub const EMAIL_DOES_NOT_MATCH: &str = "email_does_not_match";
    pub const ACCOUNT_ALREADY_LINKED_TO_DIFFERENT_USER: &str =
        "account_already_linked_to_different_user";
    pub const EMAIL_NOT_FOUND: &str = "email_not_found";
    pub const EMAIL_NOT_VERIFIED: &str = "email_not_verified";
}

const HANDLING_DOCS_URL: &str =
    "https://www.better-auth.com/docs/concepts/oauth#handling-providers-without-email";

/// The redirect to the error page `error_url`, as an error to return from the
/// endpoint.
///
/// Every callback path reports failures through this function, so that the
/// name of the query parameter and its encoding are the same everywhere.
pub fn redirect_on_error(error_url: &str, error: &str, description: Option<&str>) -> Error {
    let description = description.filter(|description| !description.is_empty());
    let params = [("error", error)]
        .into_iter()
        .chain(description.map(|description| ("error_description", description)));
    match append_query_params(error_url, params) {
        Ok(url) => redirect(&url),
        Err(error) => Error::other(error),
    }
}

fn redirect(url: &str) -> Error {
    match HeaderValue::from_str(url) {
        Ok(location) => ApiError::from_status(StatusCode::FOUND, None)
            .with_headers(HeaderMap::from_iter([(LOCATION, location)]))
            .into(),
        Err(error) => Error::other(error),
    }
}

/// The error page of the application, or else the built-in one.
pub(super) fn default_error_url(ctx: &AuthEndpointContext) -> String {
    let configured = ctx.context.options.on_api_error.error_url.clone();
    configured
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("{}/error", ctx.context.base_url))
}

/// The base URL of the options, resolved for the request if it is dynamic.
pub(super) fn configured_base_url(ctx: &AuthEndpointContext) -> Option<&str> {
    let url = match ctx.context.options.base_url.as_ref()? {
        BaseUrlConfig::Static(url) => url,
        _ => &ctx.context.base_url,
    };
    Some(url.as_str()).filter(|url| !url.is_empty())
}

/// Where an email was expected, for [`missing_email_log_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MissingEmailSource {
    /// In the profile of a built-in provider.
    #[default]
    Profile,
    /// In an ID token a client submitted.
    IdToken,
    /// In the profile of a generic OAuth provider.
    Generic,
}

/// The log message for a provider that returned no email address.
pub fn missing_email_log_message(provider_id: &str, source: MissingEmailSource) -> String {
    let subject = match source {
        MissingEmailSource::Generic => format!("Generic OAuth provider \"{provider_id}\""),
        _ => format!("Provider \"{provider_id}\""),
    };
    let place = match source {
        MissingEmailSource::IdToken => " in the id token",
        _ => "",
    };
    format!(
        "{subject} did not return an email{place}. Either request the provider's email scope, or create a placeholder via `mapProfileToUser`. See {HANDLING_DOCS_URL}"
    )
}

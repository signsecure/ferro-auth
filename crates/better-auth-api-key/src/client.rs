//! Client plugin definition for `@better-auth/api-key`.

use better_auth_client::plugin::{BetterAuthClientPlugin, ClientErrorCode};
use http::Method;
use indexmap::IndexMap;

use crate::error_codes::ApiKeyErrorCodes;

/// Client plugin for the API Key plugin.
#[derive(Debug, Clone, Default)]
pub struct ApiKeyClientPlugin;

/// Creates the API Key client plugin.
#[must_use]
pub fn api_key_client() -> ApiKeyClientPlugin {
    ApiKeyClientPlugin
}

impl BetterAuthClientPlugin for ApiKeyClientPlugin {
    fn id(&self) -> &str {
        "api-key"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn path_methods(&self) -> IndexMap<String, Method> {
        IndexMap::from([
            ("/api-key/create".to_owned(), Method::POST),
            ("/api-key/delete".to_owned(), Method::POST),
            (
                "/api-key/delete-all-expired-api-keys".to_owned(),
                Method::POST,
            ),
        ])
    }

    fn error_codes(&self) -> IndexMap<String, ClientErrorCode> {
        ApiKeyErrorCodes::ALL
            .iter()
            .map(|e| (e.code.to_owned(), ClientErrorCode::new(e.code, e.message)))
            .collect()
    }
}

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::serde_helpers::{coerce_string, date, optional_date};
use crate::utils::redact::{names, redacted, redacted_debug};

/// A way for a user to sign in: a password, or an account at a provider.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// The primary key.
    pub id: String,
    /// When the account was linked.
    #[serde(with = "date", default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    /// When the account was last updated.
    #[serde(with = "date", default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    /// The provider, or `credential` for a password.
    pub provider_id: String,
    /// The id of the account at the provider.
    pub account_id: String,
    /// The user the account belongs to.
    #[serde(deserialize_with = "coerce_string")]
    pub user_id: String,
    /// The provider's access token.
    #[serde(default)]
    pub access_token: Option<String>,
    /// The provider's refresh token.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// The provider's ID token.
    #[serde(default)]
    pub id_token: Option<String>,
    /// When the access token expires.
    #[serde(with = "optional_date", default)]
    pub access_token_expires_at: Option<DateTime<Utc>>,
    /// When the refresh token expires.
    #[serde(with = "optional_date", default)]
    pub refresh_token_expires_at: Option<DateTime<Utc>>,
    /// The scopes the user granted, separated by commas.
    ///
    /// This is the accumulated grant, not the `scope` of the latest token,
    /// which may be narrower (RFC 6749, section 1.5).
    #[serde(default)]
    pub scope: Option<String>,
    /// The password hash, set for the credential provider only.
    #[serde(default)]
    pub password: Option<String>,
    /// Fields added by plugins and options.
    #[serde(flatten)]
    pub additional_fields: IndexMap<String, Value>,
}

redacted_debug!(Account {
    id,
    created_at,
    updated_at,
    provider_id,
    account_id,
    user_id,
    access_token => redacted(access_token),
    refresh_token => redacted(refresh_token),
    id_token => redacted(id_token),
    access_token_expires_at,
    refresh_token_expires_at,
    scope,
    password => redacted(password),
    additional_fields => names(additional_fields),
});

impl Account {
    /// The key that identifies the account at its provider.
    pub fn key(&self) -> AccountKey {
        AccountKey {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id.clone(),
        }
    }
}

/// The stable provider-side key used to recognize an account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountKey {
    /// The provider.
    pub provider_id: String,
    /// The id of the account at the provider.
    pub account_id: String,
}

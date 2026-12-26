use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::serde_helpers::date;
use crate::utils::redact::{Redacted, names, redacted_debug};

/// A short-lived value, such as an email verification token or OAuth state.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    /// The primary key.
    pub id: String,
    /// When the value was created.
    #[serde(with = "date", default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    /// When the value was last updated.
    #[serde(with = "date", default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    /// The stored value.
    pub value: String,
    /// When the value stops being valid.
    #[serde(with = "date")]
    pub expires_at: DateTime<Utc>,
    /// What the value is looked up by.
    pub identifier: String,
    /// Fields added by plugins and options.
    #[serde(flatten)]
    pub additional_fields: IndexMap<String, Value>,
}

// The identifier often contains the token, as in `reset-password:<token>`.
redacted_debug!(Verification {
    id,
    created_at,
    updated_at,
    value => Redacted,
    expires_at,
    identifier => Redacted,
    additional_fields => names(additional_fields),
});

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::serde_helpers::{coerce_string, date};
use crate::utils::redact::{Redacted, names, redacted_debug};

/// A signed-in session.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    /// The primary key.
    pub id: String,
    /// When the session was created.
    #[serde(with = "date", default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    /// When the session was last updated.
    #[serde(with = "date", default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    /// The user the session belongs to.
    #[serde(deserialize_with = "coerce_string")]
    pub user_id: String,
    /// When the session ends.
    #[serde(with = "date")]
    pub expires_at: DateTime<Utc>,
    /// The secret that identifies the session.
    pub token: String,
    /// The IP address the session was created from.
    #[serde(default)]
    pub ip_address: Option<String>,
    /// The user agent the session was created from.
    #[serde(default)]
    pub user_agent: Option<String>,
    /// Fields added by plugins and options.
    #[serde(flatten)]
    pub additional_fields: IndexMap<String, Value>,
}

redacted_debug!(Session {
    id,
    created_at,
    updated_at,
    user_id,
    expires_at,
    token => Redacted,
    ip_address,
    user_agent,
    additional_fields => names(additional_fields),
});

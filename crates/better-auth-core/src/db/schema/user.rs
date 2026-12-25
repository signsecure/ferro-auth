use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::serde_helpers::{date, lowercase};
use crate::utils::redact::{names, redacted_debug};

fn null_as_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

/// A user of the application.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    /// The primary key.
    pub id: String,
    /// When the user was created.
    #[serde(with = "date", default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    /// When the user was last updated.
    #[serde(with = "date", default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
    /// The email address, in lowercase.
    #[serde(deserialize_with = "lowercase")]
    pub email: String,
    /// Whether the user proved to own the email address.
    #[serde(default)]
    pub email_verified: bool,
    /// The display name.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub name: String,
    /// The URL of the profile picture.
    #[serde(default)]
    pub image: Option<String>,
    /// Fields added by plugins and options.
    #[serde(flatten)]
    pub additional_fields: IndexMap<String, Value>,
}

redacted_debug!(User {
    id,
    created_at,
    updated_at,
    email,
    email_verified,
    name,
    image,
    additional_fields => names(additional_fields),
});

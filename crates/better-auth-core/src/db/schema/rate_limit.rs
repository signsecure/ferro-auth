use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The request counter of a rate limit key.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateLimit {
    /// What is being limited.
    pub key: String,
    /// The number of requests in the current window.
    pub count: i64,
    /// The last request, in milliseconds since the Unix epoch.
    pub last_request: i64,
    /// Fields added by plugins and options.
    #[serde(flatten)]
    pub additional_fields: IndexMap<String, Value>,
}

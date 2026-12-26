//! Safe JSON parsing with ISO 8601 UTC date helpers.
//!
//! Ported from `packages/core/src/utils/json.ts`.

use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::error;

static ISO8601_UTC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z$").unwrap()
});

/// Returns `true` if `s` matches the strict ISO 8601 UTC timestamp format (`YYYY-MM-DDTHH:MM:SS(.sss)?Z`).
pub fn is_iso8601_utc_date(s: &str) -> bool {
    ISO8601_UTC_RE.is_match(s) && DateTime::parse_from_rfc3339(s).is_ok()
}

/// Parses an ISO 8601 UTC timestamp string into a [`DateTime<Utc>`].
pub fn parse_iso8601_utc_date(s: &str) -> Option<DateTime<Utc>> {
    if !ISO8601_UTC_RE.is_match(s) {
        return None;
    }
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Safely parses a JSON string into `T`, logging an error and returning `None` on failure.
pub fn safe_json_parse<T: DeserializeOwned>(data: &str) -> Option<T> {
    match serde_json::from_str::<T>(data) {
        Ok(val) => Some(val),
        Err(err) => {
            error!(error = %err, "Error parsing JSON");
            None
        }
    }
}

/// Safely parses a JSON string into a [`serde_json::Value`], returning `None` on failure.
pub fn safe_json_parse_value(data: &str) -> Option<Value> {
    safe_json_parse::<Value>(data)
}

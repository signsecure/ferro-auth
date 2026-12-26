use std::sync::LazyLock;

use regex::Regex;

use crate::db::value::{DbValue, parse_date};
use crate::env::logger;
use crate::error::Error;

static ISO_8601: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z$")
        .expect("the pattern is valid")
});

/// Converts every ISO 8601 string in a value to a date.
///
/// Storage clients may return JSON they already parsed, whose dates are still
/// strings.
pub fn revive_dates(value: DbValue) -> DbValue {
    match value {
        DbValue::String(text) if ISO_8601.is_match(&text) => {
            parse_date(&text).map_or(DbValue::String(text), DbValue::Date)
        }
        DbValue::Array(values) => DbValue::Array(values.into_iter().map(revive_dates).collect()),
        DbValue::Object(values) => DbValue::Object(
            values
                .into_iter()
                .map(|(key, value)| (key, revive_dates(value)))
                .collect(),
        ),
        value => value,
    }
}

/// Parses JSON and revives its dates. Invalid JSON is logged and yields `None`.
pub fn safe_json_parse(text: &str) -> Option<DbValue> {
    match serde_json::from_str(text) {
        Ok(value) => Some(revive_dates(value)),
        Err(error) => {
            logger().error("Error parsing JSON", &[Error::other(error).into()]);
            None
        }
    }
}

/// Like [`safe_json_parse`], for a value that may have been parsed already.
pub fn safe_json_parse_value(value: serde_json::Value) -> Option<DbValue> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => safe_json_parse(&text),
        value => Some(revive_dates(value.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record;

    #[test]
    fn revives_iso_dates_only() {
        let parsed = safe_json_parse(r#"{"at":"2026-01-01T00:00:00.000Z","day":"2026-01-01"}"#);
        assert_eq!(
            parsed,
            Some(DbValue::Object(record! {
                "at" => parse_date("2026-01-01T00:00:00Z").unwrap(),
                "day" => "2026-01-01",
            }))
        );
    }
}

//! Safe JSON parsing with ISO-8601 date revival, prototype-pollution protection,
//! and HTTP error body parsing.
//!
//! Ported from `packages/better-auth/src/client/parser.ts`.

use std::sync::{Arc, LazyLock};

use chrono::{DateTime, Duration, TimeZone, Utc};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Map, Number, Value};
use thiserror::Error;

use crate::error::FetchError;

static JSON_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*["\[{]|^\s*-?[0-9]{1,16}(\.[0-9]{1,17})?([Ee][+-]?[0-9]+)?\s*$"#).unwrap()
});

static ISO_DATE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,7}))?(?:Z|([+-])([0-9]{2}):([0-9]{2}))$",
    )
    .unwrap()
});

/// Error returned by [`parse_json`] in strict mode.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("[better-json] Invalid JSON")]
    InvalidJson,
    #[error("[better-json] Potential prototype pollution attempt detected")]
    PrototypePollution,
    #[error("{0}")]
    Syntax(String),
}

/// Custom reviver callback invoked for each parsed key/value pair.
pub type ReviverFn = Arc<dyn Fn(&str, ParsedValue) -> ParsedValue + Send + Sync>;

/// Options controlling [`parse_json`] behavior.
#[derive(Clone)]
pub struct ParseOptions {
    /// Return errors instead of falling back to the original string or stripping keys.
    /// Defaults to `true` in [`parse_json`] (matching upstream `parseJSON`).
    pub strict: bool,
    /// Log warnings when suspicious prototype-pollution keys are dropped in non-strict mode.
    pub warnings: bool,
    /// Automatically convert ISO-8601 timestamp strings into [`ParsedValue::Date`].
    pub parse_dates: bool,
    /// Optional custom reviver invoked after built-in security & date revival.
    pub reviver: Option<ReviverFn>,
}

impl std::fmt::Debug for ParseOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParseOptions")
            .field("strict", &self.strict)
            .field("warnings", &self.warnings)
            .field("parse_dates", &self.parse_dates)
            .field("has_reviver", &self.reviver.is_some())
            .finish()
    }
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            strict: true,
            warnings: false,
            parse_dates: true,
            reviver: None,
        }
    }
}

impl ParseOptions {
    /// Options with `strict: false` (used by Better Auth's internal HTTP response parser).
    #[must_use]
    pub fn lenient() -> Self {
        Self {
            strict: false,
            warnings: false,
            parse_dates: true,
            reviver: None,
        }
    }

    /// Options with `strict: true` (default for `parse_json`).
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }
}

/// Rich parsed value supporting JSON primitives, ISO-8601 [`DateTime<Utc>`] revival,
/// and JS special values (`undefined`, `NaN`, `Infinity`, `-Infinity`).
#[derive(Debug, Clone)]
pub enum ParsedValue {
    Null,
    Undefined,
    Bool(bool),
    Number(Number),
    NaN,
    Infinity,
    NegInfinity,
    String(String),
    Date(DateTime<Utc>),
    Array(Vec<ParsedValue>),
    Object(IndexMap<String, ParsedValue>),
}

impl ParsedValue {
    /// Converts this [`ParsedValue`] into a [`serde_json::Value`].
    ///
    /// Dates are serialized as RFC3339/ISO-8601 strings; `Undefined`/`NaN`/`Infinity` map to `Null`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        match self {
            Self::Null | Self::Undefined | Self::NaN | Self::Infinity | Self::NegInfinity => {
                Value::Null
            }
            Self::Bool(b) => Value::Bool(*b),
            Self::Number(n) => Value::Number(n.clone()),
            Self::String(s) => Value::String(s.clone()),
            Self::Date(dt) => {
                Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            }
            Self::Array(items) => Value::Array(items.iter().map(Self::to_json_value).collect()),
            Self::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), v.to_json_value());
                }
                Value::Object(out)
            }
        }
    }

    /// Returns the string slice if this is [`ParsedValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the [`DateTime<Utc>`] if this is [`ParsedValue::Date`].
    #[must_use]
    pub fn as_date(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::Date(dt) => Some(*dt),
            _ => None,
        }
    }

    /// Returns the object map if this is [`ParsedValue::Object`].
    #[must_use]
    pub fn as_object(&self) -> Option<&IndexMap<String, ParsedValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

impl PartialEq for ParsedValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Undefined, Self::Undefined) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Number(a), Self::Number(b)) => {
                if a == b {
                    return true;
                }
                match (a.as_f64(), b.as_f64()) {
                    (Some(x), Some(y)) => x == y,
                    _ => false,
                }
            }
            (Self::NaN, Self::NaN) => false, // JS semantics: NaN !== NaN
            (Self::Infinity, Self::Infinity) => true,
            (Self::NegInfinity, Self::NegInfinity) => true,
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Date(a), Self::Date(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Object(a), Self::Object(b)) => {
                a.len() == b.len() && a.iter().all(|(k, v)| b.get(k) == Some(v))
            }
            _ => false,
        }
    }
}

/// Parses an ISO-8601 timestamp string matching upstream `parseISODate`.
#[must_use]
pub fn parse_iso_date(value: &str) -> Option<DateTime<Utc>> {
    if !value.is_ascii() {
        return None;
    }

    let caps = ISO_DATE_REGEX.captures(value)?;

    let year: i32 = caps.get(1)?.as_str().parse().ok()?;
    let month: u32 = caps.get(2)?.as_str().parse().ok()?;
    let day: u32 = caps.get(3)?.as_str().parse().ok()?;
    let hour: u32 = caps.get(4)?.as_str().parse().ok()?;
    let minute: u32 = caps.get(5)?.as_str().parse().ok()?;
    let second: u32 = caps.get(6)?.as_str().parse().ok()?;

    let millis: u32 = match caps.get(7) {
        Some(frac) => {
            let s = frac.as_str();
            let prefix: String = s.chars().take(3).collect();
            let padded = if prefix.len() >= 3 {
                prefix
            } else {
                format!("{prefix:0<3}")
            };
            padded.parse().ok()?
        }
        None => 0,
    };

    let mut dt = Utc
        .with_ymd_and_hms(year, month, day, hour, minute, second)
        .single()?
        + Duration::milliseconds(i64::from(millis));

    if let Some(sign) = caps.get(8) {
        let offset_hour: i64 = caps.get(9)?.as_str().parse().ok()?;
        let offset_min: i64 = caps.get(10)?.as_str().parse().ok()?;
        if offset_hour > 23 || offset_min > 59 {
            return None;
        }
        let total_minutes = offset_hour * 60 + offset_min;
        let delta = if sign.as_str() == "+" {
            -total_minutes
        } else {
            total_minutes
        };
        dt += Duration::minutes(delta);
    }

    Some(dt)
}

fn transform_value(
    key: &str,
    raw: Value,
    options: &ParseOptions,
) -> Result<Option<ParsedValue>, ParseError> {
    let converted = match raw {
        Value::Null => ParsedValue::Null,
        Value::Bool(b) => ParsedValue::Bool(b),
        Value::Number(n) => ParsedValue::Number(n),
        Value::String(s) => {
            if options.parse_dates
                && let Some(dt) = parse_iso_date(&s)
            {
                ParsedValue::Date(dt)
            } else {
                ParsedValue::String(s)
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let idx_key = idx.to_string();
                match transform_value(&idx_key, item, options)? {
                    Some(v) => out.push(v),
                    None => out.push(ParsedValue::Undefined),
                }
            }
            ParsedValue::Array(out)
        }
        Value::Object(map) => {
            let mut out = IndexMap::with_capacity(map.len());
            for (k, v) in map {
                let is_pollution = k == "__proto__"
                    || (k == "constructor"
                        && matches!(&v, Value::Object(inner) if inner.contains_key("prototype")));

                if is_pollution {
                    if options.strict {
                        return Err(ParseError::PrototypePollution);
                    }
                    if options.warnings {
                        eprintln!(
                            "[better-json] Dropping \"{k}\" key to prevent prototype pollution"
                        );
                    }
                    continue;
                }

                if let Some(val) = transform_value(&k, v, options)? {
                    out.insert(k, val);
                }
            }
            ParsedValue::Object(out)
        }
    };

    let final_val = match &options.reviver {
        Some(reviver) => reviver(key, converted),
        None => converted,
    };

    Ok(Some(final_val))
}

/// Parses a JSON string using Better Auth's safe parser with prototype-pollution protection,
/// special-value handling, and ISO-8601 date revival.
///
/// Mirrors `parseJSON(value, options)` in `packages/better-auth/src/client/parser.ts`.
pub fn parse_json(input: &str, options: &ParseOptions) -> Result<ParsedValue, ParseError> {
    let trimmed = input.trim();

    if trimmed.len() <= 9 {
        match trimmed.to_ascii_lowercase().as_str() {
            "true" => return Ok(ParsedValue::Bool(true)),
            "false" => return Ok(ParsedValue::Bool(false)),
            "null" => return Ok(ParsedValue::Null),
            "undefined" => return Ok(ParsedValue::Undefined),
            "nan" => return Ok(ParsedValue::NaN),
            "infinity" => return Ok(ParsedValue::Infinity),
            "-infinity" => return Ok(ParsedValue::NegInfinity),
            _ => {}
        }
    }

    if !JSON_SIGNATURE.is_match(trimmed) {
        if options.strict {
            return Err(ParseError::InvalidJson);
        }
        return Ok(ParsedValue::String(input.to_string()));
    }

    let raw: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(err) => {
            if options.strict {
                return Err(ParseError::Syntax(err.to_string()));
            }
            return Ok(ParsedValue::String(input.to_string()));
        }
    };

    match transform_value("", raw, options) {
        Ok(Some(v)) => Ok(v),
        Ok(None) => Ok(ParsedValue::Undefined),
        Err(err) => {
            if options.strict {
                Err(err)
            } else {
                Ok(ParsedValue::String(input.to_string()))
            }
        }
    }
}

/// Convenience helper parsing JSON into [`serde_json::Value`] using [`parse_json`].
pub fn parse_json_value(input: &str, options: &ParseOptions) -> Result<Value, ParseError> {
    if input.is_empty() {
        return Ok(Value::Null);
    }
    Ok(parse_json(input, options)?.to_json_value())
}

/// Parses an HTTP error response body into a structured [`FetchError`].
#[must_use]
pub fn parse_error_body(status: u16, status_text: &str, body: &[u8]) -> FetchError {
    if body.is_empty() {
        return FetchError::from_http(status, status_text, None);
    }
    let text = String::from_utf8_lossy(body);
    let parsed = parse_json(&text, &ParseOptions::lenient())
        .ok()
        .map(|v| v.to_json_value());

    match parsed {
        Some(Value::Object(map)) => {
            FetchError::from_http(status, status_text, Some(Value::Object(map)))
        }
        Some(Value::String(msg)) => FetchError {
            status: Some(status),
            status_text: Some(status_text.to_string()),
            message: Some(msg),
            code: None,
            body: None,
        },
        other => FetchError::from_http(status, status_text, other),
    }
}

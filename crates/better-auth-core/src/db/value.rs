//! The values that travel between Better Auth and a database adapter.

use std::fmt;

use chrono::{DateTime, NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use indexmap::IndexMap;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::error::Result;

/// A database row: field names to values, in column order.
///
/// A missing key plays the role of JavaScript's `undefined`, which is distinct
/// from an explicit [`DbValue::Null`].
pub type DbRecord = IndexMap<String, DbValue>;

/// The largest integer JavaScript numbers hold exactly, `2^53`.
pub(crate) const MAX_EXACT_INTEGER: i64 = 1 << 53;

/// A value stored in or read from a database.
///
/// Unlike [`serde_json::Value`] it has a date variant, since adapters differ in
/// whether their store supports dates natively. Integers and floats that denote
/// the same number compare equal.
#[derive(Debug, Clone, Default)]
pub enum DbValue {
    /// An explicit null.
    #[default]
    Null,
    /// A boolean.
    Bool(bool),
    /// An integer.
    Integer(i64),
    /// A floating point number.
    Float(f64),
    /// A string.
    String(String),
    /// A point in time.
    Date(DateTime<Utc>),
    /// A list of values.
    Array(Vec<DbValue>),
    /// A nested object.
    Object(DbRecord),
}

impl DbValue {
    /// Creates a number, as an integer when the value is integral.
    pub fn number(value: f64) -> Self {
        if value.fract() == 0.0 && value.abs() < 9_223_372_036_854_775_808.0 {
            Self::Integer(value as i64)
        } else {
            Self::Float(value)
        }
    }

    /// Whether this is an explicit null.
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// The string, if this is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// The boolean, if this is one.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The integer, if this is one.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(*value),
            _ => None,
        }
    }

    /// The number, if this is one.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(value) => Some(*value as f64),
            Self::Float(value) => Some(*value),
            _ => None,
        }
    }

    /// The date, if this is one.
    pub fn as_date(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::Date(value) => Some(*value),
            _ => None,
        }
    }

    /// The array, if this is one.
    pub fn as_array(&self) -> Option<&[DbValue]> {
        match self {
            Self::Array(value) => Some(value),
            _ => None,
        }
    }

    /// The object, if this is one.
    pub fn as_object(&self) -> Option<&DbRecord> {
        match self {
            Self::Object(value) => Some(value),
            _ => None,
        }
    }

    /// Whether this is a string, number, boolean, date, or null, and so can be
    /// compared by any store.
    pub fn is_scalar(&self) -> bool {
        match self {
            Self::Array(_) | Self::Object(_) => false,
            Self::Float(value) => value.is_finite(),
            _ => true,
        }
    }

    /// Whether JavaScript treats the value as falsy.
    pub(crate) fn is_falsy(&self) -> bool {
        match self {
            Self::Null => true,
            Self::Bool(value) => !value,
            Self::Integer(value) => *value == 0,
            Self::Float(value) => *value == 0.0 || value.is_nan(),
            Self::String(value) => value.is_empty(),
            _ => false,
        }
    }

    /// Converts to a number the way JavaScript's `Number()` does.
    pub(crate) fn to_number(&self) -> f64 {
        match self {
            Self::Null => 0.0,
            Self::Bool(value) => f64::from(u8::from(*value)),
            Self::Integer(value) => *value as f64,
            Self::Float(value) => *value,
            Self::String(value) => parse_number(value),
            Self::Date(value) => value.timestamp_millis() as f64,
            Self::Array(_) | Self::Object(_) => f64::NAN,
        }
    }

    /// Converts to a string the way ids are, so `42` becomes `"42"`.
    pub(crate) fn to_id_string(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Bool(value) => value.to_string(),
            Self::Integer(value) => value.to_string(),
            Self::Float(value) => value.to_string(),
            Self::String(value) => value.clone(),
            Self::Date(value) => format_date(value),
            Self::Array(_) | Self::Object(_) => serde_json::to_string(self).unwrap_or_default(),
        }
    }
}

/// Parses a numeric string the way JavaScript's `Number()` does.
fn parse_number(text: &str) -> f64 {
    let text = text.trim();
    if text.is_empty() {
        return 0.0;
    }
    for (prefixes, radix) in [(["0x", "0X"], 16), (["0o", "0O"], 8), (["0b", "0B"], 2)] {
        if let Some(digits) = prefixes.iter().find_map(|prefix| text.strip_prefix(prefix)) {
            // `from_str_radix` accepts a sign, which JavaScript does not here.
            if digits.starts_with(['+', '-']) {
                return f64::NAN;
            }
            return u64::from_str_radix(digits, radix).map_or(f64::NAN, |value| value as f64);
        }
    }
    match text {
        "Infinity" | "+Infinity" => f64::INFINITY,
        "-Infinity" => f64::NEG_INFINITY,
        // Rust also parses `inf` and `nan`, which are not numbers in JavaScript.
        _ if text.contains(|c: char| c.is_ascii_alphabetic() && !matches!(c, 'e' | 'E')) => {
            f64::NAN
        }
        _ => text.parse().unwrap_or(f64::NAN),
    }
}

/// Formats a date as ISO 8601 with milliseconds, as `Date.toISOString()` does.
pub fn format_date(date: &DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Parses the date formats clients and databases commonly send.
///
/// Dates without a time zone are read as UTC.
pub fn parse_date(text: &str) -> Option<DateTime<Utc>> {
    let text = text.trim();
    if let Ok(date) = DateTime::parse_from_rfc3339(text) {
        return Some(date.with_timezone(&Utc));
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(date) = NaiveDateTime::parse_from_str(text, format) {
            return Some(date.and_utc());
        }
    }
    for format in ["%Y-%m-%d %H:%M:%S%.f%#z", "%Y-%m-%dT%H:%M:%S%.f%#z"] {
        if let Ok(date) = DateTime::parse_from_str(text, format) {
            return Some(date.with_timezone(&Utc));
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return Some(date.and_hms_opt(0, 0, 0)?.and_utc());
    }
    DateTime::parse_from_rfc2822(text)
        .ok()
        .map(|date| date.with_timezone(&Utc))
}

impl PartialEq for DbValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a == b,
            (Self::Integer(a), Self::Float(b)) | (Self::Float(b), Self::Integer(a)) => {
                *a as f64 == *b
            }
            (Self::String(a), Self::String(b)) => a == b,
            (Self::Date(a), Self::Date(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Object(a), Self::Object(b)) => a == b,
            _ => false,
        }
    }
}

macro_rules! from_value {
    ($($source:ty => |$value:ident| $conversion:expr),* $(,)?) => {
        $(impl From<$source> for DbValue {
            fn from($value: $source) -> Self {
                $conversion
            }
        })*
    };
}

from_value! {
    bool => |value| Self::Bool(value),
    i32 => |value| Self::Integer(value.into()),
    u32 => |value| Self::Integer(value.into()),
    i64 => |value| Self::Integer(value),
    f64 => |value| Self::Float(value),
    &str => |value| Self::String(value.to_owned()),
    String => |value| Self::String(value),
    &String => |value| Self::String(value.clone()),
    DateTime<Utc> => |value| Self::Date(value),
    DbRecord => |value| Self::Object(value),
}

impl<T: Into<DbValue>> From<Vec<T>> for DbValue {
    fn from(values: Vec<T>) -> Self {
        Self::Array(values.into_iter().map(Into::into).collect())
    }
}

impl<T: Into<DbValue>> From<Option<T>> for DbValue {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

impl From<Value> for DbValue {
    fn from(value: Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(value) => Self::Bool(value),
            Value::Number(value) => value.as_i64().map_or_else(
                || Self::Float(value.as_f64().unwrap_or(f64::NAN)),
                Self::Integer,
            ),
            Value::String(value) => Self::String(value),
            Value::Array(values) => Self::Array(values.into_iter().map(Into::into).collect()),
            Value::Object(values) => Self::Object(
                values
                    .into_iter()
                    .map(|(key, value)| (key, value.into()))
                    .collect(),
            ),
        }
    }
}

/// Dates become ISO 8601 strings and non-finite numbers become null.
impl From<DbValue> for Value {
    fn from(value: DbValue) -> Self {
        match value {
            DbValue::Null => Self::Null,
            DbValue::Bool(value) => Self::Bool(value),
            DbValue::Integer(value) => value.into(),
            DbValue::Float(value) => match DbValue::number(value) {
                DbValue::Integer(value) => value.into(),
                _ => value.into(),
            },
            DbValue::String(value) => Self::String(value),
            DbValue::Date(value) => Self::String(format_date(&value)),
            DbValue::Array(values) => values.into_iter().map(Self::from).collect(),
            DbValue::Object(values) => Self::Object(
                values
                    .into_iter()
                    .map(|(key, value)| (key, value.into()))
                    .collect(),
            ),
        }
    }
}

/// Serializes as `JSON.stringify` would: dates as ISO 8601 strings, integral
/// floats without a fraction, and non-finite numbers as null.
impl Serialize for DbValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Integer(value) => serializer.serialize_i64(*value),
            Self::Float(value) => match Self::number(*value) {
                Self::Integer(value) => serializer.serialize_i64(value),
                _ if value.is_finite() => serializer.serialize_f64(*value),
                _ => serializer.serialize_unit(),
            },
            Self::String(value) => serializer.serialize_str(value),
            Self::Date(value) => serializer.serialize_str(&format_date(value)),
            Self::Array(values) => values.serialize(serializer),
            Self::Object(values) => values.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for DbValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = DbValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_unit<E: de::Error>(self) -> Result<DbValue, E> {
                Ok(DbValue::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<DbValue, E> {
                Ok(DbValue::Null)
            }

            fn visit_some<D: Deserializer<'de>>(self, value: D) -> Result<DbValue, D::Error> {
                DbValue::deserialize(value)
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<DbValue, E> {
                Ok(DbValue::Bool(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<DbValue, E> {
                Ok(DbValue::Integer(value))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<DbValue, E> {
                Ok(i64::try_from(value).map_or(DbValue::Float(value as f64), DbValue::Integer))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<DbValue, E> {
                Ok(DbValue::Float(value))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<DbValue, E> {
                Ok(DbValue::String(value.to_owned()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<DbValue, E> {
                Ok(DbValue::String(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<DbValue, A::Error> {
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? {
                    values.push(value);
                }
                Ok(DbValue::Array(values))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<DbValue, A::Error> {
                let mut values = DbRecord::new();
                while let Some((key, value)) = map.next_entry()? {
                    values.insert(key, value);
                }
                Ok(DbValue::Object(values))
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}

/// Converts a model such as [`User`](super::schema::User) to a record.
pub fn to_record<T: Serialize>(model: &T) -> Result<DbRecord> {
    // Going through a string keeps the field order, which `Value` would sort.
    Ok(serde_json::from_str(&serde_json::to_string(model)?)?)
}

/// Converts a record to a model such as [`User`](super::schema::User).
pub fn from_record<T: de::DeserializeOwned>(record: DbRecord) -> Result<T> {
    Ok(serde_json::from_value(DbValue::Object(record).into())?)
}

/// Builds a [`DbRecord`] from `key => value` pairs.
///
/// ```
/// use better_auth_core::record;
///
/// let row = record! { "id" => "user-1", "emailVerified" => false };
/// assert_eq!(row["id"].as_str(), Some("user-1"));
/// ```
#[macro_export]
macro_rules! record {
    ($($key:expr => $value:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut record = $crate::db::DbRecord::new();
        $(record.insert(::std::string::String::from($key), $crate::db::DbValue::from($value));)*
        record
    }};
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn converts_strings_to_numbers_like_javascript() {
        for (text, expected) in [
            ("42", 42.0),
            (" 1.5 ", 1.5),
            ("1e3", 1000.0),
            ("", 0.0),
            ("0x10", 16.0),
            ("-Infinity", f64::NEG_INFINITY),
        ] {
            assert_eq!(parse_number(text), expected, "{text:?}");
        }
        for text in ["abc", "nan", "inf", "infinity", "12px", "0x-1"] {
            assert!(parse_number(text).is_nan(), "{text:?}");
        }
    }

    #[test]
    fn serializes_like_json_stringify() {
        let date = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let value = DbValue::Object(record! {
            "z" => 1.0,
            "a" => date,
            "nan" => f64::NAN,
            "half" => 0.5,
        });
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            r#"{"z":1,"a":"2026-01-01T00:00:00.000Z","nan":null,"half":0.5}"#
        );
    }

    #[test]
    fn compares_numbers_across_representations() {
        assert_eq!(DbValue::Integer(1), DbValue::Float(1.0));
        assert_ne!(DbValue::Integer(1), DbValue::Bool(true));
    }

    #[test]
    fn parses_common_date_formats() {
        let expected = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        for text in [
            "2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05.000Z",
            "2026-01-02 03:04:05",
            "2026-01-02 03:04:05+00",
            "2026-01-02T05:04:05+02:00",
            "Fri, 02 Jan 2026 03:04:05 GMT",
        ] {
            assert_eq!(parse_date(text), Some(expected), "{text}");
        }
        assert_eq!(parse_date("not a date"), None);
    }
}

//! Conversions between model fields and their JSON form.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serializer, de::Error};

use crate::db::value::{format_date, parse_date};

/// Dates as ISO 8601 strings with milliseconds, also read from milliseconds
/// since the Unix epoch.
pub mod date {
    use super::*;

    pub fn serialize<S: Serializer>(date: &DateTime<Utc>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format_date(date))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DateTime<Utc>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Text(String),
            Millis(i64),
        }
        match Input::deserialize(d)? {
            Input::Text(text) => {
                parse_date(&text).ok_or_else(|| D::Error::custom(format!("invalid date: {text}")))
            }
            Input::Millis(millis) => DateTime::from_timestamp_millis(millis)
                .ok_or_else(|| D::Error::custom(format!("invalid timestamp: {millis}"))),
        }
    }
}

/// Like [`date`], for fields that may be null.
pub mod optional_date {
    use super::*;

    pub fn serialize<S: Serializer>(date: &Option<DateTime<Utc>>, s: S) -> Result<S::Ok, S::Error> {
        match date {
            Some(date) => super::date::serialize(date, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DateTime<Utc>>, D::Error> {
        #[derive(Deserialize)]
        struct Wrapper(#[serde(with = "super::date")] DateTime<Utc>);
        Ok(Option::<Wrapper>::deserialize(d)?.map(|wrapper| wrapper.0))
    }
}

/// Reads a string or a number, since databases may key users by number.
pub fn coerce_string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Input {
        Text(String),
        Integer(i64),
        Float(f64),
    }
    Ok(match Input::deserialize(d)? {
        Input::Text(text) => text,
        Input::Integer(number) => number.to_string(),
        Input::Float(number) => number.to_string(),
    })
}

/// Reads an email address in lowercase.
pub fn lowercase<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(String::deserialize(d)?.to_lowercase())
}

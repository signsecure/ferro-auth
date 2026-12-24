//! Human-readable duration string parsing (`ms` / `sec`).
//!
//! Ported from `packages/better-auth/src/utils/time.ts`.

use std::sync::LazyLock;

use regex::Regex;

use crate::error::UtilsError;

const SEC: f64 = 1000.0;
const MIN: f64 = SEC * 60.0;
const HOUR: f64 = MIN * 60.0;
const DAY: f64 = HOUR * 24.0;
const WEEK: f64 = DAY * 7.0;
const MONTH: f64 = DAY * 30.0;
const YEAR: f64 = DAY * 365.25;

static TIME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^([+-])? ?([0-9]+|[0-9]+\.[0-9]+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|months?|mo|years?|yrs?|y)(?: (ago|from now))?$",
    )
    .unwrap()
});

fn parse_time(value: &str) -> Result<f64, UtilsError> {
    let caps = TIME_RE.captures(value).ok_or_else(|| {
        UtilsError::InvalidTimeString(format!(
            "Invalid time string format: \"{value}\". Use formats like \"7d\", \"30m\", \"1 hour\", etc."
        ))
    })?;

    let prefix = caps.get(1).map(|m| m.as_str());
    let suffix = caps.get(4).map(|m| m.as_str().to_ascii_lowercase());

    if prefix.is_some() && suffix.is_some() {
        return Err(UtilsError::InvalidTimeString(format!(
            "Invalid time string format: \"{value}\". Use formats like \"7d\", \"30m\", \"1 hour\", etc."
        )));
    }

    let n: f64 = caps[2].parse().map_err(|_| {
        UtilsError::InvalidTimeString(format!("Invalid numeric value in time string: \"{value}\""))
    })?;
    let unit = caps[3].to_ascii_lowercase();

    let result = match unit.as_str() {
        "years" | "year" | "yrs" | "yr" | "y" => n * YEAR,
        "months" | "month" | "mo" => n * MONTH,
        "weeks" | "week" | "w" => n * WEEK,
        "days" | "day" | "d" => n * DAY,
        "hours" | "hour" | "hrs" | "hr" | "h" => n * HOUR,
        "minutes" | "minute" | "mins" | "min" | "m" => n * MIN,
        "seconds" | "second" | "secs" | "sec" | "s" => n * SEC,
        _ => {
            return Err(UtilsError::InvalidTimeString(format!(
                "Unknown time unit: \"{unit}\""
            )));
        }
    };

    if prefix == Some("-") || suffix.as_deref() == Some("ago") {
        Ok(-result)
    } else {
        Ok(result)
    }
}

/// Parses a time string (e.g. `"7d"`, `"30m"`, `"1 hour"`, `"2 hours ago"`, `"-5m"`)
/// and returns the value in milliseconds.
pub fn ms(value: &str) -> Result<f64, UtilsError> {
    parse_time(value)
}

/// Parses a time string (e.g. `"7d"`, `"30m"`, `"1 hour"`, `"2 hours ago"`, `"-5m"`)
/// or a plain numeric second string (e.g. `"60"`) and returns the value in rounded seconds.
pub fn sec(value: &str) -> Result<i64, UtilsError> {
    let trimmed = value.trim();
    if let Ok(n) = trimmed.parse::<f64>()
        && n.is_finite()
    {
        return Ok(n.round() as i64);
    }
    Ok((parse_time(value)? / 1000.0).round() as i64)
}

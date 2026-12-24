//! Compact cache signatures cover the exact JSON.stringify representation.
use crate::{CryptoError::InvalidToken, Result};
use chrono::{DateTime, SecondsFormat};
use serde_json::Value;

pub(super) fn stringify(value: &Value) -> Result<String> {
    let mut output = String::new();
    write_json(value, &mut output)?;
    Ok(output)
}

// ECMAScript enumerates array-index property names first, in numeric order.
// All other properties retain insertion order.
fn property_index(key: &str) -> u32 {
    if key.starts_with('+') || (key.len() > 1 && key.starts_with('0')) {
        return u32::MAX;
    }
    key.parse().unwrap_or(u32::MAX)
}

fn write_json(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Object(fields) => {
            let mut entries: Vec<_> = fields.iter().collect();
            entries.sort_by_key(|(k, _)| property_index(k));
            out.push('{');
            for (i, (key, child)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                out.push_str(&serde_json::to_string(key)?);
                out.push(':');
                write_json(child, out)?;
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, child) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',')
                }
                write_json(child, out)?;
            }
            out.push(']');
        }
        Value::Number(number) => {
            // JSON.parse uses IEEE-754 doubles, including for large integer literals.
            let n = number.as_f64().ok_or(InvalidToken)?;
            if n == 0.0 {
                out.push('0')
            } else if (1e-6..1e21).contains(&n.abs()) {
                out.push_str(&n.to_string())
            } else {
                let text = format!("{n:e}");
                let (base, exponent) = text.split_once('e').ok_or(InvalidToken)?;
                out.push_str(base);
                out.push('e');
                if !exponent.starts_with('-') {
                    out.push('+')
                }
                out.push_str(exponent);
            }
        }
        // safeJSONParse revives ISO UTC timestamps before re-serializing.
        Value::String(text) if text.ends_with('Z') && text.as_bytes().get(10) == Some(&b'T') => {
            if let Ok(date) = DateTime::parse_from_rfc3339(text) {
                out.push_str(&serde_json::to_string(
                    &date.to_rfc3339_opts(SecondsFormat::Millis, true),
                )?);
            } else {
                out.push_str(&serde_json::to_string(text)?)
            }
        }
        _ => out.push_str(&serde_json::to_string(value)?),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn javascript_property_and_number_order() {
        let payload = json!({"z":1.0,"10":1e-6,"a":[-0.0,1e21,1e-7],"2":1e20,"01":true,"date":"2030-01-01T00:00:00Z"});
        assert_eq!(
            stringify(&payload).unwrap(),
            r#"{"2":100000000000000000000,"10":0.000001,"z":1,"a":[0,1e+21,1e-7],"01":true,"date":"2030-01-01T00:00:00.000Z"}"#
        );
    }
}

//! Deep structural equality and atom equality gating.
//!
//! Ported from `packages/better-auth/src/client/equality.ts`.

use std::sync::Arc;

use serde_json::Value;

use crate::atom::{Atom, Unsubscribe};
use crate::parser::ParsedValue;

/// Deep structural equality for JSON-serializable values.
///
/// Handles primitives, `null`, arrays, and plain objects.
/// Mirrors `isJsonEqual(a, b)` in `packages/better-auth/src/client/equality.ts`.
#[must_use]
pub fn is_json_equal(a: &Value, b: &Value) -> bool {
    if std::ptr::eq(a, b) {
        return true;
    }

    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => {
            if x == y {
                return true;
            }
            match (x.as_f64(), y.as_f64()) {
                (Some(xf), Some(yf)) => xf == yf,
                _ => false,
            }
        }
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(xs), Value::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| is_json_equal(x, y))
        }
        (Value::Object(xs), Value::Object(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .all(|(k, v)| ys.get(k).is_some_and(|yv| is_json_equal(v, yv)))
        }
        _ => false,
    }
}

/// Deep structural equality for [`ParsedValue`]s, including `Date`, `NaN`, `Infinity`,
/// `Undefined`, arrays, and objects.
///
/// Note: Matches JavaScript `===` semantics for `NaN` (`NaN !== NaN` -> `false`) and compares
/// `Date` values by exact UTC timestamp.
#[must_use]
pub fn is_parsed_equal(a: &ParsedValue, b: &ParsedValue) -> bool {
    if std::ptr::eq(a, b) {
        return !matches!(a, ParsedValue::NaN);
    }

    match (a, b) {
        (ParsedValue::Null, ParsedValue::Null) => true,
        (ParsedValue::Undefined, ParsedValue::Undefined) => true,
        (ParsedValue::Bool(x), ParsedValue::Bool(y)) => x == y,
        (ParsedValue::Number(x), ParsedValue::Number(y)) => {
            if x == y {
                return true;
            }
            match (x.as_f64(), y.as_f64()) {
                (Some(xf), Some(yf)) => xf == yf,
                _ => false,
            }
        }
        (ParsedValue::NaN, ParsedValue::NaN) => false,
        (ParsedValue::Infinity, ParsedValue::Infinity) => true,
        (ParsedValue::NegInfinity, ParsedValue::NegInfinity) => true,
        (ParsedValue::String(x), ParsedValue::String(y)) => x == y,
        (ParsedValue::Date(x), ParsedValue::Date(y)) => x == y,
        (ParsedValue::Array(xs), ParsedValue::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| is_parsed_equal(x, y))
        }
        (ParsedValue::Object(xs), ParsedValue::Object(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .all(|(k, v)| ys.get(k).is_some_and(|yv| is_parsed_equal(v, yv)))
        }
        _ => false,
    }
}

/// Attaches an equality gate to an [`Atom<T>`] via `on_set`.
///
/// When `is_equal(current_value, new_value)` returns `true`, the `set()` call is aborted:
/// no listeners fire and the stored `Arc<T>` is preserved.
///
/// Returns an [`Unsubscribe`] handle that removes the equality gate when invoked.
/// Mirrors `withEquality(store, isEqual)` in `packages/better-auth/src/client/equality.ts`.
pub fn with_equality<T, F>(store: &Atom<T>, is_equal: F) -> Unsubscribe
where
    T: Send + Sync + 'static,
    F: Fn(&T, &T) -> bool + Send + Sync + 'static,
{
    store.on_set(move |current: &Arc<T>, new_val: &Arc<T>| {
        !is_equal(current.as_ref(), new_val.as_ref())
    })
}

//! Faithful port of `packages/better-auth/src/client/equality.test.ts`
//! plus `Date`/`NaN` equality coverage.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth_client::{Atom, ParsedValue, is_json_equal, is_parsed_equal, with_equality};
use chrono::{TimeZone, Utc};
use serde_json::json;

#[test]
fn is_json_equal_returns_true_for_identical_primitives() {
    assert!(is_json_equal(&json!(1), &json!(1)));
    assert!(is_json_equal(&json!("a"), &json!("a")));
    assert!(is_json_equal(&json!(true), &json!(true)));
    assert!(is_json_equal(&json!(null), &json!(null)));
}

#[test]
fn is_json_equal_returns_false_for_different_primitives() {
    assert!(!is_json_equal(&json!(1), &json!(2)));
    assert!(!is_json_equal(&json!("a"), &json!("b")));
    assert!(!is_json_equal(&json!(true), &json!(false)));
    assert!(!is_json_equal(&json!(null), &json!(1)));
    assert!(!is_json_equal(&json!(null), &json!("a")));
}

#[test]
fn is_json_equal_returns_true_for_same_reference_objects() {
    let obj = json!({ "a": 1 });
    assert!(is_json_equal(&obj, &obj));
}

#[test]
fn is_json_equal_returns_true_for_structurally_equal_objects() {
    assert!(is_json_equal(
        &json!({ "a": 1, "b": "x" }),
        &json!({ "a": 1, "b": "x" })
    ));
}

#[test]
fn is_json_equal_returns_true_for_nested_objects() {
    assert!(is_json_equal(
        &json!({ "user": { "id": "1", "email": "a@b.com" }, "session": { "id": "s1" } }),
        &json!({ "user": { "id": "1", "email": "a@b.com" }, "session": { "id": "s1" } })
    ));
}

#[test]
fn is_json_equal_returns_false_for_objects_with_different_values() {
    assert!(!is_json_equal(&json!({ "a": 1 }), &json!({ "a": 2 })));
}

#[test]
fn is_json_equal_returns_false_for_objects_with_different_keys() {
    assert!(!is_json_equal(&json!({ "a": 1 }), &json!({ "b": 1 })));
    assert!(!is_json_equal(
        &json!({ "a": 1 }),
        &json!({ "a": 1, "b": 2 })
    ));
}

#[test]
fn is_json_equal_returns_true_for_identical_arrays() {
    assert!(is_json_equal(&json!([1, 2, 3]), &json!([1, 2, 3])));
}

#[test]
fn is_json_equal_returns_false_for_arrays_of_different_length() {
    assert!(!is_json_equal(&json!([1, 2]), &json!([1, 2, 3])));
}

#[test]
fn is_json_equal_returns_false_for_arrays_with_different_elements() {
    assert!(!is_json_equal(&json!([1, 2, 3]), &json!([1, 2, 4])));
}

#[test]
fn is_json_equal_returns_true_for_deeply_nested_structures() {
    assert!(is_json_equal(
        &json!({ "a": [{ "b": [1, 2] }, { "c": null }] }),
        &json!({ "a": [{ "b": [1, 2] }, { "c": null }] })
    ));
}

#[test]
fn is_json_equal_returns_false_for_null_vs_object() {
    assert!(!is_json_equal(&json!(null), &json!({})));
    assert!(!is_json_equal(&json!({}), &json!(null)));
}

#[test]
fn is_json_equal_returns_false_for_array_vs_object() {
    assert!(!is_json_equal(&json!([]), &json!({})));
}

#[test]
fn is_parsed_equal_handles_dates_nan_and_infinities() {
    let d1 = ParsedValue::Date(Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap());
    let d2 = ParsedValue::Date(Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap());
    let d3 = ParsedValue::Date(Utc.with_ymd_and_hms(2026, 6, 2, 0, 0, 0).unwrap());

    assert!(is_parsed_equal(&d1, &d2));
    assert!(!is_parsed_equal(&d1, &d3));
    assert!(!is_parsed_equal(&ParsedValue::NaN, &ParsedValue::NaN));
    assert!(is_parsed_equal(
        &ParsedValue::Infinity,
        &ParsedValue::Infinity
    ));
    assert!(!is_parsed_equal(
        &ParsedValue::Infinity,
        &ParsedValue::NegInfinity
    ));
}

#[test]
fn with_equality_suppresses_set_when_values_are_structurally_equal() {
    let store = Atom::new(json!({ "a": 1, "b": "x" }));
    let _unbind = with_equality(&store, is_json_equal);

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let _unsub = store.listen(move |_, _| {
        calls_c.fetch_add(1, Ordering::SeqCst);
    });

    store.set(json!({ "a": 1, "b": "x" }));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn with_equality_allows_set_when_values_differ() {
    let store = Atom::new(json!({ "a": 1 }));
    let _unbind = with_equality(&store, is_json_equal);

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let _unsub = store.listen(move |_, _| {
        calls_c.fetch_add(1, Ordering::SeqCst);
    });

    store.set(json!({ "a": 2 }));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.get(), json!({ "a": 2 }));
}

#[test]
fn with_equality_returns_unsubscribe_that_removes_the_gate() {
    let store = Atom::new(json!({ "a": 1 }));
    let unbind = with_equality(&store, is_json_equal);

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let _unsub = store.listen(move |_, _| {
        calls_c.fetch_add(1, Ordering::SeqCst);
    });

    store.set(json!({ "a": 1 }));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    unbind.unsubscribe();

    store.set(json!({ "a": 1 }));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn with_equality_works_with_nested_session_like_data() {
    let store = Atom::new(json!({
        "data": { "user": { "id": "1" }, "session": { "id": "s1" } },
        "error": null
    }));
    let _unbind = with_equality(&store, is_json_equal);

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let _unsub = store.listen(move |_, _| {
        calls_c.fetch_add(1, Ordering::SeqCst);
    });

    store.set(json!({
        "data": { "user": { "id": "1" }, "session": { "id": "s1" } },
        "error": null
    }));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    store.set(json!({
        "data": { "user": { "id": "2" }, "session": { "id": "s1" } },
        "error": null
    }));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

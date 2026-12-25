//! Faithful port of `packages/better-auth/src/client/parser.test.ts`
//! plus ISO-8601 date revival and error-body parsing tests.

use better_auth_client::{
    ParseError, ParseOptions, ParsedValue, parse_error_body, parse_iso_date, parse_json,
    parse_json_value,
};
use chrono::{TimeZone, Utc};
use serde_json::json;

#[test]
fn decodes_escape_sequences_inside_quoted_strings() {
    let cases = [
        ("newline", r#""hello\nworld""#, "hello\nworld"),
        ("tab", r#""with\ttab""#, "with\ttab"),
        ("unicode escape", r#""caf\u00e9""#, "café"),
        ("backslash", r#""back\\slash""#, r"back\slash"),
        ("escaped quote", r#""quote\"inside""#, r#"quote"inside"#),
    ];

    for (name, input, expected) in cases {
        let parsed = parse_json(input, &ParseOptions::strict())
            .unwrap_or_else(|e| panic!("failed case {name}: {e}"));
        assert_eq!(
            parsed,
            ParsedValue::String(expected.to_string()),
            "case {name}"
        );
    }
}

#[test]
fn round_trips_strings_through_json_stringify() {
    let cases = [
        "plain",
        "with\nnewline",
        "with\ttab",
        r"with \ backslash",
        r#"with " quote"#,
        "unicode: 안녕하세요",
    ];

    for value in cases {
        let serialized = serde_json::to_string(value).unwrap();
        let parsed = parse_json(&serialized, &ParseOptions::strict()).unwrap();
        assert_eq!(parsed, ParsedValue::String(value.to_string()));
    }
}

#[test]
fn still_parses_objects_and_arrays() {
    let obj = parse_json_value(r#"{"a":1,"b":"x"}"#, &ParseOptions::strict()).unwrap();
    assert_eq!(obj, json!({ "a": 1, "b": "x" }));

    let arr = parse_json_value("[1,2,3]", &ParseOptions::strict()).unwrap();
    assert_eq!(arr, json!([1, 2, 3]));
}

#[test]
fn parses_primitives() {
    assert_eq!(
        parse_json("true", &ParseOptions::strict()).unwrap(),
        ParsedValue::Bool(true)
    );
    assert_eq!(
        parse_json("false", &ParseOptions::strict()).unwrap(),
        ParsedValue::Bool(false)
    );
    assert_eq!(
        parse_json("null", &ParseOptions::strict()).unwrap(),
        ParsedValue::Null
    );
    assert_eq!(
        parse_json("42", &ParseOptions::strict()).unwrap(),
        ParsedValue::Number(42.into())
    );
}

#[test]
fn preserves_non_json_strings_as_is_when_not_strict() {
    assert_eq!(
        parse_json("not json", &ParseOptions::lenient()).unwrap(),
        ParsedValue::String("not json".to_string())
    );
    assert_eq!(
        parse_json("not json", &ParseOptions::strict()),
        Err(ParseError::InvalidJson)
    );
}

#[test]
fn parses_a_plain_constructor_key_in_strict_mode() {
    assert_eq!(
        parse_json_value(r#"{"constructor":"acme"}"#, &ParseOptions::strict()).unwrap(),
        json!({ "constructor": "acme" })
    );
    assert_eq!(
        parse_json_value(r#"{"meta":{"constructor":["a"]}}"#, &ParseOptions::strict()).unwrap(),
        json!({ "meta": { "constructor": ["a"] } })
    );
}

#[test]
fn rejects_prototype_pollution_keys_in_strict_mode() {
    let cases = [
        ("__proto__ key", r#"{"__proto__":{"polluted":true}}"#),
        (
            "escaped __proto__ key",
            r#"{"\u005f_proto__":{"polluted":true}}"#,
        ),
        (
            "nested __proto__ key",
            r#"{"a":{"__proto__":{"polluted":true}}}"#,
        ),
        (
            "__proto__ key inside an array",
            r#"[{"__proto__":{"polluted":true}}]"#,
        ),
        (
            "constructor.prototype",
            r#"{"constructor":{"prototype":{"polluted":true}}}"#,
        ),
    ];

    for (name, input) in cases {
        let err = parse_json(input, &ParseOptions::strict())
            .expect_err(&format!("expected strict rejection for {name}"));
        assert_eq!(err, ParseError::PrototypePollution, "case {name}");
        assert_eq!(
            err.to_string(),
            "[better-json] Potential prototype pollution attempt detected"
        );
    }
}

#[test]
fn drops_pollution_keys_when_not_strict() {
    let cases = [
        r#"{"__proto__":{"polluted":true},"a":1}"#,
        r#"{"constructor":{"prototype":{"polluted":true}},"a":1}"#,
    ];

    for input in cases {
        let parsed = parse_json(input, &ParseOptions::lenient()).unwrap();
        let map = parsed.as_object().expect("expected object");
        assert!(!map.contains_key("__proto__"));
        assert!(!map.contains_key("constructor"));
        assert_eq!(parsed.to_json_value(), json!({ "a": 1 }));
    }
}

#[test]
fn revives_iso_dates_and_parses_error_bodies() {
    let parsed = parse_json(
        r#"{"createdAt":"2026-01-15T10:30:45.12Z","offset":"2026-01-15T12:30:45+02:00"}"#,
        &ParseOptions::strict(),
    )
    .unwrap();
    let map = parsed.as_object().unwrap();
    let expected_z = Utc.with_ymd_and_hms(2026, 1, 15, 10, 30, 45).unwrap()
        + chrono::Duration::milliseconds(120);
    let expected_off = Utc.with_ymd_and_hms(2026, 1, 15, 10, 30, 45).unwrap();
    assert_eq!(map.get("createdAt"), Some(&ParsedValue::Date(expected_z)));
    assert_eq!(map.get("offset"), Some(&ParsedValue::Date(expected_off)));
    assert_eq!(parse_iso_date("not-a-date"), None);

    let err = parse_error_body(
        401,
        "Unauthorized",
        br#"{"code":"UNAUTHORIZED","message":"Invalid session"}"#,
    );
    assert_eq!(err.status, Some(401));
    assert_eq!(err.code.as_deref(), Some("UNAUTHORIZED"));
    assert_eq!(err.message.as_deref(), Some("Invalid session"));
}

#[test]
fn does_not_panic_or_revive_non_ascii_unicode_digits() {
    // Arabic-Indic digits (2-byte UTF-8 chars) previously matched `\d` and caused a byte-slicing
    // panic on `&s[..3]` in `parse_iso_date`.
    let arabic_iso_short = "٢٠٢٥-٠١-١٥T١٠:٣٠:٤٥.١٢Z";
    let arabic_iso_long = "٢٠٢٥-٠١-١٥T١٠:٣٠:٤٥.١٢٣٤Z";
    let devanagari_iso = "२०२५-०१-१५T१०:३०:४५.१२Z";

    assert_eq!(parse_iso_date(arabic_iso_short), None);
    assert_eq!(parse_iso_date(arabic_iso_long), None);
    assert_eq!(parse_iso_date(devanagari_iso), None);
    assert_eq!(parse_iso_date("2026-01-15T10:30:45+25:99"), None);

    // JSON object containing Arabic-Indic timestamp stays a plain string in both strict and lenient modes
    let json_payload = format!(r#"{{"ts":"{arabic_iso_short}","long":"{arabic_iso_long}"}}"#);
    for opts in [ParseOptions::strict(), ParseOptions::lenient()] {
        let parsed = parse_json(&json_payload, &opts).unwrap();
        let obj = parsed.as_object().expect("expected object");
        assert_eq!(
            obj.get("ts"),
            Some(&ParsedValue::String(arabic_iso_short.to_string()))
        );
        assert_eq!(
            obj.get("long"),
            Some(&ParsedValue::String(arabic_iso_long.to_string()))
        );
    }

    // Bare non-ASCII digits are NOT valid JSON numbers
    assert_eq!(
        parse_json("٢٠٢٥", &ParseOptions::strict()),
        Err(ParseError::InvalidJson)
    );
    assert_eq!(
        parse_json("٢٠٢٥", &ParseOptions::lenient()).unwrap(),
        ParsedValue::String("٢٠٢٥".to_string())
    );
}

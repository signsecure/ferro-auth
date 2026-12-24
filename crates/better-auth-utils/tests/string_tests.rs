//! Port of `packages/core/src/utils/string.test.ts`.

use better_auth_utils::string::{
    capitalize_first_letter, constant_time_eq, to_camel_case, to_kebab_case, to_pascal_case,
    to_snake_case,
};

#[test]
fn capitalize_first_letter_tests() {
    assert_eq!(capitalize_first_letter("hello"), "Hello");
    assert_eq!(capitalize_first_letter("HELLO"), "HELLO");
    assert_eq!(capitalize_first_letter(""), "");
}

#[test]
fn to_snake_case_tests() {
    let cases = [
        ("userId", "user_id"),
        ("user_id", "user_id"),
        ("UserId", "user_id"),
        ("USER_ID", "user_id"),
        ("URL", "url"),
        ("URLPath", "url_path"),
        ("my-kebab-case", "my_kebab_case"),
        ("foo123Bar", "foo123_bar"),
        ("", ""),
        ("it's a test", "its_a_test"),
        ("한글Test", "한글_test"),
        ("user_한글_id", "user_한글_id"),
        ("caféBar", "café_bar"),
        // M9: upstream string.ts parity for uppercase followed by digit
        ("userV2", "user_v_2"),
        ("A1", "a_1"),
        ("URL2Path", "url_2_path"),
        ("User2Id", "user2_id"),
    ];
    for (input, expected) in cases {
        assert_eq!(to_snake_case(input), expected, "input: {input}");
    }
}

#[test]
fn to_kebab_case_tests() {
    let cases = [
        ("userId", "user-id"),
        ("user_id", "user-id"),
        ("UserId", "user-id"),
        ("URLPath", "url-path"),
        ("", ""),
    ];
    for (input, expected) in cases {
        assert_eq!(to_kebab_case(input), expected, "input: {input}");
    }
}

#[test]
fn to_camel_case_tests() {
    let cases = [
        ("user_id", "userId"),
        ("user-id", "userId"),
        ("UserId", "userId"),
        ("URL_PATH", "urlPATH"),
        ("my-kebab-case", "myKebabCase"),
        ("", ""),
    ];
    for (input, expected) in cases {
        assert_eq!(to_camel_case(input), expected, "input: {input}");
    }
}

#[test]
fn to_pascal_case_tests() {
    let cases = [
        ("user_id", "UserId"),
        ("user-id", "UserId"),
        ("userId", "UserId"),
        ("URL_PATH", "UrlPath"),
        ("get", "Get"),
        ("POST", "Post"),
        ("my-kebab-case", "MyKebabCase"),
        ("한글test", "한글Test"),
        ("", ""),
    ];
    for (input, expected) in cases {
        assert_eq!(to_pascal_case(input), expected, "input: {input}");
    }
}

#[test]
fn constant_time_eq_works() {
    assert!(constant_time_eq(b"secret", b"secret"));
    assert!(!constant_time_eq(b"secret", b"secreT"));
    assert!(!constant_time_eq(b"short", b"longer"));
}

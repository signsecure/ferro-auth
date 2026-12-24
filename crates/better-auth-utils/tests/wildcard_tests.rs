//! Wildcard matching tests, including multi-character separator behavior (M12).

use better_auth_utils::wildcard::{
    WildcardOptions, WildcardSeparator, wildcard_match, wildcard_match_any,
    wildcard_match_with_options,
};

#[test]
fn multi_char_separator_wildcard_does_not_cross_separator() {
    let opts = WildcardOptions {
        separator: WildcardSeparator::Custom("::".to_string()),
        case_insensitive: false,
    };

    let m = wildcard_match_with_options("a::*", &opts).unwrap();
    assert!(m.is_match("a::b"));
    assert!(m.is_match("a::b:"));
    assert!(m.is_match("a::b::"));
    assert!(!m.is_match("a::b::c"));
    assert!(!m.is_match("a::b::c::d"));

    let globstar = wildcard_match_with_options("a::**", &opts).unwrap();
    assert!(globstar.is_match("a::b"));
    assert!(globstar.is_match("a::b::c"));
    assert!(globstar.is_match("a::b::c::d"));

    let middle = wildcard_match_with_options("a::**::z", &opts).unwrap();
    assert!(middle.is_match("a::z"));
    assert!(middle.is_match("a::b::z"));
    assert!(middle.is_match("a::b::c::z"));
    assert!(!middle.is_match("a::b::y"));

    let single_char = wildcard_match_with_options("a::?::c", &opts).unwrap();
    assert!(single_char.is_match("a::b::c"));
    assert!(!single_char.is_match("a::::c"));
    assert!(!single_char.is_match("a::bc::c"));

    // Case-insensitive multi-char separator
    let ci_opts = WildcardOptions {
        separator: WildcardSeparator::Custom("::".to_string()),
        case_insensitive: true,
    };
    let ci = wildcard_match_with_options("Foo::*", &ci_opts).unwrap();
    assert!(ci.is_match("foo::BAR"));
    assert!(!ci.is_match("foo::bar::baz"));

    // Multiple patterns via wildcard_match_any
    let any = wildcard_match_any(&["a::*", "x::*::z"], &opts).unwrap();
    assert!(any.is_match("a::one"));
    assert!(!any.is_match("a::one::two"));
    assert!(any.is_match("x::mid::z"));
    assert!(!any.is_match("x::m1::m2::z"));
}

#[test]
fn backslash_separator_is_rejected_and_default_works() {
    assert!(
        wildcard_match_with_options(
            "a/b",
            &WildcardOptions {
                separator: WildcardSeparator::Custom("\\".to_string()),
                case_insensitive: false,
            }
        )
        .is_err()
    );
    assert!(wildcard_match("foo/*/bar").is_match("foo/x/bar"));
    assert!(!wildcard_match("foo/*/bar").is_match("foo/x/y/bar"));
}

#[test]
fn multi_char_separator_handles_long_inputs_without_stack_overflow() {
    let opts = WildcardOptions {
        separator: WildcardSeparator::Custom("::".to_string()),
        case_insensitive: false,
    };
    let long_segment = "a".repeat(20_000);
    let m = wildcard_match_with_options("prefix::*::suffix", &opts).unwrap();
    assert!(m.is_match(&format!("prefix::{long_segment}::suffix")));
    assert!(!m.is_match(&format!("prefix::{long_segment}::extra::suffix")));

    let g = wildcard_match_with_options("prefix::**::suffix", &opts).unwrap();
    assert!(g.is_match(&format!("prefix::{long_segment}::extra::suffix")));
}

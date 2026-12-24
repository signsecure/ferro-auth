//! Port of `packages/core/src/utils/email.test.ts`.

use better_auth_utils::email::{
    PlaceholderEmailOptions, create_placeholder_email, is_valid_email, normalize_email,
};
use better_auth_utils::error::UtilsError;

#[test]
fn creates_namespaced_address_on_reserved_placeholder_domain() {
    let email = create_placeholder_email(&PlaceholderEmailOptions {
        identifier: "account-id",
        namespace: "namespace",
    })
    .unwrap();
    assert_eq!(email, "account-id@namespace.placeholder.invalid");
}

#[test]
fn keeps_equal_identifiers_distinct_across_namespaces() {
    let first = create_placeholder_email(&PlaceholderEmailOptions {
        identifier: "account-id",
        namespace: "first",
    })
    .unwrap();
    let second = create_placeholder_email(&PlaceholderEmailOptions {
        identifier: "account-id",
        namespace: "second",
    })
    .unwrap();

    assert_ne!(first, second);
}

#[test]
fn rejects_an_invalid_address() {
    let err = create_placeholder_email(&PlaceholderEmailOptions {
        identifier: "account-id",
        namespace: "",
    })
    .unwrap_err();
    assert_eq!(err, UtilsError::InvalidPlaceholderEmail);
}

#[test]
fn email_validation_and_normalization() {
    assert!(is_valid_email("user@example.com"));
    assert!(is_valid_email("user.name+tag@sub.example.co"));
    assert!(is_valid_email("a@b.io"));
    assert!(!is_valid_email("not-an-email"));
    assert!(!is_valid_email("a@.placeholder.invalid"));
    // M8: Zod v4 z.email() parity cases
    assert!(!is_valid_email(".a@b.com"));
    assert!(!is_valid_email("a.@b.com"));
    assert!(!is_valid_email("a..b@b.com"));
    assert!(!is_valid_email("a@b.c"));
    assert!(!is_valid_email("a@b.123"));
    assert!(!is_valid_email("@b.com"));
    assert!(!is_valid_email("a@"));
    assert_eq!(normalize_email("  User@Example.COM  "), "user@example.com");
}

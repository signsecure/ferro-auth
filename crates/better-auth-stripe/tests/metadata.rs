//! Ported from `.upstream/better-auth/packages/stripe/test/metadata.test.ts`.

use better_auth_stripe::{CustomerInternalMetadata, customer_metadata, subscription_metadata};
use indexmap::IndexMap;
use serde_json::json;

#[test]
fn customer_metadata_sets_internal_fields_and_filters_prototype_keys() {
    let mut extra = IndexMap::new();
    extra.insert("customKey".to_owned(), json!("customVal"));
    extra.insert("__proto__".to_owned(), json!("evil"));
    extra.insert("constructor".to_owned(), json!("evil"));
    extra.insert("prototype".to_owned(), json!("evil"));
    extra.insert("userId".to_owned(), json!("spoofed_user"));
    extra.insert("customerType".to_owned(), json!("organization"));

    let meta = customer_metadata::set(
        CustomerInternalMetadata::User {
            user_id: "real_user",
        },
        &[Some(&extra)],
    );

    assert_eq!(meta.get("userId").map(String::as_str), Some("real_user"));
    assert_eq!(meta.get("customerType").map(String::as_str), Some("user"));
    assert_eq!(meta.get("customKey").map(String::as_str), Some("customVal"));
    assert!(!meta.contains_key("__proto__"));
    assert!(!meta.contains_key("constructor"));
    assert!(!meta.contains_key("prototype"));

    let extracted = customer_metadata::get(Some(&meta));
    assert_eq!(extracted.user_id.as_deref(), Some("real_user"));
    assert_eq!(extracted.organization_id, None);
    assert_eq!(extracted.customer_type.as_deref(), Some("user"));
}

#[test]
fn customer_metadata_organization_fields() {
    let meta = customer_metadata::set(
        CustomerInternalMetadata::Organization {
            organization_id: "org_42",
        },
        &[],
    );
    assert_eq!(
        meta.get("organizationId").map(String::as_str),
        Some("org_42")
    );
    assert_eq!(
        meta.get("customerType").map(String::as_str),
        Some("organization")
    );
    assert!(!meta.contains_key("userId"));

    let extracted = customer_metadata::get(Some(&meta));
    assert_eq!(extracted.organization_id.as_deref(), Some("org_42"));
    assert_eq!(extracted.customer_type.as_deref(), Some("organization"));
    assert!(customer_metadata::get(None).user_id.is_none());
}

#[test]
fn subscription_metadata_merges_and_protects_internal_fields() {
    let mut first = IndexMap::new();
    first.insert("tier".to_owned(), json!("gold"));
    first.insert("subscriptionId".to_owned(), json!("spoofed_sub"));
    first.insert("__proto__".to_owned(), json!("bad"));

    let mut second = IndexMap::new();
    second.insert("tier".to_owned(), json!("platinum"));
    second.insert("referenceId".to_owned(), json!("spoofed_ref"));
    second.insert("source".to_owned(), json!("checkout"));

    let meta = subscription_metadata::set(
        "user_1",
        "sub_db_1",
        "ref_1",
        &[Some(&first), Some(&second)],
    );

    assert_eq!(meta.get("userId").map(String::as_str), Some("user_1"));
    assert_eq!(
        meta.get("subscriptionId").map(String::as_str),
        Some("sub_db_1")
    );
    assert_eq!(meta.get("referenceId").map(String::as_str), Some("ref_1"));
    assert_eq!(meta.get("tier").map(String::as_str), Some("platinum"));
    assert_eq!(meta.get("source").map(String::as_str), Some("checkout"));
    assert!(!meta.contains_key("__proto__"));

    let extracted = subscription_metadata::get(Some(&meta));
    assert_eq!(extracted.user_id.as_deref(), Some("user_1"));
    assert_eq!(extracted.subscription_id.as_deref(), Some("sub_db_1"));
    assert_eq!(extracted.reference_id.as_deref(), Some("ref_1"));
    assert!(subscription_metadata::get(None).subscription_id.is_none());
}

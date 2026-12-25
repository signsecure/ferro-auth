//! Metadata helpers for Stripe customers and subscriptions with prototype-pollution
//! key filtering and internal-field precedence.

use indexmap::IndexMap;
use serde_json::Value;

const UNSAFE_METADATA_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];

/// Flat string-valued Stripe metadata map.
pub type StripeMetadata = IndexMap<String, String>;

fn merge_metadata(
    internal_fields: &[(&str, &str)],
    user_sources: &[Option<&IndexMap<String, Value>>],
) -> StripeMetadata {
    let mut merged = StripeMetadata::new();
    for source in user_sources.iter().flatten() {
        for (key, val) in *source {
            if UNSAFE_METADATA_KEYS.contains(&key.as_str()) {
                continue;
            }
            let str_val = match val {
                Value::String(s) => s.clone(),
                Value::Null => continue,
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                other => other.to_string(),
            };
            merged.insert(key.clone(), str_val);
        }
    }
    for (k, v) in internal_fields {
        merged.insert((*k).to_owned(), (*v).to_owned());
    }
    merged
}

/// Internal customer metadata keys and helpers.
pub mod customer_metadata {
    use super::*;

    pub const USER_ID: &str = "userId";
    pub const ORGANIZATION_ID: &str = "organizationId";
    pub const CUSTOMER_TYPE: &str = "customerType";

    /// Internal identity attached to a Stripe customer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum CustomerInternalMetadata<'a> {
        User { user_id: &'a str },
        Organization { organization_id: &'a str },
    }

    /// Extracted internal fields from a Stripe customer's metadata.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ExtractedCustomerMetadata {
        pub user_id: Option<String>,
        pub organization_id: Option<String>,
        pub customer_type: Option<String>,
    }

    /// Merges user-provided metadata with protected internal customer fields.
    #[must_use]
    pub fn set(
        internal: CustomerInternalMetadata<'_>,
        user_sources: &[Option<&IndexMap<String, Value>>],
    ) -> StripeMetadata {
        match internal {
            CustomerInternalMetadata::User { user_id } => {
                merge_metadata(&[(CUSTOMER_TYPE, "user"), (USER_ID, user_id)], user_sources)
            }
            CustomerInternalMetadata::Organization { organization_id } => merge_metadata(
                &[
                    (CUSTOMER_TYPE, "organization"),
                    (ORGANIZATION_ID, organization_id),
                ],
                user_sources,
            ),
        }
    }

    /// Extracts only the internal fields from a Stripe metadata map.
    #[must_use]
    pub fn get(metadata: Option<&StripeMetadata>) -> ExtractedCustomerMetadata {
        let Some(meta) = metadata else {
            return ExtractedCustomerMetadata::default();
        };
        ExtractedCustomerMetadata {
            user_id: meta.get(USER_ID).cloned(),
            organization_id: meta.get(ORGANIZATION_ID).cloned(),
            customer_type: meta.get(CUSTOMER_TYPE).cloned(),
        }
    }
}

/// Internal subscription / checkout metadata keys and helpers.
pub mod subscription_metadata {
    use super::*;

    pub const USER_ID: &str = "userId";
    pub const SUBSCRIPTION_ID: &str = "subscriptionId";
    pub const REFERENCE_ID: &str = "referenceId";

    /// Extracted internal fields from subscription/checkout metadata.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ExtractedSubscriptionMetadata {
        pub user_id: Option<String>,
        pub subscription_id: Option<String>,
        pub reference_id: Option<String>,
    }

    /// Merges user-provided metadata with protected internal subscription fields.
    #[must_use]
    pub fn set(
        user_id: &str,
        subscription_id: &str,
        reference_id: &str,
        user_sources: &[Option<&IndexMap<String, Value>>],
    ) -> StripeMetadata {
        merge_metadata(
            &[
                (USER_ID, user_id),
                (SUBSCRIPTION_ID, subscription_id),
                (REFERENCE_ID, reference_id),
            ],
            user_sources,
        )
    }

    /// Extracts only the internal fields from a Stripe metadata map.
    #[must_use]
    pub fn get(metadata: Option<&StripeMetadata>) -> ExtractedSubscriptionMetadata {
        let Some(meta) = metadata else {
            return ExtractedSubscriptionMetadata::default();
        };
        ExtractedSubscriptionMetadata {
            user_id: meta.get(USER_ID).cloned(),
            subscription_id: meta.get(SUBSCRIPTION_ID).cloned(),
            reference_id: meta.get(REFERENCE_ID).cloned(),
        }
    }
}

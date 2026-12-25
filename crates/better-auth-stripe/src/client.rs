//! Client plugin definition for `@better-auth/stripe`.

use better_auth_client::plugin::{BetterAuthClientPlugin, ClientErrorCode};
use http::Method;
use indexmap::IndexMap;

use crate::error_codes::StripeErrorCodes;

/// Client plugin for Stripe subscriptions and billing.
#[derive(Debug, Clone, Copy, Default)]
pub struct StripeClientPlugin {
    pub subscription: bool,
}

/// Creates a [`StripeClientPlugin`].
#[must_use]
pub fn stripe_client(subscription: bool) -> StripeClientPlugin {
    StripeClientPlugin { subscription }
}

impl BetterAuthClientPlugin for StripeClientPlugin {
    fn id(&self) -> &str {
        "stripe-client"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn path_methods(&self) -> IndexMap<String, Method> {
        IndexMap::from([
            ("/subscription/billing-portal".to_owned(), Method::POST),
            ("/subscription/restore".to_owned(), Method::POST),
        ])
    }

    fn error_codes(&self) -> IndexMap<String, ClientErrorCode> {
        StripeErrorCodes::ALL
            .iter()
            .map(|e| (e.code.to_owned(), ClientErrorCode::new(e.code, e.message)))
            .collect()
    }
}

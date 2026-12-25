//! Better Auth WebAuthn Passkey plugin (`@better-auth/passkey`).
//!
//! Ported from `packages/passkey/src/` with pure-Rust WebAuthn verification.

pub mod authenticator_metadata;
pub mod client;
pub mod error_codes;
pub mod routes;
pub mod schema;
pub mod types;
pub mod utils;
pub mod webauthn;

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use better_auth_adapters::field_validator::merge_schema;
use better_auth_core::db::schema::BetterAuthPluginDBSchema;
use better_auth_core::error::{BetterAuthError, RawError, Result};
use better_auth_core::types::{AuthContext, EndpointDef, Plugin, PluginInit};
use indexmap::IndexMap;

pub use authenticator_metadata::{common_authenticator_names, get_authenticator_name};
pub use client::{
    ListPasskeysAtom, PasskeyClientPlugin, WebAuthnBrowserBridge, WebAuthnCeremonyError,
    add_passkey_with_fetch_options, get_list_passkeys_atom, get_passkey_actions, passkey_client,
    passkey_client_with_bridge, sign_in_passkey_with_fetch_options,
};
pub use error_codes::{PASSKEY_ERROR_CODES, PasskeyErrorCodes};
pub use schema::{PASSKEY_TABLE_NAME, passkey_schema};
pub use types::*;
pub use utils::{PasskeyInstanceMeta, get_expected_origins, get_rp_id, wildcard_host_covers_rp_id};
pub use webauthn::VERIFIABLE_ALGORITHM_IDS;

const MAX_AGE_IN_SECONDS: i64 = 60 * 5; // 5 minutes

fn assert_supported_algorithm_ids(ids: Option<&[CoseAlgorithmIdentifier]>) -> Result<()> {
    let Some(ids) = ids else {
        return Ok(());
    };
    let unsupported: Vec<i32> = ids
        .iter()
        .copied()
        .filter(|id| !VERIFIABLE_ALGORITHM_IDS.contains(id))
        .collect();
    if ids.is_empty() || !unsupported.is_empty() {
        let supported_str = VERIFIABLE_ALGORITHM_IDS
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if unsupported.is_empty() {
            String::new()
        } else {
            let unsup_str = unsupported
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("; unsupported: {unsup_str}")
        };
        return Err(BetterAuthError::new(format!(
            "passkey: registration.supportedAlgorithmIDs must list one or more of {supported_str}{suffix}"
        ))
        .into());
    }
    let mut seen = HashSet::new();
    for id in ids {
        if !seen.insert(*id) {
            return Err(BetterAuthError::new(
                "passkey: registration.supportedAlgorithmIDs must not repeat an algorithm",
            )
            .into());
        }
    }
    Ok(())
}

/// The Better Auth WebAuthn Passkey plugin.
#[derive(Debug, Clone)]
pub struct PasskeyPlugin {
    options: Arc<PasskeyOptions>,
    schema: BetterAuthPluginDBSchema,
}

/// Validates and creates a [`PasskeyPlugin`].
///
/// # Errors
///
/// Fails with [`BetterAuthError`] if `registration.supported_algorithm_ids` is
/// empty, contains duplicates, or lists an unsupported COSE algorithm ID.
pub fn try_passkey(options: PasskeyOptions) -> Result<Arc<PasskeyPlugin>> {
    assert_supported_algorithm_ids(
        options
            .registration
            .as_ref()
            .and_then(|r| r.supported_algorithm_ids.as_deref()),
    )?;
    let schema = merge_schema(&passkey_schema(), &options.schema);
    Ok(Arc::new(PasskeyPlugin {
        options: Arc::new(options),
        schema,
    }))
}

/// Creates a [`PasskeyPlugin`], panicking on invalid `supported_algorithm_ids`.
/// Prefer [`try_passkey`] for fallible construction.
pub fn passkey(options: PasskeyOptions) -> Arc<PasskeyPlugin> {
    try_passkey(options).expect("valid passkey options")
}

#[async_trait]
impl Plugin for PasskeyPlugin {
    fn id(&self) -> &str {
        "passkey"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, ctx: &AuthContext) -> Result<PluginInit> {
        let base_url_from_request = ctx.options.base_url.is_none();
        let wildcard_covers_rp_id =
            wildcard_host_covers_rp_id(&self.options, ctx.options.base_url.as_ref());
        Ok(PluginInit {
            context: Some(Box::new(move |auth_ctx: &mut AuthContext| {
                auth_ctx.extensions.insert(PasskeyInstanceMeta {
                    base_url_from_request,
                    wildcard_covers_rp_id,
                });
            })),
            options: None,
        })
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        routes::all_passkey_routes(self.options.clone(), MAX_AGE_IN_SECONDS)
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(self.schema.clone())
    }

    fn error_codes(&self) -> &[RawError] {
        PasskeyErrorCodes::ALL
    }
}

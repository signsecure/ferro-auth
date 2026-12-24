//! Client plugin metadata for `@better-auth/i18n/client`.
//!
//! Ported from `packages/i18n/src/client.ts`.

use crate::version::PACKAGE_VERSION;

/// Client-side plugin descriptor for the i18n plugin.
///
/// Error messages returned by the server are already translated based on the
/// detected locale; this descriptor carries the plugin identity and version for
/// client registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nClientPlugin {
    /// Plugin identifier (`"i18n"`).
    pub id: &'static str,
    /// Package version.
    pub version: &'static str,
}

/// Creates the i18n client plugin descriptor.
pub const fn i18n_client() -> I18nClientPlugin {
    I18nClientPlugin {
        id: "i18n",
        version: PACKAGE_VERSION,
    }
}

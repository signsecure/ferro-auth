//! OAuth and SAML relay state verification key helper.
//!
//! Ported from `packages/core/src/utils/state.ts`.

/// Returns the verification identifier for database-backed OAuth and SAML relay state.
pub fn get_auth_state_verification_identifier(state: &str) -> String {
    format!("auth-state:{state}")
}

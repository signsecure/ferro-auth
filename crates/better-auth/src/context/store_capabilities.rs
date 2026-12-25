//! What the configured storage can hold.

use better_auth_core::types::BetterAuthOptions;

/// Whether the server keeps sessions, in a database or in secondary storage,
/// and not only in signed cookies.
pub fn has_server_session_store(options: &BetterAuthOptions) -> bool {
    options.database.is_some() || options.secondary_storage.is_some()
}

/// Whether the account cookie has to belong to the user of the session.
///
/// Without a database the user id of a session is not stable, so the cookie
/// itself is the authority.
pub fn should_bind_account_cookie_to_session_user(options: &BetterAuthOptions) -> bool {
    options.database.is_some()
}

//! The endpoints of the core.

pub mod account;
pub(crate) mod builder;
pub mod callback;
pub mod email_verification;
pub mod error;
pub mod ok;
pub mod password;
pub mod session;
pub mod sign_in;
pub mod sign_out;
pub mod sign_up;
mod social;
pub mod update_session;
pub mod update_user;

use better_auth_core::types::EndpointDef;
use indexmap::IndexMap;

/// The endpoints of the core with the names they are called by, except for
/// `ok` and `error`, which come after those of plugins.
pub(crate) fn endpoints() -> IndexMap<String, EndpointDef> {
    let endpoints = [
        ("signInSocial", sign_in::sign_in_social()),
        ("callbackOAuth", callback::callback_oauth()),
        ("getSession", session::get_session()),
        ("signOut", sign_out::sign_out()),
        ("signUpEmail", sign_up::sign_up_email()),
        ("signInEmail", sign_in::sign_in_email()),
        ("resetPassword", password::reset_password()),
        ("verifyPassword", password::verify_password()),
        ("verifyEmail", email_verification::verify_email()),
        (
            "sendVerificationEmail",
            email_verification::send_verification_email(),
        ),
        ("changeEmail", update_user::change_email()),
        ("changePassword", update_user::change_password()),
        ("setPassword", update_user::set_password()),
        ("updateSession", update_session::update_session()),
        ("updateUser", update_user::update_user()),
        ("deleteUser", update_user::delete_user()),
        ("requestPasswordReset", password::request_password_reset()),
        (
            "requestPasswordResetCallback",
            password::request_password_reset_callback(),
        ),
        ("listSessions", session::list_sessions()),
        ("revokeSession", session::revoke_session()),
        ("revokeSessions", session::revoke_sessions()),
        ("revokeOtherSessions", session::revoke_other_sessions()),
        ("linkSocialAccount", account::link_social_account()),
        ("listUserAccounts", account::list_user_accounts()),
        ("deleteUserCallback", update_user::delete_user_callback()),
        ("unlinkAccount", account::unlink_account()),
        ("refreshToken", account::refresh_token()),
        ("getAccessToken", account::get_access_token()),
        ("accountInfo", account::account_info()),
    ];
    let endpoints = endpoints.into_iter();
    endpoints
        .map(|(name, endpoint)| (name.to_owned(), endpoint))
        .collect()
}

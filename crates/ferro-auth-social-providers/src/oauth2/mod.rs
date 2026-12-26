//! What the sign-in, linking, and callback endpoints share: state, account
//! keys, and the rules for finding or creating the local user.

mod account_fields;
mod account_key;
mod callback;
mod cookies;
mod errors;
mod input;
mod link_account;
mod request_state;
mod state;
mod stored_state;
mod utils;
mod validate_user_info;

pub use account_fields::resolve_oauth_account_fields;
pub use account_key::{resolve_oauth_account_key, resolve_oauth_account_key_for_api};
pub use callback::{OAuthCallbackInput, OAuthIdentity, exchange_oauth_callback};
pub use errors::{
    MissingEmailSource, missing_email_log_message, oauth_callback_error_codes, redirect_on_error,
};
pub use input::{
    InputAction, parse_additional_user_input_from_provider_profile, parse_input_data,
    parse_user_input,
};
pub use link_account::{
    HandleOAuthUserInfo, LinkFailure, LinkOAuthAccount, OAuthAccountData, OAuthSignIn,
    OAuthUserError, OAuthUserOutcome, SelectedUser, SelectedUserProfile,
    apply_update_user_info_on_link, handle_oauth_user_info, link_oauth_account,
};
pub use request_state::{
    add_oauth_server_context, get_oauth_server_context, get_oauth_state, set_oauth_state,
};
pub use state::{
    GenerateStateOptions, encrypt_link_session_token, generate_id_token_nonce, generate_state,
    parse_state,
};
pub use stored_state::{
    GeneratedState, INTERNAL_STATE_KEYS, StateData, StateError, StateErrorCode, StateLink,
    StateSettings, generate_generic_state, parse_generic_state,
};
pub use utils::{decrypt_oauth_token, get_oauth_callback_path, set_token_util};
pub use validate_user_info::{assert_valid_user_info, assert_valid_user_info_source};

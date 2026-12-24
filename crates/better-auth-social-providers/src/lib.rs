//! Social sign-in providers for Better Auth, and the OAuth helpers behind
//! sign-in and account linking.
//!
//! - [`providers`] has one type per provider. Each implements
//!   [`OAuthProvider`](better_auth_oauth2::OAuthProvider).
//! - [`create_social_providers`] sets up the configured ones for the auth
//!   context, wrapped in a [`ProviderBridge`].
//! - [`oauth2`] holds what the endpoints share: the state of a flow, the keys
//!   of accounts, and the rules for linking them to users.
#![warn(missing_docs)]

mod bridge;
pub mod oauth2;
pub mod provider;
pub mod providers;
mod registry;

pub use bridge::{ProviderBridge, get_social_user_info, get_social_user_info_from_id_token};
pub use provider::{ProviderEndpoints, SocialOAuthProvider, SocialUser, SocialUserInfo};
pub use registry::{
    ProviderConfig, SOCIAL_PROVIDER_LIST, SocialProvidersConfig, create_social_provider,
    create_social_providers, create_social_providers_with_logger,
};

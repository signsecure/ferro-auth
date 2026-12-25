//! Better Auth OAuth 2.1 / OIDC Provider plugin (`@better-auth/oauth-provider`).
//!
//! [`oauth_provider`] turns the server into an authorization server.
//! [`oauth_device_authorization`] adds the device authorization grant, and
//! [`oauth_provider_resource_client`] helps resource servers with tokens.

pub mod authentication_context;
mod authorize;
pub mod cimd;
mod claims;
pub mod claims_request;
pub mod client;
mod client_jwks;
mod client_metadata;
pub mod client_resource;
mod consent;
mod continue_;
mod device_code;
mod dpop;
mod endpoints;
mod error;
mod extensions;
mod fetch;
mod introspect;
mod logout;
mod metadata;
mod oauth;
mod oauth_client;
mod oauth_consent;
pub mod oauth_endpoint;
mod oauth_resource;
mod provider;
mod register;
mod resource_challenge;
mod resources;
mod revoke;
pub mod schema;
pub mod signed_query;
pub mod standard_claims;
mod state;
#[cfg(test)]
mod tests;
mod token;
pub mod types;
mod userinfo;
pub mod utils;
pub mod validation;

pub use authorize::get_issuer;
pub use cimd::{CimdClientDiscovery, cimd_client_discovery};
pub use client::{oauth_device_authorization_client, oauth_provider_client, with_oauth_provider};
pub use client_jwks::validate_public_client_jwks;
pub use client_metadata::is_forbidden_cimd_client_metadata_field;
pub use client_resource::{
    OAuthProviderResourceClient, ResourceVerifyOptions, oauth_provider_resource_client,
};
pub use device_code::{
    DEVICE_CODE_GRANT_TYPE, OAuthDeviceAuthorizationPlugin, oauth_device_authorization,
};
pub use dpop::create_dpop_replay_store;
pub use extensions::extend_oauth_provider;
pub use fetch::HttpFetch;
pub use metadata::{
    metadata_response, oauth_provider_auth_server_metadata, oauth_provider_open_id_config_metadata,
};
pub use oauth::{
    DEFAULT_OAUTH_SCOPES, DocumentHandlerFn, OAuthProviderPlugin, oauth_provider, request_pathname,
    serve_metadata,
};
pub use register::{
    ClientRegistrationResult, RegisterClientMetadataDocumentInput, RegistrationSource,
    check_oauth_client, oauth_to_schema, register_client_metadata_document, schema_to_oauth,
};
pub use resource_challenge::{
    ResourceServerChallengeOptions, build_dpop_challenge_value, create_resource_server_challenge,
};
pub use resources::{JWS_ALGORITHMS, reset_seed_state_for_tests, seed_resources};
pub use state::{OAuthProviderState, get_oauth_provider_state};
pub use token::{OAuthProviderApi, get_oauth_provider_api};
pub use types::zod::{oauth_client_metadata_schema, resource_uri_schema};
pub use utils::client_assertion::consume_client_assertion;
pub use utils::jwks::local_jwks_source;
pub use utils::verify_oauth_query_params;

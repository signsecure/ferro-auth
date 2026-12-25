//! The tests of `@better-auth/oauth-provider`, one module per upstream file.
//! `cimd_discovery`, `large_tables` and `secret_expiration` have none.

#![allow(clippy::too_many_lines)]

mod common;

mod authorize;
mod authorize_loopback;
mod backchannel_logout;
mod base_url_trailing_slash;
mod challenge_exposure;
mod cimd_discovery;
mod claim_authority;
mod client;
mod client_jwks;
mod client_resource;
mod cross_origin_jwks_uri;
mod device_code;
mod extensions;
mod insecure_redirect_uri;
mod introspect;
mod jwt_verification_errors;
mod large_tables;
mod local_jwks;
mod logout;
mod metadata;
mod no_store;
mod oauth;
mod oauth_client_discovered;
mod oauth_client_endpoints;
mod oauth_client_privileges;
mod oauth_client_rotate_keys;
mod oauth_consent_endpoints;
mod oauth_endpoint;
mod oauth_endpoint_integration;
mod oauth_resource_endpoints;
mod oidc_rs256_profile;
mod pairwise;
mod pkce_optional;
mod post_login;
mod private_key_jwt;
mod private_key_jwt_e2e;
mod private_key_jwt_stale_if_error;
mod public_types;
mod register;
mod resource_binding;
mod resource_challenge;
mod resource_discovery;
mod resource_startup;
mod resources_e2e;
mod revoke;
mod schema;
mod secret_expiration;
mod signed_query;
mod standard_claims;
mod timestamps;
mod token;
mod token_client_credentials;
mod token_dpop;
mod token_refresh;
mod userinfo;
mod zod;

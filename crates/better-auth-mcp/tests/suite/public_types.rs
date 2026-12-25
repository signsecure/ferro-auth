//! `public-types.test.ts`

use std::sync::Arc;

use better_auth::BetterAuth;
use better_auth_core::error::Result;
use better_auth_core::types::{AsyncCallback, AuthRequest, AuthResponse};
use better_auth_mcp::{
    McpDpopOptions, McpOptions, McpProtectedRequestHandlerOptions, McpRemoteVerify,
    ProtectedRequestHandler, RequireMcpAuthOptions, create_mcp_protected_request_handler, mcp,
    require_mcp_auth, validate_mcp_resource,
};
use better_auth_oauth_provider::OAuthProviderPlugin;
use better_auth_oauth_provider::types::OAuthOptions;
use better_auth_oauth2::{AccessTokenJwtVerifyOptions, DpopReplayStore, ScopeMatcherFn};

use super::common::{echo, unreachable};

#[test]
fn exports_the_vocabulary_of_protected_requests() {
    let _ = |auth| require_mcp_auth(auth, unreachable, RequireMcpAuthOptions::default());
    let options = McpProtectedRequestHandlerOptions::new("https://a.example", "https://b.example");
    let _: (&String, &String) = (&options.issuer, &options.audience);
    assert!(options.jwt_verify_options.is_none() && options.challenge_scopes.is_none());
    assert_eq!(RequireMcpAuthOptions::default().required_scopes, None);
    assert!(create_mcp_protected_request_handler(options, echo).is_ok());
}

/// Fails to compile when a public signature changes.
#[test]
fn keeps_the_public_api() {
    let _: fn(McpOptions) -> Result<OAuthProviderPlugin> = mcp;
    let _: fn(&str) -> Result<()> = validate_mcp_resource;
    let _ =
        |handler: ProtectedRequestHandler| -> AsyncCallback<AuthRequest, AuthResponse> { handler };
    let _ = |McpOptions { resource, oauth }: McpOptions| -> (String, OAuthOptions) {
        (resource, oauth)
    };
    let _ = |options: McpDpopOptions| -> (Option<i64>, Option<Vec<String>>) {
        let _: Option<Arc<dyn DpopReplayStore>> = options.replay_store;
        (options.proof_max_age_seconds, options.signing_algorithms)
    };
    let _ = |options: McpProtectedRequestHandlerOptions| {
        let McpProtectedRequestHandlerOptions {
            issuer,
            audience,
            jwt_verify_options,
            jwks_url,
            remote_verify,
            required_scopes,
            challenge_scopes,
            is_scope_satisfied,
            dpop,
        } = options;
        let _: [String; 2] = [issuer, audience];
        let _: Option<AccessTokenJwtVerifyOptions> = jwt_verify_options;
        let _: Option<String> = jwks_url;
        let _: Option<McpRemoteVerify> = remote_verify;
        let _: [Option<Vec<String>>; 2] = [required_scopes, challenge_scopes];
        let _: Option<ScopeMatcherFn> = is_scope_satisfied;
        let _: Option<McpDpopOptions> = dpop;
    };
    let _ = |options: RequireMcpAuthOptions| {
        let _: [Option<Vec<String>>; 2] = [options.required_scopes, options.challenge_scopes];
        let _: Option<McpDpopOptions> = options.dpop;
    };
    let _ = |auth: BetterAuth| -> Result<ProtectedRequestHandler> {
        require_mcp_auth(auth, echo, RequireMcpAuthOptions::default())
    };
    fn is_shared<T: Clone + Send + Sync + 'static>() {}
    is_shared::<McpProtectedRequestHandlerOptions>();
    is_shared::<ProtectedRequestHandler>();
}

#[test]
fn publishes_no_client() {
    // Clients use an MCP SDK. Everything public is exported from the root.
    let root = include_str!("../../src/lib.rs");
    assert!(!root.contains("pub mod") && !root.contains("client"));
}

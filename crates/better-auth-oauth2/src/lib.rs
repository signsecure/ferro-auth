//! OAuth2 and OIDC client primitives (PKCE, authorization URLs, token exchange, refresh,
//! client credentials, DPoP, `private_key_jwt`, ID token verification, redirect rejection)
//! for Better Auth.

pub mod authorization_params;
pub mod basic_credentials;
pub mod client_assertion;
pub mod client_credentials_token;
pub mod create_authorization_url;
pub mod dpop;
pub mod error;
pub mod jws;
pub mod oauth_provider;
pub mod refresh_access_token;
pub mod reject_redirects;
pub mod token_endpoint_auth;
pub mod utils;
pub mod validate_authorization_code;
pub mod verify;
pub mod verify_id_token;

pub use authorization_params::validate_additional_authorization_params;
pub use basic_credentials::{BasicCredentials, decode_basic_credentials, encode_basic_credentials};
pub use client_assertion::{
    CLIENT_ASSERTION_TYPE, ClientAssertionContext, ClientAssertionGetter, ClientAssertionGrantType,
    PRIVATE_KEY_JWT_SIGNING_ALGORITHMS, PrivateKeyJwtClientAssertionGetterOptions,
    SignPrivateKeyJwtParams, create_private_key_jwt_client_assertion_getter,
    resolve_client_assertion_params, sign_private_key_jwt_client_assertion,
};
pub use client_credentials_token::{
    ClientCredentialsTokenParams, ClientCredentialsTokenRequestParams, client_credentials_token,
    client_credentials_token_request,
};
pub use create_authorization_url::{
    CreateAuthorizationUrlParams, RESERVED_AUTHORIZATION_PARAMS, create_authorization_url,
    is_reserved_authorization_param,
};
pub use dpop::{
    AccessTokenAuthorization, AccessTokenAuthorizationScheme, BEARER_AUTHORIZATION_SCHEME,
    DPOP_AUTHORIZATION_SCHEME, DPOP_PROOF_TYPE, DPOP_SIGNING_ALGORITHMS, DpopReplayAuthContext,
    DpopReplayReservation, DpopReplayReservations, DpopReplayStore, EnforceDpopBindingParams,
    InMemoryDpopReplayStore, SecondaryStorageIncrement, SignDpopProofParams, VerifiedDpopProof,
    VerifyDpopProofOptions, create_dpop_replay_store, create_dpop_replay_store_from_context,
    create_in_memory_dpop_replay_store, derive_dpop_ath, derive_dpop_jkt, enforce_dpop_binding,
    get_confirmation_jkt, get_dpop_jkt_from_payload, normalize_dpop_htu,
    parse_access_token_authorization, sign_dpop_proof, strip_access_token_authorization_scheme,
    verify_dpop_proof,
};
pub use error::{DpopBindingErrorCode, JoseError, OAuth2Error};
pub use jws::{
    Jwk, Jwks, JwtHeader, JwtPayload, JwtVerifyOptions, MaxTokenAge, RawJwks, SigningKeyMaterial,
    VerifiedJwt, calculate_jwk_thumbprint, decode_jwt_payload, decode_protected_header,
    generate_jwk_keypair, sign_jws, verify_jws_with_jwk, verify_jws_with_jwks,
    verify_jws_with_raw_jwks, verify_jwt_claims,
};
pub use oauth_provider::{
    BoxFuture, ClientIdConfig, CustomIdTokenVerifierFn, EndSessionUrlInput, GetAccountFieldsFn,
    GetUserInfoInput, IdTokenJwksConfig, JwksResolver, JwksResolverFn, MapProfileToUserFn,
    NonceComparison, OAuth2Tokens, OAuth2UserInfo, OAuthAccountKeyContext, OAuthIdTokenConfig,
    OAuthProvider, OAuthRefreshContext, ProviderAuthUrlInput, ProviderGetUserInfoFn,
    ProviderOptions, ProviderRefreshAccessTokenFn, ProviderUserInfo, ProviderUserName,
    ProviderUserPayload, ProviderValidateCodeInput, VerifyClaimsFn,
};
pub use refresh_access_token::{
    RefreshAccessTokenParams, RefreshAccessTokenRequestParams, refresh_access_token,
    refresh_access_token_request,
};
pub use reject_redirects::{
    FetchOptions, FetchResult, HTTP_REDIRECT_STATUSES, check_not_redirect,
    fetch_refusing_redirects, is_redirect_status, no_redirect_client, redirect_refused_error,
};
pub use token_endpoint_auth::{
    CaseInsensitiveHeaders, FormBody, PreparedTokenRequest, TokenEndpointAuth,
    TokenEndpointClientOptions, TokenEndpointRequestContext, TokenEndpointRequestHook,
    TokenEndpointSecretAuthentication, apply_token_endpoint_auth,
};
pub use utils::{
    apply_default_access_token_expiry, generate_code_challenge, get_oauth2_tokens,
    get_primary_client_id, merge_scopes, parse_scope_field, parse_string_boolean,
};
pub use validate_authorization_code::{
    AuthorizationCodeRequestParams, ValidateAuthorizationCodeParams, ValidateTokenOptions,
    authorization_code_request, validate_authorization_code, validate_token,
    validate_token_with_cache,
};
pub use verify::{
    AccessTokenJwtVerifyOptions, ClockFn, DpopRequestOptions, JWKS_CACHE_TTL_MS,
    JWKS_FETCH_TIMEOUT_MS, JWKS_MAX_STALE_MS, JWKS_REFETCH_COOLDOWN_MS, JwksCache, JwksCacheKey,
    JwksFetchCallbackError, JwksFetchFn, JwksSource, ResourceRequestInput, ScopeMatcherFn,
    VerifyAccessTokenOptions, VerifyAccessTokenRemote, VerifyAccessTokenRequestOptions,
    VerifyJwsAccessTokenOptions, VerifyJwsTokenOptions, clear_jwks_cache,
    create_insufficient_scope_error, get_jwks, global_jwks_cache, is_insufficient_scope_error,
    request_to_resource_input, verify_access_token_request, verify_bearer_token,
    verify_jws_access_token, verify_jws_token,
};
pub use verify_id_token::{
    ID_TOKEN_CLOCK_TOLERANCE_SECONDS, ID_TOKEN_REQUIRED_CLAIMS, ProviderIdTokenDescriptor,
    get_id_token_verify_options, supports_id_token_sign_in, verify_id_token,
    verify_provider_id_token,
};

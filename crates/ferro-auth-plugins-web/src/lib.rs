//! Built-in web, OAuth, Web3, anti-abuse, anonymous, and OpenAPI plugins for FerroAuth:
//!
//! - [`mod@anonymous`]: anonymous sign-in and post-link account migration
//! - [`mod@captcha`]: Cloudflare Turnstile, Google reCAPTCHA, hCaptcha, CaptchaFox, Cap, and Vercel BotID
//! - [`mod@device_authorization`]: RFC 8628 OAuth 2.0 Device Authorization Grant
//! - [`mod@generic_oauth`]: dynamic multi-provider OAuth 2.0 / OIDC plugin + provider helpers
//! - [`mod@haveibeenpwned`]: k-anonymity SHA-1 Have I Been Pwned password breach checker
//! - [`mod@last_login_method`]: cookie and database tracking of the user's last authentication method
//! - [`mod@oauth_popup`]: OAuth popup window flow and client coordination helpers
//! - [`mod@oauth_proxy`]: cross-environment OAuth callback proxy for preview deployments
//! - [`mod@one_tap`]: Google One Tap ID token sign-in
//! - [`mod@open_api`]: OpenAPI 3.1 schema generator and Scalar API Reference
//! - [`mod@siwe`]: Sign-In With Ethereum (EIP-4361 + EIP-191 + EIP-55 + pure-Rust secp256k1 `ecrecover`)

pub mod anonymous;
pub mod captcha;
pub mod common;
pub mod device_authorization;
pub mod generic_oauth;
pub mod haveibeenpwned;
pub mod last_login_method;
pub mod oauth_popup;
pub mod oauth_proxy;
pub mod one_tap;
pub mod open_api;
pub mod siwe;

pub use anonymous::{
    ANONYMOUS_ERROR_CODES, AnonymousOptions, AnonymousPlugin, LinkAccountData, anonymous,
    is_user_anonymous,
};
pub use captcha::{
    BotIdVerification, CAPTCHA_ERROR_CODES, CAPTCHA_INTERNAL_ERROR_CODES,
    CAPTCHA_MAX_RESPONSE_BYTES, CAPTCHA_VERIFY_TIMEOUT_MS, CaptchaOptions, CaptchaPlugin,
    CaptchaProvider, DEFAULT_CAPTCHA_ENDPOINTS, ValidateBotIdRequestContext, captcha,
    validate_captcha_options, verify_vercel_bot_id,
};
pub use common::{PluginSchemaOverrides, TableSchemaOverride};
pub use device_authorization::{
    DEVICE_AUTHORIZATION_CODE_MAX_LENGTH, DEVICE_AUTHORIZATION_ERROR_CODES, DEVICE_CODE_GRANT_TYPE,
    DeviceAuthorizationGrant, DeviceAuthorizationGrantAuthorization, DeviceAuthorizationOptions,
    DeviceAuthorizationPlugin, DeviceCodeRecord, DeviceCodeRedemptionAuthorization,
    DeviceCodeRedemptionResult, device_authorization, device_authorization_schema,
    redeem_device_code, validate_device_authorization_options,
};
pub use generic_oauth::{
    Auth0Options, BaseOAuthProviderOptions, GENERIC_OAUTH_ERROR_CODES, GenericOAuthConfig,
    GenericOAuthOptions, GenericOAuthPlugin, GenericOAuthProvider, GenericOAuthUserInfo,
    GumroadOptions, KeycloakOptions, LineOptions, MicrosoftEntraIdOptions, OktaOptions,
    PatreonOptions, RefreshTokenParams, auth0, generic_oauth, gumroad, hubspot, keycloak, line,
    microsoft_entra_id, okta, patreon, slack, yandex,
};
pub use haveibeenpwned::{
    DEFAULT_HIBP_RANGE_URL, HAVE_I_BEEN_PWNED_ERROR_CODES, HIBP_MAX_RESPONSE_BYTES,
    HIBP_TIMEOUT_MS, HaveIBeenPwnedOptions, HaveIBeenPwnedPlugin, default_hibp_paths,
    have_i_been_pwned, is_password_compromised, is_password_compromised_with_timeout,
    is_password_compromised_with_url,
};
pub use last_login_method::{
    DEFAULT_LAST_LOGIN_METHOD_COOKIE_NAME, DEFAULT_LAST_LOGIN_METHOD_MAX_AGE,
    LastLoginMethodOptions, LastLoginMethodPlugin, LastLoginMethodSchema,
    clear_last_used_login_method_cookie_string, default_resolve_method, last_login_method,
};
pub use oauth_popup::{
    OAUTH_POPUP_COMPLETE_SCRIPT, OAUTH_POPUP_DATA_ELEMENT_ID, OAUTH_POPUP_ERROR_CODES,
    OAUTH_POPUP_MESSAGE_TYPE, OAUTH_POPUP_SCRIPT_CSP_HASH, OAuthPopupData, OAuthPopupError,
    OAuthPopupMessage, OAuthPopupPlugin, POPUP_MARKER_COOKIE, POPUP_TOKEN_STORAGE_KEY,
    PopupBearerHelper, PopupGateOutcome, build_popup_start_url, evaluate_popup_message,
    oauth_popup,
};
pub use oauth_proxy::{OAuthProxyOptions, OAuthProxyPlugin, ProxySecret, oauth_proxy};
pub use one_tap::{OneTapOptions, OneTapPlugin, one_tap};
pub use open_api::{OpenAPIOptions, OpenAPIPlugin, ScalarTheme, generate_openapi_schema, open_api};
pub use siwe::{
    CacaoObject, EnsLookupArgs, EnsLookupResult, ParsedSiweMessage, SiwePlugin, SiwePluginOptions,
    SiweVerifyMessageArgs, eip191_hash, is_valid_siwe_nonce, normalize_siwe_domain,
    parse_siwe_message, recover_eip191_address, siwe, siwe_schema, to_checksum_address,
    verify_eip191_signature,
};

//! Rust Better Auth HTTP/in-process client, session refresh, query store, SSR helpers, and plugin client framework.
//!
//! Ported from `packages/better-auth/src/client/`.

pub mod atom;
pub mod broadcast_channel;
pub mod client;
pub mod environment;
pub mod equality;
pub mod error;
pub mod fetch;
pub mod focus_manager;
pub mod online_manager;
pub mod parser;
pub mod plugin;
pub mod proxy;
pub mod query;
pub mod session_refresh;
pub mod ssr;
pub mod transport;
pub mod url;

pub use atom::{
    Atom, STORE_UNMOUNT_DELAY, Unsubscribe, WeakAtom, computed, create_auth_query_atom,
    is_auth_query_store,
};
pub use broadcast_channel::{
    BroadcastChannel, BroadcastData, BroadcastListener, BroadcastMessage, BroadcastTrigger,
    DefaultBroadcastChannel, StorageEvent, get_global_broadcast_channel,
};
pub use client::{
    AccountInfoQuery, AccountSelector, AuthClient, ChangeEmailRequest, ChangePasswordRequest,
    ClientConfig, ClientOptions, DeleteUserRequest, GetAccessTokenRequest, LinkSocialIdToken,
    LinkSocialRequest, RefreshTokenRequest, RequestPasswordResetRequest, ResetPasswordRequest,
    RevokeSessionRequest, SendVerificationEmailRequest, SignInEmailRequest, SignInSocialRequest,
    SignOutRequest, SignUpEmailRequest, SocialIdToken, SocialIdTokenUser, SocialIdTokenUserName,
    UnlinkAccountRequest, UpdateSessionRequest, UpdateUserRequest, VerifyEmailQuery,
    create_auth_client, get_client_config,
};
pub use environment::ClientEnvironment;
pub use equality::{is_json_equal, is_parsed_equal, with_equality};
pub use error::{ClientError, FetchError, FetchResponse, HttpError};
pub use fetch::{
    CancelController, CancelToken, ErrorContext, FetchClient, FetchOptions, FetchPlugin,
    RedirectPlugin, RequestContext, ResponseContext, SuccessContext, is_payload_method,
};
pub use focus_manager::{
    DefaultFocusManager, FocusListener, FocusManager, get_global_focus_manager,
};
pub use online_manager::{
    DefaultOnlineManager, OnlineListener, OnlineManager, get_global_online_manager,
};
pub use parser::{
    ParseError, ParseOptions, ParsedValue, parse_error_body, parse_iso_date, parse_json,
    parse_json_value,
};
pub use plugin::{
    ActionFn, ActionMap, ActionNode, BetterAuthClientPlugin, ClientAtom, ClientAtomListener,
    ClientErrorCode, ClientStore, deep_merge_actions, resolve_action,
};
pub use proxy::{
    DynamicPathProxy, is_ignored_proxy_property, matches_session_signal, path_segments_to_route,
    resolve_http_method,
};
pub use query::{
    AuthQueryAtom, AuthQueryState, QueryFetchOptions, SESSION_MOUNT_DEDUPE_INTERVAL, SessionAtom,
    SessionAtomBundle, SessionData, SessionQueryParams, get_session_atom, hydrate_session_atom,
    use_auth_query,
};
pub use session_refresh::{
    FOCUS_REFETCH_RATE_LIMIT_SECONDS, SessionOptions, SessionRefreshEvent, SessionRefreshManager,
    SessionRefreshOptions, create_session_refresh_manager,
};
pub use ssr::{
    ALLOWED_SSR_FORWARD_HEADERS, NormalizedSsrHeaders, SsrAuthClient, SsrHeaders,
    SsrSessionFetchConfig, build_ssr_session_fetch_config, is_allowed_ssr_header,
    read_store_ssr_safe, to_headers_init,
};
pub use transport::{
    ClientTransport, FnTransport, ReqwestTransport, ReqwestTransportBuilder, ScopedCookieJar,
    StoredCookie, empty_response, json_response,
};
pub use url::{
    build_request_url, is_same_origin_request, normalize_base_path, parse_absolute_http_url,
    resolve_client_base_url, resolve_public_auth_url,
};

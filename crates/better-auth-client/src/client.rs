//! High-level ergonomic async [`AuthClient`] and [`create_auth_client`] entry point.
//!
//! Ported from `packages/better-auth/src/client/config.ts` and `packages/better-auth/src/client/vanilla.ts`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use better_auth_core::error::BaseErrorCodes;
use http::Method;
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::broadcast_channel::BroadcastTrigger;
use crate::environment::ClientEnvironment;
use crate::error::{ClientError, FetchResponse};
use crate::fetch::{FetchClient, FetchOptions, FetchPlugin, RedirectPlugin};
use crate::plugin::{
    ActionMap, BetterAuthClientPlugin, ClientAtom, ClientAtomListener, ClientErrorCode,
    ClientStore, deep_merge_actions,
};
use crate::proxy::{DynamicPathProxy, matches_session_signal};
use crate::query::{
    SessionAtom, SessionAtomBundle, SessionData, SessionQueryParams, get_session_atom,
    hydrate_session_atom,
};
use crate::session_refresh::SessionOptions;
use crate::transport::{ClientTransport, ReqwestTransport};
use crate::url::resolve_client_base_url;

fn deserialize_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

/// Configuration options for [`create_auth_client`] / [`AuthClient::new`].
#[derive(Clone)]
pub struct ClientOptions {
    /// Base URL of the Better Auth server (e.g. `"http://localhost:3000"` or `"http://localhost:3000/auth"`).
    pub base_url: Option<String>,
    /// Base path appended when `base_url` has no path (defaults to `"/api/auth"`).
    pub base_path: Option<String>,
    /// Default HTTP transport (defaults to [`ReqwestTransport::new`] in browser mode and
    /// [`ReqwestTransport::new_ssr`] in server mode).
    pub transport: Option<Arc<dyn ClientTransport>>,
    /// Default fetch options (headers, timeout, hooks, etc.).
    pub fetch_options: FetchOptions,
    /// Session refresh options (polling interval, focus refetch, offline refetch).
    pub session_options: SessionOptions,
    /// Client plugins to register.
    pub plugins: Vec<Arc<dyn BetterAuthClientPlugin>>,
    /// Disables built-in fetch plugins such as [`RedirectPlugin`].
    pub disable_default_fetch_plugins: bool,
    /// Additional fetch plugins appended to `$fetch`.
    pub extra_fetch_plugins: Vec<Arc<dyn FetchPlugin>>,
    /// Runtime environment (defaults to [`ClientEnvironment::browser`]).
    pub environment: Option<ClientEnvironment>,
    /// Whether to resolve `base_url` from environment variables when unset (default `true`).
    pub load_env: bool,
}

impl std::fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientOptions")
            .field("base_url", &self.base_url)
            .field("base_path", &self.base_path)
            .field("fetch_options", &self.fetch_options)
            .field("session_options", &self.session_options)
            .field("plugins_count", &self.plugins.len())
            .field(
                "disable_default_fetch_plugins",
                &self.disable_default_fetch_plugins,
            )
            .field("load_env", &self.load_env)
            .finish_non_exhaustive()
    }
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            base_url: None,
            base_path: None,
            transport: None,
            fetch_options: FetchOptions::default(),
            session_options: SessionOptions::default(),
            plugins: Vec::new(),
            disable_default_fetch_plugins: false,
            extra_fetch_plugins: Vec::new(),
            environment: None,
            load_env: true,
        }
    }
}

impl ClientOptions {
    /// Creates default [`ClientOptions`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = Some(url.into());
        self
    }

    #[must_use]
    pub fn base_path(mut self, path: impl Into<String>) -> Self {
        self.base_path = Some(path.into());
        self
    }

    #[must_use]
    pub fn transport<T: ClientTransport + 'static>(mut self, transport: T) -> Self {
        self.transport = Some(Arc::new(transport));
        self
    }

    #[must_use]
    pub fn transport_arc(mut self, transport: Arc<dyn ClientTransport>) -> Self {
        self.transport = Some(transport);
        self
    }

    #[must_use]
    pub fn fetch_options(mut self, opts: FetchOptions) -> Self {
        self.fetch_options = opts;
        self
    }

    #[must_use]
    pub fn session_options(mut self, opts: SessionOptions) -> Self {
        self.session_options = opts;
        self
    }

    #[must_use]
    pub fn plugin<P: BetterAuthClientPlugin + 'static>(mut self, plugin: P) -> Self {
        self.plugins.push(Arc::new(plugin));
        self
    }

    #[must_use]
    pub fn plugins(mut self, plugins: Vec<Arc<dyn BetterAuthClientPlugin>>) -> Self {
        self.plugins = plugins;
        self
    }

    #[must_use]
    pub fn disable_default_fetch_plugins(mut self, disable: bool) -> Self {
        self.disable_default_fetch_plugins = disable;
        self
    }

    #[must_use]
    pub fn environment(mut self, env: ClientEnvironment) -> Self {
        self.environment = Some(env);
        self
    }

    #[must_use]
    pub fn load_env(mut self, load_env: bool) -> Self {
        self.load_env = load_env;
        self
    }
}

// ---------------------------------------------------------------------------
// Core endpoint request DTOs (with redacted Debug on credential-bearing types
// and exact upstream camelCase / URL acronym wire serialization)
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignUpEmailRequest {
    pub email: String,
    pub password: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
    #[serde(flatten)]
    pub additional_fields: IndexMap<String, Value>,
}

impl std::fmt::Debug for SignUpEmailRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignUpEmailRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("name", &self.name)
            .field("image", &self.image)
            .field("callback_url", &self.callback_url)
            .field("remember_me", &self.remember_me)
            .field("additional_fields_count", &self.additional_fields.len())
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInEmailRequest {
    pub email: String,
    pub password: String,
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
}

impl std::fmt::Debug for SignInEmailRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignInEmailRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("callback_url", &self.callback_url)
            .field("remember_me", &self.remember_me)
            .finish()
    }
}

/// Optional user name object passed inside [`SocialIdTokenUser`] (e.g. Apple Sign-In).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocialIdTokenUserName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
}

/// Optional user profile hint passed inside [`SocialIdToken`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocialIdTokenUser {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<SocialIdTokenUserName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

/// ID token payload for direct social sign-in (`POST /sign-in/social`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocialIdToken {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<SocialIdTokenUser>,
}

impl std::fmt::Debug for SocialIdToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocialIdToken")
            .field("token", &"[REDACTED]")
            .field("nonce", &self.nonce)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .field("user", &self.user)
            .finish()
    }
}

/// ID token payload for direct social account linking (`POST /link-social`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkSocialIdToken {
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

impl std::fmt::Debug for LinkSocialIdToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSocialIdToken")
            .field("token", &"[REDACTED]")
            .field("nonce", &self.nonce)
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInSocialRequest {
    pub provider: String,
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
    #[serde(
        rename = "newUserCallbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub new_user_callback_url: Option<String>,
    #[serde(
        rename = "errorCallbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub error_callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_redirect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<SocialIdToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sign_up: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_params: Option<IndexMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_data: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignOutRequest {
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_redirect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeSessionRequest {
    pub token: String,
}

impl std::fmt::Debug for RevokeSessionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevokeSessionRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `None` omits `image`; `Some(None)` sends `"image": null` to clear the avatar;
    /// `Some(Some(url))` sets the image URL.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_double_option"
    )]
    pub image: Option<Option<String>>,
    #[serde(flatten)]
    pub additional_fields: IndexMap<String, Value>,
}

/// Request payload for `POST /update-session` (additional session fields).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateSessionRequest {
    #[serde(flatten)]
    pub fields: IndexMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEmailRequest {
    pub new_email: String,
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_other_sessions: Option<bool>,
}

impl std::fmt::Debug for ChangePasswordRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangePasswordRequest")
            .field("current_password", &"[REDACTED]")
            .field("new_password", &"[REDACTED]")
            .field("revoke_other_sessions", &self.revoke_other_sessions)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPasswordResetRequest {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetPasswordRequest {
    pub new_password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl std::fmt::Debug for ResetPasswordRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetPasswordRequest")
            .field("new_password", &"[REDACTED]")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendVerificationEmailRequest {
    pub email: String,
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyEmailQuery {
    pub token: String,
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
}

impl std::fmt::Debug for VerifyEmailQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyEmailQuery")
            .field("token", &"[REDACTED]")
            .field("callback_url", &self.callback_url)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteUserRequest {
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl std::fmt::Debug for DeleteUserRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeleteUserRequest")
            .field("callback_url", &self.callback_url)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkSocialRequest {
    pub provider: String,
    #[serde(
        rename = "callbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<LinkSocialIdToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sign_up: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Vec<String>>,
    #[serde(
        rename = "errorCallbackURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub error_callback_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_redirect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_params: Option<IndexMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additional_data: Option<Value>,
}

/// Request payload for `POST /unlink-account` matching `packages/better-auth/src/api/routes/account.ts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlinkAccountRequest {
    pub account_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
}

/// Strict account selection payload matching `accountSelectionSchema` in
/// `packages/better-auth/src/api/routes/account.ts` (never includes `providerId`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AccountSelector {
    /// Select a linked account by its Better Auth account ID (`{ "accountId": "...", "userId"?: "..." }`).
    AccountId {
        #[serde(rename = "accountId")]
        account_id: String,
        #[serde(rename = "userId", default, skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
    },
    /// Select the current OAuth account from its signed cookie (`{ "useAccountCookie": true, "userId"?: "..." }`).
    UseAccountCookie {
        #[serde(rename = "useAccountCookie")]
        use_account_cookie: bool,
        #[serde(rename = "userId", default, skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
    },
}

impl AccountSelector {
    /// Selects an account by Better Auth account ID.
    #[must_use]
    pub fn account_id(account_id: impl Into<String>) -> Self {
        Self::AccountId {
            account_id: account_id.into(),
            user_id: None,
        }
    }

    /// Selects the current OAuth account from its signed account cookie (`useAccountCookie: true`).
    #[must_use]
    pub fn use_account_cookie() -> Self {
        Self::UseAccountCookie {
            use_account_cookie: true,
            user_id: None,
        }
    }

    /// Attaches an optional `userId` to this selector.
    #[must_use]
    pub fn with_user_id(mut self, uid: impl Into<String>) -> Self {
        match &mut self {
            Self::AccountId { user_id, .. } | Self::UseAccountCookie { user_id, .. } => {
                *user_id = Some(uid.into());
            }
        }
        self
    }

    /// Converts this selector into URL query parameters for `GET /account-info`.
    #[must_use]
    pub fn to_query_map(&self) -> IndexMap<String, String> {
        let mut map = IndexMap::new();
        match self {
            Self::AccountId {
                account_id,
                user_id,
            } => {
                map.insert("accountId".to_string(), account_id.clone());
                if let Some(uid) = user_id {
                    map.insert("userId".to_string(), uid.clone());
                }
            }
            Self::UseAccountCookie {
                use_account_cookie,
                user_id,
            } => {
                map.insert(
                    "useAccountCookie".to_string(),
                    use_account_cookie.to_string(),
                );
                if let Some(uid) = user_id {
                    map.insert("userId".to_string(), uid.clone());
                }
            }
        }
        map
    }
}

/// Request payload for `POST /get-access-token` (`accountSelectionSchema`).
pub type GetAccessTokenRequest = AccountSelector;

/// Request payload for `POST /refresh-token` (`accountSelectionSchema`).
pub type RefreshTokenRequest = AccountSelector;

/// Query payload for `GET /account-info` (`accountSelectionSchema`).
pub type AccountInfoQuery = AccountSelector;

// ---------------------------------------------------------------------------
// AuthClient
// ---------------------------------------------------------------------------

/// Resolved client configuration returned by [`get_client_config`].
pub struct ClientConfig {
    pub base_url: String,
    pub fetch_client: FetchClient,
    pub store: ClientStore,
    pub session_bundle: SessionAtomBundle,
    pub plugin_path_methods: IndexMap<String, Method>,
    pub atom_listeners: Vec<ClientAtomListener>,
    pub plugins_actions: ActionMap,
    pub error_codes: IndexMap<String, ClientErrorCode>,
    pub environment: ClientEnvironment,
}

/// Builds the full Better Auth client configuration (fetch client, session atom, plugin atoms,
/// path method overrides, atom listeners, deep-merged plugin actions, and error codes).
///
/// Mirrors `getClientConfig(options, loadEnv)` in `packages/better-auth/src/client/config.ts`.
pub fn get_client_config(options: ClientOptions) -> Result<ClientConfig, ClientError> {
    let environment = options.environment.unwrap_or_default();
    let base_url = resolve_client_base_url(
        options.base_url.as_deref(),
        options.base_path.as_deref(),
        options.load_env,
        environment.is_server(),
    )?;

    let transport: Arc<dyn ClientTransport> = options.transport.unwrap_or_else(|| {
        if environment.is_server() {
            Arc::new(ReqwestTransport::new_ssr())
        } else {
            Arc::new(ReqwestTransport::new())
        }
    });

    let mut fetch_plugins: Vec<Arc<dyn FetchPlugin>> = options.extra_fetch_plugins;
    if !options.disable_default_fetch_plugins {
        fetch_plugins.push(Arc::new(RedirectPlugin::new(environment.clone())));
    }
    for plugin in &options.plugins {
        fetch_plugins.extend(plugin.fetch_plugins());
    }

    let fetch_client = FetchClient::new(
        base_url.clone(),
        transport,
        options.fetch_options,
        fetch_plugins,
    );

    let session_bundle = get_session_atom(
        fetch_client.clone(),
        options.session_options,
        environment.clone(),
    );

    let mut atoms = IndexMap::new();
    atoms.insert(
        "$sessionSignal".to_string(),
        ClientAtom::Signal(session_bundle.session_signal.clone()),
    );
    atoms.insert(
        "session".to_string(),
        ClientAtom::Session(session_bundle.session.clone()),
    );

    let mut plugin_path_methods = IndexMap::new();
    plugin_path_methods.insert("/sign-out".to_string(), Method::POST);
    plugin_path_methods.insert("/revoke-sessions".to_string(), Method::POST);
    plugin_path_methods.insert("/revoke-other-sessions".to_string(), Method::POST);
    plugin_path_methods.insert("/delete-user".to_string(), Method::POST);
    plugin_path_methods.insert("/update-user".to_string(), Method::POST);
    plugin_path_methods.insert("/update-session".to_string(), Method::POST);

    let broadcast_for_cb = Arc::clone(&session_bundle.broadcast_fn);
    let mut atom_listeners = vec![
        ClientAtomListener::new("$sessionSignal", matches_session_signal).with_callback(
            move |path| {
                let cb = Arc::clone(&broadcast_for_cb.lock().unwrap());
                if path == "/sign-out" {
                    cb(BroadcastTrigger::SignOut);
                } else if path == "/update-user" || path == "/update-session" {
                    cb(BroadcastTrigger::UpdateUser);
                }
            },
        ),
    ];

    let mut error_codes = IndexMap::new();
    for raw in BaseErrorCodes::ALL {
        error_codes.insert(
            raw.code.to_string(),
            ClientErrorCode::new(raw.code, raw.message),
        );
    }

    for plugin in &options.plugins {
        for (k, v) in plugin.get_atoms(&fetch_client) {
            atoms.insert(k, v);
        }
        for (k, v) in plugin.path_methods() {
            plugin_path_methods.insert(k, v);
        }
        atom_listeners.extend(plugin.atom_listeners());
        for (k, v) in plugin.error_codes() {
            error_codes.insert(k, v);
        }
    }

    let store = ClientStore::new(atoms);

    let mut plugins_actions = ActionMap::new();
    for plugin in &options.plugins {
        let actions = plugin.get_actions(&fetch_client, &store);
        deep_merge_actions(&mut plugins_actions, actions);
    }

    Ok(ClientConfig {
        base_url,
        fetch_client,
        store,
        session_bundle,
        plugin_path_methods,
        atom_listeners,
        plugins_actions,
        error_codes,
        environment,
    })
}

/// Async Better Auth client exposing typed core endpoints, generic fetch helpers, dynamic
/// path proxy, reactive session store, hydration, and plugin extensions.
#[derive(Clone)]
pub struct AuthClient {
    base_url: String,
    fetch_client: FetchClient,
    store: ClientStore,
    proxy: DynamicPathProxy,
    session_bundle: SessionAtomBundle,
    has_hydrated: Arc<AtomicBool>,
    error_codes: Arc<IndexMap<String, ClientErrorCode>>,
    environment: ClientEnvironment,
}

impl std::fmt::Debug for AuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthClient")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

/// Creates a new [`AuthClient`], mirroring `createAuthClient(options)`.
pub fn create_auth_client(options: ClientOptions) -> Result<AuthClient, ClientError> {
    AuthClient::new(options)
}

impl AuthClient {
    /// Creates a new [`AuthClient`] from [`ClientOptions`].
    pub fn new(options: ClientOptions) -> Result<Self, ClientError> {
        let cfg = get_client_config(options)?;
        let proxy = DynamicPathProxy::new(
            cfg.fetch_client.clone(),
            cfg.plugin_path_methods,
            cfg.store.clone(),
            cfg.atom_listeners,
            cfg.plugins_actions,
        );

        Ok(Self {
            base_url: cfg.base_url,
            fetch_client: cfg.fetch_client,
            store: cfg.store,
            proxy,
            session_bundle: cfg.session_bundle,
            has_hydrated: Arc::new(AtomicBool::new(false)),
            error_codes: Arc::new(cfg.error_codes),
            environment: cfg.environment,
        })
    }

    /// Returns the resolved base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the underlying [`FetchClient`] (`$fetch`).
    #[must_use]
    pub fn fetch_client(&self) -> &FetchClient {
        &self.fetch_client
    }

    /// Returns the reactive [`ClientStore`] (`$store`).
    #[must_use]
    pub fn store(&self) -> &ClientStore {
        &self.store
    }

    /// Returns the dynamic path proxy for arbitrary camelCase endpoint paths and plugin routes.
    #[must_use]
    pub fn proxy(&self) -> &DynamicPathProxy {
        &self.proxy
    }

    /// Returns the reactive [`SessionAtom`] (`useSession`).
    #[must_use]
    pub fn use_session(&self) -> SessionAtom {
        self.session_bundle.session.clone()
    }

    /// Returns the runtime environment associated with this client.
    #[must_use]
    pub fn environment(&self) -> &ClientEnvironment {
        &self.environment
    }

    /// Returns the merged error code table (`$ERROR_CODES`: `BASE_ERROR_CODES` + plugin error codes).
    #[must_use]
    pub fn error_codes(&self) -> &IndexMap<String, ClientErrorCode> {
        &self.error_codes
    }

    /// One-shot client-side session hydration (no-op on SSR or when `session` is `None`, or
    /// if already hydrated once on this client instance).
    ///
    /// Mirrors `hydrateSession(sessionData)` in `packages/better-auth/src/client/config.ts`.
    pub fn hydrate_session(&self, session_data: Option<SessionData>) {
        if self.environment.is_server() {
            return;
        }
        let Some(data) = session_data else {
            return;
        };
        if self.has_hydrated.swap(true, Ordering::SeqCst) {
            return;
        }
        hydrate_session_atom(&self.session_bundle.session, Some(data), false);
    }

    /// Invokes a custom plugin action at `path` (e.g. `&["signIn", "methodA"]`).
    pub async fn call_action(&self, path: &[&str], arg: Value) -> Result<Value, ClientError> {
        match self.proxy.call_custom_action(path, arg).await {
            Some(res) => res,
            None => Err(ClientError::Other(format!(
                "Plugin action not found: {}",
                path.join(".")
            ))),
        }
    }

    // -----------------------------------------------------------------------
    // Generic fetch / get / post
    // -----------------------------------------------------------------------

    /// Sends a generic request via `$fetch`.
    pub async fn fetch(
        &self,
        path: &str,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        self.fetch_client.fetch_value(path, options).await
    }

    /// Sends a `GET` request to `path`.
    pub async fn get(
        &self,
        path: &str,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let opts = options.unwrap_or_default().method(Method::GET);
        self.fetch_client.fetch_value(path, Some(opts)).await
    }

    /// Sends a `POST` request to `path` with optional JSON body.
    pub async fn post(
        &self,
        path: &str,
        body: Option<Value>,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let mut opts = options.unwrap_or_default().method(Method::POST);
        if let Some(b) = body {
            opts.body = Some(b);
        }
        self.fetch_client.fetch_value(path, Some(opts)).await
    }

    // -----------------------------------------------------------------------
    // Core Better Auth Endpoints (explicit server-defined HTTP methods, all
    // routed through proxy so atom listeners run)
    // -----------------------------------------------------------------------

    /// `POST /sign-up/email`
    pub async fn sign_up_email(
        &self,
        req: SignUpEmailRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/sign-up/email", Some(body), Some(opts))
            .await
    }

    /// `POST /sign-in/email`
    pub async fn sign_in_email(
        &self,
        req: SignInEmailRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/sign-in/email", Some(body), Some(opts))
            .await
    }

    /// `POST /sign-in/social`
    pub async fn sign_in_social(
        &self,
        req: SignInSocialRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/sign-in/social", Some(body), Some(opts))
            .await
    }

    /// `POST /sign-out`
    pub async fn sign_out(
        &self,
        req: Option<SignOutRequest>,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body = match req {
            Some(r) => {
                serde_json::to_value(r).map_err(|e| ClientError::Serialization(e.to_string()))?
            }
            None => Value::Object(Map::new()),
        };
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/sign-out", Some(body), Some(opts))
            .await
    }

    /// `GET /get-session`
    pub async fn get_session(
        &self,
        query: Option<SessionQueryParams>,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<SessionData>, ClientError> {
        let mut opts = options.unwrap_or_default().method(Method::GET);
        if let Some(q) = query {
            for (k, v) in q.to_query_map() {
                opts.query.insert(k, v);
            }
        }
        let resp = self
            .proxy
            .call_route("/get-session", None, Some(opts))
            .await?;
        if let Some(err) = resp.error {
            return Ok(FetchResponse::err(err));
        }
        match resp.data {
            None | Some(Value::Null) => Ok(FetchResponse::ok(None)),
            Some(val) => {
                if let Some(obj) = val.as_object()
                    && matches!(obj.get("session"), Some(Value::Null))
                    && matches!(obj.get("user"), Some(Value::Null))
                {
                    return Ok(FetchResponse::ok(None));
                }
                Ok(FetchResponse::ok(Some(SessionData::new(val))))
            }
        }
    }

    /// `GET /list-sessions`
    pub async fn list_sessions(
        &self,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let opts = options.unwrap_or_default().method(Method::GET);
        self.proxy
            .call_route("/list-sessions", None, Some(opts))
            .await
    }

    /// `POST /revoke-session`
    pub async fn revoke_session(
        &self,
        req: RevokeSessionRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/revoke-session", Some(body), Some(opts))
            .await
    }

    /// `POST /revoke-sessions`
    pub async fn revoke_sessions(
        &self,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route(
                "/revoke-sessions",
                Some(Value::Object(Map::new())),
                Some(opts),
            )
            .await
    }

    /// `POST /revoke-other-sessions`
    pub async fn revoke_other_sessions(
        &self,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route(
                "/revoke-other-sessions",
                Some(Value::Object(Map::new())),
                Some(opts),
            )
            .await
    }

    /// `POST /update-user`
    pub async fn update_user(
        &self,
        req: UpdateUserRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/update-user", Some(body), Some(opts))
            .await
    }

    /// `POST /update-session`
    pub async fn update_session(
        &self,
        req: UpdateSessionRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/update-session", Some(body), Some(opts))
            .await
    }

    /// `POST /change-email`
    pub async fn change_email(
        &self,
        req: ChangeEmailRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/change-email", Some(body), Some(opts))
            .await
    }

    /// `POST /change-password`
    pub async fn change_password(
        &self,
        req: ChangePasswordRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/change-password", Some(body), Some(opts))
            .await
    }

    /// `POST /request-password-reset`
    pub async fn request_password_reset(
        &self,
        req: RequestPasswordResetRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/request-password-reset", Some(body), Some(opts))
            .await
    }

    /// `POST /reset-password`
    pub async fn reset_password(
        &self,
        req: ResetPasswordRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/reset-password", Some(body), Some(opts))
            .await
    }

    /// `POST /send-verification-email`
    pub async fn send_verification_email(
        &self,
        req: SendVerificationEmailRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/send-verification-email", Some(body), Some(opts))
            .await
    }

    /// `GET /verify-email`
    pub async fn verify_email(
        &self,
        query: VerifyEmailQuery,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let mut opts = options.unwrap_or_default().method(Method::GET);
        opts.query.insert("token".to_string(), query.token);
        if let Some(cb) = query.callback_url {
            opts.query.insert("callbackURL".to_string(), cb);
        }
        self.proxy
            .call_route("/verify-email", None, Some(opts))
            .await
    }

    /// `POST /delete-user`
    pub async fn delete_user(
        &self,
        req: DeleteUserRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/delete-user", Some(body), Some(opts))
            .await
    }

    /// `GET /list-accounts`
    pub async fn list_accounts(
        &self,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let opts = options.unwrap_or_default().method(Method::GET);
        self.proxy
            .call_route("/list-accounts", None, Some(opts))
            .await
    }

    /// `POST /link-social`
    pub async fn link_social(
        &self,
        req: LinkSocialRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/link-social", Some(body), Some(opts))
            .await
    }

    /// `POST /unlink-account`
    pub async fn unlink_account(
        &self,
        req: UnlinkAccountRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/unlink-account", Some(body), Some(opts))
            .await
    }

    /// `POST /get-access-token`
    pub async fn get_access_token(
        &self,
        req: GetAccessTokenRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/get-access-token", Some(body), Some(opts))
            .await
    }

    /// `POST /refresh-token`
    pub async fn refresh_token(
        &self,
        req: RefreshTokenRequest,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let body =
            serde_json::to_value(req).map_err(|e| ClientError::Serialization(e.to_string()))?;
        let opts = options.unwrap_or_default().method(Method::POST);
        self.proxy
            .call_route("/refresh-token", Some(body), Some(opts))
            .await
    }

    /// `GET /account-info`
    pub async fn account_info(
        &self,
        query: AccountInfoQuery,
        options: Option<FetchOptions>,
    ) -> Result<FetchResponse<Value>, ClientError> {
        let mut opts = options.unwrap_or_default().method(Method::GET);
        for (k, v) in query.to_query_map() {
            opts.query.insert(k, v);
        }
        self.proxy
            .call_route("/account-info", None, Some(opts))
            .await
    }
}

//! Client plugin and WebAuthn ceremony actions for `@better-auth/passkey`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use better_auth_client::atom::Atom;
use better_auth_client::environment::ClientEnvironment;
use better_auth_client::error::ClientError;
use better_auth_client::fetch::{FetchClient, FetchOptions};
use better_auth_client::plugin::{
    ActionMap, ActionNode, BetterAuthClientPlugin, ClientAtom, ClientAtomListener, ClientErrorCode,
    ClientStore,
};
use better_auth_client::query::{AuthQueryAtom, AuthQueryState, QueryFetchOptions, use_auth_query};
use http::Method;
use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use crate::error_codes::{PASSKEY_ERROR_CODES, PasskeyErrorCodes};
use crate::types::Passkey;

/// Reactive query atom backing `GET /passkey/list-user-passkeys`.
pub type ListPasskeysAtom = AuthQueryAtom<Vec<Passkey>>;

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        other => Some(other.to_string()),
    }
}

fn parse_inline_fetch_options(val: &Value) -> Result<FetchOptions, ClientError> {
    let mut opts = FetchOptions::default();
    let Some(map) = val.as_object() else {
        return Ok(opts);
    };

    if let Some(headers_obj) = map.get("headers").and_then(Value::as_object) {
        for (k, v) in headers_obj {
            if let Some(val_str) = json_value_to_string(v) {
                opts = opts.append_header_str(k, &val_str);
            }
        }
    }
    if let Some(query_obj) = map.get("query").and_then(Value::as_object) {
        for (k, v) in query_obj {
            if let Some(val_str) = json_value_to_string(v) {
                opts.query.insert(k.clone(), val_str);
            }
        }
    }
    if let Some(disable_signal) = map.get("disableSignal").and_then(Value::as_bool) {
        opts.disable_signal = disable_signal;
    }
    if let Some(throw_on_error) = map.get("throwOnError").and_then(Value::as_bool) {
        opts.throw_on_error = throw_on_error;
    }
    if let Some(retry_attempts) = map
        .get("retryAttempts")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        opts.retry_attempts = Some(retry_attempts);
    }
    if let Some(timeout_ms) = map.get("timeout").and_then(Value::as_u64) {
        opts.timeout = Some(Duration::from_millis(timeout_ms));
    }
    Ok(opts)
}

fn build_verify_fetch_options(
    opts: &Value,
    explicit_fetch_opts: Option<FetchOptions>,
    body: Value,
) -> Result<FetchOptions, ClientError> {
    let inline = match opts.get("fetchOptions") {
        Some(v) => parse_inline_fetch_options(v)?,
        None => FetchOptions::default(),
    };
    let mut merged = match explicit_fetch_opts {
        Some(ext) => inline.merge(&ext),
        None => inline,
    };
    merged.method = Some(Method::POST);
    merged.body = Some(body);
    merged.throw_on_error = false;
    Ok(merged)
}

/// Retrieves the reactive `listPasskeys` query atom from a [`ClientStore`].
#[must_use]
pub fn get_list_passkeys_atom(store: &ClientStore) -> Option<ListPasskeysAtom> {
    store
        .get("listPasskeys")?
        .downcast_atom::<AuthQueryState<Vec<Passkey>>>()
        .cloned()
}

/// Error returned by a WebAuthn browser/platform ceremony implementation.
#[derive(Debug, Clone)]
pub struct WebAuthnCeremonyError {
    pub code: Option<String>,
    pub message: String,
}

impl WebAuthnCeremonyError {
    pub fn webauthn(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: Some(code.into()),
            message: message.into(),
        }
    }

    pub fn generic(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
        }
    }
}

/// Pluggable WebAuthn ceremony bridge (counterpart of `@simplewebauthn/browser`).
#[async_trait]
pub trait WebAuthnBrowserBridge: Send + Sync {
    async fn start_registration(
        &self,
        options_json: Value,
        use_auto_register: bool,
    ) -> std::result::Result<Value, WebAuthnCeremonyError>;

    async fn start_authentication(
        &self,
        options_json: Value,
        use_browser_autofill: bool,
    ) -> std::result::Result<Value, WebAuthnCeremonyError>;
}

struct UnsupportedBrowserBridge;

#[async_trait]
impl WebAuthnBrowserBridge for UnsupportedBrowserBridge {
    async fn start_registration(
        &self,
        _options_json: Value,
        _use_auto_register: bool,
    ) -> std::result::Result<Value, WebAuthnCeremonyError> {
        Err(WebAuthnCeremonyError::generic(
            "WebAuthn registration is not supported in this runtime without a browser bridge",
        ))
    }

    async fn start_authentication(
        &self,
        _options_json: Value,
        _use_browser_autofill: bool,
    ) -> std::result::Result<Value, WebAuthnCeremonyError> {
        Err(WebAuthnCeremonyError::generic(
            "WebAuthn authentication is not supported in this runtime without a browser bridge",
        ))
    }
}

fn merge_extensions(server_ext: Option<&Value>, client_ext: Option<&Value>) -> Option<Value> {
    if server_ext.is_none() && client_ext.is_none() {
        return None;
    }
    let mut merged = Map::new();
    if let Some(Value::Object(map)) = server_ext {
        for (k, v) in map {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(Value::Object(map)) = client_ext {
        for (k, v) in map {
            merged.insert(k.clone(), v.clone());
        }
    }
    Some(Value::Object(merged))
}

/// Client plugin for Passkey authentication and management.
#[derive(Clone)]
pub struct PasskeyClientPlugin {
    bridge: Arc<dyn WebAuthnBrowserBridge>,
    list_passkeys_signal: Atom<bool>,
}

impl Default for PasskeyClientPlugin {
    fn default() -> Self {
        Self {
            bridge: Arc::new(UnsupportedBrowserBridge),
            list_passkeys_signal: Atom::new(false),
        }
    }
}

/// Creates a [`PasskeyClientPlugin`] with the default bridge.
#[must_use]
pub fn passkey_client() -> PasskeyClientPlugin {
    PasskeyClientPlugin::default()
}

/// Creates a [`PasskeyClientPlugin`] backed by a custom [`WebAuthnBrowserBridge`].
#[must_use]
pub fn passkey_client_with_bridge(bridge: Arc<dyn WebAuthnBrowserBridge>) -> PasskeyClientPlugin {
    PasskeyClientPlugin {
        bridge,
        list_passkeys_signal: Atom::new(false),
    }
}

/// Executes passkey authentication (`signIn.passkey`) forwarding caller [`FetchOptions`]
/// (and/or inline `opts["fetchOptions"]`) onto `POST /passkey/verify-authentication`.
pub async fn sign_in_passkey_with_fetch_options(
    fetch: &FetchClient,
    store: &ClientStore,
    list_sig: &Atom<bool>,
    bridge: &Arc<dyn WebAuthnBrowserBridge>,
    opts: Value,
    fetch_options: Option<FetchOptions>,
) -> Result<Value, ClientError> {
    let auto_fill = opts
        .get("autoFill")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let return_webauthn = opts
        .get("returnWebAuthnResponse")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let client_extensions = opts.get("extensions");

    let resp = fetch
        .fetch_value(
            "/passkey/generate-authenticate-options",
            Some(FetchOptions::new().method(Method::GET)),
        )
        .await?;
    if resp.data.is_none() {
        return Ok(json!({
            "data": Value::Null,
            "error": resp.error,
        }));
    }
    let mut options_json = resp.data.unwrap();
    if let Some(merged) = merge_extensions(options_json.get("extensions"), client_extensions)
        && let Some(obj) = options_json.as_object_mut()
    {
        obj.insert("extensions".to_owned(), merged);
    }

    let ceremony_res = match bridge.start_authentication(options_json, auto_fill).await {
        Ok(v) => v,
        Err(err) => {
            let code = err.code.unwrap_or_else(|| "AUTH_CANCELLED".to_owned());
            return Ok(json!({
                "data": Value::Null,
                "error": {
                    "code": code,
                    "message": PASSKEY_ERROR_CODES.AUTH_CANCELLED.message,
                    "status": 400,
                    "statusText": "BAD_REQUEST",
                }
            }));
        }
    };

    let client_ext_results = ceremony_res
        .get("clientExtensionResults")
        .cloned()
        .unwrap_or(Value::Null);
    let mut body_response = ceremony_res.clone();
    if let Some(obj) = body_response.as_object_mut() {
        obj.remove("clientExtensionResults");
    }

    let verify_opts =
        build_verify_fetch_options(&opts, fetch_options, json!({ "response": body_response }))?;
    let verified = fetch
        .fetch_value("/passkey/verify-authentication", Some(verify_opts))
        .await?;

    list_sig.set(!list_sig.get());
    store.notify("$sessionSignal");

    if return_webauthn {
        Ok(json!({
            "data": verified.data,
            "error": verified.error,
            "webauthn": {
                "response": ceremony_res,
                "clientExtensionResults": client_ext_results,
            }
        }))
    } else {
        Ok(json!({
            "data": verified.data,
            "error": verified.error,
        }))
    }
}

/// Executes passkey registration (`passkey.addPasskey`) forwarding caller [`FetchOptions`]
/// (and/or inline `opts["fetchOptions"]`) onto `POST /passkey/verify-registration`.
pub async fn add_passkey_with_fetch_options(
    fetch: &FetchClient,
    store: &ClientStore,
    list_sig: &Atom<bool>,
    bridge: &Arc<dyn WebAuthnBrowserBridge>,
    opts: Value,
    fetch_options: Option<FetchOptions>,
) -> Result<Value, ClientError> {
    let name = opts.get("name").and_then(Value::as_str).map(str::to_owned);
    let authenticator_attachment = opts
        .get("authenticatorAttachment")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let context = opts
        .get("context")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let create_session = opts
        .get("createSession")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let use_auto_register = opts
        .get("useAutoRegister")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let return_webauthn = opts
        .get("returnWebAuthnResponse")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let client_extensions = opts.get("extensions");

    let mut get_opts = FetchOptions::new().method(Method::GET);
    if let Some(ref att) = authenticator_attachment {
        get_opts = get_opts.query_param("authenticatorAttachment", att.clone());
    }
    if let Some(ref n) = name {
        get_opts = get_opts.query_param("name", n.clone());
    }
    if let Some(ref ctx_str) = context {
        get_opts = get_opts.query_param("context", ctx_str.clone());
    }

    let resp = fetch
        .fetch_value("/passkey/generate-register-options", Some(get_opts))
        .await?;
    if resp.data.is_none() {
        return Ok(json!({
            "data": Value::Null,
            "error": resp.error,
        }));
    }
    let mut options_json = resp.data.unwrap();
    if let Some(merged) = merge_extensions(options_json.get("extensions"), client_extensions)
        && let Some(obj) = options_json.as_object_mut()
    {
        obj.insert("extensions".to_owned(), merged);
    }

    let ceremony_res = match bridge
        .start_registration(options_json, use_auto_register)
        .await
    {
        Ok(v) => v,
        Err(err) => {
            if let Some(code) = err.code {
                let message = match code.as_str() {
                    "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED" => {
                        PASSKEY_ERROR_CODES.PREVIOUSLY_REGISTERED.message.to_owned()
                    }
                    "ERROR_CEREMONY_ABORTED" => PASSKEY_ERROR_CODES
                        .REGISTRATION_CANCELLED
                        .message
                        .to_owned(),
                    _ => err.message,
                };
                return Ok(json!({
                    "data": Value::Null,
                    "error": {
                        "code": code,
                        "message": message,
                        "status": 400,
                        "statusText": "BAD_REQUEST",
                    }
                }));
            }
            return Ok(json!({
                "data": Value::Null,
                "error": {
                    "code": "UNKNOWN_ERROR",
                    "message": err.message,
                    "status": 500,
                    "statusText": "INTERNAL_SERVER_ERROR",
                }
            }));
        }
    };

    let client_ext_results = ceremony_res
        .get("clientExtensionResults")
        .cloned()
        .unwrap_or(Value::Null);
    let mut body_response = ceremony_res.clone();
    if let Some(obj) = body_response.as_object_mut() {
        obj.remove("clientExtensionResults");
    }

    let mut verify_body = Map::new();
    verify_body.insert("response".to_owned(), body_response);
    if let Some(n) = name {
        verify_body.insert("name".to_owned(), json!(n));
    }
    if create_session {
        verify_body.insert("createSession".to_owned(), json!(true));
    }

    let verify_opts = build_verify_fetch_options(&opts, fetch_options, Value::Object(verify_body))?;
    let verified = fetch
        .fetch_value("/passkey/verify-registration", Some(verify_opts))
        .await?;

    if verified.data.is_none() {
        return Ok(json!({
            "data": Value::Null,
            "error": verified.error,
        }));
    }

    let has_session = verified
        .data
        .as_ref()
        .and_then(|d| d.get("session"))
        .is_some_and(|s| !s.is_null());

    list_sig.set(!list_sig.get());
    if has_session {
        store.notify("$sessionSignal");
    }

    if return_webauthn {
        Ok(json!({
            "data": verified.data,
            "error": verified.error,
            "webauthn": {
                "response": ceremony_res,
                "clientExtensionResults": client_ext_results,
            }
        }))
    } else {
        Ok(json!({
            "data": verified.data,
            "error": verified.error,
        }))
    }
}

/// Builds the passkey client action map (`signIn.passkey`, `passkey.addPasskey`).
pub fn get_passkey_actions(
    fetch: FetchClient,
    store: ClientStore,
    list_signal: Atom<bool>,
    bridge: Arc<dyn WebAuthnBrowserBridge>,
) -> ActionMap {
    let fetch_auth = fetch.clone();
    let store_auth = store.clone();
    let sig_auth = list_signal.clone();
    let bridge_auth = bridge.clone();

    let sign_in_passkey = ActionNode::action(move |opts: Value| {
        let fetch = fetch_auth.clone();
        let store = store_auth.clone();
        let list_sig = sig_auth.clone();
        let bridge = bridge_auth.clone();
        async move {
            sign_in_passkey_with_fetch_options(&fetch, &store, &list_sig, &bridge, opts, None).await
        }
    });

    let add_passkey = ActionNode::action(move |opts: Value| {
        let fetch = fetch.clone();
        let store = store.clone();
        let list_sig = list_signal.clone();
        let bridge = bridge.clone();
        async move {
            add_passkey_with_fetch_options(&fetch, &store, &list_sig, &bridge, opts, None).await
        }
    });

    let mut sign_in_ns = IndexMap::new();
    sign_in_ns.insert("passkey".to_owned(), sign_in_passkey);

    let mut passkey_ns = IndexMap::new();
    passkey_ns.insert("addPasskey".to_owned(), add_passkey);

    let mut actions = ActionMap::new();
    actions.insert("signIn".to_owned(), ActionNode::namespace(sign_in_ns));
    actions.insert("passkey".to_owned(), ActionNode::namespace(passkey_ns));
    actions
}

impl PasskeyClientPlugin {
    /// Retrieves the reactive `listPasskeys` query atom from a [`ClientStore`].
    #[must_use]
    pub fn list_passkeys_atom(store: &ClientStore) -> Option<ListPasskeysAtom> {
        get_list_passkeys_atom(store)
    }
}

impl BetterAuthClientPlugin for PasskeyClientPlugin {
    fn id(&self) -> &str {
        "passkey"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn path_methods(&self) -> IndexMap<String, Method> {
        IndexMap::from([
            ("/passkey/register".to_owned(), Method::POST),
            ("/passkey/authenticate".to_owned(), Method::POST),
        ])
    }

    fn get_atoms(&self, fetch: &FetchClient) -> IndexMap<String, ClientAtom> {
        let list_passkeys: ListPasskeysAtom = use_auth_query(
            vec![self.list_passkeys_signal.clone()],
            "/passkey/list-user-passkeys",
            fetch.clone(),
            Some(QueryFetchOptions::from(
                FetchOptions::new().method(Method::GET),
            )),
            ClientEnvironment::browser(),
        );
        IndexMap::from([
            (
                "listPasskeys".to_owned(),
                ClientAtom::Custom(Arc::new(list_passkeys)),
            ),
            (
                "$listPasskeys".to_owned(),
                ClientAtom::Signal(self.list_passkeys_signal.clone()),
            ),
        ])
    }

    fn atom_listeners(&self) -> Vec<ClientAtomListener> {
        vec![
            ClientAtomListener::new("$listPasskeys", |path| {
                matches!(
                    path,
                    "/passkey/verify-registration"
                        | "/passkey/delete-passkey"
                        | "/passkey/update-passkey"
                        | "/sign-out"
                )
            }),
            ClientAtomListener::new("$sessionSignal", |path| {
                path == "/passkey/verify-authentication"
            }),
        ]
    }

    fn get_actions(&self, fetch: &FetchClient, store: &ClientStore) -> ActionMap {
        let _ = std::any::TypeId::of::<ClientError>();
        get_passkey_actions(
            fetch.clone(),
            store.clone(),
            self.list_passkeys_signal.clone(),
            self.bridge.clone(),
        )
    }

    fn error_codes(&self) -> IndexMap<String, ClientErrorCode> {
        PasskeyErrorCodes::ALL
            .iter()
            .map(|e| (e.code.to_owned(), ClientErrorCode::new(e.code, e.message)))
            .collect()
    }
}

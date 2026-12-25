//! OAuth Popup plugin (server flow + client coordination helpers).
//!
//! Ported from `packages/better-auth/src/plugins/oauth-popup/`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use better_auth::cookies::{
    expire_cookie, get_signed_cookie, parse_set_cookie_header, set_signed_cookie,
};
use better_auth_core::api::{EndpointOptions, HIDE_METADATA, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::define_error_codes;
use better_auth_core::error::{BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthResponse, Callback, CookieOptions, EndpointDef, EndpointResponse,
    HookEndpointContext, HttpMethod, MiddlewareOutcome, Plugin, PluginHook, PluginHooks,
    ProviderAuthUrlInput,
};
use better_auth_crypto::{Alphabet, generate_random_string};
use better_auth_social_providers::oauth2::{
    INTERNAL_STATE_KEYS, StateData, StateSettings, generate_generic_state, generate_id_token_nonce,
    set_oauth_state,
};
use bytes::Bytes;
use chrono::{Duration, Utc};
use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, PRAGMA, SET_COOKIE,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

use crate::common::{fail, query_str, redirect};
use crate::generic_oauth::is_provider_ready;

/// `postMessage` type the completion page posts to its opener.
pub const OAUTH_POPUP_MESSAGE_TYPE: &str = "better-auth:oauth-popup";

/// DOM id of the inert JSON data block the completion page reads.
pub const OAUTH_POPUP_DATA_ELEMENT_ID: &str = "better-auth-oauth-popup";

/// Signed cookie carrying the opener origin/nonce from sign-in to callback.
pub const POPUP_MARKER_COOKIE: &str = "oauth_popup";

/// `localStorage` key the popup session token is persisted under on the client.
pub const POPUP_TOKEN_STORAGE_KEY: &str = "better-auth.popup_token";

/// Inline completion-page script posted to the opener window.
pub const OAUTH_POPUP_COMPLETE_SCRIPT: &str = r#"(function () {
	var el = document.getElementById("better-auth-oauth-popup");
	if (!el) return;
	var payload;
	try {
		payload = JSON.parse(el.textContent || "");
	} catch (e) {
		return;
	}
	var target = window.opener || window.parent;
	if (target && target !== window) {
		try {
			target.postMessage(
				{
					type: payload.type,
					nonce: payload.nonce,
					token: payload.token,
					redirectTo: payload.redirectTo,
					error: payload.error,
				},
				payload.targetOrigin,
			);
		} catch (e) {}
	}
	window.close();
})();
"#;

/// SHA-256 CSP hash of [`OAUTH_POPUP_COMPLETE_SCRIPT`].
pub const OAUTH_POPUP_SCRIPT_CSP_HASH: &str = "sha256-tIo2K8VBC9SnhvdZ+9GsGkQoZm+jm/JcxL+d+i8b8KQ=";

define_error_codes! {
    /// Error codes returned by the OAuth popup plugin.
    pub struct OAuthPopupErrorCodes;
    /// OAuth popup error codes.
    pub const OAUTH_POPUP_ERROR_CODES;
    {
        POPUP_SIGN_IN_FAILED: "Popup sign-in failed",
        POPUP_BLOCKED: "Sign-in popup was blocked by the browser",
        POPUP_CLOSED: "Sign-in popup was closed before completing",
        POPUP_TIMEOUT: "Sign-in popup timed out",
    }
}

/// Relayed error object inside an [`OAuthPopupMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthPopupError {
    /// Machine-readable error code.
    pub code: String,
    /// Optional human-readable description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// `postMessage` payload posted by the completion page to the opener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthPopupMessage {
    /// Always [`OAUTH_POPUP_MESSAGE_TYPE`].
    #[serde(rename = "type")]
    pub message_type: String,
    /// Per-attempt nonce echoed back to the opener.
    pub nonce: String,
    /// Session token on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Final redirect URL on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    /// Error details on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<OAuthPopupError>,
}

/// Embedded JSON data block in the completion HTML page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthPopupData {
    /// Always [`OAUTH_POPUP_MESSAGE_TYPE`].
    #[serde(rename = "type")]
    pub message_type: String,
    /// Trusted opener origin passed as `targetOrigin` to `postMessage`.
    pub target_origin: String,
    /// Per-attempt nonce.
    pub nonce: String,
    /// Session token on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Final redirect URL on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    /// Error details on failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<OAuthPopupError>,
}

/// Client-side popup completion message evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopupGateOutcome {
    /// Message ignored (wrong origin, wrong type, wrong nonce, or empty token).
    Ignored,
    /// Valid completion with a session token.
    Success {
        /// Session token from the completion message.
        token: String,
    },
    /// Valid completion relaying an error from the auth origin.
    Error(OAuthPopupError),
}

/// Evaluates an incoming `postMessage` event against the client completion gate
/// (origin, message type, and nonce), matching `oauth-popup/client.ts`.
pub fn evaluate_popup_message(
    event_origin: &str,
    expected_origin: &str,
    expected_nonce: &str,
    data: &Value,
) -> PopupGateOutcome {
    if event_origin != expected_origin {
        return PopupGateOutcome::Ignored;
    }
    if data.get("type").and_then(Value::as_str) != Some(OAUTH_POPUP_MESSAGE_TYPE) {
        return PopupGateOutcome::Ignored;
    }
    if data.get("nonce").and_then(Value::as_str) != Some(expected_nonce) {
        return PopupGateOutcome::Ignored;
    }
    if let Some(error_val) = data.get("error")
        && !error_val.is_null()
        && let Ok(err) = serde_json::from_value::<OAuthPopupError>(error_val.clone())
    {
        return PopupGateOutcome::Error(err);
    }
    if let Some(token) = data.get("token").and_then(Value::as_str)
        && !token.is_empty()
    {
        return PopupGateOutcome::Success {
            token: token.to_owned(),
        };
    }
    PopupGateOutcome::Ignored
}

/// Builds the `/oauth-popup/start` URL for a client popup request.
#[allow(clippy::too_many_arguments)]
pub fn build_popup_start_url(
    auth_base_url: &str,
    provider: &str,
    popup_origin: &str,
    popup_nonce: &str,
    callback_url: Option<&str>,
    error_callback_url: Option<&str>,
    new_user_callback_url: Option<&str>,
    scopes: Option<&[String]>,
    request_sign_up: bool,
    additional_data: Option<&Value>,
) -> Result<Url> {
    let base = format!("{}/oauth-popup/start", auth_base_url.trim_end_matches('/'));
    let mut url = Url::parse(&base).map_err(Error::other)?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("provider", provider);
        pairs.append_pair("popupOrigin", popup_origin);
        pairs.append_pair("popupNonce", popup_nonce);
        if let Some(cb) = callback_url {
            pairs.append_pair("callbackURL", cb);
        }
        if let Some(err_cb) = error_callback_url {
            pairs.append_pair("errorCallbackURL", err_cb);
        }
        if let Some(new_cb) = new_user_callback_url {
            pairs.append_pair("newUserCallbackURL", new_cb);
        }
        if let Some(sc) = scopes
            && !sc.is_empty()
        {
            pairs.append_pair("scopes", &sc.join(","));
        }
        if request_sign_up {
            pairs.append_pair("requestSignUp", "true");
        }
        if let Some(ad) = additional_data {
            pairs.append_pair("additionalData", &ad.to_string());
        }
    }
    Ok(url)
}

/// Client-side popup bearer helper matching `popupBearerFetchPlugin` in `oauth-popup/client.ts`.
#[derive(Debug, Clone, Default)]
pub struct PopupBearerHelper {
    /// Stored popup token (models `window.localStorage`).
    pub stored_token: Option<String>,
    /// Whether the app is currently running inside a cross-origin iframe.
    pub embedded: bool,
}

impl PopupBearerHelper {
    /// Persists the token only when embedded; clears any stale token at top level.
    pub fn store_after_sign_in(&mut self, token: String) {
        if self.embedded {
            self.stored_token = Some(token);
        } else {
            self.stored_token = None;
        }
    }

    /// Attaches `Authorization: Bearer <token>` on outgoing requests only when embedded.
    pub fn on_request(&self, headers: &mut HeaderMap) {
        if !self.embedded {
            return;
        }
        if headers.contains_key(http::header::AUTHORIZATION) {
            return;
        }
        if let Some(ref token) = self.stored_token
            && let Ok(val) = HeaderValue::from_str(&format!("Bearer {token}"))
        {
            headers.insert(http::header::AUTHORIZATION, val);
        }
    }

    /// Clears the stored token when a session-ending endpoint succeeds.
    pub fn on_success(&mut self, request_url: &str) {
        let path = Url::parse(request_url)
            .map(|u| u.path().to_owned())
            .unwrap_or_else(|_| request_url.to_owned());
        if path.ends_with("/sign-out")
            || path.ends_with("/revoke-session")
            || path.ends_with("/revoke-sessions")
            || path.ends_with("/revoke-other-sessions")
            || path.ends_with("/delete-user")
        {
            self.stored_token = None;
        }
    }
}

static WARNED_MISSING_BEARER: AtomicBool = AtomicBool::new(false);

fn inline_json(value: &impl Serialize) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|_| "{}".to_owned());
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

fn render_completion(
    ctx: &AuthEndpointContext,
    popup_origin: &str,
    nonce: String,
    token: Option<String>,
    redirect_to: Option<String>,
    error: Option<OAuthPopupError>,
) -> AuthResponse {
    if token.is_some()
        && !ctx.context.has_plugin("bearer")
        && !WARNED_MISSING_BEARER.swap(true, Ordering::Relaxed)
    {
        ctx.context.logger.warn(
            "OAuth popup hands the session token back via postMessage, but the `bearer` plugin is not registered, so an embedded (cross-site iframe) app cannot authenticate with it. Add bearer() to your auth `plugins`.",
            &[],
        );
    }

    let data = OAuthPopupData {
        message_type: OAUTH_POPUP_MESSAGE_TYPE.to_owned(),
        target_origin: popup_origin.to_owned(),
        nonce,
        token,
        redirect_to,
        error,
    };

    let html = format!(
        "<!doctype html>\n<html>\n<head><meta charset=\"utf-8\"><title>Completing sign-in</title></head>\n<body>\n<script type=\"application/json\" id=\"{OAUTH_POPUP_DATA_ELEMENT_ID}\">{}</script>\n<script>{OAUTH_POPUP_COMPLETE_SCRIPT}</script>\n</body>\n</html>",
        inline_json(&data)
    );

    let mut response = AuthResponse::new(Bytes::from(html));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    let csp =
        format!("default-src 'none'; script-src '{OAUTH_POPUP_SCRIPT_CSP_HASH}'; base-uri 'none'");
    if let Ok(csp_val) = HeaderValue::from_str(&csp) {
        headers.insert(CONTENT_SECURITY_POLICY, csp_val);
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

const POPUP_TX_VERIFICATION_PREFIX: &str = "oauth-popup-tx:";
const MAX_CONCURRENT_POPUP_MARKERS: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PopupMarker {
    popup_origin: String,
    popup_nonce: String,
    state: String,
    provider: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum PopupMarkerJar {
    Multiple(Vec<PopupMarker>),
    Single(PopupMarker),
}

impl PopupMarkerJar {
    fn into_vec(self) -> Vec<PopupMarker> {
        match self {
            Self::Multiple(v) => v,
            Self::Single(m) => vec![m],
        }
    }
}

fn extract_active_session_token(headers: Option<&HeaderMap>, cookie_name: &str) -> Option<String> {
    let headers = headers?;
    let mut final_val: Option<Option<String>> = None;
    for raw in headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        let parsed = parse_set_cookie_header(raw);
        if let Some(cookie) = parsed.get(cookie_name) {
            let is_clearing = cookie.value.is_empty()
                || cookie.max_age.is_some_and(|ma| ma <= 0)
                || cookie.expires.is_some_and(|exp| exp <= Utc::now());
            if is_clearing {
                final_val = Some(None);
            } else {
                final_val = Some(Some(cookie.value.clone()));
            }
        }
    }
    final_val.flatten()
}

/// The OAuth popup plugin.
#[derive(Debug, Clone, Default)]
pub struct OAuthPopupPlugin;

/// Creates a new [`OAuthPopupPlugin`].
pub fn oauth_popup() -> OAuthPopupPlugin {
    OAuthPopupPlugin
}

#[async_trait]
impl Plugin for OAuthPopupPlugin {
    fn id(&self) -> &str {
        "oauth-popup"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let mut endpoints = IndexMap::new();
        let start = create_auth_endpoint(
            "/oauth-popup/start",
            EndpointOptions {
                methods: vec![HttpMethod::Get],
                operation_id: Some("oauthPopupStart".to_owned()),
                metadata: HIDE_METADATA,
                middlewares: Vec::new(),
            },
            |ctx| Box::pin(handle_popup_start(ctx)),
        );
        endpoints.insert("oauthPopupStart".to_owned(), start);
        endpoints
    }

    fn hooks(&self) -> PluginHooks {
        let after = PluginHook {
            matcher: Callback(Arc::new(|ctx: &HookEndpointContext| {
                ctx.path.starts_with("/callback/") || ctx.path.starts_with("/oauth2/callback/")
            })),
            handler: AsyncCallback::from_async(|ctx: HookEndpointContext| {
                Box::pin(async move {
                    let redirect_to = ctx
                        .response_headers
                        .as_ref()
                        .and_then(|h| h.get(LOCATION))
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let Some(redirect_to) = redirect_to else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let marker_cookie = ctx
                        .context
                        .create_auth_cookie
                        .as_ref()
                        .map(|create| create(POPUP_MARKER_COOKIE, None))
                        .ok_or_else(|| Error::msg("Cookie factory missing"))?;
                    let Some(marker_raw) = get_signed_cookie(&ctx, &marker_cookie.name) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    // Require the callback's OAuth transaction `state` and `provider` to match
                    // a bound popup marker entry so unrelated callbacks or simultaneous popup
                    // flows can never hijack or cross-contaminate one another.
                    let callback_state = ctx
                        .query
                        .get("state")
                        .and_then(Value::as_str)
                        .or_else(|| ctx.body.get("state").and_then(Value::as_str))
                        .filter(|s| !s.is_empty());
                    let Some(callback_state) = callback_state else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let callback_provider = ctx
                        .params
                        .get("id")
                        .or_else(|| ctx.params.get("providerId"))
                        .map(String::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| ctx.path.rsplit('/').next().filter(|s| !s.is_empty()));
                    let Some(callback_provider) = callback_provider else {
                        return Ok(MiddlewareOutcome::Continue);
                    };

                    let Ok(jar) = serde_json::from_str::<PopupMarkerJar>(&marker_raw) else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let mut entries = jar.into_vec();
                    let Some(pos) = entries
                        .iter()
                        .position(|m| m.state == callback_state && m.provider == callback_provider)
                    else {
                        // Unrelated callback (e.g. non-popup sign-in or another provider):
                        // do NOT convert to popup HTML and do NOT disturb the active popup marker.
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let marker = entries.remove(pos);

                    // Update or expire the marker cookie immediately to remove this transaction.
                    if entries.is_empty() {
                        expire_cookie(&ctx, &marker_cookie)?;
                    } else {
                        let updated_cookie = ctx
                            .context
                            .create_auth_cookie
                            .as_ref()
                            .map(|create| {
                                create(
                                    POPUP_MARKER_COOKIE,
                                    Some(&CookieOptions {
                                        max_age: Some(10 * 60),
                                        ..Default::default()
                                    }),
                                )
                            })
                            .ok_or_else(|| Error::msg("Cookie factory missing"))?;
                        let updated_json = serde_json::to_string(&entries).map_err(Error::other)?;
                        set_signed_cookie(&ctx, &updated_cookie, &updated_json)?;
                    }

                    // Atomically consume the server-side popup transaction binding once so a
                    // stale or replayed marker cookie can never trigger popup completion twice.
                    let internal = ctx.context.require_internal_adapter()?;
                    let tx_key = format!("{POPUP_TX_VERIFICATION_PREFIX}{callback_state}");
                    let Some(tx_record) = internal.consume_verification_value(&tx_key).await?
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    let Ok(stored_marker) = serde_json::from_str::<PopupMarker>(&tx_record.value)
                    else {
                        return Ok(MiddlewareOutcome::Continue);
                    };
                    if stored_marker.provider != callback_provider
                        || stored_marker.popup_origin != marker.popup_origin
                        || stored_marker.popup_nonce != marker.popup_nonce
                    {
                        return Ok(MiddlewareOutcome::Continue);
                    }

                    let session_token_name = &ctx.context.auth_cookies.session_token.name;
                    let token = extract_active_session_token(
                        ctx.response_headers.as_ref(),
                        session_token_name,
                    );

                    let response = if let Some(token) = token {
                        render_completion(
                            &ctx,
                            &marker.popup_origin,
                            marker.popup_nonce,
                            Some(token),
                            Some(redirect_to),
                            None,
                        )
                    } else {
                        let parsed_url = Url::parse(&redirect_to).or_else(|_| {
                            Url::parse(&ctx.context.base_url).and_then(|b| b.join(&redirect_to))
                        });
                        let Ok(parsed_url) = parsed_url else {
                            return Ok(MiddlewareOutcome::Continue);
                        };
                        let error_code = parsed_url
                            .query_pairs()
                            .find(|(k, _)| k == "error")
                            .map(|(_, v)| v.into_owned());
                        let Some(error_code) = error_code else {
                            return Ok(MiddlewareOutcome::Continue);
                        };
                        let error_desc = parsed_url
                            .query_pairs()
                            .find(|(k, _)| k == "error_description")
                            .map(|(_, v)| v.into_owned());
                        render_completion(
                            &ctx,
                            &marker.popup_origin,
                            marker.popup_nonce,
                            None,
                            None,
                            Some(OAuthPopupError {
                                code: error_code,
                                description: error_desc,
                            }),
                        )
                    };

                    Ok(MiddlewareOutcome::Respond(EndpointResponse::Response(
                        response,
                    )))
                })
            }),
        };

        PluginHooks {
            before: Vec::new(),
            after: vec![after],
        }
    }

    fn error_codes(&self) -> &[RawError] {
        OAuthPopupErrorCodes::ALL
    }
}

async fn handle_popup_start(ctx: Arc<AuthEndpointContext>) -> Result<EndpointResponse> {
    let provider_id = query_str(&ctx, "provider").unwrap_or_default().to_owned();
    let popup_origin = query_str(&ctx, "popupOrigin")
        .unwrap_or_default()
        .to_owned();
    let popup_nonce = query_str(&ctx, "popupNonce").unwrap_or_default().to_owned();

    if popup_origin.is_empty() || !ctx.context.is_trusted_origin(&popup_origin, false) {
        ctx.context.logger.error(
            &format!(
                "OAuth popup origin is not a trusted origin. Add {popup_origin} to trustedOrigins."
            ),
            &[],
        );
        return Err(fail(StatusCode::FORBIDDEN, BASE_ERROR_CODES.INVALID_ORIGIN));
    }

    let fail_page = |code: &str, description: Option<String>| {
        EndpointResponse::Response(render_completion(
            &ctx,
            &popup_origin,
            popup_nonce.clone(),
            None,
            None,
            Some(OAuthPopupError {
                code: code.to_owned(),
                description,
            }),
        ))
    };

    let validate_redirect = |param: &str, code: &str| -> Option<EndpointResponse> {
        let url = query_str(&ctx, param)?;
        if ctx.context.is_trusted_origin(url, true) {
            return None;
        }
        ctx.context
            .logger
            .error(&format!("Invalid redirect URL: {url}"), &[]);
        Some(fail_page(code, Some(format!("Untrusted URL: {url}"))))
    };

    if let Some(resp) = validate_redirect("callbackURL", "invalid_callback_url")
        .or_else(|| validate_redirect("errorCallbackURL", "invalid_error_callback_url"))
        .or_else(|| validate_redirect("newUserCallbackURL", "invalid_new_user_callback_url"))
    {
        return Ok(resp);
    }

    let provider = ctx
        .context
        .social_providers
        .iter()
        .find(|p| p.id() == provider_id && is_provider_ready(p.as_ref()))
        .cloned();
    let Some(provider) = provider else {
        return Ok(fail_page(
            "provider_not_found",
            Some(format!("Unknown provider: {provider_id}")),
        ));
    };

    let callback_url = query_str(&ctx, "callbackURL")
        .map(str::to_owned)
        .unwrap_or_else(|| ctx.context.base_url.clone());

    let start_result: Result<Url> = async {
        let code_verifier = generate_random_string(128, Alphabet::UrlSafe).map_err(Error::other)?;
        let id_token_nonce = generate_id_token_nonce(&*provider)?;

        let mut additional = Map::new();
        if let Some(raw_additional) = query_str(&ctx, "additionalData")
            && let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(raw_additional)
        {
            for (k, v) in obj {
                if !INTERNAL_STATE_KEYS.contains(&k.as_str()) {
                    additional.insert(k, v);
                }
            }
        }

        let state_data = StateData {
            callback_url,
            code_verifier: code_verifier.clone(),
            error_url: query_str(&ctx, "errorCallbackURL").map(str::to_owned),
            new_user_url: query_str(&ctx, "newUserCallbackURL").map(str::to_owned),
            expires_at: Utc::now().timestamp_millis() + 10 * 60 * 1000,
            oauth_state: None,
            link: None,
            request_sign_up: (query_str(&ctx, "requestSignUp") == Some("true")).then_some(true),
            id_token_nonce: id_token_nonce.clone(),
            server_context: None,
            additional,
        };
        set_oauth_state(Some(state_data.clone()))?;
        let generated = generate_generic_state(&ctx, &state_data, StateSettings::default()).await?;

        let create_cookie = ctx
            .context
            .create_auth_cookie
            .as_ref()
            .ok_or_else(|| Error::msg("Cookie factory missing"))?;
        let marker = create_cookie(
            POPUP_MARKER_COOKIE,
            Some(&CookieOptions {
                max_age: Some(10 * 60),
                ..Default::default()
            }),
        );
        let new_entry = PopupMarker {
            popup_origin: popup_origin.clone(),
            popup_nonce: popup_nonce.clone(),
            state: generated.state.clone(),
            provider: provider.id().to_owned(),
        };

        // Persist single-use server-side transaction record bound to `state` and `provider`.
        let internal = ctx.context.require_internal_adapter()?;
        let mut tx_rec = DbRecord::new();
        tx_rec.insert(
            "identifier".to_owned(),
            DbValue::String(format!("{POPUP_TX_VERIFICATION_PREFIX}{}", generated.state)),
        );
        tx_rec.insert(
            "value".to_owned(),
            DbValue::String(serde_json::to_string(&new_entry).map_err(Error::other)?),
        );
        tx_rec.insert(
            "expiresAt".to_owned(),
            DbValue::Date(Utc::now() + Duration::minutes(10)),
        );
        let _ = internal.create_verification_value(tx_rec).await?;

        // Preserve any concurrent in-flight popup entries in the signed marker cookie (bounded).
        let mut entries = get_signed_cookie(&ctx, &marker.name)
            .and_then(|raw| serde_json::from_str::<PopupMarkerJar>(&raw).ok())
            .map(PopupMarkerJar::into_vec)
            .unwrap_or_default();
        entries.retain(|m| m.state != new_entry.state);
        entries.push(new_entry);
        if entries.len() > MAX_CONCURRENT_POPUP_MARKERS {
            let drain_count = entries.len() - MAX_CONCURRENT_POPUP_MARKERS;
            entries.drain(0..drain_count);
        }
        let marker_json = serde_json::to_string(&entries).map_err(Error::other)?;
        set_signed_cookie(&ctx, &marker, &marker_json)?;

        let scopes =
            query_str(&ctx, "scopes").map(|s| s.split(',').map(str::to_owned).collect::<Vec<_>>());
        provider
            .create_authorization_url(ProviderAuthUrlInput {
                state: generated.state,
                code_verifier,
                redirect_uri: format!("{}/callback/{}", ctx.context.base_url, provider.id()),
                scopes,
                id_token_nonce,
                ..Default::default()
            })
            .await
    }
    .await;

    match start_result {
        Ok(url) => Err(redirect(&ctx, url.as_str())),
        Err(err) => {
            ctx.context
                .logger
                .error("OAuth popup failed to start", &[err.into()]);
            Ok(fail_page(
                "popup_sign_in_failed",
                Some("Failed to start the OAuth flow.".to_owned()),
            ))
        }
    }
}

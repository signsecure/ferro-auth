//! OAuth2 token endpoint client authentication strategies
//! (`none`, `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `custom`).
//!
//! Ported from `packages/core/src/oauth2/token-endpoint-auth.ts`.

use std::fmt;
use std::sync::Arc;

use indexmap::IndexMap;

use crate::basic_credentials::encode_basic_credentials;
use crate::client_assertion::{
    ClientAssertionContext, ClientAssertionGetter, ClientAssertionGrantType,
    resolve_client_assertion_params,
};
use crate::error::OAuth2Error;
use crate::oauth_provider::{BoxFuture, ClientIdConfig};
use crate::utils::get_primary_client_id;

/// Shorthand secret authentication mode (`basic` or `post`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenEndpointSecretAuthentication {
    Basic,
    Post,
}

const REDACTED_FORM_KEYS: &[&str] = &[
    "client_secret",
    "client_assertion",
    "refresh_token",
    "access_token",
    "code",
    "code_verifier",
    "token",
    "password",
];

const REDACTED_HEADER_KEYS: &[&str] = &["authorization", "proxy-authorization", "dpop", "cookie"];

/// Ordered form-urlencoded body supporting both single-set (`set`) and multi-value (`append`),
/// mirroring Web `URLSearchParams`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FormBody {
    pairs: Vec<(String, String)>,
}

impl fmt::Debug for FormBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in &self.pairs {
            if REDACTED_FORM_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                map.entry(k, &"[REDACTED]");
            } else {
                map.entry(k, v);
            }
        }
        map.finish()
    }
}

impl FormBody {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `key` to `value`, replacing any existing entries for `key` (keeping the position
    /// of the first occurrence or appending at the end, matching `URLSearchParams.set`).
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = value.into();
        if let Some(pos) = self.pairs.iter().position(|(k, _)| k == &key) {
            self.pairs[pos].1 = value;
            let mut i = pos + 1;
            while i < self.pairs.len() {
                if self.pairs[i].0 == key {
                    self.pairs.remove(i);
                } else {
                    i += 1;
                }
            }
        } else {
            self.pairs.push((key, value));
        }
    }

    /// Appends a `(key, value)` pair without removing existing entries for `key`.
    pub fn append(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.pairs.push((key.into(), value.into()));
    }

    pub fn has(&self, key: &str) -> bool {
        self.pairs.iter().any(|(k, _)| k == key)
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn get_all(&self, key: &str) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn to_entries(&self) -> IndexMap<String, String> {
        let mut map = IndexMap::new();
        for (k, v) in &self.pairs {
            map.insert(k.clone(), v.clone());
        }
        map
    }

    pub fn to_urlencoded(&self) -> String {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.pairs {
            ser.append_pair(k, v);
        }
        ser.finish()
    }
}

/// Case-insensitive header map normalized to lowercase keys, matching `caseInsensitiveHeaders`
/// in `token-endpoint-auth.ts`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CaseInsensitiveHeaders {
    inner: IndexMap<String, String>,
}

impl fmt::Debug for CaseInsensitiveHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in &self.inner {
            if REDACTED_HEADER_KEYS.contains(&k.as_str()) {
                map.entry(k, &"[REDACTED]");
            } else {
                map.entry(k, v);
            }
        }
        map.finish()
    }
}

impl CaseInsensitiveHeaders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, key: &str, value: impl Into<String>) {
        self.inner.insert(key.to_ascii_lowercase(), value.into());
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.inner
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.inner.contains_key(&key.to_ascii_lowercase())
    }

    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.inner.shift_remove(&key.to_ascii_lowercase())
    }

    pub fn into_inner(self) -> IndexMap<String, String> {
        self.inner
    }

    pub fn as_inner(&self) -> &IndexMap<String, String> {
        &self.inner
    }
}

/// Client credentials options passed to token endpoint auth.
#[derive(Clone, Default)]
pub struct TokenEndpointClientOptions {
    pub client_id: Option<ClientIdConfig>,
    pub client_secret: Option<String>,
}

impl fmt::Debug for TokenEndpointClientOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEndpointClientOptions")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Mutable token request context passed to a custom auth hook.
pub struct TokenEndpointRequestContext<'a> {
    pub body: &'a mut FormBody,
    pub headers: &'a mut CaseInsensitiveHeaders,
    pub options: &'a TokenEndpointClientOptions,
    pub token_endpoint: &'a str,
    pub grant_type: ClientAssertionGrantType,
}

/// Custom hook customizing a token endpoint request.
pub type TokenEndpointRequestHook = Arc<
    dyn for<'a, 'b> Fn(
            &'a mut TokenEndpointRequestContext<'b>,
        ) -> BoxFuture<'a, Result<(), OAuth2Error>>
        + Send
        + Sync,
>;

/// Token endpoint client authentication method.
#[derive(Clone)]
pub enum TokenEndpointAuth {
    None,
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt {
        get_client_assertion: ClientAssertionGetter,
    },
    Custom {
        customize_request: TokenEndpointRequestHook,
    },
}

impl TokenEndpointAuth {
    pub fn method_name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::PrivateKeyJwt { .. } => "private_key_jwt",
            Self::Custom { .. } => "custom",
        }
    }
}

/// Built token endpoint request (form body + lowercase headers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedTokenRequest {
    pub body: FormBody,
    pub headers: CaseInsensitiveHeaders,
}

fn assert_complete_manual_client_assertion(body: &FormBody) -> Result<(), OAuth2Error> {
    if body.has("client_assertion") != body.has("client_assertion_type") {
        return Err(OAuth2Error::InvalidConfig(
            "client_assertion and client_assertion_type must both be provided".to_string(),
        ));
    }
    Ok(())
}

fn assert_no_client_secret(
    method: &str,
    options: &TokenEndpointClientOptions,
    body: &FormBody,
) -> Result<(), OAuth2Error> {
    let has_opt_secret = options
        .client_secret
        .as_deref()
        .is_some_and(|s| !s.is_empty());
    if has_opt_secret || body.has("client_secret") {
        return Err(OAuth2Error::InvalidConfig(format!(
            "{method} token endpoint authentication cannot be combined with clientSecret"
        )));
    }
    Ok(())
}

fn assert_client_secret<'a>(
    method: &str,
    options: &'a TokenEndpointClientOptions,
) -> Result<&'a str, OAuth2Error> {
    options
        .client_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            OAuth2Error::InvalidConfig(format!(
                "{method} token endpoint authentication requires clientSecret"
            ))
        })
}

fn assert_client_id<'a>(method: &str, client_id: Option<&'a str>) -> Result<&'a str, OAuth2Error> {
    client_id.filter(|s| !s.is_empty()).ok_or_else(|| {
        OAuth2Error::InvalidConfig(format!(
            "{method} token endpoint authentication requires clientId"
        ))
    })
}

/// Applies the selected (or default) token endpoint authentication strategy to `body` and `headers`.
pub async fn apply_token_endpoint_auth(
    body: &mut FormBody,
    headers: &mut CaseInsensitiveHeaders,
    options: &TokenEndpointClientOptions,
    token_endpoint: &str,
    grant_type: ClientAssertionGrantType,
    token_endpoint_auth: Option<&TokenEndpointAuth>,
    authentication: Option<TokenEndpointSecretAuthentication>,
) -> Result<(), OAuth2Error> {
    assert_complete_manual_client_assertion(body)?;

    let client_id = get_primary_client_id(options.client_id.as_ref());
    if body.has("client_assertion") {
        if token_endpoint_auth.is_some() {
            return Err(OAuth2Error::InvalidConfig(
                "client_assertion body parameters cannot be combined with tokenEndpointAuth"
                    .to_string(),
            ));
        }
        assert_no_client_secret("private_key_jwt", options, body)?;
        if let Some(cid) = client_id {
            body.set("client_id", cid);
        }
        return Ok(());
    }

    let default_auth;
    let auth = match token_endpoint_auth {
        Some(a) => a,
        None => {
            default_auth = if authentication == Some(TokenEndpointSecretAuthentication::Basic) {
                TokenEndpointAuth::ClientSecretBasic
            } else if options
                .client_secret
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            {
                TokenEndpointAuth::ClientSecretPost
            } else {
                TokenEndpointAuth::None
            };
            &default_auth
        }
    };

    match auth {
        TokenEndpointAuth::Custom { customize_request } => {
            let mut ctx = TokenEndpointRequestContext {
                body,
                headers,
                options,
                token_endpoint,
                grant_type,
            };
            customize_request(&mut ctx).await?;
            assert_complete_manual_client_assertion(ctx.body)?;
            Ok(())
        }
        TokenEndpointAuth::PrivateKeyJwt {
            get_client_assertion,
        } => {
            assert_no_client_secret("private_key_jwt", options, body)?;
            let cid = assert_client_id("private_key_jwt", client_id)?;
            if token_endpoint.is_empty() {
                return Err(OAuth2Error::InvalidConfig(
                    "private_key_jwt token endpoint authentication requires tokenEndpoint"
                        .to_string(),
                ));
            }
            let assertion_params = resolve_client_assertion_params(
                get_client_assertion,
                ClientAssertionContext {
                    client_id: cid.to_string(),
                    token_endpoint: token_endpoint.to_string(),
                    grant_type,
                },
            )
            .await?;
            body.set("client_id", cid);
            for (k, v) in assertion_params {
                body.set(k, v);
            }
            Ok(())
        }
        TokenEndpointAuth::None => {
            assert_no_client_secret("none", options, body)?;
            if grant_type == ClientAssertionGrantType::ClientCredentials {
                return Err(OAuth2Error::InvalidConfig(
                    "none token endpoint authentication cannot be used with client_credentials grant"
                        .to_string(),
                ));
            }
            let cid = assert_client_id("none", client_id)?;
            body.set("client_id", cid);
            Ok(())
        }
        TokenEndpointAuth::ClientSecretBasic => {
            if body.has("client_secret") {
                return Err(OAuth2Error::InvalidConfig(
                    "client_secret_basic token endpoint authentication cannot be combined with client_secret body parameters".to_string(),
                ));
            }
            let secret = assert_client_secret("client_secret_basic", options)?;
            let cid = assert_client_id("client_secret_basic", client_id)?;
            headers.set("authorization", encode_basic_credentials(cid, secret));
            Ok(())
        }
        TokenEndpointAuth::ClientSecretPost => {
            let require_secret = matches!(
                token_endpoint_auth,
                Some(TokenEndpointAuth::ClientSecretPost)
            );
            if require_secret {
                assert_client_secret("client_secret_post", options)?;
            }
            if let Some(secret) = options.client_secret.as_deref().filter(|s| !s.is_empty()) {
                let cid = assert_client_id("client_secret_post", client_id)?;
                body.set("client_id", cid);
                body.set("client_secret", secret);
            }
            Ok(())
        }
    }
}

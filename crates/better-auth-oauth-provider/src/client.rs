//! Client plugins.
//!
//! The pages of an authorization request carry it as a signed query. Requests
//! from those pages must send the query along, so that the server can continue
//! the authorization afterwards.

use std::sync::Arc;

use better_auth_client::transport::{ClientTransport, ReqwestTransport};
use better_auth_client::{BetterAuthClientPlugin, ClientEnvironment, ClientError, ClientOptions};
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response};
use serde_json::Value;

use crate::signed_query::build_signed_oauth_query;
use crate::utils::params::SearchParams;

/// Reads the query of the current page, such as `?client_id=…&sig=…`.
pub type PageQueryFn = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// Adds the signed query of a page to the body of a request.
///
/// `GET` and `DELETE` requests, bodies that are neither forms nor JSON
/// objects, and bodies with their own `oauth_query` stay the same.
pub fn add_oauth_query(request: &mut Request<Bytes>, page_query: &str) {
    if matches!(*request.method(), Method::GET | Method::DELETE) {
        return;
    }
    let Some(oauth_query) = build_signed_oauth_query(page_query) else {
        return;
    };
    let media_type = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|media_type| media_type.trim().to_ascii_lowercase())
        .filter(|media_type| !media_type.is_empty());
    let body = match media_type.as_deref() {
        Some("application/x-www-form-urlencoded") => {
            let Ok(text) = std::str::from_utf8(request.body()) else {
                return;
            };
            let mut params = SearchParams::parse(text);
            if params.get("oauth_query").is_some_and(|q| !q.is_empty()) {
                return;
            }
            params.set("oauth_query", oauth_query);
            params.to_string()
        }
        None | Some("application/json") => {
            let text: &[u8] = match request.body().as_ref() {
                [] => b"{}",
                body => body,
            };
            let Ok(Value::Object(mut body)) = serde_json::from_slice(text) else {
                return;
            };
            let has_query = match body.get("oauth_query") {
                None | Some(Value::Null | Value::Bool(false)) => false,
                Some(Value::String(query)) => !query.is_empty(),
                Some(_) => true,
            };
            if has_query {
                return;
            }
            body.insert("oauth_query".into(), oauth_query.into());
            if media_type.is_none() {
                let json = HeaderValue::from_static("application/json");
                request.headers_mut().insert(CONTENT_TYPE, json);
            }
            Value::Object(body).to_string()
        }
        Some(_) => return,
    };
    if request.headers().contains_key(CONTENT_LENGTH) {
        let length = HeaderValue::from(body.len());
        request.headers_mut().insert(CONTENT_LENGTH, length);
    }
    *request.body_mut() = body.into();
}

/// Sends the signed query of the current page with every request.
pub struct SignedQueryTransport {
    inner: Arc<dyn ClientTransport>,
    page_query: PageQueryFn,
}

impl SignedQueryTransport {
    /// Wraps the transport of a client.
    pub fn new(inner: Arc<dyn ClientTransport>, page_query: PageQueryFn) -> Self {
        Self { inner, page_query }
    }
}

#[async_trait::async_trait]
impl ClientTransport for SignedQueryTransport {
    async fn send(&self, mut request: Request<Bytes>) -> Result<Response<Bytes>, ClientError> {
        if let Some(query) = (self.page_query)() {
            add_oauth_query(&mut request, &query);
        }
        self.inner.send(request).await
    }
}

/// Adds the provider plugin to the options of a client, and sends the signed
/// query of the current page with its requests.
///
/// Set the transport and the environment of the client before this. Without a
/// transport, the default one of the environment is used.
///
/// ```
/// use std::sync::Arc;
///
/// use better_auth_client::ClientOptions;
/// use better_auth_oauth_provider::client::with_oauth_provider;
///
/// let options = ClientOptions::new().base_url("https://auth.example.com");
/// let page_query = Arc::new(|| Some("?client_id=app&sig=signature".to_owned()));
/// let options = with_oauth_provider(options, page_query);
/// assert_eq!(options.plugins.len(), 1);
/// ```
#[must_use]
pub fn with_oauth_provider(options: ClientOptions, page_query: PageQueryFn) -> ClientOptions {
    let is_server = options
        .environment
        .as_ref()
        .is_some_and(ClientEnvironment::is_server);
    let inner = options.transport.clone().unwrap_or_else(|| {
        Arc::new(if is_server {
            ReqwestTransport::new_ssr()
        } else {
            ReqwestTransport::new()
        })
    });
    options
        .transport(SignedQueryTransport::new(inner, page_query))
        .plugin(OAuthProviderClient)
}

/// The client side of the provider plugin.
///
/// Client plugins cannot change a request, so use [`with_oauth_provider`],
/// which also wraps the transport of the client in a [`SignedQueryTransport`].
#[derive(Debug, Clone, Copy, Default)]
pub struct OAuthProviderClient;

/// Creates the client side of the provider plugin.
pub fn oauth_provider_client() -> OAuthProviderClient {
    OAuthProviderClient
}

impl BetterAuthClientPlugin for OAuthProviderClient {
    fn id(&self) -> &str {
        "oauth-provider-client"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }
}

/// The client side of the device authorization plugin.
#[derive(Debug, Clone, Copy, Default)]
pub struct OAuthDeviceAuthorizationClient;

/// Creates the client side of the device authorization plugin.
pub fn oauth_device_authorization_client() -> OAuthDeviceAuthorizationClient {
    OAuthDeviceAuthorizationClient
}

impl BetterAuthClientPlugin for OAuthDeviceAuthorizationClient {
    fn id(&self) -> &str {
        "device-authorization"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn path_methods(&self) -> indexmap::IndexMap<String, Method> {
        [
            ("/device/code", Method::POST),
            ("/device/token", Method::POST),
            ("/device", Method::GET),
            ("/device/approve", Method::POST),
            ("/device/deny", Method::POST),
        ]
        .into_iter()
        .map(|(path, method)| (path.to_owned(), method))
        .collect()
    }
}

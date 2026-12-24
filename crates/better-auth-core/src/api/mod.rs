//! Declaring endpoints.

use std::future::Future;
use std::sync::Arc;

use http::header::{CACHE_CONTROL, PRAGMA};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::context::{AuthEndpointContext, run_with_endpoint_context};
use crate::error::{Error, Result};
use crate::types::{
    AsyncCallback, AuthMiddleware, EndpointDef, EndpointMetadata, EndpointResponse, EndpointScope,
    HttpMethod,
};

/// Response headers that forbid proxies, CDNs, and browsers to cache a
/// response. Responses that carry credentials, such as tokens and client
/// secrets, must have them.
///
/// Set [`EndpointMetadata::no_store`] to have [`create_auth_endpoint`] apply
/// them to the response of the handler and to its errors. Requests rejected
/// before the handler runs do not get them, as they carry no credentials. Use
/// [`apply_no_store_headers`] for a hand-built response.
///
/// See <https://datatracker.ietf.org/doc/html/rfc6749#section-5.1>.
pub const NO_STORE_HEADERS: [(HeaderName, HeaderValue); 2] = [
    (CACHE_CONTROL, HeaderValue::from_static("no-store")),
    (PRAGMA, HeaderValue::from_static("no-cache")),
];

/// Metadata of an endpoint to leave out of the generated client.
pub const HIDE_METADATA: EndpointMetadata = EndpointMetadata {
    no_store: false,
    server_only: false,
    scope: Some(EndpointScope::Server),
    openapi: None,
    allowed_media_types: Vec::new(),
};

/// Sets [`NO_STORE_HEADERS`], replacing earlier values.
pub fn apply_no_store_headers(headers: &mut HeaderMap) {
    for (name, value) in NO_STORE_HEADERS {
        headers.insert(name, value);
    }
}

/// How an endpoint is declared.
#[derive(Debug, Clone, Default)]
pub struct EndpointOptions {
    /// The accepted methods.
    pub methods: Vec<HttpMethod>,
    /// The operation id in the OpenAPI schema.
    pub operation_id: Option<String>,
    /// Further properties.
    pub metadata: EndpointMetadata,
    /// Middlewares that run before the handler.
    pub middlewares: Vec<AuthMiddleware>,
}

impl EndpointOptions {
    /// Declares an endpoint for one method.
    pub fn new(method: HttpMethod) -> Self {
        Self {
            methods: vec![method],
            ..Default::default()
        }
    }

    /// Sets the metadata.
    #[must_use]
    pub fn metadata(mut self, metadata: EndpointMetadata) -> Self {
        self.metadata = metadata;
        self
    }
}

/// Declares an endpoint.
///
/// The handler runs with its context available through
/// [`current_endpoint_context`](crate::context::current_endpoint_context). When
/// it fails with an API error, the headers set so far are attached to the error
/// so that the response still carries them.
///
/// ```
/// use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
/// use better_auth_core::types::HttpMethod;
/// use serde_json::json;
///
/// let endpoint = create_auth_endpoint(
///     "/ok",
///     EndpointOptions::new(HttpMethod::Get),
///     |_context| async { Ok(json!({ "ok": true })) },
/// );
/// assert_eq!(endpoint.path.as_deref(), Some("/ok"));
/// ```
pub fn create_auth_endpoint<F, Fut, R>(
    path: impl Into<String>,
    options: EndpointOptions,
    handler: F,
) -> EndpointDef
where
    F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R>> + Send + 'static,
    R: Into<EndpointResponse> + 'static,
{
    define(Some(path.into()), options, handler)
}

/// Declares an endpoint that only server code can call.
///
/// It has no path, is never registered on the HTTP router, and does not appear
/// in the OpenAPI schema. [`EndpointMetadata::server_only`] is set as well, so
/// the endpoint stays off the router even if it is given a path by mistake.
pub fn create_server_only_endpoint<F, Fut, R>(
    mut options: EndpointOptions,
    handler: F,
) -> EndpointDef
where
    F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R>> + Send + 'static,
    R: Into<EndpointResponse> + 'static,
{
    options.metadata.server_only = true;
    define(None, options, handler)
}

fn define<F, Fut, R>(path: Option<String>, options: EndpointOptions, handler: F) -> EndpointDef
where
    F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<R>> + Send + 'static,
    R: Into<EndpointResponse> + 'static,
{
    let no_store = options.metadata.no_store;
    let handler = Arc::new(handler);
    let handler = move |context: Arc<AuthEndpointContext>| {
        if no_store {
            for (name, value) in NO_STORE_HEADERS {
                context.set_header(name, value);
            }
        }
        // Called inside of the async block, so that the handler function
        // itself also sees the endpoint context.
        let call = {
            let handler = handler.clone();
            let context = context.clone();
            async move { handler(context).await }
        };
        async move {
            match run_with_endpoint_context(context.clone(), call).await {
                Ok(response) => Ok(response.into()),
                Err(error) => Err(attach_response_headers(error, &context)),
            }
        }
    };
    EndpointDef {
        path,
        methods: options.methods,
        operation_id: options.operation_id,
        metadata: options.metadata,
        middlewares: options.middlewares,
        handler: AsyncCallback::from_async(handler),
    }
}

fn attach_response_headers(error: Error, context: &AuthEndpointContext) -> Error {
    let Some(api_error) = error.as_api_error() else {
        return error;
    };
    let mut api_error = api_error.clone();
    api_error.response_headers = Some(Box::new(context.response_headers()));
    api_error.into()
}

#[cfg(test)]
mod tests {
    //! The `no-store` cases are ported from
    //! `packages/core/src/api/no-store.test.ts`.

    use http::StatusCode;
    use serde_json::json;

    use super::*;
    use crate::context::current_endpoint_context;
    use crate::error::ApiError;
    use crate::test_utils::endpoint_context;

    fn no_store() -> EndpointOptions {
        EndpointOptions::new(HttpMethod::Get).metadata(EndpointMetadata {
            no_store: true,
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn applies_the_no_store_headers_to_a_successful_response() {
        let endpoint = create_auth_endpoint("/no-store-success", no_store(), |_| async {
            Ok(json!({ "ok": true }))
        });
        let context = endpoint_context();
        let response = (endpoint.handler)(context.clone()).await.unwrap();
        assert!(matches!(response, EndpointResponse::Json(body) if body == json!({ "ok": true })));
        let headers = context.response_headers();
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["pragma"], "no-cache");
    }

    #[tokio::test]
    async fn attaches_the_no_store_headers_to_a_returned_error() {
        let endpoint = create_auth_endpoint("/no-store-error", no_store(), |_| async {
            let body = json!({ "error": "nope" });
            Err::<EndpointResponse, _>(
                ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)).into(),
            )
        });
        let error = (endpoint.handler)(endpoint_context()).await.unwrap_err();
        let headers = error.as_api_error().unwrap().response_headers.as_ref();
        assert_eq!(headers.unwrap()["cache-control"], "no-store");
        assert_eq!(headers.unwrap()["pragma"], "no-cache");
    }

    #[tokio::test]
    async fn leaves_responses_untouched_without_the_flag() {
        let endpoint =
            create_auth_endpoint("/plain", EndpointOptions::new(HttpMethod::Get), |_| async {
                Ok(json!({ "ok": true }))
            });
        let context = endpoint_context();
        (endpoint.handler)(context.clone()).await.unwrap();
        assert!(context.response_headers().get("cache-control").is_none());
    }

    #[tokio::test]
    async fn runs_server_only_endpoints_in_their_context() {
        let endpoint =
            create_server_only_endpoint(EndpointOptions::default(), |context| async move {
                let is_current = Arc::ptr_eq(&current_endpoint_context()?, &context);
                Ok(json!(is_current))
            });
        assert!(endpoint.path.is_none());
        assert!(endpoint.metadata.server_only);
        let response = (endpoint.handler)(endpoint_context()).await.unwrap();
        assert!(matches!(response, EndpointResponse::Json(body) if body == json!(true)));
    }

    #[test]
    fn applies_the_headers_to_a_header_map() {
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
        apply_no_store_headers(&mut headers);
        assert_eq!(headers.get_all(CACHE_CONTROL).iter().count(), 1);
        assert_eq!(headers[CACHE_CONTROL], "no-store");
    }
}

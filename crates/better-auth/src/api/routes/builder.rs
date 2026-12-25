//! Declares the endpoints of the core.

use std::sync::Arc;

use better_auth_core::api::{
    EndpointOptions, HIDE_METADATA, create_auth_endpoint, create_server_only_endpoint,
};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, RawError, Result};
use better_auth_core::types::{
    AuthMiddleware, EndpointDef, EndpointResponse, EndpointScope, HttpMethod, SessionWithUser,
};
use http::StatusCode;
use serde_json::{Value, json};

use crate::api::validation::Input;

pub(crate) type Ctx = Arc<AuthEndpointContext>;

/// An endpoint in the making.
pub(crate) struct Route {
    /// Absent for endpoints that only the server can call.
    path: Option<&'static str>,
    options: EndpointOptions,
}

impl Route {
    pub(crate) fn new(path: &'static str, methods: &[HttpMethod]) -> Self {
        let options = EndpointOptions {
            methods: methods.to_vec(),
            ..Default::default()
        };
        Self {
            path: Some(path),
            options,
        }
    }

    /// An endpoint without a path, which only the server can call.
    pub(crate) fn server_only() -> Self {
        Self {
            path: None,
            ..Self::new("", &[HttpMethod::Post])
        }
    }

    pub(crate) fn get(path: &'static str) -> Self {
        Self::new(path, &[HttpMethod::Get])
    }

    pub(crate) fn post(path: &'static str) -> Self {
        Self::new(path, &[HttpMethod::Post])
    }

    /// Sets the operation id.
    pub(crate) fn operation(mut self, id: &str) -> Self {
        self.options.operation_id = Some(id.to_owned());
        self
    }

    /// Describes the endpoint in the OpenAPI schema.
    pub(crate) fn describe(mut self, description: &str) -> Self {
        let mut openapi = json!({ "description": description });
        if let Some(id) = &self.options.operation_id {
            openapi["operationId"] = id.as_str().into();
        }
        self.options.metadata.openapi = Some(openapi);
        self
    }

    /// Leaves the endpoint out of the generated client.
    pub(crate) fn hidden(mut self) -> Self {
        self.options.metadata.scope = HIDE_METADATA.scope;
        self
    }

    /// Marks an endpoint meant for servers.
    pub(crate) fn for_servers(mut self) -> Self {
        self.options.metadata.scope = Some(EndpointScope::Server);
        self
    }

    pub(crate) fn media_types(mut self, types: &[&str]) -> Self {
        let types = types.iter().map(|&media_type| media_type.to_owned());
        self.options.metadata.allowed_media_types = types.collect();
        self
    }

    /// Checks the input. This must come before middlewares that use it.
    pub(crate) fn input(self, input: Input) -> Self {
        self.with(input.into_middleware())
    }

    pub(crate) fn with(mut self, middleware: AuthMiddleware) -> Self {
        self.options.middlewares.push(middleware);
        self
    }

    pub(crate) fn handle<F, Fut, R>(self, handler: F) -> EndpointDef
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
        R: Into<EndpointResponse> + 'static,
    {
        match self.path {
            Some(path) => create_auth_endpoint(path, self.options, handler),
            None => create_server_only_endpoint(self.options, handler),
        }
    }
}

/// An error with a code of the core.
pub(crate) fn fail(status: StatusCode, error: RawError) -> Error {
    ApiError::from(status, error).into()
}

pub(crate) fn bad_request(error: RawError) -> Error {
    fail(StatusCode::BAD_REQUEST, error)
}

/// An error with a code that is not among those of the core.
pub(crate) fn fail_with(status: StatusCode, code: &str, message: &str) -> Error {
    let body = json!({ "message": message, "code": code });
    ApiError::from_status(status, Some(body)).into()
}

pub(crate) fn unauthorized() -> Error {
    fail_with(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "Unauthorized")
}

/// An error that sends the browser to `url`.
pub(crate) fn redirect(ctx: &AuthEndpointContext, url: &str) -> Error {
    match http::HeaderValue::try_from(url) {
        Ok(url) => {
            ctx.set_header(http::header::LOCATION, url.clone());
            let headers = [(http::header::LOCATION, url)].into_iter().collect();
            ApiError::from_status(StatusCode::FOUND, None)
                .with_headers(headers)
                .into()
        }
        Err(_) => bad_request(BASE_ERROR_CODES.INVALID_CALLBACK_URL),
    }
}

/// A non-empty string in the body.
pub(crate) fn body_str<'a>(ctx: &'a AuthEndpointContext, name: &str) -> Option<&'a str> {
    let value = ctx.body.get(name)?.as_str()?;
    (!value.is_empty()).then_some(value)
}

/// A flag in the body.
pub(crate) fn body_flag(ctx: &AuthEndpointContext, name: &str) -> Option<bool> {
    ctx.body.get(name)?.as_bool()
}

/// A non-empty string in the query.
pub(crate) fn query_str<'a>(ctx: &'a AuthEndpointContext, name: &str) -> Option<&'a str> {
    let value = ctx.query.get(name).and_then(Value::as_str)?;
    (!value.is_empty()).then_some(value)
}

/// The session a session middleware looked up.
pub(crate) fn require_session(ctx: &AuthEndpointContext) -> Result<SessionWithUser> {
    ctx.session().ok_or_else(unauthorized)
}

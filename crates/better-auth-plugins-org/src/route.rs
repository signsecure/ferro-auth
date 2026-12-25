//! Declares the endpoints of the plugins.

use std::sync::Arc;

use better_auth::api::routes::session::request_only_session_middleware;
use better_auth::api::{EndpointOptions, create_auth_endpoint, create_server_only_endpoint};
use better_auth_access::Subset;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::adapter::{Operator, SortBy, SortDirection};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, Error, RawError, Result};
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, EndpointDef, EndpointResponse, HookEndpointContext, HttpMethod,
    InternalAdapter, MiddlewareOutcome, Session, SessionWithUser, User,
};
use chrono::{DateTime, Duration, Utc};
use http::StatusCode;
use serde_json::{Value, json};

use crate::validation::Input;

pub(crate) type Ctx = Arc<AuthEndpointContext>;

/// An endpoint in the making.
pub(crate) struct Route {
    /// Absent for endpoints that only the server can call.
    path: Option<&'static str>,
    options: EndpointOptions,
}

impl Route {
    fn new(path: Option<&'static str>, method: HttpMethod) -> Self {
        Self {
            path,
            options: EndpointOptions::new(method),
        }
    }

    /// An endpoint without a path, which only the server can call.
    pub(crate) fn server_only() -> Self {
        Self::new(None, HttpMethod::Post)
    }

    pub(crate) fn get(path: &'static str) -> Self {
        Self::new(Some(path), HttpMethod::Get)
    }

    pub(crate) fn post(path: &'static str) -> Self {
        Self::new(Some(path), HttpMethod::Post)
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

    /// Checks the input. This must come before middlewares that use it.
    pub(crate) fn input(self, input: Input) -> Self {
        self.with(input.into_middleware())
    }

    pub(crate) fn with(mut self, middleware: AuthMiddleware) -> Self {
        self.options.middlewares.push(middleware);
        self
    }

    /// Sets the handler. Its future lives on the heap, since those of plugins
    /// are large enough to overflow small stacks.
    pub(crate) fn handle<F, Fut, R>(self, handler: F) -> EndpointDef
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R>> + Send + 'static,
        R: Into<EndpointResponse> + 'static,
    {
        let handler = move |ctx| Box::pin(handler(ctx));
        match self.path {
            Some(path) => create_auth_endpoint(path, self.options, handler),
            None => create_server_only_endpoint(self.options, handler),
        }
    }
}

/// An error with a code.
pub(crate) fn fail(status: StatusCode, error: RawError) -> Error {
    ApiError::from(status, error).into()
}

pub(crate) fn bad_request(error: RawError) -> Error {
    fail(StatusCode::BAD_REQUEST, error)
}

pub(crate) fn forbidden(error: RawError) -> Error {
    fail(StatusCode::FORBIDDEN, error)
}

/// An error with a message, whose code derives from it.
pub(crate) fn fail_with(status: StatusCode, message: &str) -> Error {
    let code = message.to_uppercase().replace(' ', "_");
    let code: String = code
        .chars()
        .filter(|char| matches!(char, 'A'..='Z' | '0'..='9' | '_'))
        .collect();
    let body = json!({ "code": code, "message": message });
    ApiError::from_status(status, Some(body)).into()
}

/// An error with nothing but a status.
pub(crate) fn fail_status(status: StatusCode) -> Error {
    ApiError::from_status(status, None).into()
}

pub(crate) fn unauthorized() -> Error {
    let body = json!({ "message": "Unauthorized", "code": "UNAUTHORIZED" });
    ApiError::from_status(StatusCode::UNAUTHORIZED, Some(body)).into()
}

/// A middleware that only checks a call.
pub(crate) fn middleware<F, Fut>(check: F) -> AuthMiddleware
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    AsyncCallback::from_async(move |ctx: HookEndpointContext| {
        let check = Box::pin(check(ctx.endpoint));
        async move {
            check.await?;
            Ok(MiddlewareOutcome::Continue)
        }
    })
}

/// Whether a call was made on behalf of a client. Server code makes others by
/// passing neither a request nor headers. Empty headers count as passed.
pub(crate) async fn is_from_client(ctx: &Ctx) -> bool {
    if ctx.request.is_some() || !ctx.headers.is_empty() {
        return true;
    }
    // Only the core knows whether empty headers were passed. This middleware
    // of it then fails, since there cannot be a session without a cookie.
    let probe = HookEndpointContext {
        endpoint: Arc::new(AuthEndpointContext::new(ctx.context.clone())),
        returned: None,
        response_headers: None,
    };
    request_only_session_middleware()(probe).await.is_err()
}

/// A non-empty string in the body.
pub(crate) fn body_str<'a>(ctx: &'a AuthEndpointContext, name: &str) -> Option<&'a str> {
    text(ctx.body.get(name))
}

/// A non-empty string in the query.
pub(crate) fn query_str<'a>(ctx: &'a AuthEndpointContext, name: &str) -> Option<&'a str> {
    text(ctx.query.get(name))
}

/// A string in the body that the validation requires. It may be empty.
pub(crate) fn required_str<'a>(ctx: &'a AuthEndpointContext, name: &str) -> &'a str {
    let value = ctx.body.get(name).and_then(Value::as_str);
    value.unwrap_or_default()
}

/// A non-empty string.
pub(crate) fn text(value: Option<&Value>) -> Option<&str> {
    value?.as_str().filter(|text| !text.is_empty())
}

/// A number that may be text. Zero and other text count as absent.
pub(crate) fn query_number(ctx: &AuthEndpointContext, name: &str) -> Option<u64> {
    let value = ctx.query.get(name)?;
    let number = match value {
        Value::String(text) => text.trim().parse::<f64>().ok(),
        value => value.as_f64(),
    };
    let number = number.filter(|number| number.is_finite() && *number >= 1.0)?;
    Some(number as u64)
}

/// The operator a query names.
pub(crate) fn query_operator(
    ctx: &AuthEndpointContext,
    name: &str,
    default: Operator,
) -> Result<Operator> {
    match query_str(ctx, name) {
        Some(operator) => Ok(serde_json::from_value(operator.into())?),
        None => Ok(default),
    }
}

/// How a query asks for the results to be sorted.
pub(crate) fn query_sort(ctx: &AuthEndpointContext) -> Option<SortBy> {
    let is_descending = query_str(ctx, "sortDirection") == Some("desc");
    query_str(ctx, "sortBy").map(|field| SortBy {
        field: field.to_owned(),
        direction: if is_descending {
            SortDirection::Desc
        } else {
            SortDirection::Asc
        },
    })
}

/// What a body asks to be permitted.
pub(crate) fn permissions_in(ctx: &AuthEndpointContext) -> Result<Option<Subset>> {
    let permissions = ctx.body.get("permissions").filter(|it| !it.is_null());
    let permissions = permissions.map(|it| serde_json::from_value(it.clone()));
    Ok(permissions.transpose()?)
}

/// The internal adapter of a call.
pub(crate) fn internal(ctx: &AuthEndpointContext) -> Result<&Arc<dyn InternalAdapter>> {
    ctx.context.require_internal_adapter()
}

/// The session a session middleware looked up.
pub(crate) fn require_session(ctx: &AuthEndpointContext) -> Result<SessionWithUser> {
    ctx.session().ok_or_else(unauthorized)
}

/// A non-empty string among the additional fields of a session.
pub(crate) fn session_field<'a>(session: &'a Session, name: &str) -> Option<&'a str> {
    text(session.additional_fields.get(name))
}

/// A non-empty string among the additional fields of a user.
pub(crate) fn user_field<'a>(user: &'a User, name: &str) -> Option<&'a str> {
    text(user.additional_fields.get(name))
}

pub(crate) fn to_json(record: DbRecord) -> Value {
    DbValue::Object(record).into()
}

pub(crate) fn list_to_json<R: Into<DbRecord>>(records: Vec<R>) -> Value {
    let records = records.into_iter().map(|record| to_json(record.into()));
    Value::Array(records.collect())
}

/// The keys and values of a JSON object.
pub(crate) fn from_json(value: Value) -> DbRecord {
    match DbValue::from(value) {
        DbValue::Object(record) => record,
        _ => DbRecord::new(),
    }
}

/// Now, with the precision that is stored.
pub(crate) fn now() -> DateTime<Utc> {
    let now = Utc::now();
    DateTime::from_timestamp_millis(now.timestamp_millis()).unwrap_or(now)
}

pub(crate) fn in_seconds(seconds: i64) -> DateTime<Utc> {
    now() + Duration::seconds(seconds)
}

/// The value an after hook sees, if the endpoint succeeded.
pub(crate) fn returned_json(ctx: &HookEndpointContext) -> Option<Value> {
    match ctx.returned.as_ref()?.as_ref().ok()? {
        EndpointResponse::Json(value) => Some(value.clone()),
        EndpointResponse::Response(response) if response.status() == StatusCode::OK => {
            serde_json::from_slice(response.body()).ok()
        }
        EndpointResponse::Response(_) => None,
    }
}

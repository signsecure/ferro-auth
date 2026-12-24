//! Span attribute keys.
//!
//! The first four are stable OpenTelemetry semantic conventions, kept here so
//! the crate does not depend on the full registry for four constants.

/// Database collection accessed by the operation.
pub const ATTR_DB_COLLECTION_NAME: &str = "db.collection.name";

/// Database operation performed by the span.
pub const ATTR_DB_OPERATION_NAME: &str = "db.operation.name";

/// HTTP response status code.
pub const ATTR_HTTP_RESPONSE_STATUS_CODE: &str = "http.response.status_code";

/// Matched HTTP route template.
pub const ATTR_HTTP_ROUTE: &str = "http.route";

/// Operation identifier, such as `getSession`: the endpoint's operation id
/// when set, otherwise the endpoint key.
pub const ATTR_OPERATION_ID: &str = "better_auth.operation_id";

/// Hook type, such as `before`, `after`, or `create.before`.
pub const ATTR_HOOK_TYPE: &str = "better_auth.hook.type";

/// Execution context, such as `user` or `plugin:id`.
pub const ATTR_CONTEXT: &str = "better_auth.context";

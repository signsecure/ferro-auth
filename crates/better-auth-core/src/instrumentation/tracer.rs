use std::error::Error as StdError;
use std::future::Future;
use std::sync::{Arc, LazyLock, RwLock};

use super::{ATTR_HTTP_RESPONSE_STATUS_CODE, NoopTracerProvider};
use crate::VERSION;
use crate::async_hooks::AsyncLocalStorage;
use crate::error::api_error_of;
use crate::types::BetterAuthOptions;

/// The instrumentation scope of every Better Auth span.
pub const INSTRUMENTATION_SCOPE: &str = "better-auth";

/// A span attribute value.
#[derive(Debug, Clone, PartialEq)]
pub enum AttributeValue {
    /// A string.
    String(String),
    /// An integer.
    Int(i64),
    /// A floating point number.
    Float(f64),
    /// A boolean.
    Bool(bool),
}

impl From<&str> for AttributeValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<String> for AttributeValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<i64> for AttributeValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<f64> for AttributeValue {
    fn from(value: f64) -> Self {
        Self::Float(value)
    }
}

impl From<bool> for AttributeValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

/// The attributes a span starts with.
pub type Attributes = Vec<(&'static str, AttributeValue)>;

/// The outcome of a span.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SpanStatus {
    /// No outcome was recorded.
    #[default]
    Unset,
    /// The operation is known to have succeeded.
    Ok,
    /// The operation failed.
    Error {
        /// Why it failed.
        message: String,
    },
}

impl SpanStatus {
    /// The numeric OpenTelemetry status code.
    pub const fn code(&self) -> u8 {
        match self {
            Self::Unset => 0,
            Self::Ok => 1,
            Self::Error { .. } => 2,
        }
    }
}

/// A single traced operation.
pub trait Span: Send + Sync {
    /// Sets an attribute.
    fn set_attribute(&self, key: &str, value: AttributeValue);
    /// Sets the outcome.
    fn set_status(&self, status: SpanStatus);
    /// Records an error that occurred during the span.
    fn record_exception(&self, error: &(dyn StdError + 'static));
    /// Renames the span.
    fn update_name(&self, name: &str);
    /// Completes the span.
    fn end(&self);
}

/// Creates spans.
pub trait Tracer: Send + Sync {
    /// Starts a span under `parent`, or at the root of a trace.
    fn start_span(
        &self,
        name: &str,
        attributes: Attributes,
        parent: Option<Arc<dyn Span>>,
    ) -> Arc<dyn Span>;
}

/// Creates tracers for instrumentation scopes.
pub trait TracerProvider: Send + Sync {
    /// Returns a tracer for a library and its version.
    fn tracer(&self, scope: &str, version: &str) -> Arc<dyn Tracer>;
}

static PROVIDER: LazyLock<RwLock<Arc<dyn TracerProvider>>> =
    LazyLock::new(|| RwLock::new(Arc::new(NoopTracerProvider)));

/// Sized wrapper, since a storage cannot hold a trait object directly.
struct ActiveSpan(Arc<dyn Span>);

static ACTIVE_SPAN: AsyncLocalStorage<ActiveSpan> = AsyncLocalStorage::new();

/// Installs the provider that receives Better Auth spans.
pub fn set_tracer_provider(provider: Arc<dyn TracerProvider>) {
    *PROVIDER
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = provider;
}

/// The installed provider.
pub fn tracer_provider() -> Arc<dyn TracerProvider> {
    PROVIDER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// The innermost span the current task runs in.
pub fn active_span() -> Option<Arc<dyn Span>> {
    ACTIVE_SPAN.get_store().map(|span| span.0.clone())
}

/// Ends its span when dropped, so a cancelled operation does not leave one open.
struct SpanGuard(Arc<dyn Span>);

impl SpanGuard {
    fn start(name: &str, attributes: Attributes) -> Self {
        let tracer = tracer_provider().tracer(INSTRUMENTATION_SCOPE, VERSION);
        Self(tracer.start_span(name, attributes, active_span()))
    }

    fn record_error(&self, error: &(dyn StdError + 'static)) {
        // Redirects travel as errors for flow control and are not failures.
        if let Some(api) = api_error_of(error).filter(|api| api.is_redirect()) {
            self.0.set_attribute(
                ATTR_HTTP_RESPONSE_STATUS_CODE,
                i64::from(api.status_code()).into(),
            );
            self.0.set_status(SpanStatus::Ok);
        } else {
            self.0.record_exception(error);
            self.0.set_status(SpanStatus::Error {
                message: error.to_string(),
            });
        }
    }
}

impl Drop for SpanGuard {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// Awaits a future inside a span named `name`.
///
/// The span ends when the future completes or is dropped. An error is recorded
/// on it, except for redirects, which Better Auth returns for flow control.
pub async fn with_span<T, E, F>(name: &str, attributes: Attributes, future: F) -> Result<T, E>
where
    E: StdError + 'static,
    F: Future<Output = Result<T, E>>,
{
    let span = SpanGuard::start(name, attributes);
    let result = ACTIVE_SPAN
        .run(Arc::new(ActiveSpan(span.0.clone())), future)
        .await;
    if let Err(error) = &result {
        span.record_error(error);
    }
    result
}

/// Runs a closure inside a span. See [`with_span`].
pub fn with_span_sync<T, E>(
    name: &str,
    attributes: Attributes,
    f: impl FnOnce() -> Result<T, E>,
) -> Result<T, E>
where
    E: StdError + 'static,
{
    let span = SpanGuard::start(name, attributes);
    let result = ACTIVE_SPAN.run_sync(Arc::new(ActiveSpan(span.0.clone())), f);
    if let Err(error) = &result {
        span.record_error(error);
    }
    result
}

/// Runs operations in spans, or without them when an auth instance has
/// instrumentation turned off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanRunner {
    enabled: bool,
}

impl SpanRunner {
    /// Whether operations are traced.
    pub const fn is_enabled(self) -> bool {
        self.enabled
    }

    /// Awaits a future, in a span when instrumentation is enabled.
    pub async fn run<T, E, F>(self, name: &str, attributes: Attributes, future: F) -> Result<T, E>
    where
        E: StdError + 'static,
        F: Future<Output = Result<T, E>>,
    {
        if self.enabled {
            with_span(name, attributes, future).await
        } else {
            future.await
        }
    }

    /// Runs a closure, in a span when instrumentation is enabled.
    pub fn run_sync<T, E: StdError + 'static>(
        self,
        name: &str,
        attributes: Attributes,
        f: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        if self.enabled {
            with_span_sync(name, attributes, f)
        } else {
            f()
        }
    }
}

/// Selects the span runner of an auth instance.
pub fn create_with_span(options: &BetterAuthOptions) -> SpanRunner {
    SpanRunner {
        enabled: options.experimental.instrumentation.enabled != Some(false),
    }
}

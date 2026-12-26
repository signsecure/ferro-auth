use std::future::Future;
use std::sync::Arc;

use super::{AttributeValue, Attributes, Span, SpanStatus, Tracer, TracerProvider};

/// A span that records nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopSpan;

impl Span for NoopSpan {
    fn set_attribute(&self, _key: &str, _value: AttributeValue) {}
    fn set_status(&self, _status: SpanStatus) {}
    fn record_exception(&self, _error: &(dyn std::error::Error + 'static)) {}
    fn update_name(&self, _name: &str) {}
    fn end(&self) {}
}

/// A tracer whose spans record nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopTracer;

impl Tracer for NoopTracer {
    fn start_span(
        &self,
        _name: &str,
        _attributes: Attributes,
        _parent: Option<Arc<dyn Span>>,
    ) -> Arc<dyn Span> {
        Arc::new(NoopSpan)
    }
}

/// The provider in place until another one is installed.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopTracerProvider;

impl TracerProvider for NoopTracerProvider {
    fn tracer(&self, _scope: &str, _version: &str) -> Arc<dyn Tracer> {
        Arc::new(NoopTracer)
    }
}

/// Runs a closure without creating a span. See [`noop_with_span`].
pub fn noop_with_span_sync<T>(_name: &str, _attributes: Attributes, f: impl FnOnce() -> T) -> T {
    f()
}

/// Awaits a future without creating a span.
pub async fn noop_with_span<F: Future>(
    _name: &str,
    _attributes: Attributes,
    future: F,
) -> F::Output {
    future.await
}

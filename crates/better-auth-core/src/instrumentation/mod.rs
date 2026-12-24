//! Tracing for Better Auth operations.
//!
//! Spans go to the globally installed [`TracerProvider`], which does nothing
//! until [`set_tracer_provider`] is called. The traits mirror the parts of the
//! OpenTelemetry API that Better Auth uses, so bridging to an OpenTelemetry SDK
//! takes a few lines and applications without one pay nothing.

mod attributes;
mod noop;
mod tracer;

#[cfg(test)]
mod tests;

pub use attributes::*;
pub use noop::{NoopSpan, NoopTracer, NoopTracerProvider, noop_with_span, noop_with_span_sync};
pub use tracer::{
    AttributeValue, Attributes, INSTRUMENTATION_SCOPE, Span, SpanRunner, SpanStatus, Tracer,
    TracerProvider, active_span, create_with_span, set_tracer_provider, tracer_provider, with_span,
    with_span_sync,
};

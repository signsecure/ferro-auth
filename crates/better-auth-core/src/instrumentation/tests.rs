//! Ported from `attributes.test.ts`, `instrumentation.test.ts`, `noop.test.ts`
//! and `pure.test.ts` in `packages/core/src/instrumentation/`.
//!
//! Upstream loads OpenTelemetry dynamically and ships a second, "pure" entry
//! for runtimes where that throws. Here both are one module: without an
//! installed provider every span is a no-op, which `noop_*` and `pure_*` cover.

use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use http::StatusCode;

use super::*;
use crate::error::{ApiError, Error, RawError};
use crate::types::{BetterAuthOptions, ExperimentalOptions, InstrumentationOptions};

#[derive(Debug, Clone, Default)]
struct RecordedSpan {
    name: String,
    scope: String,
    parent: Option<String>,
    attributes: Vec<(String, AttributeValue)>,
    status: SpanStatus,
    exceptions: Vec<String>,
}

impl RecordedSpan {
    fn attribute(&self, key: &str) -> Option<&AttributeValue> {
        self.attributes
            .iter()
            .find_map(|(name, value)| (name == key).then_some(value))
    }
}

/// Holds the finished spans of every test, which run in parallel against one
/// global provider, so tests look spans up by unique names.
static FINISHED: Mutex<Vec<RecordedSpan>> = Mutex::new(Vec::new());

struct RecordingSpan(Mutex<RecordedSpan>);

impl Span for RecordingSpan {
    fn set_attribute(&self, key: &str, value: AttributeValue) {
        let mut span = self.0.lock().unwrap();
        span.attributes.push((key.to_owned(), value));
    }
    fn set_status(&self, status: SpanStatus) {
        self.0.lock().unwrap().status = status;
    }
    fn record_exception(&self, error: &(dyn std::error::Error + 'static)) {
        self.0.lock().unwrap().exceptions.push(error.to_string());
    }
    fn update_name(&self, name: &str) {
        self.0.lock().unwrap().name = name.to_owned();
    }
    fn end(&self) {
        FINISHED
            .lock()
            .unwrap()
            .push(self.0.lock().unwrap().clone());
    }
}

struct RecordingTracer {
    scope: String,
}

impl Tracer for RecordingTracer {
    fn start_span(
        &self,
        name: &str,
        attributes: Attributes,
        parent: Option<Arc<dyn Span>>,
    ) -> Arc<dyn Span> {
        Arc::new(RecordingSpan(Mutex::new(RecordedSpan {
            name: name.to_owned(),
            scope: self.scope.clone(),
            // Spans have no identity in the trait, so only presence is known.
            parent: parent.map(|_| "parent".to_owned()),
            attributes: attributes
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
            ..Default::default()
        })))
    }
}

struct RecordingProvider;

impl TracerProvider for RecordingProvider {
    fn tracer(&self, scope: &str, _version: &str) -> Arc<dyn Tracer> {
        Arc::new(RecordingTracer {
            scope: scope.to_owned(),
        })
    }
}

fn install() {
    set_tracer_provider(Arc::new(RecordingProvider));
}

fn spans(name: &str) -> Vec<RecordedSpan> {
    let finished = FINISHED.lock().unwrap();
    finished
        .iter()
        .filter(|span| span.name == name)
        .cloned()
        .collect()
}

fn span(name: &str) -> RecordedSpan {
    let mut spans = spans(name);
    assert_eq!(spans.len(), 1, "expected one span named {name}");
    spans.remove(0)
}

fn redirect() -> ApiError {
    ApiError::with_message(StatusCode::FOUND, "Found")
}

fn options(enabled: Option<bool>) -> BetterAuthOptions {
    BetterAuthOptions {
        experimental: ExperimentalOptions {
            instrumentation: InstrumentationOptions { enabled },
        },
        ..Default::default()
    }
}

// attributes.test.ts

#[test]
fn attributes_match_the_opentelemetry_semantic_conventions() {
    assert_eq!(ATTR_DB_COLLECTION_NAME, "db.collection.name");
    assert_eq!(ATTR_DB_OPERATION_NAME, "db.operation.name");
    assert_eq!(ATTR_HTTP_RESPONSE_STATUS_CODE, "http.response.status_code");
    assert_eq!(ATTR_HTTP_ROUTE, "http.route");
}

#[test]
fn keeps_the_semantic_conventions_crate_out_of_the_dependencies() {
    assert!(!include_str!("../../Cargo.toml").contains("opentelemetry"));
}

// instrumentation.test.ts

#[test]
fn enables_instrumentation_by_default_and_when_explicitly_enabled() {
    assert!(create_with_span(&BetterAuthOptions::default()).is_enabled());
    assert!(create_with_span(&options(None)).is_enabled());
    assert!(create_with_span(&options(Some(true))).is_enabled());
}

#[tokio::test]
async fn preserves_values_and_errors_without_accessing_the_tracer_when_disabled() {
    install();
    let run = create_with_span(&options(Some(false)));
    assert!(!run.is_enabled());

    let value: Result<_, Error> = run.run_sync("disabled", vec![], || Ok(42));
    assert_eq!(value.unwrap(), 42);
    let value: Result<_, Error> = run.run("disabled", vec![], async { Ok(42) }).await;
    assert_eq!(value.unwrap(), 42);

    let error = Error::msg("failure");
    let failed: Result<(), _> = run.run_sync("disabled", vec![], || Err(error.clone()));
    assert!(failed.unwrap_err().ptr_eq(&error));
    let failed: Result<(), _> = run
        .run("disabled", vec![], async { Err(error.clone()) })
        .await;
    assert!(failed.unwrap_err().ptr_eq(&error));

    assert!(spans("disabled").is_empty());
}

#[test]
fn creates_a_span_with_name_and_attributes_for_a_sync_function() {
    install();
    let result: Result<_, Error> = with_span_sync(
        "test.sync",
        vec![
            (ATTR_DB_OPERATION_NAME, "findOne".into()),
            (ATTR_DB_COLLECTION_NAME, "user".into()),
        ],
        || Ok(42),
    );
    assert_eq!(result.unwrap(), 42);

    let span = span("test.sync");
    assert_eq!(
        span.attribute(ATTR_DB_OPERATION_NAME),
        Some(&"findOne".into())
    );
    assert_eq!(
        span.attribute(ATTR_DB_COLLECTION_NAME),
        Some(&"user".into())
    );
}

#[tokio::test]
async fn creates_a_span_for_an_async_function() {
    install();
    let result: Result<_, Error> = with_span(
        "test.async",
        vec![("endpoint", "getSession".into())],
        async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Ok("session-id")
        },
    )
    .await;
    assert_eq!(result.unwrap(), "session-id");
    assert_eq!(
        span("test.async").attribute("endpoint"),
        Some(&"getSession".into())
    );
}

#[test]
fn records_error_status_and_exception_when_a_sync_function_fails() {
    install();
    let result: Result<(), _> = with_span_sync("test.sync.error", vec![], || {
        Err(Error::msg("sync failure"))
    });
    assert_eq!(result.unwrap_err().to_string(), "sync failure");

    let span = span("test.sync.error");
    assert_eq!(span.status.code(), 2);
    assert_eq!(
        span.status,
        SpanStatus::Error {
            message: "sync failure".into()
        }
    );
    assert_eq!(span.exceptions, ["sync failure"]);
}

#[tokio::test]
async fn records_error_status_and_exception_when_an_async_function_fails() {
    install();
    let result: Result<(), _> = with_span(
        "test.async.error",
        vec![("baz", AttributeValue::Int(1))],
        async {
            tokio::task::yield_now().await;
            Err(Error::msg("async failure"))
        },
    )
    .await;
    assert_eq!(result.unwrap_err().to_string(), "async failure");

    let span = span("test.async.error");
    assert_eq!(
        span.status,
        SpanStatus::Error {
            message: "async failure".into()
        }
    );
    assert_eq!(span.exceptions, ["async failure"]);
}

#[test]
fn creates_multiple_sequential_spans() {
    install();
    for name in ["sequential.first", "sequential.second"] {
        with_span_sync(name, vec![], || Ok::<_, Error>(())).unwrap();
    }
    assert_eq!(span("sequential.first").parent, None);
    assert_eq!(span("sequential.second").parent, None);
}

#[tokio::test]
async fn creates_nested_spans_when_with_span_is_composed() {
    install();
    let result: Result<_, Error> = with_span("nested.outer", vec![], async {
        assert!(active_span().is_some());
        with_span("nested.inner", vec![], async { Ok("ok") }).await
    })
    .await;
    assert_eq!(result.unwrap(), "ok");
    assert_eq!(span("nested.outer").parent, None);
    assert_eq!(span("nested.inner").parent.as_deref(), Some("parent"));
    assert!(active_span().is_none());
}

#[test]
fn uses_the_better_auth_instrumentation_scope() {
    install();
    with_span_sync("scope.check", vec![], || Ok::<_, Error>(())).unwrap();
    assert_eq!(span("scope.check").scope, "better-auth");
}

#[test]
fn does_not_record_error_status_for_redirects_sync() {
    install();
    let result: Result<(), _> = with_span_sync("test.redirect.sync", vec![], || Err(redirect()));
    assert!(result.is_err());

    let span = span("test.redirect.sync");
    assert_eq!(span.status.code(), 1);
    assert_eq!(
        span.attribute("http.response.status_code"),
        Some(&AttributeValue::Int(302))
    );
    assert!(span.exceptions.is_empty());
}

#[tokio::test]
async fn does_not_record_error_status_for_redirects_async() {
    install();
    let result: Result<(), _> = with_span("test.redirect.async", vec![], async {
        Err(Error::from(redirect()))
    })
    .await;
    assert!(result.is_err());

    let span = span("test.redirect.async");
    assert_eq!(span.status, SpanStatus::Ok);
    assert_eq!(
        span.attribute("http.response.status_code"),
        Some(&AttributeValue::Int(302))
    );
}

#[test]
fn still_records_error_status_for_non_redirect_api_errors() {
    install();
    let result: Result<(), _> = with_span_sync("test.apierror.404", vec![], || {
        Err(ApiError::from(
            StatusCode::NOT_FOUND,
            RawError::new("NOT_FOUND", "Not Found"),
        ))
    });
    assert!(result.is_err());
    assert_eq!(span("test.apierror.404").status.code(), 2);
}

#[tokio::test]
async fn ends_the_span_of_a_cancelled_operation() {
    install();
    let pending = with_span("test.cancelled", vec![], async {
        std::future::pending::<Result<(), Error>>().await
    });
    let _ = tokio::time::timeout(Duration::from_millis(1), pending).await;
    assert_eq!(span("test.cancelled").status, SpanStatus::Unset);
}

// noop.test.ts

#[test]
fn noop_status_codes_match_opentelemetry() {
    assert_eq!(SpanStatus::Unset.code(), 0);
    assert_eq!(SpanStatus::Ok.code(), 1);
    let error = SpanStatus::Error {
        message: String::new(),
    };
    assert_eq!(error.code(), 2);
}

#[test]
fn noop_provider_exposes_a_tracer_and_no_active_span() {
    let _tracer = NoopTracerProvider.tracer("t", "1.0.0");
    assert!(active_span().is_none());
}

/// Covers the `startActiveSpan` overloads too: options and context are plain
/// arguments here, so there is one signature to honor.
#[test]
fn noop_span_mutators_are_safe() {
    let span = NoopTracerProvider
        .tracer("t", "1.0.0")
        .start_span("noop", vec![], None);
    span.set_attribute("k", "v".into());
    span.set_status(SpanStatus::Ok);
    span.record_exception(&Error::msg("boom"));
    span.update_name("renamed");
    span.end();

    let child = NoopTracer.start_span("child", vec![("k", "v".into())], Some(span));
    child.end();
}

// pure.test.ts

#[test]
fn pure_runner_propagates_synchronous_failures() {
    let value = noop_with_span_sync("pure", vec![("k", AttributeValue::Int(1))], || 42);
    assert_eq!(value, 42);
    let error = Error::msg("boom");
    let failed: Result<(), _> = noop_with_span_sync("pure", vec![], || Err(error.clone()));
    assert!(failed.unwrap_err().ptr_eq(&error), "the same error");
}

#[tokio::test]
async fn pure_runner_returns_results_and_propagates_errors() {
    assert_eq!(noop_with_span("pure", vec![], async { 42 }).await, 42);
    let ok: Result<_, Error> = noop_with_span("pure", vec![("k", AttributeValue::Int(1))], async {
        tokio::task::yield_now().await;
        Ok("ok")
    })
    .await;
    assert_eq!(ok.unwrap(), "ok");
    let error: Result<(), _> =
        noop_with_span("pure", vec![], async { Err(Error::msg("boom")) }).await;
    assert_eq!(error.unwrap_err().to_string(), "boom");
}

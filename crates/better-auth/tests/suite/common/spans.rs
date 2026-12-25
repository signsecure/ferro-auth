//! Recording the spans of one test.
//!
//! The tracer provider belongs to the process, which runs other tests at the
//! same time. So a test runs in a span of its own, and only sees the spans
//! below that one.

use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Once};

use better_auth_core::instrumentation::{
    AttributeValue, Attributes, Span, SpanStatus, Tracer, TracerProvider, set_tracer_provider,
    with_span,
};

/// A span that ended.
#[derive(Debug, Clone)]
pub struct RecordedSpan {
    pub name: String,
    pub attributes: HashMap<String, AttributeValue>,
}

impl RecordedSpan {
    /// The text of an attribute.
    pub fn text(&self, key: &str) -> Option<&str> {
        match self.attributes.get(key)? {
            AttributeValue::String(text) => Some(text),
            other => panic!("{key} is not text: {other:?}"),
        }
    }
}

/// The attribute that starts a trace.
const TRACE: &str = "test.trace";

#[derive(Default)]
struct Recorder {
    /// The trace of each span that has not ended, by address.
    open: Mutex<HashMap<usize, String>>,
    /// The spans that ended, by trace.
    ended: Mutex<HashMap<String, Vec<RecordedSpan>>>,
}

static RECORDER: LazyLock<Recorder> = LazyLock::new(Recorder::default);

fn address<T: ?Sized>(span: &T) -> usize {
    std::ptr::from_ref(span).cast::<()>().addr()
}

struct TestSpan {
    trace: Option<String>,
    span: Mutex<RecordedSpan>,
}

impl Span for TestSpan {
    fn set_attribute(&self, key: &str, value: AttributeValue) {
        self.span
            .lock()
            .unwrap()
            .attributes
            .insert(key.into(), value);
    }

    fn set_status(&self, _status: SpanStatus) {}

    fn record_exception(&self, _error: &(dyn Error + 'static)) {}

    fn update_name(&self, name: &str) {
        self.span.lock().unwrap().name = name.into();
    }

    fn end(&self) {
        let Some(trace) = &self.trace else { return };
        RECORDER.open.lock().unwrap().remove(&address(self));
        let span = self.span.lock().unwrap().clone();
        let mut ended = RECORDER.ended.lock().unwrap();
        ended.entry(trace.clone()).or_default().push(span);
    }
}

struct TestTracer;

impl TracerProvider for TestTracer {
    fn tracer(&self, _scope: &str, _version: &str) -> Arc<dyn Tracer> {
        Arc::new(Self)
    }
}

impl Tracer for TestTracer {
    fn start_span(
        &self,
        name: &str,
        attributes: Attributes,
        parent: Option<Arc<dyn Span>>,
    ) -> Arc<dyn Span> {
        let mut open = RECORDER.open.lock().unwrap();
        let of_parent = parent.and_then(|parent| open.get(&address(&*parent)).cloned());
        let span = RecordedSpan {
            name: name.into(),
            attributes: attributes
                .into_iter()
                .map(|(key, it)| (key.into(), it))
                .collect(),
        };
        let trace = span.text(TRACE).map(str::to_owned).or(of_parent);
        let span = Arc::new(TestSpan {
            trace: trace.clone(),
            span: Mutex::new(span),
        });
        if let Some(trace) = trace {
            open.insert(address(&*span), trace);
        }
        span
    }
}

/// The spans of a test, in the order they ended.
#[derive(Debug)]
pub struct Spans(Vec<RecordedSpan>);

impl Spans {
    pub fn names(&self) -> Vec<&str> {
        self.0.iter().map(|span| span.name.as_str()).collect()
    }

    /// The first span with this name.
    #[track_caller]
    pub fn get(&self, name: &str) -> &RecordedSpan {
        let span = self.0.iter().find(|span| span.name == name);
        span.unwrap_or_else(|| panic!("no span {name:?} in {:#?}", self.names()))
    }

    /// Checks the text of attributes.
    #[track_caller]
    pub fn assert(&self, name: &str, attributes: &[(&str, &str)]) {
        let span = self.get(name);
        for (key, value) in attributes {
            assert_eq!(span.text(key), Some(*value), "{key} of {name}");
        }
    }
}

/// Runs a future in a span named `application`, and returns the spans that
/// ended, including that one.
pub async fn traced<T>(run: impl Future<Output = T>) -> (T, Spans) {
    static INSTALL: Once = Once::new();
    static NEXT: AtomicU64 = AtomicU64::new(0);
    INSTALL.call_once(|| set_tracer_provider(Arc::new(TestTracer)));

    let trace = NEXT.fetch_add(1, Ordering::Relaxed).to_string();
    let attributes = vec![(TRACE, trace.as_str().into())];
    let run = async { Ok::<_, Infallible>(run.await) };
    let Ok(output) = with_span("application", attributes, run).await;
    let spans = RECORDER.ended.lock().unwrap().remove(&trace);
    (output, Spans(spans.unwrap_or_default()))
}

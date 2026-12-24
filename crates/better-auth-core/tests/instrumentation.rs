//! Runs in a process of its own, since the tracer provider is global and other
//! tests would use it at the same time. Keep this file to a single test.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth_core::error::Error;
use better_auth_core::instrumentation::{
    NoopTracer, Tracer, TracerProvider, create_with_span, noop_with_span, noop_with_span_sync,
    set_tracer_provider,
};
use better_auth_core::types::{BetterAuthOptions, ExperimentalOptions, InstrumentationOptions};

/// Counts how often a tracer is requested.
#[derive(Default)]
struct CountingProvider(AtomicUsize);

impl TracerProvider for CountingProvider {
    fn tracer(&self, _scope: &str, _version: &str) -> Arc<dyn Tracer> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Arc::new(NoopTracer)
    }
}

fn options(enabled: bool) -> BetterAuthOptions {
    BetterAuthOptions {
        experimental: ExperimentalOptions {
            instrumentation: InstrumentationOptions {
                enabled: Some(enabled),
            },
        },
        ..Default::default()
    }
}

#[tokio::test]
async fn never_requests_a_tracer_when_disabled() {
    let provider = Arc::new(CountingProvider::default());
    set_tracer_provider(provider.clone());
    let calls = || provider.0.load(Ordering::SeqCst);

    let disabled = create_with_span(&options(false));
    let ok: Result<_, Error> = disabled.run_sync("sync", vec![], || Ok(1));
    assert_eq!(ok.unwrap(), 1);
    let ok: Result<_, Error> = disabled.run("async", vec![], async { Ok(2) }).await;
    assert_eq!(ok.unwrap(), 2);
    let failed: Result<(), _> = disabled.run_sync("sync", vec![], || Err(Error::msg("sync")));
    assert_eq!(failed.unwrap_err().to_string(), "sync");
    let failed: Result<(), _> = disabled
        .run("async", vec![], async { Err(Error::msg("async")) })
        .await;
    assert_eq!(failed.unwrap_err().to_string(), "async");
    noop_with_span_sync("pure", vec![], || ());
    noop_with_span("pure", vec![], async {}).await;
    assert_eq!(calls(), 0);

    // The provider does count, so the zero above is meaningful.
    let enabled = create_with_span(&options(true));
    enabled
        .run_sync("sync", vec![], || Ok::<_, Error>(()))
        .unwrap();
    enabled
        .run("async", vec![], async { Ok::<_, Error>(()) })
        .await
        .unwrap();
    assert_eq!(calls(), 2);
}

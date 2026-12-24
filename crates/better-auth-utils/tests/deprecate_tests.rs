//! Port of `packages/core/src/utils/deprecate.test.ts`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use better_auth_utils::deprecate::{deprecate, deprecate_with_logger};

#[test]
fn should_warn_once_when_called_multiple_times() {
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let calls = Arc::new(AtomicUsize::new(0));

    let w = Arc::clone(&warnings);
    let c = Arc::clone(&calls);
    let deprecated_fn = deprecate_with_logger(
        move |()| {
            c.fetch_add(1, Ordering::SeqCst);
        },
        "test message",
        move |msg| {
            w.lock().unwrap().push(msg.to_string());
        },
    );

    deprecated_fn(());
    deprecated_fn(());
    deprecated_fn(());

    let recorded = warnings.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0], "[Deprecation] test message");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[test]
fn should_use_provided_logger_if_available() {
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let w = Arc::clone(&warnings);
    let deprecated_fn = deprecate_with_logger(
        |()| {},
        "test message",
        move |msg| {
            w.lock().unwrap().push(msg.to_string());
        },
    );

    deprecated_fn(());

    assert_eq!(
        *warnings.lock().unwrap(),
        vec!["[Deprecation] test message"]
    );
}

#[test]
fn should_fall_back_to_default_logger_if_none_provided() {
    use std::fmt;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    struct WarnCapture {
        messages: Arc<Mutex<Vec<(Level, String)>>>,
    }
    struct MsgVisitor(String);
    impl Visit for MsgVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "message" {
                self.0 = value.to_string();
            }
        }
    }
    impl Subscriber for WarnCapture {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut visitor = MsgVisitor(String::new());
            event.record(&mut visitor);
            self.messages
                .lock()
                .unwrap()
                .push((*event.metadata().level(), visitor.0));
        }
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber = WarnCapture {
        messages: Arc::clone(&captured),
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let deprecated_fn = deprecate(
        move |()| {
            c.fetch_add(1, Ordering::SeqCst);
        },
        "test message",
    );

    tracing::subscriber::with_default(subscriber, || {
        deprecated_fn(());
        deprecated_fn(());
    });

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let recorded = captured.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, Level::WARN);
    assert_eq!(recorded[0].1, "[Deprecation] test message");
}

#[test]
fn should_pass_arguments_and_return_value_correctly() {
    let deprecated_fn = deprecate_with_logger(|(a, b): (i32, i32)| a + b, "test message", |_| {});

    assert_eq!(deprecated_fn((1, 2)), 3);
}

#[test]
fn should_preserve_receiver_context() {
    struct TestStruct {
        value: i32,
    }
    impl TestStruct {
        fn method(&self, a: i32) -> i32 {
            self.value + a
        }
    }

    let instance = TestStruct { value: 10 };
    let deprecated_method = deprecate_with_logger(
        |(s, a): (&TestStruct, i32)| s.method(a),
        "test message",
        |_| {},
    );

    assert_eq!(deprecated_method((&instance, 5)), 15);
}

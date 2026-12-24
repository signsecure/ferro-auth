//! Ported from `packages/core/src/env/logger.test.ts`.

use std::sync::Mutex;

use super::*;
use crate::context::run_with_endpoint_context;
use crate::env::console::capture::Capture;
use crate::test_utils::{CyclicError, endpoint_context_with};
use crate::utils::safe_json_parse;

type Lines = Arc<Mutex<Vec<(LogLevel, String, Vec<LogArg>)>>>;

/// A log handler that keeps what it receives.
fn recorder() -> (Lines, LogHandler) {
    let lines = Lines::default();
    let recorded = lines.clone();
    let handler: LogHandler = Arc::new(move |level, message, args| {
        let line = (level, message.to_owned(), args.to_vec());
        recorded.lock().unwrap().push(line);
    });
    (lines, handler)
}

#[test]
fn publishes_levels_at_or_above_the_current_one() {
    use LogLevel::{Debug, Error, Info, Warn};
    for (current, level, expected) in [
        (Debug, Debug, true),
        (Debug, Info, true),
        (Debug, Warn, true),
        (Debug, Error, true),
        (Info, Debug, false),
        (Info, Info, true),
        (Info, Warn, true),
        (Info, Error, true),
        (Warn, Debug, false),
        (Warn, Info, false),
        (Warn, Warn, true),
        (Warn, Error, true),
        (Error, Debug, false),
        (Error, Info, false),
        (Error, Warn, false),
        (Error, Error, true),
    ] {
        assert_eq!(
            should_publish_log(current, level),
            expected,
            "current level {current}, level {level}"
        );
    }
}

#[test]
fn prints_the_causes_of_an_error() {
    let cause = Arc::new(crate::BetterAuthError::new("inner"));
    let error = Error::from(crate::BetterAuthError::with_cause("outer", cause));
    assert_eq!(LogArg::from(error).to_string(), "outer (caused by: inner)");
}

#[test]
fn logs_an_error_that_is_its_own_cause() {
    let console = Capture::start();
    let error = Error::other(CyclicError::new("boom"));
    logger().error("failed", &[error.into()]);
    let lines = console.lines();
    assert_eq!(lines.len(), 1);
    // The cycle may only be noticed the second time around.
    let count = lines[0].1.matches("boom").count();
    assert!((1..=2).contains(&count), "{}", lines[0].1);
}

#[test]
fn uses_the_default_logger_outside_an_auth_context() {
    let console = Capture::start();
    logger().warn("default warning", &[]);
    let lines = console.lines();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].0, Stream::Error);
    assert!(lines[0].1.contains("default warning"));
}

#[tokio::test]
async fn delegates_to_the_logger_in_the_current_auth_context() {
    let console = Capture::start();
    let (first_lines, first_log) = recorder();
    let (second_lines, second_log) = recorder();
    let context = |level, log| {
        endpoint_context_with(Some(create_logger(LoggerOptions {
            level: Some(level),
            log: Some(log),
            ..Default::default()
        })))
    };
    let warn = |level, message| async move {
        tokio::task::yield_now().await;
        assert_eq!(logger().level(), level);
        logger().warn(message, &[]);
    };
    tokio::join!(
        run_with_endpoint_context(
            context(LogLevel::Info, first_log),
            warn(LogLevel::Info, "first warning")
        ),
        run_with_endpoint_context(
            context(LogLevel::Error, second_log),
            warn(LogLevel::Error, "second warning")
        ),
    );
    let first_lines = first_lines.lock().unwrap();
    assert_eq!(first_lines.len(), 1);
    assert_eq!(first_lines[0].0, LogLevel::Warn);
    assert_eq!(first_lines[0].1, "first warning");
    assert!(second_lines.lock().unwrap().is_empty());
    assert!(console.lines().is_empty());
}

#[tokio::test]
async fn routes_utility_logs_through_the_current_auth_context() {
    let console = Capture::start();
    let (lines, log) = recorder();
    let context = endpoint_context_with(Some(create_logger(LoggerOptions {
        log: Some(log),
        ..Default::default()
    })));
    run_with_endpoint_context(context, async {
        assert_eq!(safe_json_parse("{"), None);
    })
    .await;
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].0, LogLevel::Error);
    assert_eq!(lines[0].1, "Error parsing JSON");
    assert!(matches!(lines[0].2[..], [LogArg::Error(_)]));
    assert!(console.lines().is_empty());
}

#[tokio::test]
async fn honors_disabled_logging_in_the_current_auth_context() {
    let console = Capture::start();
    let (lines, log) = recorder();
    let context = endpoint_context_with(Some(create_logger(LoggerOptions {
        disabled: true,
        log: Some(log),
        ..Default::default()
    })));
    run_with_endpoint_context(context, async { logger().warn("hidden warning", &[]) }).await;
    assert!(lines.lock().unwrap().is_empty());
    assert!(console.lines().is_empty());
}

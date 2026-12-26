//! Deprecation warning wrapper that logs a message at most once.
//!
//! Ported from `packages/core/src/utils/deprecate.ts`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Logger callback type for [`deprecate`] and [`deprecate_with_logger`].
pub type WarnFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Wraps a callable `f` so that a deprecation warning `[Deprecation] {message}`
/// is emitted via `tracing::warn!` on its first invocation only.
pub fn deprecate<A, R, F>(f: F, message: impl Into<String>) -> impl Fn(A) -> R
where
    F: Fn(A) -> R,
{
    let message = format!("[Deprecation] {}", message.into());
    let warned = AtomicBool::new(false);
    move |args: A| {
        if !warned.swap(true, Ordering::SeqCst) {
            tracing::warn!("{message}");
        }
        f(args)
    }
}

/// Wraps a callable `f` with a custom warning callback that is invoked at most once.
pub fn deprecate_with_logger<A, R, F, W>(
    f: F,
    message: impl Into<String>,
    warn: W,
) -> impl Fn(A) -> R
where
    F: Fn(A) -> R,
    W: Fn(&str),
{
    let message = format!("[Deprecation] {}", message.into());
    let warned = AtomicBool::new(false);
    move |args: A| {
        if !warned.swap(true, Ordering::SeqCst) {
            warn(&message);
        }
        f(args)
    }
}

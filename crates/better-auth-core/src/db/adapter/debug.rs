//! Debug logs of adapter operations.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use serde_json::Value;

use super::config::DebugLogs;
use super::types::AdapterAction;
use crate::env::console::{self, Stream};
use crate::env::{LogArg, LogLevel, Logger, LoggerOptions, color_depth, tty_colors};

/// Numbers adapter operations across the process.
static OPERATIONS: AtomicU64 = AtomicU64::new(0);

/// Writes the debug logs of one adapter.
#[derive(Debug)]
pub(super) struct DebugLogger {
    name: String,
    logs: DebugLogs,
    logger: Logger,
    /// Lines kept for [`AdapterTestDebugLogs`].
    recorded: Mutex<Vec<String>>,
}

impl DebugLogger {
    pub(super) fn new(name: &str, logs: DebugLogs) -> Self {
        Self {
            name: name.to_owned(),
            logs,
            logger: Logger::new(LoggerOptions {
                level: Some(LogLevel::Info),
                ..Default::default()
            }),
            recorded: Mutex::default(),
        }
    }

    pub(super) fn is_recording(&self) -> bool {
        matches!(self.logs, DebugLogs::AdapterTests)
    }

    /// Logs values. Lines without an action are not filtered by method.
    pub(super) fn log(&self, action: Option<AdapterAction>, args: &[LogArg]) {
        match &self.logs {
            DebugLogs::Off => return,
            DebugLogs::On => {}
            DebugLogs::AdapterTests => {
                let line: Vec<_> = args.iter().map(ToString::to_string).collect();
                self.recorded().push(line.join(" "));
                return;
            }
            DebugLogs::Methods(methods) => {
                let skipped = methods
                    .log_condition
                    .as_ref()
                    .is_some_and(|condition| !condition())
                    || action.is_some_and(|action| !methods.includes(action));
                if skipped {
                    return;
                }
            }
        }
        self.logger.info(&format!("[{}]", self.name), args);
    }

    /// Starts logging an operation of `steps` steps.
    pub(super) fn operation(&self, action: AdapterAction, steps: u8) -> Operation<'_> {
        Operation {
            logger: self,
            action,
            steps,
            id: OPERATIONS.fetch_add(1, Ordering::Relaxed),
        }
    }

    fn recorded(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.recorded.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The debug logs of one operation.
pub(super) struct Operation<'a> {
    logger: &'a DebugLogger,
    action: AdapterAction,
    steps: u8,
    id: u64,
}

impl Operation<'_> {
    /// Logs a step. The data is only computed when logs are on.
    pub(super) fn step(&self, step: u8, label: Option<&str>, data: impl FnOnce() -> Value) {
        use tty_colors::{BRIGHT, DIM, RESET, bg, fg};

        if matches!(self.logger.logs, DebugLogs::Off) {
            return;
        }
        let id = if color_depth() < 8 {
            format!("#{}", self.id)
        } else {
            format!("{}#{}{RESET}", fg::MAGENTA, self.id)
        };
        let steps = self.steps;
        let position = format!("{}{}[{step}/{steps}]{RESET}", bg::BLACK, fg::YELLOW);
        let method = format!("{BRIGHT}{}{RESET}", self.action.as_str());
        let label = label.map_or(String::new(), |label| format!(" {DIM}({label}){RESET}"));
        self.logger.log(
            Some(self.action),
            &[
                format!("{id} {position}").into(),
                format!("{method}{label}:").into(),
                data().into(),
            ],
        );
    }
}

/// The logs an adapter recorded with [`DebugLogs::AdapterTests`].
#[derive(Clone, Copy)]
pub struct AdapterTestDebugLogs<'a>(pub(super) &'a DebugLogger);

impl AdapterTestDebugLogs<'_> {
    /// Forgets the recorded logs.
    pub fn reset_debug_logs(&self) {
        self.0.recorded().clear();
    }

    /// Prints the recorded logs, oldest first.
    pub fn print_debug_logs(&self) {
        let lines = self.0.recorded();
        if lines.is_empty() {
            return;
        }
        let separator = "─".repeat(80);
        console::write(
            Stream::Out,
            &format!("\n{separator}\n{}\n", lines.join("\n\n")),
        );
    }
}

impl fmt::Debug for AdapterTestDebugLogs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdapterTestDebugLogs")
    }
}

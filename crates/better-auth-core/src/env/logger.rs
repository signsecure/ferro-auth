use std::fmt;
use std::sync::{Arc, LazyLock};

use serde_json::Value;

use super::color_depth;
use super::console::{self, Stream};
use crate::context::try_current_endpoint_context;
use crate::db::value::{DbValue, format_date};
use crate::error::{Error, ErrorChain};

/// ANSI escape sequences for terminal output.
pub mod tty_colors {
    #![allow(missing_docs)]
    pub const RESET: &str = "\x1b[0m";
    pub const BRIGHT: &str = "\x1b[1m";
    pub const DIM: &str = "\x1b[2m";
    pub const UNDIM: &str = "\x1b[22m";
    pub const UNDERSCORE: &str = "\x1b[4m";
    pub const BLINK: &str = "\x1b[5m";
    pub const REVERSE: &str = "\x1b[7m";
    pub const HIDDEN: &str = "\x1b[8m";

    /// Foreground colors.
    pub mod fg {
        pub const BLACK: &str = "\x1b[30m";
        pub const RED: &str = "\x1b[31m";
        pub const GREEN: &str = "\x1b[32m";
        pub const YELLOW: &str = "\x1b[33m";
        pub const BLUE: &str = "\x1b[34m";
        pub const MAGENTA: &str = "\x1b[35m";
        pub const CYAN: &str = "\x1b[36m";
        pub const WHITE: &str = "\x1b[37m";
    }

    /// Background colors.
    pub mod bg {
        pub const BLACK: &str = "\x1b[40m";
        pub const RED: &str = "\x1b[41m";
        pub const GREEN: &str = "\x1b[42m";
        pub const YELLOW: &str = "\x1b[43m";
        pub const BLUE: &str = "\x1b[44m";
        pub const MAGENTA: &str = "\x1b[45m";
        pub const CYAN: &str = "\x1b[46m";
        pub const WHITE: &str = "\x1b[47m";
    }
}

/// The severity of a log line, from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    /// Details for debugging.
    Debug,
    /// General information.
    Info,
    /// A successful operation. Log handlers receive it as [`LogLevel::Info`].
    Success,
    /// Something that deserves attention.
    Warn,
    /// A failure.
    Error,
}

/// Every level, from least to most severe.
pub const LOG_LEVELS: [LogLevel; 5] = [
    LogLevel::Debug,
    LogLevel::Info,
    LogLevel::Success,
    LogLevel::Warn,
    LogLevel::Error,
];

impl LogLevel {
    /// The lowercase name of the level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Success => "success",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    const fn color(self) -> &'static str {
        match self {
            Self::Debug => tty_colors::fg::MAGENTA,
            Self::Info => tty_colors::fg::BLUE,
            Self::Success => tty_colors::fg::GREEN,
            Self::Warn => tty_colors::fg::YELLOW,
            Self::Error => tty_colors::fg::RED,
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a line of `log_level` is published by a logger set to
/// `current_log_level`.
pub fn should_publish_log(current_log_level: LogLevel, log_level: LogLevel) -> bool {
    log_level >= current_log_level
}

/// A value logged next to a message.
#[derive(Debug, Clone)]
pub enum LogArg {
    /// Structured data.
    Json(Value),
    /// An error, kept as is so handlers can inspect it.
    Error(Error),
}

impl fmt::Display for LogArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(Value::String(text)) => f.write_str(text),
            Self::Json(value) => write!(f, "{value}"),
            Self::Error(error) => {
                write!(f, "{error}")?;
                for cause in ErrorChain::new(error.inner()).skip(1) {
                    write!(f, " (caused by: {cause})")?;
                }
                Ok(())
            }
        }
    }
}

impl From<Value> for LogArg {
    fn from(value: Value) -> Self {
        Self::Json(value)
    }
}

impl From<&str> for LogArg {
    fn from(value: &str) -> Self {
        Self::Json(value.into())
    }
}

impl From<String> for LogArg {
    fn from(value: String) -> Self {
        Self::Json(value.into())
    }
}

impl From<DbValue> for LogArg {
    fn from(value: DbValue) -> Self {
        Self::Json(value.into())
    }
}

impl From<Error> for LogArg {
    fn from(error: Error) -> Self {
        Self::Error(error)
    }
}

/// Receives the lines a logger publishes: level, message, and arguments.
pub type LogHandler = Arc<dyn Fn(LogLevel, &str, &[LogArg]) + Send + Sync>;

/// Configures a [`Logger`].
#[derive(Clone, Default)]
pub struct LoggerOptions {
    /// Turns logging off.
    pub disabled: bool,
    /// Turns colors off or on. Detected from the terminal by default.
    pub disable_colors: Option<bool>,
    /// The least severe level to publish, [`LogLevel::Warn`] by default.
    pub level: Option<LogLevel>,
    /// Receives published lines instead of the console.
    pub log: Option<LogHandler>,
}

impl fmt::Debug for LoggerOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoggerOptions")
            .field("disabled", &self.disabled)
            .field("disable_colors", &self.disable_colors)
            .field("level", &self.level)
            .field("log", &self.log.as_ref().map(|_| "<function>"))
            .finish()
    }
}

/// Publishes log lines to the console or to a custom handler.
#[derive(Clone, Debug)]
pub struct Logger {
    options: LoggerOptions,
    level: LogLevel,
    colors: bool,
}

impl Logger {
    /// Creates a logger.
    pub fn new(options: LoggerOptions) -> Self {
        let colors = options
            .disable_colors
            .map_or_else(|| color_depth() != 1, |disabled| !disabled);
        Self {
            level: options.level.unwrap_or(LogLevel::Warn),
            colors,
            options,
        }
    }

    /// The least severe level this logger publishes.
    pub fn level(&self) -> LogLevel {
        self.level
    }

    /// Publishes a line if its level is severe enough.
    pub fn log(&self, level: LogLevel, message: &str, args: &[LogArg]) {
        if self.options.disabled || !should_publish_log(self.level, level) {
            return;
        }
        if let Some(log) = &self.options.log {
            let level = match level {
                LogLevel::Success => LogLevel::Info,
                level => level,
            };
            log(level, message, args);
            return;
        }
        let mut line = self.format(level, message);
        for arg in args {
            line.push(' ');
            line.push_str(&arg.to_string());
        }
        let stream = match level {
            LogLevel::Warn | LogLevel::Error => Stream::Error,
            _ => Stream::Out,
        };
        console::write(stream, &line);
    }

    fn format(&self, level: LogLevel, message: &str) -> String {
        use tty_colors::{BRIGHT, DIM, RESET};

        let timestamp = format_date(&chrono::Utc::now());
        let name = level.as_str().to_uppercase();
        if self.colors {
            let color = level.color();
            format!(
                "{DIM}{timestamp}{RESET} {color}{name}{RESET} {BRIGHT}[Better Auth]:{RESET} {message}"
            )
        } else {
            format!("{timestamp} {name} [Better Auth]: {message}")
        }
    }

    /// Logs at [`LogLevel::Debug`].
    pub fn debug(&self, message: &str, args: &[LogArg]) {
        self.log(LogLevel::Debug, message, args);
    }

    /// Logs at [`LogLevel::Info`].
    pub fn info(&self, message: &str, args: &[LogArg]) {
        self.log(LogLevel::Info, message, args);
    }

    /// Logs at [`LogLevel::Success`].
    pub fn success(&self, message: &str, args: &[LogArg]) {
        self.log(LogLevel::Success, message, args);
    }

    /// Logs at [`LogLevel::Warn`].
    pub fn warn(&self, message: &str, args: &[LogArg]) {
        self.log(LogLevel::Warn, message, args);
    }

    /// Logs at [`LogLevel::Error`].
    pub fn error(&self, message: &str, args: &[LogArg]) {
        self.log(LogLevel::Error, message, args);
    }
}

impl Default for Logger {
    fn default() -> Self {
        Self::new(LoggerOptions::default())
    }
}

/// Creates a logger. The same as [`Logger::new`].
pub fn create_logger(options: LoggerOptions) -> Logger {
    Logger::new(options)
}

static DEFAULT_LOGGER: LazyLock<Logger> = LazyLock::new(Logger::default);

/// The logger of the current endpoint context, or the default one outside of
/// it.
pub fn logger() -> Logger {
    try_current_endpoint_context().map_or_else(
        || DEFAULT_LOGGER.clone(),
        |endpoint| endpoint.context.logger.clone(),
    )
}

#[cfg(test)]
#[path = "logger_tests.rs"]
mod tests;

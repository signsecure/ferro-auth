//! Redaction of keys and values from secondary storage errors.

use std::any::Any;
use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use indexmap::IndexMap;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::Value;

use super::secondary_storage::SecondaryStorage;
use crate::error::{ChainEnd, Error, ErrorChain, Result};
use crate::utils::WeakMap;

const REDACTED: &str = "[redacted]";
const FALLBACK_MESSAGE: &str = "Secondary storage operation failed";
/// Shorter arguments, such as a counter value of `1`, are redacted where a
/// string equals them or where they appear quoted in a JSON-encoded command,
/// but not as substrings, so they cannot mangle unrelated text such as an IP
/// address.
const MIN_SUBSTRING_LENGTH: usize = 8;
/// How deep errors are rewritten.
const MAX_REWRITE_DEPTH: usize = 10;
/// How many values the final check reads before it assumes a secret remains.
const MAX_SCANNED_VALUES: usize = 10_000;
/// How much text the final check reads before it assumes a secret remains.
const MAX_SCANNED_BYTES: usize = 1_000_000;

/// The characters `encodeURIComponent` escapes.
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

/// An argument of a [`StorageCommand`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandArg {
    /// A string.
    Text(String),
    /// Bytes, which are treated as UTF-8 when looking for secrets.
    Bytes(Vec<u8>),
}

impl From<&str> for CommandArg {
    fn from(value: &str) -> Self {
        Self::Text(value.into())
    }
}

/// The command that failed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StorageCommand {
    /// The command name, such as `get`.
    pub name: String,
    /// The arguments, which usually include the key.
    pub args: Vec<CommandArg>,
}

/// An error of a secondary storage client.
///
/// Storages that report failures with this type keep the most detail after
/// [redaction](redact_secondary_storage_errors).
#[derive(Debug, Clone)]
pub struct SecondaryStorageError {
    /// The kind of error, such as `ReplyError`.
    pub name: String,
    /// What went wrong.
    pub message: String,
    /// The stack trace.
    pub stack: Option<String>,
    /// The command that failed.
    pub command: Option<StorageCommand>,
    /// Further details, such as a `code`.
    pub properties: IndexMap<String, Value>,
    /// The underlying failure.
    pub cause: Option<Error>,
}

impl SecondaryStorageError {
    /// Creates an error named `Error` without details.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            name: "Error".into(),
            message: message.into(),
            stack: None,
            command: None,
            properties: IndexMap::new(),
            cause: None,
        }
    }

    /// Sets the kind of error.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Sets the command that failed.
    #[must_use]
    pub fn with_command<A: Into<CommandArg>>(
        mut self,
        name: impl Into<String>,
        args: impl IntoIterator<Item = A>,
    ) -> Self {
        self.command = Some(StorageCommand {
            name: name.into(),
            args: args.into_iter().map(Into::into).collect(),
        });
        self
    }

    /// Adds a detail.
    #[must_use]
    pub fn with_property(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.properties.insert(name.into(), value.into());
        self
    }

    /// Sets the underlying failure.
    #[must_use]
    pub fn with_cause(mut self, cause: impl Into<Error>) -> Self {
        self.cause = Some(cause.into());
        self
    }
}

impl fmt::Display for SecondaryStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SecondaryStorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause.as_ref().map(Error::inner)
    }
}

/// Calls into an error of a storage client. A panic of its code must not take
/// down the request, so it becomes `None`.
fn guard<T>(call: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(call)).ok()
}

/// Formats an error of a storage client. Returns `None` when its code panics or
/// fails, or when the text is longer than [`MAX_SCANNED_BYTES`].
fn format_foreign(text: fmt::Arguments<'_>) -> Option<String> {
    /// Fails once the text gets too long, which also stops the formatter.
    struct Bounded(String);

    impl fmt::Write for Bounded {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            if self.0.len() + text.len() > MAX_SCANNED_BYTES {
                return Err(fmt::Error);
            }
            self.0.push_str(text);
            Ok(())
        }
    }

    guard(|| {
        let mut bounded = Bounded(String::new());
        bounded.write_fmt(text).is_ok().then_some(bounded.0)
    })?
}

/// The strings an error must not carry: every argument as given, as it appears
/// inside a JSON-encoded command, and URL-encoded.
struct Secrets {
    exact: HashSet<String>,
    substrings: Vec<String>,
}

impl Secrets {
    fn new(args: &[&str]) -> Self {
        let mut exact = HashSet::new();
        let mut substrings = HashSet::new();
        for arg in args.iter().filter(|arg| !arg.is_empty()) {
            for form in [
                (*arg).to_owned(),
                utf8_percent_encode(arg, URI_COMPONENT).to_string(),
            ] {
                let quoted = Value::from(form.as_str()).to_string();
                if form.len() < MIN_SUBSTRING_LENGTH {
                    substrings.insert(quoted);
                } else {
                    substrings.insert(quoted[1..quoted.len() - 1].to_owned());
                    substrings.insert(form.clone());
                }
                exact.insert(form);
            }
        }
        let mut substrings: Vec<_> = substrings.into_iter().collect();
        // Replace longer secrets first so a key inside a value is not split.
        substrings.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        Self { exact, substrings }
    }

    fn found_in(&self, text: &str) -> bool {
        self.exact.contains(text)
            || self
                .substrings
                .iter()
                .any(|secret| text.contains(secret.as_str()))
    }

    fn redact(&self, text: &str) -> String {
        if self.exact.contains(text) {
            return REDACTED.into();
        }
        let mut result = text.to_owned();
        for secret in &self.substrings {
            if result.contains(secret.as_str()) {
                result = result.replace(secret.as_str(), REDACTED);
            }
        }
        result
    }

    fn rewrite_text(&self, text: &mut String) {
        if self.found_in(text) {
            *text = self.redact(text);
        }
    }

    fn rewrite_value(&self, value: &mut Value, depth: usize) {
        if depth > MAX_REWRITE_DEPTH {
            return;
        }
        match value {
            Value::String(text) => self.rewrite_text(text),
            Value::Array(items) if items.len() <= MAX_SCANNED_VALUES => {
                for item in items {
                    self.rewrite_value(item, depth + 1);
                }
            }
            Value::Object(entries) if entries.len() <= MAX_SCANNED_VALUES => {
                for entry in entries.values_mut() {
                    self.rewrite_value(entry, depth + 1);
                }
            }
            _ => {}
        }
    }

    /// Removes secrets from an error and its causes. What is nested too deeply
    /// is left to the check that follows.
    fn rewrite(&self, error: &mut Error, depth: usize) {
        if depth > MAX_REWRITE_DEPTH {
            return;
        }
        let Error::SecondaryStorage(storage_error) = error else {
            // Foreign errors cannot be changed, only replaced.
            if self.may_remain_in(error.inner()) {
                *error = self.replacement_for(error.inner(), depth).into();
            }
            return;
        };
        let error = Arc::make_mut(storage_error);
        self.rewrite_text(&mut error.name);
        self.rewrite_text(&mut error.message);
        if let Some(stack) = &mut error.stack {
            self.rewrite_text(stack);
        }
        if let Some(command) = &mut error.command {
            self.rewrite_text(&mut command.name);
            for arg in &mut command.args {
                match arg {
                    CommandArg::Text(text) => self.rewrite_text(text),
                    CommandArg::Bytes(bytes) => {
                        let text = String::from_utf8_lossy(bytes);
                        if self.found_in(&text) {
                            *arg = CommandArg::Text(self.redact(&text));
                        }
                    }
                }
            }
        }
        for value in error.properties.values_mut() {
            self.rewrite_value(value, depth + 1);
        }
        if let Some(cause) = &mut error.cause {
            self.rewrite(cause, depth + 1);
        }
    }

    /// Whether an error may still expose a secret, which is assumed for errors
    /// that are too large to check or cannot be read.
    fn may_remain_in(&self, error: &(dyn std::error::Error + 'static)) -> bool {
        let mut check = SecretCheck {
            secrets: self,
            values: 0,
            bytes: 0,
        };
        check.error(error)
    }

    /// Builds an error that keeps the diagnostics of one that may still expose
    /// a secret: its redacted texts, its primitive properties such as `code`,
    /// its command name, and its cause.
    fn replacement_for(
        &self,
        error: &(dyn std::error::Error + 'static),
        depth: usize,
    ) -> SecondaryStorageError {
        let Some(error) = error.downcast_ref::<SecondaryStorageError>() else {
            let message = format_foreign(format_args!("{error}"))
                .map_or_else(|| FALLBACK_MESSAGE.into(), |text| self.redact(&text));
            let mut replacement = SecondaryStorageError::new(message);
            if depth < MAX_REWRITE_DEPTH {
                replacement.cause = guard(|| error.source())
                    .flatten()
                    .map(|source| self.replacement_for(source, depth + 1).into());
            }
            return replacement;
        };
        let properties = error
            .properties
            .iter()
            .filter(|(key, _)| !self.found_in(key))
            .filter_map(|(key, value)| {
                let value = match value {
                    Value::String(text) => self.redact(text).into(),
                    Value::Number(_) | Value::Bool(_) => value.clone(),
                    _ => return None,
                };
                Some((key.clone(), value))
            })
            .collect();
        let cause = error.cause.as_ref().and_then(|cause| {
            if !self.may_remain_in(cause.inner()) {
                Some(cause.clone())
            } else if depth < MAX_REWRITE_DEPTH {
                Some(self.replacement_for(cause.inner(), depth + 1).into())
            } else {
                None
            }
        });
        SecondaryStorageError {
            name: self.redact(&error.name),
            message: self.redact(&error.message),
            stack: error.stack.as_deref().map(|stack| self.redact(stack)),
            command: error.command.as_ref().map(|command| StorageCommand {
                name: self.redact(&command.name),
                args: Vec::new(),
            }),
            properties,
            cause,
        }
    }
}

struct SecretCheck<'a> {
    secrets: &'a Secrets,
    values: usize,
    bytes: usize,
}

impl SecretCheck<'_> {
    fn text(&mut self, text: &str) -> bool {
        self.values += 1;
        self.bytes += text.len();
        self.values > MAX_SCANNED_VALUES
            || self.bytes > MAX_SCANNED_BYTES
            || self.secrets.found_in(text)
    }

    /// Field names are usually short, so only longer secrets count.
    fn key(&mut self, key: &str) -> bool {
        self.bytes += key.len();
        self.bytes > MAX_SCANNED_BYTES
            || (key.len() >= MIN_SUBSTRING_LENGTH && self.secrets.found_in(key))
    }

    /// Whether reading this many more values would be too much.
    fn exceeds_budget(&mut self, values: usize) -> bool {
        self.values = self.values.saturating_add(values);
        self.values > MAX_SCANNED_VALUES
    }

    fn value(&mut self, value: &Value) -> bool {
        let mut pending = vec![value];
        while let Some(value) = pending.pop() {
            let found = match value {
                Value::String(text) => self.text(text),
                Value::Array(items) => self.exceeds_budget(items.len()),
                Value::Object(entries) => {
                    self.exceeds_budget(entries.len()) || entries.keys().any(|key| self.key(key))
                }
                _ => false,
            };
            if found {
                return true;
            }
            // Within the budget, so the queue cannot outgrow it.
            match value {
                Value::Array(items) => pending.extend(items),
                Value::Object(entries) => pending.extend(entries.values()),
                _ => {}
            }
        }
        false
    }

    fn storage_error(&mut self, error: &SecondaryStorageError) -> bool {
        self.text(&error.name)
            || self.text(&error.message)
            || error.stack.as_deref().is_some_and(|stack| self.text(stack))
            || error.command.as_ref().is_some_and(|command| {
                self.text(&command.name)
                    || command.args.iter().any(|arg| match arg {
                        CommandArg::Text(text) => self.text(text),
                        CommandArg::Bytes(bytes) => self.text(&String::from_utf8_lossy(bytes)),
                    })
            })
            || error
                .properties
                .iter()
                .any(|(key, value)| self.key(key) || self.value(value))
    }

    /// Checks the output of a foreign formatter. One that panics now would also
    /// panic when the error is logged.
    fn foreign(&mut self, text: fmt::Arguments<'_>) -> bool {
        format_foreign(text).is_none_or(|text| self.text(&text))
    }

    fn error(&mut self, error: &(dyn std::error::Error + 'static)) -> bool {
        let mut chain = ErrorChain::new(error);
        loop {
            // Reads the source of the error too.
            let Some(next) = guard(|| chain.next()) else {
                return true;
            };
            let Some(error) = next else {
                return chain.end() == ChainEnd::TooDeep;
            };
            let found = match error.downcast_ref::<SecondaryStorageError>() {
                Some(error) => self.storage_error(error),
                // Loggers print these with either of the two formats.
                None => {
                    self.foreign(format_args!("{error}")) || self.foreign(format_args!("{error:?}"))
                }
            };
            if found {
                return true;
            }
        }
    }
}

fn redact_error(error: Error, args: &[&str]) -> Error {
    guard(|| remove_secrets(error, args))
        .unwrap_or_else(|| SecondaryStorageError::new(FALLBACK_MESSAGE).into())
}

fn remove_secrets(mut error: Error, args: &[&str]) -> Error {
    let secrets = Secrets::new(args);
    if secrets.exact.is_empty() || !secrets.may_remain_in(error.inner()) {
        return error;
    }
    secrets.rewrite(&mut error, 0);
    if !secrets.may_remain_in(error.inner()) {
        return error;
    }
    let replacement = secrets.replacement_for(error.inner(), 0);
    if !secrets.may_remain_in(&replacement) {
        return replacement.into();
    }
    // The name is short, so it was checked and redacted in full.
    SecondaryStorageError::new(FALLBACK_MESSAGE)
        .with_name(replacement.name)
        .into()
}

/// Forwards to a storage and redacts its errors.
struct RedactingStorage(Arc<dyn SecondaryStorage>);

#[async_trait]
impl SecondaryStorage for RedactingStorage {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        let result = self.0.get(key).await;
        result.map_err(|error| redact_error(error, &[key]))
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
        let result = self.0.get_and_delete(key).await;
        result.map_err(|error| redact_error(error, &[key]))
    }

    async fn increment(&self, key: &str, ttl: u64) -> Result<u64> {
        let result = self.0.increment(key, ttl).await;
        result.map_err(|error| redact_error(error, &[key]))
    }

    async fn set(&self, key: &str, value: &str, ttl: Option<u64>) -> Result<()> {
        let result = self.0.set(key, value, ttl).await;
        result.map_err(|error| redact_error(error, &[key, value]))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let result = self.0.delete(key).await;
        result.map_err(|error| redact_error(error, &[key]))
    }

    fn name(&self) -> &str {
        self.0.name()
    }
}

static WRAPPERS: WeakMap<Weak<RedactingStorage>> = WeakMap::new();

/// Wraps a secondary storage so its errors never carry the keys or values it
/// was called with.
///
/// Keys include session tokens, and values hold cached sessions. Redis clients
/// put them into errors, as the arguments of the failed command or inside the
/// message. Those errors reach the logger and user error hooks, so they are
/// redacted where the storage call fails.
///
/// A [`SecondaryStorageError`] is changed in place and keeps everything but the
/// text that equals or contains an argument. Any other error is returned as is
/// when neither its display nor its debug output holds one, and replaced by a
/// [`SecondaryStorageError`] with its redacted message and causes otherwise.
///
/// Wrapping a storage twice returns the same wrapper.
pub fn redact_secondary_storage_errors(
    storage: Arc<dyn SecondaryStorage>,
) -> Arc<dyn SecondaryStorage> {
    let any: &dyn Any = storage.as_ref();
    if any.is::<RedactingStorage>() {
        return storage;
    }
    WRAPPERS.get_or_insert(&storage, Weak::upgrade, || {
        let wrapper = Arc::new(RedactingStorage(storage.clone()));
        (Arc::downgrade(&wrapper), wrapper)
    })
}

#[cfg(test)]
#[path = "secondary_storage_errors_tests.rs"]
mod tests;

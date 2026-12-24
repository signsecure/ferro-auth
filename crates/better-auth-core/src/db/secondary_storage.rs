//! The key-value store interface for sessions, verification values, and rate
//! limits.

use std::any::Any;
use std::fmt;

use async_trait::async_trait;

use crate::env::logger;
use crate::error::Result;

/// A key-value store such as Redis.
///
/// Wrap storages with
/// [`redact_secondary_storage_errors`](super::redact_secondary_storage_errors)
/// before use, since keys include session tokens and clients put them into
/// their errors.
#[async_trait]
pub trait SecondaryStorage: Any + Send + Sync {
    /// Reads a value.
    async fn get(&self, key: &str) -> Result<Option<String>>;

    /// Atomically reads a value and deletes it.
    async fn get_and_delete(&self, key: &str) -> Result<Option<String>>;

    /// Atomically adds one to a counter and returns the new value.
    ///
    /// A missing counter starts at `1` and expires after `ttl` seconds. Later
    /// increments never extend that, so the counter covers a fixed window.
    async fn increment(&self, key: &str, ttl: u64) -> Result<u64>;

    /// Writes a value, which expires after `ttl` seconds if set.
    async fn set(&self, key: &str, value: &str, ttl: Option<u64>) -> Result<()>;

    /// Deletes a value.
    async fn delete(&self, key: &str) -> Result<()>;

    /// The name shown in debug output.
    fn name(&self) -> &str {
        std::any::type_name::<Self>()
    }
}

impl fmt::Debug for dyn SecondaryStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecondaryStorage")
            .field(&self.name())
            .finish()
    }
}

/// What to do when a secondary storage operation fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SecondaryStorageErrorMode {
    /// Returns the error, for data that lives only in the storage.
    #[default]
    Throw,
    /// Logs the error and proceeds, for copies of data the database holds.
    Log,
}

impl SecondaryStorageErrorMode {
    /// Applies the mode to the result of an operation. A logged failure
    /// becomes the default value.
    ///
    /// # Errors
    ///
    /// Returns the error of the operation with [`Throw`](Self::Throw).
    pub fn handle<T: Default>(self, message: &str, result: Result<T>) -> Result<T> {
        match (self, result) {
            (Self::Log, Err(error)) => {
                logger().error(message, &[error.into()]);
                Ok(T::default())
            }
            (_, result) => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::console::capture::Capture;
    use crate::error::Error;

    #[test]
    fn returns_or_logs_a_failure() {
        let console = Capture::start();
        let failure = || Err::<Option<String>, _>(Error::msg("unreachable"));
        let handle = |mode: SecondaryStorageErrorMode| mode.handle("Cache read failed", failure());
        assert!(handle(SecondaryStorageErrorMode::Throw).is_err());
        assert!(console.lines().is_empty());
        assert_eq!(handle(SecondaryStorageErrorMode::Log).unwrap(), None);
        let lines = console.lines();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].1.contains("Cache read failed unreachable"));
    }
}

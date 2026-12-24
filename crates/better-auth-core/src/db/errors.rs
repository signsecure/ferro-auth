//! Recognizing errors of database drivers.

use std::error::Error as StdError;
use std::fmt;

use crate::error::{ChainEnd, Error, ErrorChain, SharedError, source_of};

/// Unique violation codes across drivers, whichever property carries them.
const UNIQUE_VIOLATION_CODES: [&str; 14] = [
    "11000",
    "11001",
    "1062",
    "2067",
    "23505",
    "2601",
    "2627",
    "ER_DUP_ENTRY",
    "ER_DUP_ENTRY_WITH_KEY_NAME",
    "ER_DUP_UNIQUE",
    "P2002",
    "SQLITE_CONSTRAINT_PRIMARYKEY",
    "SQLITE_CONSTRAINT_ROWID",
    "SQLITE_CONSTRAINT_UNIQUE",
];

/// Extended SQLite result codes for primary keys and rowids. They only count in
/// `errcode`, because MySQL uses errno 1555 for another error.
const SQLITE_KEY_ERRCODES: [i64; 2] = [1555, 2579];

const UNIQUE_VIOLATION_PHRASES: [&str; 5] = [
    "unique constraint",
    "unique key constraint",
    "duplicate entry",
    "duplicate key",
    "e11000",
];

/// Codes that cover unique, check, and not-null failures alike, so SQLite's
/// wording decides. libSQL servers report `PROXY_ERROR`, with the message of
/// the primary, for a write sent to a replica.
const SQLITE_CONSTRAINT_MESSAGE_CODES: [&str; 2] = ["SQLITE_CONSTRAINT", "PROXY_ERROR"];

/// An error of a database driver, in a form every adapter can produce.
///
/// Adapters convert the errors of their driver to this type so that
/// [`is_unique_violation`] and logs can use the driver's codes.
///
/// ```
/// use better_auth_core::db::{DriverError, is_unique_violation};
///
/// let error = DriverError::new("duplicate key value").with_code("23505");
/// assert!(is_unique_violation(&error));
/// ```
#[derive(Debug, Clone, Default)]
pub struct DriverError {
    /// The error class, such as `SqliteError`.
    pub name: Option<String>,
    /// The message.
    pub message: String,
    /// The main code, such as `23505` or `ER_DUP_ENTRY`.
    pub code: Option<String>,
    /// The extended result code of SQLite.
    pub errcode: Option<i64>,
    /// The error number of MySQL and SQLite, or the SQLSTATE where a driver
    /// puts it here.
    pub errno: Option<String>,
    /// The error number of SQL Server.
    pub number: Option<i64>,
    /// The underlying error.
    pub cause: Option<SharedError>,
}

impl DriverError {
    /// Creates an error with only a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            ..Default::default()
        }
    }

    /// Sets the code, which may be a number.
    #[must_use]
    pub fn with_code(mut self, code: impl ToString) -> Self {
        self.code = Some(code.to_string());
        self
    }

    /// Sets the underlying error.
    #[must_use]
    pub fn with_cause(mut self, cause: impl StdError + Send + Sync + 'static) -> Self {
        self.cause = Some(std::sync::Arc::new(cause));
        self
    }

    fn has_unique_violation_code(&self) -> bool {
        let is_unique = |code: &str| UNIQUE_VIOLATION_CODES.contains(&code);
        let is_unique_number = |code: i64| is_unique(&code.to_string());
        self.code.as_deref().is_some_and(is_unique)
            || self.errno.as_deref().is_some_and(is_unique)
            || self.errcode.is_some_and(is_unique_number)
            || self.number.is_some_and(is_unique_number)
            || (self.code.as_deref() == Some("ERR_SQLITE_ERROR")
                && self
                    .errcode
                    .is_some_and(|code| SQLITE_KEY_ERRCODES.contains(&code)))
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for DriverError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        source_of(&self.cause)
    }
}

/// Whether an error reports a violated unique constraint or primary key.
///
/// It follows [`source`](StdError::source), where ORMs keep the driver error,
/// and reads the codes of [`DriverError`]. Messages only count for errors
/// without a code or source, since they can echo user input. A chain that leads
/// back to itself, or is unreasonably long, has no such error.
pub fn is_unique_violation(error: &(dyn StdError + 'static)) -> bool {
    let mut chain = ErrorChain::new(error);
    let mut root = error;
    for error in chain.by_ref() {
        root = error.downcast_ref::<Error>().map_or(error, Error::inner);
        if root
            .downcast_ref::<DriverError>()
            .is_some_and(DriverError::has_unique_violation_code)
        {
            return true;
        }
    }
    if chain.end() != ChainEnd::Root {
        return false;
    }
    let message = root.to_string();
    let driver_error = root.downcast_ref::<DriverError>();
    match driver_error.and_then(|error| error.code.as_deref()) {
        Some(code) => {
            SQLITE_CONSTRAINT_MESSAGE_CODES.contains(&code)
                && message.contains("UNIQUE constraint failed")
        }
        None => {
            let message = message.to_lowercase();
            UNIQUE_VIOLATION_PHRASES
                .iter()
                .any(|phrase| message.contains(phrase))
        }
    }
}

#[cfg(test)]
#[path = "errors_tests.rs"]
mod tests;

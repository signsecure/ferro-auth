//! The database layer.
//!
//! - [`value`]: the values that travel to and from a store.
//! - [`schema`]: table declarations and the core models.
//! - [`get_tables`]: the tables an auth instance needs.
//! - [`database_index`]: index names and validation.
//! - [`schema_diff`] and [`schema_check`]: finding out whether a store can
//!   hold what Better Auth writes.
//! - [`adapter`]: the adapter interface and factory.
//! - [`secondary_storage`]: the key-value store interface.
//! - [`errors`]: recognizing driver errors.

pub mod adapter;
pub mod database_index;
pub mod errors;
pub mod get_tables;
pub mod schema;
pub mod schema_check;
pub mod schema_diff;
pub mod secondary_storage;
pub mod secondary_storage_errors;
pub mod value;

pub use adapter::DbAdapter;
pub use errors::{DriverError, is_unique_violation};
pub use get_tables::{get_auth_tables, get_auth_tables_with_resolved_indexes};
pub use schema::*;
pub use schema_check::SchemaCheck;
pub use schema_diff::{SchemaFinding, SchemaMismatchError, SchemaSource};
pub use secondary_storage::{SecondaryStorage, SecondaryStorageErrorMode};
pub use secondary_storage_errors::{SecondaryStorageError, redact_secondary_storage_errors};
pub use value::{DbRecord, DbValue, format_date, from_record, parse_date, to_record};

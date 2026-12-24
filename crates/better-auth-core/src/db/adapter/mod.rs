//! The database adapter interface and factory.
//!
//! [`DbAdapter`] is what the rest of Better Auth calls. A database integration
//! implements the smaller [`CustomAdapter`] and wraps it in an
//! [`AdapterFactory`], which handles table and column names, ids, value
//! conversions, joins, and atomic operations.

mod atomic_fallback;
mod config;
mod debug;
mod factory;
mod helpers;
mod id_field;
mod join;
mod naming;
mod types;
mod utils;

pub use config::*;
pub use debug::AdapterTestDebugLogs;
pub use factory::{AdapterFactory, create_adapter_factory};
pub use helpers::AdapterHelpers;
pub use id_field::{IdField, IdFieldConfig, encode_deterministic_id};
pub use naming::SchemaNames;
pub use types::*;
pub use utils::{deepmerge, filter_output_fields, with_apply_default};

#[cfg(test)]
mod atomic_fallback_tests;
#[cfg(test)]
mod factory_tests;
#[cfg(test)]
mod id_field_tests;
#[cfg(test)]
mod naming_tests;
#[cfg(test)]
mod redaction_tests;

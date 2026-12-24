//! Better Auth database and secondary storage adapters.
//!
//! Use the factory returned by [`MemoryDb::adapter`] or [`SqliteAdapter::adapter`]
//! for logical model names, defaults, ID generation and type conversion.
//! Pass the same options to [`InternalAdapterImpl::new`] to enable hooks,
//! session caching and verification storage.
//!
//! ```
//! use better_auth_adapters::{SqliteAdapter, InternalAdapterImpl};
//! use better_auth_core::types::{BetterAuthOptions, InternalAdapter};
//! use std::sync::Arc;
//!
//! # futures::executor::block_on(async {
//! let options = Arc::new(BetterAuthOptions::default());
//! let db = SqliteAdapter::in_memory()?;
//! db.migrate(&options).await?;
//! let adapter = db.adapter(options.clone())?;
//! let internal = InternalAdapterImpl::new(adapter, options);
//! assert_eq!(internal.count_total_users(vec![]).await?, 0);
//! # Ok::<_, better_auth_core::Error>(())
//! # }).unwrap();
//! ```
pub mod field_validator;
pub mod internal_adapter;
pub mod memory;
pub mod migrations;
pub mod revoke_unproven_account_access;
pub mod secondary_storage;
pub mod sqlite;
pub mod verification;
pub mod verification_token_storage;

pub use internal_adapter::InternalAdapterImpl;
pub use memory::{MemoryAdapter, MemoryDb};
pub use migrations::{SqlDialect, get_migrations};
pub use secondary_storage::*;
pub use sqlite::{SqliteAdapter, get_sqlite_introspected_tables};

use async_trait::async_trait;
use better_auth_core::db::adapter::*;
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{BetterAuthOptions, Callback, GenerateId};
use std::sync::{Arc, Mutex};

fn many(a: CustomFindOneArgs) -> CustomFindManyArgs {
    CustomFindManyArgs {
        target: a.target,
        where_clause: a.where_clause,
        select: a.select,
        join: a.join,
        limit: 1,
        sort_by: None,
        offset: None,
    }
}
fn joined(rows: Vec<DbRecord>, relation: JoinRelation) -> DbValue {
    if relation == JoinRelation::OneToOne {
        rows.into_iter()
            .next()
            .map(DbValue::Object)
            .unwrap_or_default()
    } else {
        DbValue::Array(rows.into_iter().map(DbValue::Object).collect())
    }
}

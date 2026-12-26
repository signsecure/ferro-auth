use async_trait::async_trait;

use crate::db::{DbRecord, DbValue};
use crate::error::Result;
use crate::utils::redact::redacted_debug;

/// The outcome of a Cloudflare D1 statement.
#[derive(Clone, PartialEq, Default)]
pub struct D1Result {
    /// The returned rows.
    pub results: Vec<DbRecord>,
    /// Counters about the statement.
    pub meta: D1Meta,
}

redacted_debug!(D1Result {
    results => format_args!("{} rows", results.len()),
    meta,
});

/// Counters D1 reports about a statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct D1Meta {
    /// How many rows the statement changed.
    pub changes: u64,
    /// The rowid of the last inserted row.
    pub last_row_id: i64,
}

/// A prepared Cloudflare D1 statement.
#[async_trait]
pub trait D1PreparedStatement: Send + Sync {
    /// Binds values to the statement's placeholders.
    fn bind(&self, values: &[DbValue]) -> Box<dyn D1PreparedStatement>;
    /// Runs the statement and returns every row.
    async fn all(&self) -> Result<D1Result>;
}

/// A Cloudflare D1-compatible database.
#[async_trait]
pub trait D1Database: Send + Sync {
    /// Prepares a statement.
    fn prepare(&self, query: &str) -> Box<dyn D1PreparedStatement>;
    /// Runs statements in one transaction.
    async fn batch(&self, statements: Vec<Box<dyn D1PreparedStatement>>) -> Result<Vec<D1Result>>;
    /// Runs raw SQL without parameters.
    async fn exec(&self, query: &str) -> Result<()>;
}

#[cfg(test)]
mod tests {
    //! Ported from `packages/core/src/types/database.test.ts`, which checks at
    //! the type level that a D1 binding satisfies the interface.

    use std::sync::Arc;

    use super::*;
    use crate::record;

    #[derive(Clone)]
    struct Statement(String, Vec<DbValue>);

    #[async_trait]
    impl D1PreparedStatement for Statement {
        fn bind(&self, values: &[DbValue]) -> Box<dyn D1PreparedStatement> {
            Box::new(Self(self.0.clone(), values.to_vec()))
        }
        async fn all(&self) -> Result<D1Result> {
            Ok(D1Result {
                results: vec![record! { "query" => &self.0, "values" => self.1.len() as i64 }],
                meta: D1Meta::default(),
            })
        }
    }

    struct Binding;

    #[async_trait]
    impl D1Database for Binding {
        fn prepare(&self, query: &str) -> Box<dyn D1PreparedStatement> {
            Box::new(Statement(query.to_owned(), Vec::new()))
        }
        async fn batch(
            &self,
            statements: Vec<Box<dyn D1PreparedStatement>>,
        ) -> Result<Vec<D1Result>> {
            let mut results = Vec::new();
            for statement in &statements {
                results.push(statement.all().await?);
            }
            Ok(results)
        }
        async fn exec(&self, _query: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn accepts_a_d1_binding() {
        let database: Arc<dyn D1Database> = Arc::new(Binding);
        database.exec("select 1").await.unwrap();
        let statement = database.prepare("select ?").bind(&["a".into()]);
        let results = database.batch(vec![statement]).await.unwrap();
        assert_eq!(
            results[0].results,
            [record! { "query" => "select ?", "values" => 1 }]
        );
    }
}

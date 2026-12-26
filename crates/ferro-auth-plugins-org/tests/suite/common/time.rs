use chrono::Duration;
use ferro_auth::test_utils::TestInstance;
use ferro_auth_core::db::adapter::{UpdateArgs, Where};
use ferro_auth_core::db::{DbRecord, DbValue};

use super::rows;

/// Lets time pass, by moving the dates in these tables into the past.
pub async fn pass(test: &TestInstance, models: &[&str], seconds: i64) {
    let database = test.db().await;
    for model in models {
        for row in rows(test, model, []).await {
            let id = row["id"].clone();
            let dates = row.into_iter().filter_map(|(column, value)| match value {
                DbValue::Date(at) => Some((column, (at - Duration::seconds(seconds)).into())),
                _ => None,
            });
            let dates: DbRecord = dates.collect();
            let update = UpdateArgs::new(*model, [Where::eq("id", id)], dates);
            database.update(update).await.unwrap();
        }
    }
}

//! Atomic operations for adapters without native ones.
//!
//! They read a snapshot of the row, then write on the condition that the row
//! still equals it. That is atomic as long as the adapter checks conditions
//! and writes in one step and reports how many rows it affected.

use std::collections::HashSet;

use super::config::AdapterFactoryConfig;
use super::factory::AdapterFactory;
use super::types::{
    AdapterAction, CleanedWhere, Connector, CustomFindOneArgs, CustomIncrementArgs,
    CustomUpdateArgs, CustomWhereArgs, Where,
};
use crate::db::value::{DbRecord, DbValue, MAX_EXACT_INTEGER};
use crate::error::{BetterAuthError, Result};

const MAX_ATTEMPTS: usize = 5;

/// Whether writing `new` over `old` has no effect, by the rules of `Object.is`
/// in JavaScript, except that dates compare by time.
///
/// Arrays and objects never count as unchanged. The store may keep them in
/// another form than it returns them in, and they are not part of the guard, so
/// skipping the write could miss a change by someone else.
pub(super) fn is_unchanged(old: &DbValue, new: &DbValue) -> bool {
    use DbValue::{Array, Float, Integer, Object};
    match (old, new) {
        (Array(_) | Object(_), _) | (_, Array(_) | Object(_)) => false,
        (Float(a), Float(b)) => {
            (a == b && a.is_sign_negative() == b.is_sign_negative()) || (a.is_nan() && b.is_nan())
        }
        (Integer(a), Float(b)) | (Float(b), Integer(a)) => {
            *a as f64 == *b && !(*a == 0 && b.is_sign_negative())
        }
        (old, new) => old == new,
    }
}

impl AdapterFactoryConfig {
    fn fallback_error(&self, problem: &str) -> BetterAuthError {
        BetterAuthError::new(format!("Adapter \"{}\" {problem}", self.adapter_id))
    }
}

impl AdapterFactory {
    fn fallback_error(&self, problem: &str) -> BetterAuthError {
        self.config().fallback_error(problem)
    }

    async fn read_row(&self, request: &CustomWhereArgs) -> Result<Option<DbRecord>> {
        self.adapter
            .find_one(CustomFindOneArgs {
                target: request.target.clone(),
                where_clause: request.where_clause.clone(),
                ..Default::default()
            })
            .await
    }

    /// The condition that selects exactly this row.
    fn id_condition(
        &self,
        row: &DbRecord,
        model: &str,
        action: AdapterAction,
    ) -> Result<CleanedWhere> {
        let column = self.input_column("id", "id");
        if row.get(column).is_none_or(DbValue::is_null) {
            return Err(self
                .fallback_error("must return the row id for atomic fallbacks.")
                .into());
        }
        // Going through the output transform gives the id its logical form,
        // which the condition then converts back.
        let select = [self.config().output_id_column().to_owned()];
        let id = self
            .adapter_id(row, &self.get_model_name(model)?, &select)
            .filter(|id| {
                matches!(
                    id,
                    DbValue::String(_) | DbValue::Integer(_) | DbValue::Float(_)
                )
            })
            .ok_or_else(|| {
                self.fallback_error(
                    "must expose a logical string or number id through its output transform.",
                )
            })?;
        self.transform_where_clause(model, &[Where::eq("id", id)], action)?
            .pop()
            .ok_or_else(|| {
                BetterAuthError::new("The atomic fallback id condition was transformed away.")
                    .into()
            })
    }

    /// Conditions that hold only while the given columns of the row are
    /// unchanged.
    fn snapshot_guard<'a>(
        &self,
        row: &DbRecord,
        columns: impl Iterator<Item = &'a String>,
        request: &CustomWhereArgs,
        action: AdapterAction,
    ) -> Result<Vec<CleanedWhere>> {
        let selector = &request.where_clause;
        let id = self.id_condition(row, &request.target.model_key, action)?;
        let id_column = id.field.clone();
        // An `Or` clause next to the guard would let other rows match.
        let has_or = selector
            .iter()
            .any(|clause| clause.connector == Connector::Or);
        let mut guard = if has_or { Vec::new() } else { selector.clone() };
        guard.push(id);
        let mut seen = HashSet::from([&id_column]);
        for column in columns {
            if !seen.insert(column) {
                continue;
            }
            let value = row.get(column).cloned().unwrap_or_default();
            if value.is_scalar() {
                guard.push(Where::eq(column, value));
            } else if has_or && selector.iter().any(|clause| clause.field == *column) {
                return Err(self
                    .fallback_error(
                        "must implement native atomic methods for OR predicates on structured values.",
                    )
                    .into());
            }
        }
        Ok(guard)
    }

    fn changed_one(&self, count: u64) -> Result<bool> {
        match count {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(self
                .fallback_error(
                    "must return an affected row count of 0 or 1 from an atomic fallback.",
                )
                .into()),
        }
    }

    pub(super) async fn consume_one_fallback(
        &self,
        request: CustomWhereArgs,
    ) -> Result<Option<DbRecord>> {
        let Some(row) = self.read_row(&request).await? else {
            return Ok(None);
        };
        let columns = row
            .keys()
            .chain(request.where_clause.iter().map(|clause| &clause.field));
        let where_clause =
            self.snapshot_guard(&row, columns, &request, AdapterAction::ConsumeOne)?;
        let count = self
            .adapter
            .delete_many(CustomWhereArgs {
                target: request.target,
                where_clause,
            })
            .await?;
        Ok(self.changed_one(count)?.then_some(row))
    }

    pub(super) async fn increment_one_fallback(
        &self,
        args: CustomIncrementArgs,
    ) -> Result<Option<DbRecord>> {
        let CustomIncrementArgs {
            target,
            where_clause,
            increment,
            set,
        } = args;
        if increment.values().any(|delta| !delta.is_finite()) {
            return Err(BetterAuthError::new(
                "incrementOne requires finite increments and a set object for the atomic fallback.",
            )
            .into());
        }
        let set = set.unwrap_or_default();
        let request = CustomWhereArgs {
            target,
            where_clause,
        };
        for _ in 0..MAX_ATTEMPTS {
            let Some(row) = self.read_row(&request).await? else {
                return Ok(None);
            };
            let mut update = set.clone();
            for (column, delta) in &increment {
                let next = self.next_counter(row.get(column), *delta)?;
                update.insert(column.clone(), next);
            }
            let columns = request
                .where_clause
                .iter()
                .map(|clause| &clause.field)
                .chain(increment.keys())
                .chain(set.keys());
            let where_clause =
                self.snapshot_guard(&row, columns, &request, AdapterAction::IncrementOne)?;
            // A change that changes nothing takes effect with the read. Stores
            // that count changed rows would report zero for it.
            if update
                .iter()
                .all(|(column, value)| row.get(column).is_some_and(|old| is_unchanged(old, value)))
            {
                return Ok(Some(row));
            }
            let count = self
                .adapter
                .update_many(CustomUpdateArgs {
                    target: request.target.clone(),
                    where_clause,
                    update: update.clone(),
                })
                .await?;
            if self.changed_one(count)? {
                // Reading again could return the result of another writer.
                let mut row = row;
                row.extend(update);
                return Ok(Some(row));
            }
        }
        Err(self
            .fallback_error(
                "could not complete an atomic increment due to contention. Retry the operation or implement incrementOne natively.",
            )
            .into())
    }

    /// Adds `delta` to a stored counter. A missing one counts as zero.
    fn next_counter(&self, stored: Option<&DbValue>, delta: f64) -> Result<DbValue> {
        let current = match stored {
            None | Some(DbValue::Null) => Some(0.0),
            // Larger integers would be rounded.
            Some(DbValue::Integer(value))
                if value.unsigned_abs() > MAX_EXACT_INTEGER.unsigned_abs() =>
            {
                None
            }
            Some(value) => value.as_f64().filter(|value| value.is_finite()),
        };
        let current = current.ok_or_else(|| {
            self.fallback_error(
                "must return finite numeric counter values or null for atomic increments.",
            )
        })?;
        let next = current + delta;
        if !next.is_finite() || (delta != 0.0 && next == current) {
            return Err(self
                .fallback_error("cannot represent the requested counter increment safely.")
                .into());
        }
        Ok(DbValue::number(next))
    }
}

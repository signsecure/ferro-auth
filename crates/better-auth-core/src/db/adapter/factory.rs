//! Turns a [`CustomAdapter`] into a [`DbAdapter`].

use std::fmt;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use futures::future::try_join_all;
use indexmap::IndexMap;
use serde_json::json;

use super::config::AdapterFactoryConfig;
use super::debug::AdapterTestDebugLogs;
use super::helpers::AdapterHelpers;
use super::types::*;
use crate::db::get_tables::get_auth_tables;
use crate::db::value::DbRecord;
use crate::error::{BetterAuthError, Error, Result};
use crate::types::{AdapterCreator, BetterAuthOptions, Callback, GenerateId};

const UNSAFE_INPUT: Option<&str> = Some("Unsafe Input");
const PARSED_INPUT: Option<&str> = Some("Parsed Input");
const DB_RESULT: Option<&str> = Some("DB Result");
const PARSED_RESULT: Option<&str> = Some("Parsed Result");

/// The [`DbAdapter`] on top of a [`CustomAdapter`].
///
/// It dereferences to [`AdapterHelpers`], the conversions it applies.
pub struct AdapterFactory {
    helpers: Arc<AdapterHelpers>,
    pub(super) adapter: Arc<dyn CustomAdapter>,
    options: AdapterOptions,
    /// Handed to transactions that run without one.
    this: Weak<Self>,
    logged_transaction: AtomicBool,
}

impl Deref for AdapterFactory {
    type Target = AdapterHelpers;

    fn deref(&self) -> &AdapterHelpers {
        &self.helpers
    }
}

impl fmt::Debug for AdapterFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdapterFactory")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// Creates adapters for the options of an auth instance, for use as
/// [`DatabaseOption::Factory`](crate::types::DatabaseOption::Factory).
pub fn create_adapter_factory(
    config: AdapterFactoryConfig,
    create: impl Fn(Arc<AdapterHelpers>) -> Arc<dyn CustomAdapter> + Send + Sync + 'static,
) -> AdapterCreator {
    Callback(Arc::new(move |options| {
        Ok(AdapterFactory::new(options, config.clone(), &create)?)
    }))
}

impl AdapterFactory {
    /// Creates the adapter of an auth instance. `create` receives the helpers
    /// the custom adapter may use.
    ///
    /// # Errors
    ///
    /// Fails when the options describe an invalid schema, or numeric ids the
    /// database does not support.
    pub fn new(
        options: Arc<BetterAuthOptions>,
        config: AdapterFactoryConfig,
        create: impl FnOnce(Arc<AdapterHelpers>) -> Arc<dyn CustomAdapter>,
    ) -> Result<Arc<Self>, BetterAuthError> {
        let is_serial = matches!(
            options.advanced.database.generate_id,
            Some(GenerateId::Serial)
        );
        if is_serial && !config.supports_numeric_ids {
            return Err(BetterAuthError::new(format!(
                "[{}] Your database or database adapter does not support numeric ids. Please disable \"useNumberId\" in your config.",
                config.name()
            )));
        }
        let schema = get_auth_tables(&options)?;
        let helpers = Arc::new(AdapterHelpers::new(options, config.clone(), schema));
        let adapter = create(helpers.clone());
        helpers.set_adapter(&adapter);
        Ok(Arc::new_cyclic(|this| Self {
            options: AdapterOptions {
                adapter_config: config,
                custom: adapter.options(),
            },
            helpers,
            adapter,
            this: this.clone(),
            logged_transaction: AtomicBool::new(false),
        }))
    }

    /// The recorded debug logs, with
    /// [`DebugLogs::AdapterTests`](super::DebugLogs::AdapterTests).
    pub fn adapter_test_debug_logs(&self) -> Option<AdapterTestDebugLogs<'_>> {
        self.debug
            .is_recording()
            .then(|| AdapterTestDebugLogs(&self.debug))
    }

    fn target(&self, model: &str) -> Result<ModelTarget> {
        let model_key = self.get_default_model_name(model)?;
        Ok(ModelTarget {
            model: self.get_model_name(model_key)?,
            model_key: model_key.to_owned(),
        })
    }

    async fn input(
        &self,
        data: DbRecord,
        target: &ModelTarget,
        action: AdapterAction,
        force_allow_id: bool,
    ) -> Result<DbRecord> {
        if self.config().disable_transform_input {
            return Ok(data);
        }
        self.transform_input(&data, &target.model_key, action, force_allow_id)
            .await
    }

    async fn output(
        &self,
        row: Option<DbRecord>,
        target: &ModelTarget,
        select: Option<&[String]>,
        join: Option<&Join>,
    ) -> Result<Option<DbRecord>> {
        if self.config().disable_transform_output {
            return Ok(row);
        }
        let model = &target.model_key;
        let select = select.unwrap_or_default();
        match join {
            Some(join) if self.config().disable_transform_join => {
                self.transform_output_with_raw_joins(row, model, select, join)
                    .await
            }
            join => {
                let join = join.and_then(Join::resolved);
                self.transform_output(row, model, select, join).await
            }
        }
    }

    /// Resolves the joins of a query, which may add to `select`, unless the
    /// adapter wants them as they are.
    fn prepare_join(
        &self,
        target: &ModelTarget,
        join: Option<Join>,
        select: &mut Option<Vec<String>>,
    ) -> Result<Option<Join>> {
        if self.config().disable_transform_join {
            return Ok(join);
        }
        let config = self.resolve_join(&target.model_key, join, select)?;
        Ok(config.map(Join::Resolved))
    }

    /// Whether the custom adapter should run joins itself.
    fn passes_joins(&self) -> bool {
        self.config().disable_transform_join
            || self.helpers.options().advanced.database.joins == Some(true)
    }
}

#[async_trait]
impl DbAdapter for AdapterFactory {
    fn id(&self) -> &str {
        &self.config().adapter_id
    }

    async fn create(&self, mut args: CreateArgs) -> Result<DbRecord> {
        let action = AdapterAction::Create;
        let target = self.target(&args.model)?;
        let model = &target.model;
        if !args.force_allow_id && args.data.shift_remove("id").is_some() {
            self.logger().warn(
                &format!(
                    "[{}] - You are trying to create a record with an id. This is not allowed as we handle id generation for you, unless you pass in the `forceAllowId` parameter. The id will be ignored.",
                    self.config().name()
                ),
                &[],
            );
        }
        let log = self.debug.operation(action, 4);
        log.step(
            1,
            UNSAFE_INPUT,
            || json!({ "model": model, "data": args.data }),
        );
        let data = self
            .input(args.data, &target, action, args.force_allow_id)
            .await?;
        log.step(2, PARSED_INPUT, || json!({ "model": model, "data": data }));
        let query = CustomCreateArgs {
            target: target.clone(),
            data,
        };
        let row = self.span(action, model, self.adapter.create(query)).await?;
        log.step(3, DB_RESULT, || json!({ "model": model, "res": row }));
        let row = self
            .output(Some(row), &target, args.select.as_deref(), None)
            .await?
            .unwrap_or_default();
        log.step(4, PARSED_RESULT, || json!({ "model": model, "data": row }));
        Ok(row)
    }

    async fn update(&self, args: UpdateArgs) -> Result<Option<DbRecord>> {
        let action = AdapterAction::Update;
        let target = self.target(&args.model)?;
        let model = &target.model;
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        // Without conditions there is no single row to update.
        if where_clause.is_empty() {
            return Ok(None);
        }
        let log = self.debug.operation(action, 4);
        log.step(
            1,
            UNSAFE_INPUT,
            || json!({ "model": model, "data": args.update }),
        );
        let update = self.input(args.update, &target, action, false).await?;
        log.step(
            2,
            PARSED_INPUT,
            || json!({ "model": model, "data": update }),
        );
        let query = CustomUpdateArgs {
            target: target.clone(),
            where_clause,
            update,
        };
        let row = self.span(action, model, self.adapter.update(query)).await?;
        log.step(3, DB_RESULT, || json!({ "model": model, "data": row }));
        let row = self.output(row, &target, None, None).await?;
        log.step(4, PARSED_RESULT, || json!({ "model": model, "data": row }));
        Ok(row)
    }

    async fn update_many(&self, args: UpdateArgs) -> Result<u64> {
        let action = AdapterAction::UpdateMany;
        let target = self.target(&args.model)?;
        let model = target.model.clone();
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        let log = self.debug.operation(action, 3);
        log.step(
            1,
            UNSAFE_INPUT,
            || json!({ "model": model, "data": args.update }),
        );
        let update = self
            .input(args.update, &target, AdapterAction::Update, false)
            .await?;
        log.step(
            2,
            PARSED_INPUT,
            || json!({ "model": model, "data": update }),
        );
        let query = CustomUpdateArgs {
            target,
            where_clause,
            update,
        };
        let count = self
            .span(action, &model, self.adapter.update_many(query))
            .await?;
        log.step(3, DB_RESULT, || json!({ "model": model, "data": count }));
        Ok(count)
    }

    async fn find_one(&self, args: FindOneArgs) -> Result<Option<DbRecord>> {
        let action = AdapterAction::FindOne;
        let target = self.target(&args.model)?;
        let model = &target.model;
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        let mut select = args.select;
        let join = self.prepare_join(&target, args.join, &mut select)?;
        let log = self.debug.operation(action, 3);
        log.step(
            1,
            None,
            || json!({ "model": model, "where": where_clause, "select": select, "join": join }),
        );
        let query = CustomFindOneArgs {
            target: target.clone(),
            where_clause,
            select: select.clone(),
            join: join.clone().filter(|_| self.passes_joins()),
        };
        let row = self
            .span(action, model, self.adapter.find_one(query))
            .await?;
        log.step(2, DB_RESULT, || json!({ "model": model, "data": row }));
        let row = self
            .output(row, &target, select.as_deref(), join.as_ref())
            .await?;
        log.step(3, PARSED_RESULT, || json!({ "model": model, "data": row }));
        Ok(row)
    }

    async fn find_many(&self, args: FindManyArgs) -> Result<Vec<DbRecord>> {
        let action = AdapterAction::FindMany;
        let target = self.target(&args.model)?;
        let model = &target.model;
        let limit = args.limit.unwrap_or_else(|| self.default_limit());
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        let mut select = args.select;
        let join = self.prepare_join(&target, args.join, &mut select)?;
        let log = self.debug.operation(action, 3);
        log.step(1, None, || {
            json!({
                "model": model,
                "where": where_clause,
                "limit": limit,
                "sortBy": args.sort_by,
                "offset": args.offset,
                "join": join,
            })
        });
        let query = CustomFindManyArgs {
            target: target.clone(),
            where_clause,
            limit,
            select: select.clone(),
            sort_by: args.sort_by,
            offset: args.offset,
            join: join.clone().filter(|_| self.passes_joins()),
        };
        let rows = self
            .span(action, model, self.adapter.find_many(query))
            .await?;
        log.step(2, DB_RESULT, || json!({ "model": model, "data": rows }));
        let rows: Vec<_> = try_join_all(
            rows.into_iter()
                .map(|row| self.output(Some(row), &target, select.as_deref(), join.as_ref())),
        )
        .await?
        .into_iter()
        .flatten()
        .collect();
        log.step(3, PARSED_RESULT, || json!({ "model": model, "data": rows }));
        Ok(rows)
    }

    async fn delete(&self, args: WhereArgs) -> Result<()> {
        let action = AdapterAction::Delete;
        let target = self.target(&args.model)?;
        let model = target.model.clone();
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        // Without conditions there is no single row to delete.
        if where_clause.is_empty() {
            return Ok(());
        }
        let log = self.debug.operation(action, 2);
        log.step(1, None, || json!({ "model": model, "where": where_clause }));
        let query = CustomWhereArgs {
            target,
            where_clause,
        };
        self.span(action, &model, self.adapter.delete(query))
            .await?;
        log.step(2, DB_RESULT, || json!({ "model": model }));
        Ok(())
    }

    async fn delete_many(&self, args: WhereArgs) -> Result<u64> {
        let action = AdapterAction::DeleteMany;
        let target = self.target(&args.model)?;
        let model = target.model.clone();
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        let log = self.debug.operation(action, 2);
        log.step(
            1,
            Some("DeleteMany"),
            || json!({ "model": model, "where": where_clause }),
        );
        let query = CustomWhereArgs {
            target,
            where_clause,
        };
        let count = self
            .span(action, &model, self.adapter.delete_many(query))
            .await?;
        log.step(2, DB_RESULT, || json!({ "model": model, "data": count }));
        Ok(count)
    }

    async fn consume_one(&self, args: WhereArgs) -> Result<Option<DbRecord>> {
        let action = AdapterAction::ConsumeOne;
        let target = self.target(&args.model)?;
        let model = &target.model;
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        let log = self.debug.operation(action, 3);
        log.step(
            1,
            Some("ConsumeOne"),
            || json!({ "model": model, "where": where_clause }),
        );
        let query = CustomWhereArgs {
            target: target.clone(),
            where_clause,
        };
        let row = self
            .span(action, model, async {
                if self.adapter.supports_consume_one() {
                    self.adapter.consume_one(query).await
                } else {
                    self.consume_one_fallback(query).await
                }
            })
            .await?;
        log.step(2, DB_RESULT, || json!({ "model": model, "data": row }));
        let row = self.output(row, &target, None, None).await?;
        log.step(3, PARSED_RESULT, || json!({ "model": model, "data": row }));
        Ok(row)
    }

    async fn increment_one(&self, args: IncrementArgs) -> Result<Option<DbRecord>> {
        let action = AdapterAction::IncrementOne;
        if args.increment.is_empty() && args.set.as_ref().is_none_or(IndexMap::is_empty) {
            // This would compile to an `UPDATE` without assignments.
            return Err(BetterAuthError::new(
                "incrementOne requires a non-empty `increment` or `set`; both were empty.",
            )
            .into());
        }
        let target = self.target(&args.model)?;
        let model = &target.model;
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        let log = self.debug.operation(action, 3);
        log.step(1, Some("IncrementOne"), || {
            json!({
                "model": model,
                "where": where_clause,
                "increment": args.increment,
                "set": args.set,
            })
        });
        let increment = args
            .increment
            .into_iter()
            .map(|(field, delta)| {
                // A mapped column does not have to be part of the schema.
                let column = match self.config().map_keys_transform_input.get(&field) {
                    Some(column) => column,
                    None => self.get_field_name(&target.model_key, &field)?,
                };
                Ok((column.to_owned(), delta))
            })
            .collect::<Result<IndexMap<_, _>>>()?;
        let set = match args.set {
            Some(set) => Some(
                self.input(set, &target, AdapterAction::Update, false)
                    .await?,
            ),
            None => None,
        };
        if increment.is_empty() && set.as_ref().is_none_or(IndexMap::is_empty) {
            return Err(BetterAuthError::new(
                "incrementOne resolved to an empty update: every increment/set field was unknown to the schema or transformed away.",
            )
            .into());
        }
        let query = CustomIncrementArgs {
            target: target.clone(),
            where_clause,
            increment,
            set,
        };
        let row = self
            .span(action, model, async {
                if self.adapter.supports_increment_one() {
                    self.adapter.increment_one(query).await
                } else {
                    self.increment_one_fallback(query).await
                }
            })
            .await?;
        log.step(2, DB_RESULT, || json!({ "model": model, "data": row }));
        let row = self.output(row, &target, None, None).await?;
        log.step(3, PARSED_RESULT, || json!({ "model": model, "data": row }));
        Ok(row)
    }

    async fn count(&self, args: WhereArgs) -> Result<u64> {
        let action = AdapterAction::Count;
        let target = self.target(&args.model)?;
        let model = target.model.clone();
        let where_clause =
            self.transform_where_clause(&target.model_key, &args.where_clause, action)?;
        let log = self.debug.operation(action, 2);
        log.step(1, None, || json!({ "model": model, "where": where_clause }));
        let query = CustomWhereArgs {
            target,
            where_clause,
        };
        let count = self.span(action, &model, self.adapter.count(query)).await?;
        log.step(2, None, || json!({ "model": model, "data": count }));
        Ok(count)
    }

    async fn transaction<'a>(&'a self, mut callback: TransactionCallback<'a>) -> Result<()> {
        let Some(transaction) = &self.config().transaction else {
            let adapter = self
                .this
                .upgrade()
                .ok_or_else(|| Error::msg("The database adapter is not available."))?;
            return callback(adapter).await;
        };
        if !self.logged_transaction.swap(true, Ordering::Relaxed) {
            self.logger().debug(
                &format!(
                    "[{}] - Using provided transaction implementation.",
                    self.config().name()
                ),
                &[],
            );
        }
        transaction(callback).await
    }

    async fn create_schema(&self, file: Option<&str>) -> Result<Option<AdapterSchemaCreation>> {
        // The schema already leaves out sessions kept in secondary storage.
        self.adapter
            .create_schema(CustomCreateSchemaArgs {
                file: file.map(str::to_owned),
                tables: self.schema().as_ref().clone(),
            })
            .await
    }

    fn options(&self) -> Option<&AdapterOptions> {
        Some(&self.options)
    }

    fn uses_object_id_key(&self, model: &str) -> bool {
        self.adapter.uses_object_id_key(model)
    }
}

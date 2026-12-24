//! Queries and the traits that run them.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use futures::future::BoxFuture;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use super::config::AdapterFactoryConfig;
use crate::db::schema::BetterAuthDBSchema;
use crate::db::value::{DbRecord, DbValue, from_record, to_record};
use crate::error::{BetterAuthError, Result};
use crate::utils::redact::{Redacted, names, redacted, redacted_debug};

/// A comparison in a [`Where`] clause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    /// Equal. Comparing with null finds rows without a value.
    #[default]
    Eq,
    /// Not equal.
    Ne,
    /// Less than.
    Lt,
    /// Less than or equal.
    Lte,
    /// Greater than.
    Gt,
    /// Greater than or equal.
    Gte,
    /// Equal to one of the values of an array.
    In,
    /// Equal to none of the values of an array.
    NotIn,
    /// Contains a text.
    Contains,
    /// Starts with a text.
    StartsWith,
    /// Ends with a text.
    EndsWith,
}

impl Operator {
    /// Every operator.
    pub const ALL: [Self; 11] = [
        Self::Eq,
        Self::Ne,
        Self::Lt,
        Self::Lte,
        Self::Gt,
        Self::Gte,
        Self::In,
        Self::NotIn,
        Self::Contains,
        Self::StartsWith,
        Self::EndsWith,
    ];

    /// The name, such as `starts_with`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::In => "in",
            Self::NotIn => "not_in",
            Self::Contains => "contains",
            Self::StartsWith => "starts_with",
            Self::EndsWith => "ends_with",
        }
    }
}

/// How a [`Where`] clause combines with the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Connector {
    /// The clause must match.
    #[default]
    And,
    /// At least one of the clauses with this connector must match.
    Or,
}

/// Whether text comparisons respect case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WhereMode {
    /// They do.
    #[default]
    Sensitive,
    /// They do not.
    Insensitive,
}

/// A condition on a field.
///
/// Every `And` clause must match. If any clause uses [`Connector::Or`], at
/// least one of those must match too. Conditions cannot nest.
///
/// ```
/// use better_auth_core::db::adapter::{Operator, Where};
///
/// let recent = [
///     Where::eq("userId", "user-1"),
///     Where::new("expiresAt", Operator::Gt, chrono::Utc::now()),
/// ];
/// # assert_eq!(recent[1].operator.as_str(), "gt");
/// ```
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Where {
    /// The field.
    pub field: String,
    /// The value to compare with.
    pub value: DbValue,
    /// The comparison.
    #[serde(default)]
    pub operator: Operator,
    /// How the clause combines with the others.
    #[serde(default)]
    pub connector: Connector,
    /// Whether text comparisons respect case.
    #[serde(default)]
    pub mode: WhereMode,
}

// The value may be a session token.
redacted_debug!(Where {
    field,
    value => Redacted,
    operator,
    connector,
    mode,
});

impl Where {
    /// Creates a condition that is combined with `And`.
    pub fn new(field: impl Into<String>, operator: Operator, value: impl Into<DbValue>) -> Self {
        Self {
            field: field.into(),
            value: value.into(),
            operator,
            connector: Connector::And,
            mode: WhereMode::Sensitive,
        }
    }

    /// Requires a field to equal a value.
    pub fn eq(field: impl Into<String>, value: impl Into<DbValue>) -> Self {
        Self::new(field, Operator::Eq, value)
    }

    /// Combines the condition with [`Connector::Or`].
    #[must_use]
    pub fn or(mut self) -> Self {
        self.connector = Connector::Or;
        self
    }

    /// Ignores case.
    #[must_use]
    pub fn insensitive(mut self) -> Self {
        self.mode = WhereMode::Insensitive;
        self
    }
}

/// A condition with column names and converted values, as custom adapters
/// receive it.
pub type CleanedWhere = Where;

/// The direction of a sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortDirection {
    /// Smallest first.
    #[default]
    Asc,
    /// Largest first.
    Desc,
}

/// The order of results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortBy {
    /// The field.
    pub field: String,
    /// The direction.
    pub direction: SortDirection,
}

/// Whether and how to join a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum JoinSelection {
    /// `true` joins the model.
    Enabled(bool),
    /// Joins up to this many rows.
    Limit(u64),
}

/// The models to join by name.
pub type JoinOption = IndexMap<String, JoinSelection>;

/// How many rows a join finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JoinRelation {
    /// One row, returned as an object or null.
    OneToOne,
    /// Any number of rows, returned as an array.
    #[default]
    OneToMany,
    /// Any number of rows through a third table, returned as an array.
    ManyToMany,
}

/// The columns a join compares.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinOn {
    /// The column of the main table.
    pub from: String,
    /// The column of the joined table.
    pub to: String,
}

/// A join resolved to columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinModelConfig {
    /// The model the caller asked for. The result is stored under its name.
    pub model_key: Option<String>,
    /// The columns to compare.
    pub on: JoinOn,
    /// The maximum number of rows. One for unique relations.
    pub limit: Option<u64>,
    /// The relation.
    #[serde(default)]
    pub relation: JoinRelation,
}

/// Joins resolved to columns, by table name.
pub type JoinConfig = IndexMap<String, JoinModelConfig>;

/// The joins of a query.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Join {
    /// Models, resolved through the foreign keys of the schema.
    Models(JoinOption),
    /// Joins the caller has already resolved.
    Resolved(JoinConfig),
}

impl Join {
    /// Joins these models with their default limits.
    pub fn models<S: Into<String>>(models: impl IntoIterator<Item = S>) -> Self {
        Self::Models(
            models
                .into_iter()
                .map(|model| (model.into(), JoinSelection::Enabled(true)))
                .collect(),
        )
    }

    /// The columns to join on, unless only models are given.
    pub fn resolved(&self) -> Option<&JoinConfig> {
        match self {
            Self::Models(_) => None,
            Self::Resolved(config) => Some(config),
        }
    }
}

/// An adapter operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum AdapterAction {
    Create,
    Update,
    FindOne,
    FindMany,
    UpdateMany,
    Delete,
    DeleteMany,
    ConsumeOne,
    IncrementOne,
    Count,
}

impl AdapterAction {
    /// The name, such as `findOne`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::FindOne => "findOne",
            Self::FindMany => "findMany",
            Self::UpdateMany => "updateMany",
            Self::Delete => "delete",
            Self::DeleteMany => "deleteMany",
            Self::ConsumeOne => "consumeOne",
            Self::IncrementOne => "incrementOne",
            Self::Count => "count",
        }
    }
}

/// Inserts a row.
#[derive(Clone, PartialEq, Default)]
pub struct CreateArgs {
    /// The model.
    pub model: String,
    /// The fields.
    pub data: DbRecord,
    /// The fields to return. All when unset.
    pub select: Option<Vec<String>>,
    /// Uses the `id` in `data`, which is ignored otherwise.
    pub force_allow_id: bool,
}

redacted_debug!(CreateArgs {
    model,
    data => names(data),
    select,
    force_allow_id,
});

impl CreateArgs {
    /// Inserts `data` into `model`.
    pub fn new(model: impl Into<String>, data: DbRecord) -> Self {
        Self {
            model: model.into(),
            data,
            ..Default::default()
        }
    }
}

/// Finds a row.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FindOneArgs {
    /// The model.
    pub model: String,
    /// The conditions.
    pub where_clause: Vec<Where>,
    /// The fields to return. All when unset.
    pub select: Option<Vec<String>>,
    /// Related models to return with the row.
    pub join: Option<Join>,
}

impl FindOneArgs {
    /// Finds a row of `model`.
    pub fn new(model: impl Into<String>, where_clause: impl Into<Vec<Where>>) -> Self {
        Self {
            model: model.into(),
            where_clause: where_clause.into(),
            ..Default::default()
        }
    }
}

/// Finds rows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FindManyArgs {
    /// The model.
    pub model: String,
    /// The conditions. Every row matches when empty.
    pub where_clause: Vec<Where>,
    /// The maximum number of rows. Defaults to
    /// [`default_find_many_limit`](crate::types::DatabaseSettings::default_find_many_limit).
    pub limit: Option<u64>,
    /// The fields to return. All when unset.
    pub select: Option<Vec<String>>,
    /// The order.
    pub sort_by: Option<SortBy>,
    /// The number of rows to skip.
    pub offset: Option<u64>,
    /// Related models to return with each row.
    pub join: Option<Join>,
}

impl FindManyArgs {
    /// Finds rows of `model`.
    pub fn new(model: impl Into<String>, where_clause: impl Into<Vec<Where>>) -> Self {
        Self {
            model: model.into(),
            where_clause: where_clause.into(),
            ..Default::default()
        }
    }
}

/// Updates one or more rows.
#[derive(Clone, PartialEq, Default)]
pub struct UpdateArgs {
    /// The model.
    pub model: String,
    /// The conditions.
    pub where_clause: Vec<Where>,
    /// The fields to change.
    pub update: DbRecord,
}

redacted_debug!(UpdateArgs {
    model,
    where_clause,
    update => names(update),
});

impl UpdateArgs {
    /// Updates rows of `model`.
    pub fn new(
        model: impl Into<String>,
        where_clause: impl Into<Vec<Where>>,
        update: DbRecord,
    ) -> Self {
        Self {
            model: model.into(),
            where_clause: where_clause.into(),
            update,
        }
    }
}

/// Selects rows to count, delete, or consume.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct WhereArgs {
    /// The model.
    pub model: String,
    /// The conditions.
    pub where_clause: Vec<Where>,
}

impl WhereArgs {
    /// Selects rows of `model`.
    pub fn new(model: impl Into<String>, where_clause: impl Into<Vec<Where>>) -> Self {
        Self {
            model: model.into(),
            where_clause: where_clause.into(),
        }
    }
}

/// Adds to number fields of a row.
#[derive(Clone, PartialEq, Default)]
pub struct IncrementArgs {
    /// The model.
    pub model: String,
    /// Selects the row and guards the change: nothing happens unless the row
    /// still matches when it is written.
    pub where_clause: Vec<Where>,
    /// The amounts by field. Negative ones subtract.
    pub increment: IndexMap<String, f64>,
    /// Fields to set in the same step.
    pub set: Option<DbRecord>,
}

redacted_debug!(IncrementArgs {
    model,
    where_clause,
    increment,
    set => set.as_ref().map(names),
});

impl IncrementArgs {
    /// Adds `amount` to `field` of a row of `model`.
    pub fn new(
        model: impl Into<String>,
        where_clause: impl Into<Vec<Where>>,
        field: impl Into<String>,
        amount: f64,
    ) -> Self {
        Self {
            model: model.into(),
            where_clause: where_clause.into(),
            increment: IndexMap::from([(field.into(), amount)]),
            set: None,
        }
    }
}

/// Generated schema code.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdapterSchemaCreation {
    /// The code.
    pub code: String,
    /// The file to write it to, relative to the project.
    pub path: String,
    /// Appends to an existing file. Ignored with `overwrite`.
    pub append: bool,
    /// Replaces an existing file.
    pub overwrite: bool,
}

/// The work of a transaction.
///
/// The adapter passes it an adapter bound to the transaction. It may call it
/// again after a transient abort, so work outside of the database belongs in
/// [`queue_after_transaction_hook`](crate::context::queue_after_transaction_hook).
pub type TransactionCallback<'a> =
    Box<dyn FnMut(Arc<dyn DbAdapter>) -> BoxFuture<'a, Result<()>> + Send + 'a>;

/// What an adapter reveals about itself.
#[derive(Clone, Default)]
pub struct AdapterOptions {
    /// The factory configuration.
    pub adapter_config: AdapterFactoryConfig,
    /// Further options of the integration.
    pub custom: Option<Value>,
}

// The custom options may include a connection string.
redacted_debug!(AdapterOptions {
    adapter_config,
    custom => redacted(custom),
});

/// Stores and retrieves the models of Better Auth.
///
/// Models and fields go by their schema keys, whatever the tables and columns
/// are called. Integrations should implement [`CustomAdapter`] instead and use
/// [`AdapterFactory`](super::AdapterFactory).
#[async_trait]
pub trait DbAdapter: Any + Send + Sync {
    /// The id, such as `postgres`.
    fn id(&self) -> &str;

    /// Inserts a row and returns it.
    async fn create(&self, args: CreateArgs) -> Result<DbRecord>;

    /// Finds a row.
    async fn find_one(&self, args: FindOneArgs) -> Result<Option<DbRecord>>;

    /// Finds rows.
    async fn find_many(&self, args: FindManyArgs) -> Result<Vec<DbRecord>>;

    /// Counts rows.
    async fn count(&self, args: WhereArgs) -> Result<u64>;

    /// Updates a row and returns it, or `None` when none matched.
    ///
    /// Nothing happens without conditions; use
    /// [`update_many`](Self::update_many) to change every row. For guarded
    /// state transitions use [`increment_one`](Self::increment_one), since this
    /// method is not safe under concurrency.
    async fn update(&self, args: UpdateArgs) -> Result<Option<DbRecord>>;

    /// Updates rows and returns how many matched.
    async fn update_many(&self, args: UpdateArgs) -> Result<u64>;

    /// Deletes a row.
    ///
    /// Nothing happens without conditions; use
    /// [`delete_many`](Self::delete_many) to delete every row.
    async fn delete(&self, args: WhereArgs) -> Result<()>;

    /// Deletes rows and returns how many matched.
    async fn delete_many(&self, args: WhereArgs) -> Result<u64>;

    /// Atomically deletes a row and returns it, or `None` when none matched.
    ///
    /// Of several concurrent callers exactly one receives the row, which makes
    /// this the way to consume single-use credentials. It never deletes more
    /// than one row.
    async fn consume_one(&self, args: WhereArgs) -> Result<Option<DbRecord>>;

    /// Atomically adds to number fields of a row and returns it, or `None` when
    /// none matched.
    ///
    /// The conditions also guard the change, so `remaining > 0` with an
    /// increment of `-1` never makes `remaining` negative. A row returned does
    /// not imply exclusive ownership of it.
    async fn increment_one(&self, args: IncrementArgs) -> Result<Option<DbRecord>>;

    /// Runs work in a transaction, or directly when the adapter has none.
    ///
    /// Prefer [`run_with_transaction`](crate::context::run_with_transaction),
    /// which returns a value and makes the transaction available to nested
    /// calls.
    async fn transaction<'a>(&'a self, callback: TransactionCallback<'a>) -> Result<()>;

    /// Generates schema code, or returns `None` when the adapter cannot.
    async fn create_schema(&self, _file: Option<&str>) -> Result<Option<AdapterSchemaCreation>> {
        Ok(None)
    }

    /// The options of the adapter, if it was made by a factory.
    fn options(&self) -> Option<&AdapterOptions> {
        None
    }

    /// Whether the id column of `model` only accepts MongoDB ObjectIds.
    fn uses_object_id_key(&self, _model: &str) -> bool {
        false
    }
}

impl fmt::Debug for dyn DbAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("DbAdapter").field(&self.id()).finish()
    }
}

/// Conversions between rows and models such as
/// [`User`](crate::db::schema::User).
#[async_trait]
pub trait DbAdapterExt: DbAdapter {
    /// Inserts a model and returns the stored one.
    async fn create_model<T, R>(&self, model: &str, data: &T) -> Result<R>
    where
        T: Serialize + Sync,
        R: DeserializeOwned,
    {
        from_record(
            self.create(CreateArgs::new(model, to_record(data)?))
                .await?,
        )
    }

    /// Finds a row as a model.
    async fn find_one_as<R: DeserializeOwned>(&self, args: FindOneArgs) -> Result<Option<R>> {
        self.find_one(args).await?.map(from_record).transpose()
    }

    /// Finds rows as models.
    async fn find_many_as<R: DeserializeOwned>(&self, args: FindManyArgs) -> Result<Vec<R>> {
        self.find_many(args)
            .await?
            .into_iter()
            .map(from_record)
            .collect()
    }
}

impl<A: DbAdapter + ?Sized> DbAdapterExt for A {}

/// The table an operation runs on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModelTarget {
    /// The table name.
    pub model: String,
    /// The schema key.
    pub model_key: String,
}

/// Inserts a row. See [`CustomAdapter::create`].
#[derive(Clone, PartialEq, Default)]
pub struct CustomCreateArgs {
    /// The table.
    pub target: ModelTarget,
    /// The columns.
    pub data: DbRecord,
}

redacted_debug!(CustomCreateArgs {
    target,
    data => names(data),
});

/// Finds a row. See [`CustomAdapter::find_one`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CustomFindOneArgs {
    /// The table.
    pub target: ModelTarget,
    /// The conditions.
    pub where_clause: Vec<CleanedWhere>,
    /// The fields the caller asked for, by field name.
    pub select: Option<Vec<String>>,
    /// Joins to resolve natively. A row without an entry for a join gets it
    /// through a second query.
    ///
    /// They are [`Join::Resolved`], except with
    /// [`disable_transform_join`](AdapterFactoryConfig::disable_transform_join),
    /// which passes them as the caller wrote them.
    pub join: Option<Join>,
}

/// Finds rows. See [`CustomAdapter::find_many`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CustomFindManyArgs {
    /// The table.
    pub target: ModelTarget,
    /// The conditions.
    pub where_clause: Vec<CleanedWhere>,
    /// The maximum number of rows.
    pub limit: u64,
    /// The fields the caller asked for, by field name.
    pub select: Option<Vec<String>>,
    /// The order, by field name.
    pub sort_by: Option<SortBy>,
    /// The number of rows to skip.
    pub offset: Option<u64>,
    /// Joins to resolve natively, as in [`CustomFindOneArgs::join`].
    pub join: Option<Join>,
}

/// Updates rows. See [`CustomAdapter::update`].
#[derive(Clone, PartialEq, Default)]
pub struct CustomUpdateArgs {
    /// The table.
    pub target: ModelTarget,
    /// The conditions.
    pub where_clause: Vec<CleanedWhere>,
    /// The columns to change.
    pub update: DbRecord,
}

redacted_debug!(CustomUpdateArgs {
    target,
    where_clause,
    update => names(update),
});

/// Selects rows. See [`CustomAdapter::delete_many`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CustomWhereArgs {
    /// The table.
    pub target: ModelTarget,
    /// The conditions.
    pub where_clause: Vec<CleanedWhere>,
}

/// Adds to columns of a row. See [`CustomAdapter::increment_one`].
#[derive(Clone, PartialEq, Default)]
pub struct CustomIncrementArgs {
    /// The table.
    pub target: ModelTarget,
    /// Selects the row and guards the change.
    pub where_clause: Vec<CleanedWhere>,
    /// The amounts by column.
    pub increment: IndexMap<String, f64>,
    /// Columns to set in the same step.
    pub set: Option<DbRecord>,
}

redacted_debug!(CustomIncrementArgs {
    target,
    where_clause,
    increment,
    set => set.as_ref().map(names),
});

/// Generates schema code. See [`CustomAdapter::create_schema`].
#[derive(Debug, Clone, Default)]
pub struct CustomCreateSchemaArgs {
    /// The file the user asked for.
    pub file: Option<String>,
    /// The tables.
    pub tables: BetterAuthDBSchema,
}

/// The operations a database integration provides.
///
/// Arguments carry table and column names and values the store can hold, as
/// declared in the [`AdapterFactoryConfig`].
#[async_trait]
pub trait CustomAdapter: Send + Sync {
    /// Inserts a row and returns it.
    async fn create(&self, args: CustomCreateArgs) -> Result<DbRecord>;

    /// Updates a row and returns it, or `None` when none matched.
    async fn update(&self, args: CustomUpdateArgs) -> Result<Option<DbRecord>>;

    /// Updates rows and returns how many matched.
    ///
    /// Without a native [`increment_one`](Self::increment_one) this must check
    /// the conditions and write in one atomic step.
    async fn update_many(&self, args: CustomUpdateArgs) -> Result<u64>;

    /// Finds a row.
    async fn find_one(&self, args: CustomFindOneArgs) -> Result<Option<DbRecord>>;

    /// Finds rows.
    async fn find_many(&self, args: CustomFindManyArgs) -> Result<Vec<DbRecord>>;

    /// Deletes a row.
    async fn delete(&self, args: CustomWhereArgs) -> Result<()>;

    /// Deletes rows and returns how many matched.
    ///
    /// Without a native [`consume_one`](Self::consume_one) this must check the
    /// conditions and delete in one atomic step.
    async fn delete_many(&self, args: CustomWhereArgs) -> Result<u64>;

    /// Counts rows.
    async fn count(&self, args: CustomWhereArgs) -> Result<u64>;

    /// Whether [`consume_one`](Self::consume_one) is implemented.
    fn supports_consume_one(&self) -> bool {
        false
    }

    /// Atomically deletes at most one row and returns it, for example with
    /// `DELETE ... RETURNING`.
    async fn consume_one(&self, _args: CustomWhereArgs) -> Result<Option<DbRecord>> {
        Err(BetterAuthError::new("The adapter does not implement consume_one.").into())
    }

    /// Whether [`increment_one`](Self::increment_one) is implemented.
    fn supports_increment_one(&self) -> bool {
        false
    }

    /// Atomically adds to columns of a row and returns it, for example with
    /// `UPDATE ... SET n = n + 1 WHERE ... RETURNING`.
    async fn increment_one(&self, _args: CustomIncrementArgs) -> Result<Option<DbRecord>> {
        Err(BetterAuthError::new("The adapter does not implement increment_one.").into())
    }

    /// Generates schema code, or returns `None` when the integration cannot.
    async fn create_schema(
        &self,
        _args: CustomCreateSchemaArgs,
    ) -> Result<Option<AdapterSchemaCreation>> {
        Ok(None)
    }

    /// Options to expose through [`DbAdapter::options`].
    fn options(&self) -> Option<Value> {
        None
    }

    /// Whether the id column of `model` only accepts MongoDB ObjectIds.
    fn uses_object_id_key(&self, _model: &str) -> bool {
        false
    }
}

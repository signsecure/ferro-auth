//! What an integration tells the factory about its database.

use std::fmt;

use indexmap::IndexMap;

use super::types::{AdapterAction, TransactionCallback};
use crate::db::schema::{BetterAuthDBSchema, DBFieldAttribute};
use crate::db::value::DbValue;
use crate::error::Result;
use crate::types::{BetterAuthOptions, Callback};
use crate::utils::redact::redacted;

/// Which operations an adapter logs.
#[derive(Debug, Clone, Default)]
pub enum DebugLogs {
    /// None.
    #[default]
    Off,
    /// All of them.
    On,
    /// Some of them.
    Methods(DebugLogMethods),
    /// Keeps logs in memory for
    /// [`AdapterTestDebugLogs`](super::AdapterTestDebugLogs), to print when a
    /// test fails.
    AdapterTests,
}

/// The operations to log.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub struct DebugLogMethods {
    /// Logs only while this returns `true`.
    pub log_condition: Option<Callback<dyn Fn() -> bool + Send + Sync>>,
    pub create: bool,
    pub update: bool,
    pub update_many: bool,
    pub find_one: bool,
    pub find_many: bool,
    pub delete: bool,
    pub delete_many: bool,
    pub consume_one: bool,
    pub increment_one: bool,
    pub count: bool,
}

impl DebugLogMethods {
    pub(super) fn includes(&self, action: AdapterAction) -> bool {
        match action {
            AdapterAction::Create => self.create,
            AdapterAction::Update => self.update,
            AdapterAction::UpdateMany => self.update_many,
            AdapterAction::FindOne => self.find_one,
            AdapterAction::FindMany => self.find_many,
            AdapterAction::Delete => self.delete,
            AdapterAction::DeleteMany => self.delete_many,
            AdapterAction::ConsumeOne => self.consume_one,
            AdapterAction::IncrementOne => self.increment_one,
            AdapterAction::Count => self.count,
        }
    }
}

/// Runs a callback in a database transaction, committing when it succeeds and
/// rolling back when it fails.
pub type TransactionFn = Callback<
    dyn for<'a> Fn(TransactionCallback<'a>) -> futures::future::BoxFuture<'a, Result<()>>
        + Send
        + Sync,
>;

/// A value to convert before it is stored or compared.
#[derive(Clone)]
pub struct CustomTransformInputArgs<'a> {
    /// The value, or `None` when it is not set.
    pub data: Option<DbValue>,
    /// The declaration of the field.
    pub field_attributes: &'a DBFieldAttribute,
    /// The column name.
    pub field: &'a str,
    /// The operation. Values to store are converted with
    /// [`AdapterAction::Create`] or [`AdapterAction::Update`].
    pub action: AdapterAction,
    /// The table name.
    pub model: &'a str,
    /// The schema.
    pub schema: &'a BetterAuthDBSchema,
    /// The options of the auth instance.
    pub options: &'a BetterAuthOptions,
}

/// A value to convert after it is read.
#[derive(Clone)]
pub struct CustomTransformOutputArgs<'a> {
    /// The value, or `None` when the row has none.
    pub data: Option<DbValue>,
    /// The declaration of the field.
    pub field_attributes: &'a DBFieldAttribute,
    /// The field name.
    pub field: &'a str,
    /// The fields the caller asked for. Empty for all.
    pub select: &'a [String],
    /// The table name.
    pub model: &'a str,
    /// The schema.
    pub schema: &'a BetterAuthDBSchema,
    /// The options of the auth instance.
    pub options: &'a BetterAuthOptions,
}

/// Converts values before they are stored or compared.
pub type CustomTransformInput =
    Callback<dyn Fn(CustomTransformInputArgs<'_>) -> Option<DbValue> + Send + Sync>;

/// Leaves out the value, and the schema and options, which are large.
impl fmt::Debug for CustomTransformInputArgs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomTransformInputArgs")
            .field("data", &redacted(&self.data))
            .field("field", &self.field)
            .field("action", &self.action)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

/// Leaves out the value, and the schema and options, which are large.
impl fmt::Debug for CustomTransformOutputArgs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomTransformOutputArgs")
            .field("data", &redacted(&self.data))
            .field("field", &self.field)
            .field("select", &self.select)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

/// Converts values after they are read.
///
/// Ids arrive as strings, except for arrays and objects, such as a MongoDB
/// ObjectId in its JSON form. The adapter has to convert those to strings here,
/// and back in its [`CustomTransformInput`]. The rest of the framework only
/// handles ids that are strings, so what is still an array or object afterwards
/// is returned as JSON text. The same applies to fields that reference an id.
pub type CustomTransformOutput =
    Callback<dyn Fn(CustomTransformOutputArgs<'_>) -> Option<DbValue> + Send + Sync>;

/// Generates an id for a model.
pub type CustomIdGenerator = Callback<dyn Fn(&str) -> String + Send + Sync>;

/// What a database supports and how rows are converted for it.
#[derive(Debug, Clone)]
pub struct AdapterFactoryConfig {
    /// The adapter id.
    pub adapter_id: String,
    /// The name used in logs. Defaults to the id.
    pub adapter_name: Option<String>,
    /// Adds an `s` to every table name. Defaults to `false`.
    pub use_plural: bool,
    /// Defaults to [`DebugLogs::Off`].
    pub debug_logs: DebugLogs,
    /// Whether ids can be numbers. Defaults to `true`.
    pub supports_numeric_ids: bool,
    /// Whether the database generates UUIDs. Defaults to `false`.
    pub supports_uuids: bool,
    /// Whether there are JSON columns. Documents are stored as text otherwise.
    /// Defaults to `false`.
    pub supports_json: bool,
    /// Whether there are date columns. Dates are stored as ISO 8601 text
    /// otherwise. Defaults to `true`.
    pub supports_dates: bool,
    /// Whether there are boolean columns. Booleans are stored as `0` and `1`
    /// otherwise. Defaults to `true`.
    pub supports_booleans: bool,
    /// Whether there are array columns. Arrays are stored as JSON text
    /// otherwise. Defaults to `false`.
    pub supports_arrays: bool,
    /// Runs transactions. Operations take effect one by one when unset.
    pub transaction: Option<TransactionFn>,
    /// Leaves ids to the database. Defaults to `false`.
    pub disable_id_generation: bool,
    /// Column names by field, for example `id` to `_id`. They take precedence
    /// over the names of the schema.
    pub map_keys_transform_input: IndexMap<String, String>,
    /// Field names by column, for example `_id` to `id`.
    pub map_keys_transform_output: IndexMap<String, String>,
    /// Runs after the built-in input conversions.
    pub custom_transform_input: Option<CustomTransformInput>,
    /// Runs after the built-in output conversions.
    pub custom_transform_output: Option<CustomTransformOutput>,
    /// Generates ids unless the user configured how to.
    pub custom_id_generator: Option<CustomIdGenerator>,
    /// Passes stored values through as they are. Defaults to `false`.
    pub disable_transform_input: bool,
    /// Returns rows as they are. Defaults to `false`.
    pub disable_transform_output: bool,
    /// Passes joins to the adapter as the caller wrote them, without resolving
    /// their models, and even when the user has not enabled native joins. The
    /// models may then be missing from the schema. Defaults to `false`.
    pub disable_transform_join: bool,
}

impl AdapterFactoryConfig {
    /// Creates a configuration with the defaults.
    pub fn new(adapter_id: impl Into<String>) -> Self {
        Self {
            adapter_id: adapter_id.into(),
            ..Default::default()
        }
    }

    /// The name used in logs.
    pub fn name(&self) -> &str {
        self.adapter_name.as_deref().unwrap_or(&self.adapter_id)
    }

    /// The column that stores ids, when it is mapped to `id`.
    pub(super) fn output_id_column(&self) -> &str {
        output_column(&self.map_keys_transform_output, "id")
    }
}

/// The column mapped to `field`, or `field` itself.
pub(super) fn output_column<'a>(map: &'a IndexMap<String, String>, field: &'a str) -> &'a str {
    map.iter()
        .find(|(_, target)| *target == field)
        .map_or(field, |(column, _)| column)
}

impl Default for AdapterFactoryConfig {
    fn default() -> Self {
        Self {
            adapter_id: String::new(),
            adapter_name: None,
            use_plural: false,
            debug_logs: DebugLogs::Off,
            supports_numeric_ids: true,
            supports_uuids: false,
            supports_json: false,
            supports_dates: true,
            supports_booleans: true,
            supports_arrays: false,
            transaction: None,
            disable_id_generation: false,
            map_keys_transform_input: IndexMap::new(),
            map_keys_transform_output: IndexMap::new(),
            custom_transform_input: None,
            custom_transform_output: None,
            custom_id_generator: None,
            disable_transform_input: false,
            disable_transform_output: false,
            disable_transform_join: false,
        }
    }
}

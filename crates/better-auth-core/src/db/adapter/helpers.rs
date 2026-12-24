//! Conversion of queries and rows between schema and database form.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock, Weak};

use serde_json::json;

use super::config::{
    AdapterFactoryConfig, CustomTransformInputArgs, CustomTransformOutputArgs, output_column,
};
use super::debug::DebugLogger;
use super::id_field::{IdField, IdFieldConfig};
use super::naming::SchemaNames;
use super::types::{
    AdapterAction, CleanedWhere, CustomAdapter, CustomFindManyArgs, CustomFindOneArgs, Join,
    JoinConfig, JoinModelConfig, JoinRelation, JoinSelection, ModelTarget, Operator, Where,
};
use super::utils::with_apply_default;
use crate::db::schema::{BetterAuthDBSchema, DBFieldAttribute, DBFieldType};
use crate::db::value::{DbRecord, DbValue, format_date, parse_date};
use crate::env::{LogArg, Logger};
use crate::error::{BetterAuthError, Error, Result};
use crate::instrumentation::{ATTR_DB_COLLECTION_NAME, ATTR_DB_OPERATION_NAME, SpanRunner};
use crate::types::{BetterAuthOptions, GenerateId};
use crate::utils::safe_json_parse;

/// What a [`CustomAdapter`] may use to do its work: names, field
/// declarations, and the conversions the factory itself applies.
///
/// Models and fields may be given by schema key or by table or column name.
#[derive(Debug)]
pub struct AdapterHelpers {
    options: Arc<BetterAuthOptions>,
    config: AdapterFactoryConfig,
    names: SchemaNames,
    logger: Logger,
    pub(super) debug: DebugLogger,
    spans: SpanRunner,
    /// Weak because the adapter may own these helpers.
    adapter: OnceLock<Weak<dyn CustomAdapter>>,
}

impl std::fmt::Debug for dyn CustomAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CustomAdapter")
    }
}

impl AdapterHelpers {
    pub(super) fn new(
        options: Arc<BetterAuthOptions>,
        config: AdapterFactoryConfig,
        schema: BetterAuthDBSchema,
    ) -> Self {
        Self {
            names: SchemaNames::new(schema, config.use_plural),
            logger: options.logger.clone().unwrap_or_default(),
            debug: DebugLogger::new(config.name(), config.debug_logs.clone()),
            spans: crate::instrumentation::create_with_span(&options),
            options,
            config,
            adapter: OnceLock::new(),
        }
    }

    pub(super) fn set_adapter(&self, adapter: &Arc<dyn CustomAdapter>) {
        // Set once, right after the adapter is created.
        let _ = self.adapter.set(Arc::downgrade(adapter));
    }

    fn adapter(&self) -> Result<Arc<dyn CustomAdapter>> {
        self.adapter
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| Error::msg("The database adapter is not available."))
    }

    /// The options of the auth instance.
    pub fn options(&self) -> &Arc<BetterAuthOptions> {
        &self.options
    }

    /// The configuration of the adapter.
    pub fn config(&self) -> &AdapterFactoryConfig {
        &self.config
    }

    /// The tables of the auth instance.
    pub fn schema(&self) -> &Arc<BetterAuthDBSchema> {
        self.names.schema()
    }

    pub(super) fn names(&self) -> &SchemaNames {
        &self.names
    }

    pub(super) fn logger(&self) -> &Logger {
        &self.logger
    }

    /// Logs values if the adapter has debug logs enabled.
    pub fn debug_log(&self, args: &[LogArg]) {
        self.debug.log(None, args);
    }

    /// Runs a query in a span.
    pub(super) async fn span<T>(
        &self,
        action: AdapterAction,
        model: &str,
        query: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let action = action.as_str();
        let attributes = vec![
            (ATTR_DB_OPERATION_NAME, action.into()),
            (ATTR_DB_COLLECTION_NAME, model.into()),
        ];
        let name = format!("db {action} {model}");
        self.spans.run(&name, attributes, query).await
    }

    /// The table name of a model.
    ///
    /// # Errors
    ///
    /// Fails when there is no such model.
    pub fn get_model_name(&self, model: &str) -> Result<String, BetterAuthError> {
        self.names.get_model_name(model)
    }

    /// The schema key of a model.
    ///
    /// # Errors
    ///
    /// Fails when there is no such model.
    pub fn get_default_model_name(&self, model: &str) -> Result<&str, BetterAuthError> {
        self.names.get_default_model_name(model)
    }

    /// The column name of a field, without the mapping of the adapter
    /// configuration.
    ///
    /// # Errors
    ///
    /// Fails when the model has no such field.
    pub fn get_field_name(&self, model: &str, field: &str) -> Result<&str, BetterAuthError> {
        self.names.get_field_name(model, field)
    }

    /// The schema key of a field.
    ///
    /// # Errors
    ///
    /// Fails when the model has no such field.
    pub fn get_default_field_name(
        &self,
        model: &str,
        field: &str,
    ) -> Result<&str, BetterAuthError> {
        self.names.get_default_field_name(model, field)
    }

    /// The declaration of a field, the id included.
    ///
    /// # Errors
    ///
    /// Fails when the model has no such field.
    pub fn get_field_attributes(
        &self,
        model: &str,
        field: &str,
    ) -> Result<Cow<'_, DBFieldAttribute>, BetterAuthError> {
        Ok(match self.names.field(model, field)?.1 {
            Some(attributes) => Cow::Borrowed(attributes),
            None => Cow::Owned(self.get_id_field(model, false)?.attributes()),
        })
    }

    /// The id field of a model. Set `force_allow_id` when the caller provides
    /// an id that must be kept.
    ///
    /// # Errors
    ///
    /// Fails when there is no such model.
    pub fn get_id_field(
        &self,
        model: &str,
        force_allow_id: bool,
    ) -> Result<IdField, BetterAuthError> {
        let config = IdFieldConfig {
            generate_id: self.options.advanced.database.generate_id.clone(),
            disable_id_generation: self.config.disable_id_generation,
            custom_id_generator: self.config.custom_id_generator.clone(),
            supports_uuids: self.config.supports_uuids,
        };
        let model = self.names.get_default_model_name(model)?;
        Ok(IdField::new(config, model, force_allow_id))
    }

    fn uses_serial_ids(&self) -> bool {
        matches!(
            self.options.advanced.database.generate_id,
            Some(GenerateId::Serial)
        )
    }

    /// The column a field is written to.
    pub(super) fn input_column<'a>(&'a self, key: &str, column: &'a str) -> &'a str {
        self.config
            .map_keys_transform_input
            .get(key)
            .map_or(column, String::as_str)
    }

    fn custom_input(
        &self,
        data: Option<DbValue>,
        attributes: &DBFieldAttribute,
        field: &str,
        action: AdapterAction,
        model: &str,
    ) -> Option<DbValue> {
        match &self.config.custom_transform_input {
            Some(transform) => transform(CustomTransformInputArgs {
                data,
                field_attributes: attributes,
                field,
                action,
                model,
                schema: self.schema(),
                options: &self.options,
            }),
            None => data,
        }
    }

    fn custom_output(
        &self,
        data: Option<DbValue>,
        attributes: &DBFieldAttribute,
        field: &str,
        model: &str,
        select: &[String],
    ) -> Option<DbValue> {
        match &self.config.custom_transform_output {
            Some(transform) => transform(CustomTransformOutputArgs {
                data,
                field_attributes: attributes,
                field,
                select,
                model,
                schema: self.schema(),
                options: &self.options,
            }),
            None => data,
        }
    }

    /// Converts the fields of a new or changed row to columns.
    ///
    /// Fields the schema does not declare are dropped. Missing ones get their
    /// default, or their `on_update` value for [`AdapterAction::Update`].
    ///
    /// # Errors
    ///
    /// Fails when the model does not exist, a date is invalid, or a field
    /// transform fails.
    pub async fn transform_input(
        &self,
        data: &DbRecord,
        model: &str,
        action: AdapterAction,
        force_allow_id: bool,
    ) -> Result<DbRecord> {
        let (model_key, table) = self.names.table(model)?;
        let model_name = self.names.get_model_name(model_key)?;
        let is_update = action == AdapterAction::Update;
        let mut output = DbRecord::new();

        for (key, field) in &table.fields {
            let mut value = data.get(key).cloned();
            let transform = field.transform.as_ref().and_then(|t| t.input.as_ref());
            if value.is_none() {
                let has_source = if is_update {
                    field.on_update.is_some()
                } else {
                    field.default_value.is_some() || transform.is_some()
                };
                if !has_source {
                    continue;
                }
            }
            // Clients send dates as strings, and not every endpoint parses them.
            if field.field_type == DBFieldType::Date
                && let Some(DbValue::String(text)) = &value
            {
                let date = parse_date(text).ok_or_else(|| {
                    BetterAuthError::new(format!("Field \"{key}\" is not a valid date."))
                })?;
                value = Some(date.into());
            }
            value = with_apply_default(value, field, action);
            if let Some(transform) = transform {
                value = transform(value).await?;
            }
            value = value
                .map(|value| self.to_stored(value, field))
                .transpose()?;
            let column = self.input_column(key, field.column_name(key));
            if let Some(value) = self.custom_input(value, field, column, action, &model_name) {
                output.insert(column.to_owned(), value);
            }
        }

        let id = data.get("id").cloned();
        if id.is_some() || !is_update {
            let field = self.get_id_field(model_key, force_allow_id && id.is_some())?;
            let id = if is_update {
                field.transform_input(id)
            } else {
                field.create_input(id)
            };
            let column = self.input_column("id", "id");
            if let Some(id) =
                self.custom_input(id, &field.attributes(), column, action, &model_name)
            {
                output.insert(column.to_owned(), id);
            }
        }
        Ok(output)
    }

    /// Converts a value to a form the database supports.
    fn to_stored(&self, value: DbValue, field: &DBFieldAttribute) -> Result<DbValue> {
        let config = &self.config;
        Ok(match value {
            value if references_id(field) && self.uses_serial_ids() => match value {
                DbValue::Null => DbValue::Null,
                DbValue::Array(ids) => ids
                    .into_iter()
                    .map(|id| if id.is_null() { id } else { to_number(&id) })
                    .collect::<Vec<_>>()
                    .into(),
                id => to_number(&id),
            },
            value
                if !config.supports_json
                    && field.field_type == DBFieldType::Json
                    && is_json_object(&value) =>
            {
                serde_json::to_string(&value)?.into()
            }
            value @ DbValue::Array(_) if !config.supports_arrays && field.field_type.is_array() => {
                serde_json::to_string(&value)?.into()
            }
            DbValue::Date(date)
                if !config.supports_dates && field.field_type == DBFieldType::Date =>
            {
                format_date(&date).into()
            }
            DbValue::Bool(value) if !config.supports_booleans => i64::from(value).into(),
            value => value,
        })
    }

    /// Converts a row to the fields of a model.
    ///
    /// Only the fields in `select` are converted, or all when it is empty.
    /// Joins the row does not include are loaded with further queries.
    ///
    /// # Errors
    ///
    /// Fails when the model does not exist, a field transform fails, or a join
    /// cannot be loaded.
    pub async fn transform_output(
        &self,
        row: Option<DbRecord>,
        model: &str,
        select: &[String],
        join: Option<&JoinConfig>,
    ) -> Result<Option<DbRecord>> {
        let Some(row) = row else {
            return Ok(None);
        };
        let model_key = self.names.get_default_model_name(model)?;
        let mut output = self.transform_row(&row, model_key, select).await?;
        let native_joins = self.options.advanced.database.joins == Some(true);
        for (name, config) in join.into_iter().flatten() {
            let joined_model = match &config.model_key {
                Some(key) => key.as_str(),
                None => self.names.get_default_model_name(name)?,
            };
            let native = row.get(name).filter(|_| native_joins).cloned();
            let joined = match native {
                Some(joined) => joined,
                None => {
                    self.fallback_join(model_key, &output, joined_model, config)
                        .await?
                }
            };
            let items = match joined {
                DbValue::Array(items) => items,
                DbValue::Null => Vec::new(),
                item => vec![item],
            };
            let mut transformed = Vec::with_capacity(items.len());
            for item in items {
                transformed.push(match item {
                    DbValue::Object(row) => {
                        self.transform_row(&row, joined_model, &[]).await?.into()
                    }
                    _ => DbValue::Null,
                });
            }
            let value = if config.relation == JoinRelation::OneToOne {
                transformed.into_iter().next().unwrap_or_default()
            } else {
                DbValue::Array(transformed)
            };
            output.insert(joined_model.to_owned(), value);
        }
        Ok(Some(output))
    }

    /// Converts a row whose joins were left to the adapter.
    ///
    /// Joined rows are converted when their model is part of the schema, and
    /// returned as they are otherwise. A join the row does not include is only
    /// loaded with a further query when its columns are known.
    pub(super) async fn transform_output_with_raw_joins(
        &self,
        row: Option<DbRecord>,
        model: &str,
        select: &[String],
        join: &Join,
    ) -> Result<Option<DbRecord>> {
        let Some(row) = row else {
            return Ok(None);
        };
        let model_key = self.names.get_default_model_name(model)?;
        let mut output = self.transform_row(&row, model_key, select).await?;
        let joins: Vec<(&String, Option<&JoinModelConfig>)> = match join {
            Join::Models(models) => models
                .iter()
                .filter(|(_, selection)| **selection != JoinSelection::Enabled(false))
                .map(|(name, _)| (name, None))
                .collect(),
            Join::Resolved(configs) => configs
                .iter()
                .map(|(name, config)| (name, Some(config)))
                .collect(),
        };
        for (name, config) in joins {
            let requested = config
                .and_then(|config| config.model_key.as_ref())
                .unwrap_or(name);
            let joined_model = self.names.get_default_model_name(requested).ok();
            let table_name = joined_model.and_then(|model| self.names.get_model_name(model).ok());
            let joined = row
                .get(name)
                .or_else(|| row.get(requested))
                .or_else(|| row.get(&table_name?));
            let joined = match (joined, config, joined_model) {
                (Some(joined), ..) => joined.clone(),
                (None, Some(config), Some(joined_model)) => {
                    self.fallback_join(model_key, &output, joined_model, config)
                        .await?
                }
                (None, Some(_), None) => DbValue::Null,
                (None, None, _) => continue,
            };
            let joined = match (joined, joined_model) {
                (joined, None) => joined,
                (DbValue::Object(row), Some(model)) => {
                    self.transform_row(&row, model, &[]).await?.into()
                }
                (DbValue::Array(items), Some(model)) => {
                    let mut rows = Vec::with_capacity(items.len());
                    for item in items {
                        rows.push(match item {
                            DbValue::Object(row) => {
                                self.transform_row(&row, model, &[]).await?.into()
                            }
                            item => item,
                        });
                    }
                    rows.into()
                }
                (joined, Some(_)) => joined,
            };
            let joined = match (joined, config.map(|config| config.relation)) {
                (DbValue::Null, Some(JoinRelation::OneToMany | JoinRelation::ManyToMany)) => {
                    DbValue::Array(Vec::new())
                }
                (joined, _) => joined,
            };
            output.insert(joined_model.unwrap_or(requested).to_owned(), joined);
        }
        Ok(Some(output))
    }

    /// The id of a row after the transform of the adapter. It is still an array
    /// or object if the adapter does not convert its structured ids.
    pub(super) fn adapter_id(
        &self,
        row: &DbRecord,
        model_name: &str,
        select: &[String],
    ) -> Option<DbValue> {
        let id = row.get(self.config.output_id_column()).cloned().map(to_id);
        let field_type = if self.uses_serial_ids() {
            DBFieldType::Number
        } else {
            DBFieldType::String
        };
        let attributes = DBFieldAttribute::new(field_type);
        self.custom_output(id, &attributes, "id", model_name, select)
    }

    async fn transform_row(
        &self,
        row: &DbRecord,
        model: &str,
        select: &[String],
    ) -> Result<DbRecord> {
        let (model_key, table) = self.names.table(model)?;
        let model_name = self.names.get_model_name(model_key)?;
        let columns = &self.config.map_keys_transform_output;
        let is_selected = |key: &str, name: &str| {
            select.is_empty() || select.iter().any(|field| field == key || field == name)
        };
        let mut output = DbRecord::new();

        if is_selected(self.config.output_id_column(), "id")
            && let Some(id) = self.adapter_id(row, &model_name, select)
        {
            output.insert("id".into(), to_logical_id(id));
        }
        for (key, field) in &table.fields {
            let name = columns.get(key).unwrap_or(key);
            if !is_selected(key, name) {
                continue;
            }
            let column = field.column_name(key);
            let mut value = row.get(output_column(columns, column)).cloned();
            if let Some(transform) = field.transform.as_ref().and_then(|t| t.output.as_ref()) {
                value = transform(value).await?;
            }
            value = value.map(|value| self.to_output(value, field, column));
            if let Some(value) = self.custom_output(value, field, name, &model_name, select) {
                let value = match value {
                    value if !is_id(field, column) => value,
                    DbValue::Array(ids) if field.field_type.is_array() => ids
                        .into_iter()
                        .map(|id| to_logical_id(to_id(id)))
                        .collect::<Vec<_>>()
                        .into(),
                    id => to_logical_id(id),
                };
                output.insert(name.clone(), value);
            }
        }
        Ok(output)
    }

    /// Reverts the conversions of [`to_stored`](Self::to_stored).
    fn to_output(&self, value: DbValue, field: &DBFieldAttribute, column: &str) -> DbValue {
        let config = &self.config;
        if is_id(field, column) {
            // Ids are strings even when the database stores numbers.
            return to_id(value);
        }
        match (value, &field.field_type) {
            (DbValue::String(text), DBFieldType::Json) if !config.supports_json => {
                safe_json_parse(&text).unwrap_or_default()
            }
            (DbValue::String(text), DBFieldType::StringArray | DBFieldType::NumberArray)
                if !config.supports_arrays =>
            {
                safe_json_parse(&text).unwrap_or_default()
            }
            (DbValue::String(text), DBFieldType::Date) if !config.supports_dates => {
                parse_date(&text).map_or(DbValue::String(text), DbValue::Date)
            }
            (value @ (DbValue::Integer(_) | DbValue::Float(_)), DBFieldType::Boolean)
                if !config.supports_booleans =>
            {
                DbValue::Bool(value == DbValue::Integer(1))
            }
            (value, _) => value,
        }
    }

    /// Converts conditions to columns and values the database can compare.
    ///
    /// Values are converted to the type of their field, since query parameters
    /// arrive as strings.
    ///
    /// # Errors
    ///
    /// Fails when a field does not exist, the value of
    /// [`Operator::In`] is not an array, or a custom transform drops a value.
    pub fn transform_where_clause(
        &self,
        model: &str,
        where_clause: &[Where],
        action: AdapterAction,
    ) -> Result<Vec<CleanedWhere>> {
        let model_name = self.names.get_model_name(model)?;
        where_clause
            .iter()
            .map(|clause| {
                if clause.operator == Operator::In && clause.value.as_array().is_none() {
                    return Err(BetterAuthError::new("Value must be an array").into());
                }
                let key = self.names.get_default_field_name(model, &clause.field)?;
                let attributes = self.get_field_attributes(model, key)?;
                let column = self.input_column(key, self.names.get_field_name(model, key)?);
                let value = self.to_comparable(&clause.value, key, &attributes)?;
                let value = self
                    .custom_input(Some(value), &attributes, column, action, &model_name)
                    .ok_or_else(|| {
                        BetterAuthError::new(format!(
                            "The value to compare field \"{key}\" with was transformed away."
                        ))
                    })?;
                Ok(Where {
                    field: column.to_owned(),
                    value,
                    ..clause.clone()
                })
            })
            .collect()
    }

    fn to_comparable(
        &self,
        value: &DbValue,
        key: &str,
        field: &DBFieldAttribute,
    ) -> Result<DbValue> {
        let config = &self.config;
        if field.field_type == DBFieldType::Json && !config.supports_json && is_json_object(value) {
            return Ok(serde_json::to_string(value)?.into());
        }
        let value = if self.uses_serial_ids() && (key == "id" || references_id(field)) {
            match value {
                // Not a number, which would turn null checks into comparisons
                // with 0.
                DbValue::Null => DbValue::Null,
                DbValue::Array(ids) => ids.iter().map(to_number).collect::<Vec<_>>().into(),
                id => to_number(id),
            }
        } else {
            value.clone()
        };
        Ok(match (&field.field_type, value) {
            (DBFieldType::Date, DbValue::Date(date)) if !config.supports_dates => {
                format_date(&date).into()
            }
            (DBFieldType::Boolean, value @ (DbValue::String(_) | DbValue::Bool(_))) => {
                let value = value == DbValue::Bool(true) || value.as_str() == Some("true");
                if config.supports_booleans {
                    value.into()
                } else {
                    i64::from(value).into()
                }
            }
            (DBFieldType::Number, value @ DbValue::String(_)) => {
                numeric_text(&value).unwrap_or(value)
            }
            (DBFieldType::Number, DbValue::Array(values)) => {
                match values.iter().map(numeric_text).collect() {
                    Some(numbers) => DbValue::Array(numbers),
                    None => DbValue::Array(values),
                }
            }
            (_, value) => value,
        })
    }

    /// Loads the rows of a join with a separate query.
    async fn fallback_join(
        &self,
        base_model: &str,
        base: &DbRecord,
        joined_model: &str,
        join: &JoinModelConfig,
    ) -> Result<DbValue> {
        let from = self
            .names
            .get_default_field_name(base_model, &join.on.from)?;
        // Without a value there is nothing to join.
        let Some(value) = base.get(from).filter(|value| !value.is_null()) else {
            return Ok(DbValue::Null);
        };
        let model = self.names.get_model_name(joined_model)?;
        let where_clause = self.transform_where_clause(
            joined_model,
            &[Where::eq(&join.on.to, value.clone())],
            AdapterAction::FindOne,
        )?;
        let target = ModelTarget {
            model: model.clone(),
            model_key: joined_model.to_owned(),
        };
        let adapter = self.adapter()?;
        let result = if join.relation == JoinRelation::OneToOne {
            let args = CustomFindOneArgs {
                target,
                where_clause: where_clause.clone(),
                ..Default::default()
            };
            self.span(AdapterAction::FindOne, &model, adapter.find_one(args))
                .await
                .map(DbValue::from)
        } else {
            let args = CustomFindManyArgs {
                target,
                where_clause: where_clause.clone(),
                limit: join.limit.unwrap_or_else(|| self.default_limit()),
                ..Default::default()
            };
            self.span(AdapterAction::FindMany, &model, adapter.find_many(args))
                .await
                .map(DbValue::from)
        };
        result.inspect_err(|_| {
            self.logger.error(
                &format!("Failed to query fallback join for model {model}:"),
                &[json!({ "where": where_clause, "limit": join.limit }).into()],
            );
        })
    }

    /// The limit of queries without one.
    pub(super) fn default_limit(&self) -> u64 {
        self.options
            .advanced
            .database
            .default_find_many_limit
            .unwrap_or(100)
    }
}

fn references_id(field: &DBFieldAttribute) -> bool {
    field
        .references
        .as_ref()
        .is_some_and(|reference| reference.field == "id")
}

/// Whether a column holds the id of a row, its own or another one's.
fn is_id(field: &DBFieldAttribute, column: &str) -> bool {
    column == "id" || references_id(field)
}

/// Whether `JSON.stringify` applies, which is to everything but plain strings,
/// numbers, and booleans.
fn is_json_object(value: &DbValue) -> bool {
    matches!(
        value,
        DbValue::Null | DbValue::Array(_) | DbValue::Object(_) | DbValue::Date(_)
    )
}

fn to_number(value: &DbValue) -> DbValue {
    DbValue::number(value.to_number())
}

/// Converts a stored id to a string. Structured ids are left to the transform
/// of the adapter.
fn to_id(value: DbValue) -> DbValue {
    match value {
        DbValue::Null | DbValue::Array(_) | DbValue::Object(_) => value,
        value => value.to_id_string().into(),
    }
}

/// Makes sure that no array or object leaves the adapter as an id, since the
/// models of the framework could not hold it.
fn to_logical_id(id: DbValue) -> DbValue {
    match id {
        DbValue::Array(_) | DbValue::Object(_) => id.to_id_string().into(),
        id => id,
    }
}

/// The number a text denotes, if it denotes one.
fn numeric_text(value: &DbValue) -> Option<DbValue> {
    let text = value.as_str()?;
    let number = value.to_number();
    (!text.trim().is_empty() && !number.is_nan()).then(|| DbValue::number(number))
}

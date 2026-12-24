//! Translation between schema keys and the names a database uses.

use std::sync::Arc;

use crate::db::schema::{BetterAuthDBSchema, DBFieldAttribute, DBTableSchema};
use crate::error::BetterAuthError;

type Result<T> = std::result::Result<T, BetterAuthError>;

/// Resolves models and fields, given by schema key or by table or column name.
#[derive(Debug, Clone)]
pub struct SchemaNames {
    schema: Arc<BetterAuthDBSchema>,
    use_plural: bool,
}

impl SchemaNames {
    /// Resolves names of `schema`. With `use_plural`, table names end in `s`.
    pub fn new(schema: impl Into<Arc<BetterAuthDBSchema>>, use_plural: bool) -> Self {
        Self {
            schema: schema.into(),
            use_plural,
        }
    }

    /// The schema.
    pub fn schema(&self) -> &Arc<BetterAuthDBSchema> {
        &self.schema
    }

    /// The key and declaration of a model.
    pub(super) fn table(&self, model: &str) -> Result<(&str, &DBTableSchema)> {
        // A schema key wins over a table name. Internal callers always use
        // keys, so with `user.model_name = "account"` the name `account` must
        // still mean the account model.
        let resolve = |candidate: &str| {
            self.schema
                .get_key_value(candidate)
                .or_else(|| {
                    self.schema
                        .iter()
                        .find(|(_, table)| table.model_name == candidate)
                })
                .map(|(key, table)| (key.as_str(), table))
        };
        self.use_plural
            .then(|| model.strip_suffix('s'))
            .flatten()
            .and_then(resolve)
            .or_else(|| resolve(model))
            .ok_or_else(|| BetterAuthError::new(format!("Model \"{model}\" not found in schema")))
    }

    /// The schema key of a model.
    ///
    /// # Errors
    ///
    /// Fails when there is no such model.
    pub fn get_default_model_name(&self, model: &str) -> Result<&str> {
        Ok(self.table(model)?.0)
    }

    /// The table name of a model.
    ///
    /// # Errors
    ///
    /// Fails when there is no such model.
    pub fn get_model_name(&self, model: &str) -> Result<String> {
        let name = &self.table(model)?.1.model_name;
        Ok(if self.use_plural {
            format!("{name}s")
        } else {
            name.clone()
        })
    }

    /// The schema key and declaration of a field. The id has no declaration.
    pub(super) fn field(
        &self,
        model: &str,
        field: &str,
    ) -> Result<(&str, Option<&DBFieldAttribute>)> {
        // The id is implied, so schemas never declare it.
        if matches!(field, "id" | "_id") {
            return Ok(("id", None));
        }
        let (model_key, table) = self.table(model)?;
        table
            .fields
            .get_key_value(field)
            .or_else(|| {
                table
                    .fields
                    .iter()
                    .find(|(_, attributes)| attributes.field_name.as_deref() == Some(field))
            })
            .map(|(key, attributes)| (key.as_str(), Some(attributes)))
            .ok_or_else(|| {
                BetterAuthError::new(format!("Field {field} not found in model {model_key}"))
            })
    }

    /// The schema key of a field.
    ///
    /// # Errors
    ///
    /// Fails when the model has no such field.
    pub fn get_default_field_name(&self, model: &str, field: &str) -> Result<&str> {
        Ok(self.field(model, field)?.0)
    }

    /// The column name of a field.
    ///
    /// # Errors
    ///
    /// Fails when the model has no such field.
    pub fn get_field_name(&self, model: &str, field: &str) -> Result<&str> {
        let (key, attributes) = self.field(model, field)?;
        Ok(attributes.map_or(key, |attributes| attributes.column_name(key)))
    }
}

//! How tables, columns, and indexes are declared.

use indexmap::IndexMap;

use crate::db::DbValue;
use crate::types::{AsyncCallback, Callback};

/// The type of a column.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DBFieldType {
    /// Text.
    #[default]
    String,
    /// A number.
    Number,
    /// A boolean.
    Boolean,
    /// A point in time.
    Date,
    /// A JSON document.
    Json,
    /// A list of strings.
    StringArray,
    /// A list of numbers.
    NumberArray,
    /// Text limited to these values.
    Enum(Vec<String>),
}

impl DBFieldType {
    /// Whether the column holds a list.
    pub fn is_array(&self) -> bool {
        matches!(self, Self::StringArray | Self::NumberArray)
    }

    /// Whether the column holds text.
    pub fn is_text(&self) -> bool {
        matches!(self, Self::String | Self::Enum(_))
    }
}

/// Computes a value for a column.
pub type FieldValueFn = Callback<dyn Fn() -> DbValue + Send + Sync>;

/// The value a new row gets for a column it does not set.
#[derive(Debug, Clone)]
pub enum FieldDefault {
    /// The same value for every row.
    Value(DbValue),
    /// A value computed for each row, such as the current time.
    Function(FieldValueFn),
}

impl FieldDefault {
    /// The value for a new row.
    pub fn resolve(&self) -> DbValue {
        match self {
            Self::Value(value) => value.clone(),
            Self::Function(compute) => compute(),
        }
    }
}

/// Converts a value on its way to or from the database. `None` is a value that
/// is not set.
pub type FieldTransformFn = AsyncCallback<Option<DbValue>, Option<DbValue>>;

/// Conversions around storage.
#[derive(Debug, Clone, Default)]
pub struct FieldTransform {
    /// Runs before a value is stored.
    pub input: Option<FieldTransformFn>,
    /// Runs after a value is read.
    pub output: Option<FieldTransformFn>,
}

/// Checks a value and returns the value to use, or why it is invalid.
pub type FieldValidatorFn = Callback<dyn Fn(DbValue) -> Result<DbValue, String> + Send + Sync>;

/// Validation of client input and output.
#[derive(Debug, Clone, Default)]
pub struct FieldValidator {
    /// Validates input.
    pub input: Option<FieldValidatorFn>,
    /// Validates output.
    pub output: Option<FieldValidatorFn>,
}

/// What happens to a row when the row it references is deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnDelete {
    /// Rejects the deletion at the end of the statement.
    NoAction,
    /// Rejects the deletion.
    Restrict,
    /// Deletes the row.
    #[default]
    Cascade,
    /// Clears the reference.
    SetNull,
    /// Resets the reference to its default.
    SetDefault,
}

impl OnDelete {
    /// The SQL keywords in lowercase.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoAction => "no action",
            Self::Restrict => "restrict",
            Self::Cascade => "cascade",
            Self::SetNull => "set null",
            Self::SetDefault => "set default",
        }
    }
}

/// A foreign key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldReference {
    /// The referenced model, by its schema key.
    pub model: String,
    /// The referenced field.
    pub field: String,
    /// Defaults to [`OnDelete::Cascade`].
    pub on_delete: Option<OnDelete>,
}

/// A column.
///
/// ```
/// use better_auth_core::db::{DBFieldAttribute, DBFieldType};
///
/// let role = DBFieldAttribute::new(DBFieldType::String)
///     .required(false)
///     .default_value("member")
///     .field_name("role_name");
/// assert_eq!(role.required, Some(false));
/// ```
#[derive(Debug, Clone, Default)]
pub struct DBFieldAttribute {
    /// The type.
    pub field_type: DBFieldType,
    /// Whether a new row must have a value. Defaults to `true`.
    pub required: Option<bool>,
    /// Whether the value is part of responses. Defaults to `true`.
    pub returned: Option<bool>,
    /// Whether clients may set the value. Defaults to `true`.
    pub input: Option<bool>,
    /// The value for new rows. It is not a database default.
    pub default_value: Option<FieldDefault>,
    /// The value for updated rows that do not set one.
    pub on_update: Option<FieldValueFn>,
    /// Conversions around storage.
    pub transform: Option<FieldTransform>,
    /// The foreign key.
    pub references: Option<FieldReference>,
    /// Whether values are unique.
    pub unique: Option<bool>,
    /// Stores a number as a 64-bit integer.
    pub bigint: Option<bool>,
    /// Validation of client input and output.
    pub validator: Option<FieldValidator>,
    /// The column name. Defaults to the field name.
    pub field_name: Option<String>,
    /// Stores text in a type that can be sorted, such as `varchar`.
    pub sortable: Option<bool>,
    /// Adds an index. Defaults to `false`.
    pub index: Option<bool>,
}

impl DBFieldAttribute {
    /// Declares a column with only its type set.
    pub fn new(field_type: DBFieldType) -> Self {
        Self {
            field_type,
            ..Default::default()
        }
    }

    /// Declares a text column.
    pub fn string() -> Self {
        Self::new(DBFieldType::String)
    }

    /// Declares a number column.
    pub fn number() -> Self {
        Self::new(DBFieldType::Number)
    }

    /// Declares a boolean column.
    pub fn boolean() -> Self {
        Self::new(DBFieldType::Boolean)
    }

    /// Declares a date column.
    pub fn date() -> Self {
        Self::new(DBFieldType::Date)
    }

    /// Declares a JSON column.
    pub fn json() -> Self {
        Self::new(DBFieldType::Json)
    }

    /// Sets [`required`](Self::required).
    #[must_use]
    pub fn required(mut self, required: bool) -> Self {
        self.required = Some(required);
        self
    }

    /// Sets [`returned`](Self::returned).
    #[must_use]
    pub fn returned(mut self, returned: bool) -> Self {
        self.returned = Some(returned);
        self
    }

    /// Sets [`input`](Self::input).
    #[must_use]
    pub fn input(mut self, input: bool) -> Self {
        self.input = Some(input);
        self
    }

    /// Gives new rows the same value.
    #[must_use]
    pub fn default_value(mut self, value: impl Into<DbValue>) -> Self {
        self.default_value = Some(FieldDefault::Value(value.into()));
        self
    }

    /// Computes the value of new rows.
    #[must_use]
    pub fn default_fn(mut self, compute: impl Fn() -> DbValue + Send + Sync + 'static) -> Self {
        self.default_value = Some(FieldDefault::Function(Callback(std::sync::Arc::new(
            compute,
        ))));
        self
    }

    /// Computes the value of updated rows.
    #[must_use]
    pub fn on_update(mut self, compute: impl Fn() -> DbValue + Send + Sync + 'static) -> Self {
        self.on_update = Some(Callback(std::sync::Arc::new(compute)));
        self
    }

    /// Sets the conversion before storing.
    #[must_use]
    pub fn transform_input(mut self, transform: FieldTransformFn) -> Self {
        self.transform.get_or_insert_default().input = Some(transform);
        self
    }

    /// Sets the conversion after reading.
    #[must_use]
    pub fn transform_output(mut self, transform: FieldTransformFn) -> Self {
        self.transform.get_or_insert_default().output = Some(transform);
        self
    }

    /// Sets the foreign key.
    #[must_use]
    pub fn references(
        mut self,
        model: impl Into<String>,
        field: impl Into<String>,
        on_delete: OnDelete,
    ) -> Self {
        self.references = Some(FieldReference {
            model: model.into(),
            field: field.into(),
            on_delete: Some(on_delete),
        });
        self
    }

    /// Makes values unique.
    #[must_use]
    pub fn unique(mut self) -> Self {
        self.unique = Some(true);
        self
    }

    /// Stores a number as a 64-bit integer.
    #[must_use]
    pub fn bigint(mut self) -> Self {
        self.bigint = Some(true);
        self
    }

    /// Sets the column name.
    #[must_use]
    pub fn field_name(mut self, name: impl Into<String>) -> Self {
        self.field_name = Some(name.into());
        self
    }

    /// Makes text sortable.
    #[must_use]
    pub fn sortable(mut self) -> Self {
        self.sortable = Some(true);
        self
    }

    /// Adds an index.
    #[must_use]
    pub fn index(mut self) -> Self {
        self.index = Some(true);
        self
    }

    /// The column name of the field `key`.
    pub fn column_name<'a>(&'a self, key: &'a str) -> &'a str {
        self.field_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or(key)
    }
}

/// The columns of a table by field name.
pub type DBFields = IndexMap<String, DBFieldAttribute>;

/// An index over one or more fields.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct DBTableIndex {
    /// One to sixteen field names, in index order.
    pub fields: Vec<String>,
    /// The index name, of at most 63 bytes. Generated when unset.
    pub name: Option<String>,
    /// Whether the combination of values is unique.
    pub unique: Option<bool>,
}

impl DBTableIndex {
    /// Declares an index with a generated name.
    pub fn new<S: Into<String>>(fields: impl IntoIterator<Item = S>) -> Self {
        Self {
            fields: fields.into_iter().map(Into::into).collect(),
            ..Default::default()
        }
    }

    /// Makes the index unique.
    #[must_use]
    pub fn unique(mut self) -> Self {
        self.unique = Some(true);
        self
    }

    /// Sets the name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// A table of the final schema.
#[derive(Debug, Clone, Default)]
pub struct DBTableSchema {
    /// The table name.
    pub model_name: String,
    /// The columns. The `id` column is implied.
    pub fields: DBFields,
    /// Indexes over several columns.
    pub indexes: Option<Vec<DBTableIndex>>,
    /// Leaves the table out of migrations. Defaults to `false`.
    pub disable_migrations: Option<bool>,
    /// The position in migrations. Tables without one come last.
    pub order: Option<i32>,
}

/// Every table by its schema key, such as `user`.
pub type BetterAuthDBSchema = IndexMap<String, DBTableSchema>;

/// A table a plugin adds, or fields it adds to an existing one.
#[derive(Debug, Clone, Default)]
pub struct PluginTableSchema {
    /// The columns.
    pub fields: DBFields,
    /// Indexes over several columns.
    pub indexes: Option<Vec<DBTableIndex>>,
    /// Leaves the table out of migrations.
    pub disable_migration: Option<bool>,
    /// The table name. Defaults to the schema key.
    pub model_name: Option<String>,
}

impl PluginTableSchema {
    /// Declares a table with these columns.
    pub fn new<S: Into<String>>(fields: impl IntoIterator<Item = (S, DBFieldAttribute)>) -> Self {
        Self {
            fields: fields
                .into_iter()
                .map(|(name, field)| (name.into(), field))
                .collect(),
            ..Default::default()
        }
    }
}

/// The tables of a plugin by schema key.
pub type BetterAuthPluginDBSchema = IndexMap<String, PluginTableSchema>;

//! Small helpers for adapters and callers of adapters.

use super::types::AdapterAction;
use crate::db::schema::{DBFieldAttribute, DBFields};
use crate::db::value::{DbRecord, DbValue};

/// Fills in the declared default of a field that is about to be stored.
///
/// New rows get [`default_value`](DBFieldAttribute::default_value) for missing
/// values, and for null in required fields. Updates get
/// [`on_update`](DBFieldAttribute::on_update) for missing values.
pub fn with_apply_default(
    value: Option<DbValue>,
    field: &DBFieldAttribute,
    action: AdapterAction,
) -> Option<DbValue> {
    match action {
        AdapterAction::Update => {
            value.or_else(|| field.on_update.as_ref().map(|compute| compute()))
        }
        AdapterAction::Create if needs_default(value.as_ref(), field.required) => field
            .default_value
            .as_ref()
            .map(|default| default.resolve())
            .or(value),
        _ => value,
    }
}

/// Whether a new row should get the default instead of `value`.
pub(super) fn needs_default(value: Option<&DbValue>, required: Option<bool>) -> bool {
    match value {
        None => true,
        Some(value) => value.is_null() && required == Some(true),
    }
}

/// Merges `source` into `target`. Objects are merged by key, arrays are
/// concatenated, and other values are replaced.
pub fn deepmerge(target: DbValue, source: DbValue) -> DbValue {
    match (target, source) {
        (DbValue::Array(mut target), DbValue::Array(source)) => {
            target.extend(source);
            DbValue::Array(target)
        }
        (DbValue::Object(mut target), DbValue::Object(source)) => {
            for (key, value) in source {
                let merged = match target.get_mut(&key) {
                    Some(existing) => deepmerge(std::mem::take(existing), value),
                    None => value,
                };
                target.insert(key, merged);
            }
            DbValue::Object(target)
        }
        (_, source) => source,
    }
}

/// Removes the fields declared with `returned: false`, so that a row can be
/// part of a response.
pub fn filter_output_fields(mut data: DbRecord, fields: &DBFields) -> DbRecord {
    data.retain(|key, _| {
        fields
            .get(key)
            .is_none_or(|field| field.returned != Some(false))
    });
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record;

    #[test]
    fn merges_objects_and_concatenates_arrays() {
        let target = record! {
            "kept" => 1,
            "list" => vec![1, 2],
            "nested" => record! { "a" => 1, "b" => 2 },
        };
        let source = record! {
            "list" => vec![3],
            "nested" => record! { "b" => 3 },
            "added" => true,
        };
        assert_eq!(
            deepmerge(target.into(), source.into()),
            DbValue::Object(record! {
                "kept" => 1,
                "list" => vec![1, 2, 3],
                "nested" => record! { "a" => 1, "b" => 3 },
                "added" => true,
            })
        );
    }

    #[test]
    fn removes_fields_that_are_not_returned() {
        let fields = DBFields::from([
            (
                "password".into(),
                DBFieldAttribute::string().returned(false),
            ),
            ("name".into(), DBFieldAttribute::string()),
        ]);
        let row = record! { "id" => "1", "name" => "Ada", "password" => "hash" };
        assert_eq!(
            filter_output_fields(row, &fields),
            record! { "id" => "1", "name" => "Ada" }
        );
    }

    #[test]
    fn applies_defaults_by_action() {
        let field = DBFieldAttribute::string()
            .default_value("default")
            .on_update(|| "updated".into());
        let create = AdapterAction::Create;
        let update = AdapterAction::Update;
        let default = Some(DbValue::from("default"));
        assert_eq!(with_apply_default(None, &field, create), default);
        // Null is a value for optional fields only.
        let null = Some(DbValue::Null);
        assert_eq!(with_apply_default(null.clone(), &field, create), null);
        let required = field.clone().required(true);
        assert_eq!(with_apply_default(null.clone(), &required, create), default);
        assert_eq!(
            with_apply_default(None, &field, update),
            Some("updated".into())
        );
        assert_eq!(with_apply_default(null.clone(), &field, update), null);
    }
}

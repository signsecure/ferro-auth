//! Resolution of joins through foreign keys.

use super::helpers::AdapterHelpers;
use super::types::{
    Join, JoinConfig, JoinModelConfig, JoinOn, JoinOption, JoinRelation, JoinSelection,
};
use crate::db::schema::{DBFieldAttribute, DBTableSchema};
use crate::error::{BetterAuthError, Result};

/// The fields of `table` that reference `model`.
fn foreign_keys<'a>(table: &'a DBTableSchema, model: &str) -> Vec<(&'a str, &'a DBFieldAttribute)> {
    table
        .fields
        .iter()
        .filter(|(_, field)| {
            // References name schema keys. Those to tables outside of the
            // schema never match, so they must not go through name resolution.
            field
                .references
                .as_ref()
                .is_some_and(|reference| reference.model == model)
        })
        .map(|(key, field)| (key.as_str(), field))
        .collect()
}

impl AdapterHelpers {
    /// Resolves joins to columns. Adds the fields they need to `select`.
    pub(super) fn resolve_join(
        &self,
        base_model: &str,
        join: Option<Join>,
        select: &mut Option<Vec<String>>,
    ) -> Result<Option<JoinConfig>> {
        let config = match join {
            None => return Ok(None),
            Some(Join::Resolved(config)) => config,
            Some(Join::Models(models)) => self.resolve_models(base_model, &models, select)?,
        };
        Ok(Some(config).filter(|config| !config.is_empty()))
    }

    fn resolve_models(
        &self,
        base_model: &str,
        models: &JoinOption,
        select: &mut Option<Vec<String>>,
    ) -> Result<JoinConfig> {
        let names = self.names();
        let (base_key, base_table) = names.table(base_model)?;
        let mut config = JoinConfig::new();
        for (model, selection) in models {
            if *selection == JoinSelection::Enabled(false) {
                continue;
            }
            let (joined_key, joined_table) = names.table(model)?;
            let mut keys = foreign_keys(joined_table, base_key);
            let joined_has_key = !keys.is_empty();
            if !joined_has_key {
                keys = foreign_keys(base_table, joined_key);
            }
            let (foreign_key, field) = match keys[..] {
                [key] => key,
                [] => {
                    return Err(BetterAuthError::new(format!(
                        "No foreign key found for model {model} and base model {base_model} while performing join operation."
                    ))
                    .into());
                }
                _ => {
                    return Err(BetterAuthError::new(format!(
                        "Multiple foreign keys found for model {model} and base model {base_model} while performing join operation. Only one foreign key is supported."
                    ))
                    .into());
                }
            };
            let referenced = field
                .references
                .as_ref()
                .map_or("id", |reference| reference.field.as_str());
            let (base_field, joined_field) = if joined_has_key {
                (referenced, foreign_key)
            } else {
                (foreign_key, referenced)
            };
            if let Some(select) = select
                && !select.iter().any(|field| field == base_field)
            {
                select.push(base_field.to_owned());
            }
            let to = names.get_field_name(model, joined_field)?;
            let is_unique = to == "id" || field.unique == Some(true);
            let limit = match selection {
                _ if is_unique => 1,
                JoinSelection::Limit(limit) => *limit,
                JoinSelection::Enabled(_) => self.default_limit(),
            };
            config.insert(
                names.get_model_name(model)?,
                JoinModelConfig {
                    model_key: Some(model.clone()),
                    on: JoinOn {
                        from: names.get_field_name(base_model, base_field)?.to_owned(),
                        to: to.to_owned(),
                    },
                    limit: Some(limit),
                    relation: if is_unique {
                        JoinRelation::OneToOne
                    } else {
                        JoinRelation::OneToMany
                    },
                },
            );
        }
        Ok(config)
    }
}

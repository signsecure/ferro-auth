//! Adds fields to the core tables.
//!
//! Endpoints accept these fields next to the built-in ones, unless a field
//! turns [`input`](DBFieldAttribute::input) off, and return them, unless it
//! turns [`returned`](DBFieldAttribute::returned) off. The `additional_fields`
//! of the options do the same. This plugin is handy to share fields between
//! instances, and to describe them to code that only knows the instance.

use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::db::schema::{
    BetterAuthPluginDBSchema, DBFieldAttribute, DBFields, PluginTableSchema,
};
use better_auth_core::types::{BetterAuthOptions, Plugin};

/// The additional fields of the core tables. It is a plugin that adds them.
#[derive(Debug, Clone, Default)]
pub struct AdditionalFields {
    /// The fields of users.
    pub user: DBFields,
    /// The fields of sessions.
    pub session: DBFields,
    /// The fields of accounts.
    pub account: DBFields,
    /// The fields of verification values.
    pub verification: DBFields,
}

/// Adds these fields to the core tables.
pub fn additional_fields(fields: AdditionalFields) -> Arc<AdditionalFields> {
    Arc::new(fields)
}

/// The fields that options add to the core tables, without those of plugins.
///
/// This is the counterpart of `inferAdditionalFields`, for code that shares
/// the fields of a server.
pub fn infer_additional_fields(options: &BetterAuthOptions) -> AdditionalFields {
    AdditionalFields {
        user: options.user.model.additional_fields.clone(),
        session: options.session.model.additional_fields.clone(),
        account: options.account.model.additional_fields.clone(),
        verification: options.verification.model.additional_fields.clone(),
    }
}

impl AdditionalFields {
    /// Adds a field to users.
    #[must_use]
    pub fn user(mut self, name: impl Into<String>, field: DBFieldAttribute) -> Self {
        self.user.insert(name.into(), field);
        self
    }

    /// Adds a field to sessions.
    #[must_use]
    pub fn session(mut self, name: impl Into<String>, field: DBFieldAttribute) -> Self {
        self.session.insert(name.into(), field);
        self
    }

    /// Adds a field to accounts.
    #[must_use]
    pub fn account(mut self, name: impl Into<String>, field: DBFieldAttribute) -> Self {
        self.account.insert(name.into(), field);
        self
    }

    /// Adds a field to verification values.
    #[must_use]
    pub fn verification(mut self, name: impl Into<String>, field: DBFieldAttribute) -> Self {
        self.verification.insert(name.into(), field);
        self
    }
}

#[async_trait]
impl Plugin for AdditionalFields {
    fn id(&self) -> &str {
        "additional-fields"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        let tables = [
            ("user", &self.user),
            ("session", &self.session),
            ("account", &self.account),
            ("verification", &self.verification),
        ];
        let tables = tables.into_iter().filter(|(_, fields)| !fields.is_empty());
        let schema =
            tables.map(|(name, fields)| (name.to_owned(), PluginTableSchema::new(fields.clone())));
        Some(schema.collect())
    }
}

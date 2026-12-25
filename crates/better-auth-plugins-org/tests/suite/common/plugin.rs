use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::api::{EndpointOptions, create_auth_endpoint};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::db::schema::{BetterAuthPluginDBSchema, DBFieldAttribute};
use better_auth_core::error::Result;
use better_auth_core::types::{
    AuthContext, AuthMiddleware, Callback, DatabaseHooks, EndpointDef, HookEndpointContext,
    HttpMethod, PartialBetterAuthOptions, Plugin, PluginHook, PluginHooks, PluginInit,
};
use indexmap::IndexMap;
use serde_json::Value;

/// A plugin made of its parts. It stands in for plugins of other crates.
#[derive(Clone, Default)]
pub struct TestPlugin {
    id: String,
    endpoints: IndexMap<String, EndpointDef>,
    schema: BetterAuthPluginDBSchema,
    database_hooks: Option<DatabaseHooks>,
    before: Vec<PluginHook>,
}

impl TestPlugin {
    pub fn new(id: &str) -> Self {
        Self {
            id: id.into(),
            ..Default::default()
        }
    }

    pub fn endpoint<F, Fut>(
        mut self,
        name: &str,
        path: &str,
        method: HttpMethod,
        handler: F,
    ) -> Self
    where
        F: Fn(Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Value>> + Send + 'static,
    {
        let endpoint = create_auth_endpoint(path, EndpointOptions::new(method), handler);
        self.endpoints.insert(name.into(), endpoint);
        self
    }

    /// Adds a field to a table.
    pub fn field(mut self, model: &str, name: &str, field: DBFieldAttribute) -> Self {
        let table = self.schema.entry(model.into());
        let table = table.or_default();
        table.fields.insert(name.into(), field);
        self
    }

    pub fn database_hooks(mut self, hooks: DatabaseHooks) -> Self {
        self.database_hooks = Some(hooks);
        self
    }

    /// Runs a hook before some endpoints.
    pub fn before(
        mut self,
        matcher: impl Fn(&HookEndpointContext) -> bool + Send + Sync + 'static,
        handler: AuthMiddleware,
    ) -> Self {
        let matcher = Callback(Arc::new(matcher) as Arc<_>);
        self.before.push(PluginHook { matcher, handler });
        self
    }

    pub fn build(self) -> Arc<dyn Plugin> {
        Arc::new(self)
    }
}

#[async_trait]
impl Plugin for TestPlugin {
    fn id(&self) -> &str {
        &self.id
    }

    async fn init(&self, _context: &AuthContext) -> Result<PluginInit> {
        Ok(PluginInit {
            options: Some(PartialBetterAuthOptions {
                database_hooks: self.database_hooks.clone(),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        self.endpoints.clone()
    }

    fn hooks(&self) -> PluginHooks {
        PluginHooks {
            before: self.before.clone(),
            ..Default::default()
        }
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(self.schema.clone())
    }
}

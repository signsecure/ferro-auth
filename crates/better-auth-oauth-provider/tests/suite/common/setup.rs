//! Parts of a server's configuration.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use better_auth::BetterAuthBuilder;
use better_auth::test_utils::with_test_defaults;
use better_auth_adapters::sqlite::SqliteAdapter;
use better_auth_core::env::{LogLevel, Logger, LoggerOptions};
use better_auth_core::error::Result;
use better_auth_core::types::{AuthContext, BetterAuthOptions, Plugin, PluginInit};
use better_auth_oauth_provider::extend_oauth_provider;
use better_auth_oauth_provider::types::OAuthProviderExtension;

/// Collects what a server logs.
#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<(LogLevel, String, String)>>>);

impl Logs {
    pub fn logger(&self) -> Option<Logger> {
        let lines = self.0.clone();
        Some(Logger::new(LoggerOptions {
            level: Some(LogLevel::Debug),
            log: Some(Arc::new(move |level, message, args| {
                let args: Vec<_> = args.iter().map(ToString::to_string).collect();
                let line = (level, message.to_owned(), args.join(" "));
                lines.lock().unwrap().push(line);
            })),
            ..Default::default()
        }))
    }

    /// The messages of a level.
    pub fn at(&self, level: LogLevel) -> Vec<String> {
        let lines = self.0.lock().unwrap();
        let lines = lines.iter().filter(|line| line.0 == level);
        lines.map(|line| line.1.clone()).collect()
    }

    pub fn warnings(&self) -> Vec<String> {
        self.at(LogLevel::Warn)
    }

    /// The messages of the errors with their arguments.
    pub fn errors(&self) -> Vec<(String, String)> {
        let lines = self.0.lock().unwrap();
        let lines = lines.iter().filter(|line| line.0 == LogLevel::Error);
        lines.map(|line| (line.1.clone(), line.2.clone())).collect()
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }
}

/// A plugin that only extends the provider.
pub struct Extending(pub &'static str, pub Arc<OAuthProviderExtension>);

#[async_trait]
impl Plugin for Extending {
    fn id(&self) -> &str {
        self.0
    }

    async fn init(&self, context: &AuthContext) -> Result<PluginInit> {
        extend_oauth_provider(context, self.1.clone())?;
        Ok(PluginInit::default())
    }
}

/// A plugin that adds an extension.
pub fn extending(id: &'static str, extension: OAuthProviderExtension) -> Arc<dyn Plugin> {
    Arc::new(Extending(id, Arc::new(extension)))
}

/// Why a server with these plugins does not start. Empty when it does.
pub async fn startup_error(options: BetterAuthOptions) -> String {
    let options = Box::pin(with_test_defaults(options, 3000)).await;
    let database = SqliteAdapter::in_memory().unwrap();
    if let Err(error) = Box::pin(database.migrate(&options)).await {
        return error.to_string();
    }
    let auth = BetterAuthBuilder::new(options).sqlite(database).build();
    let started = Box::pin(auth.context()).await;
    started.err().map(|it| it.to_string()).unwrap_or_default()
}

/// Why a server with these plugins does not start. Empty when it does.
pub async fn plugin_error(plugins: Vec<Arc<dyn Plugin>>) -> String {
    startup_error(BetterAuthOptions {
        plugins,
        ..Default::default()
    })
    .await
}

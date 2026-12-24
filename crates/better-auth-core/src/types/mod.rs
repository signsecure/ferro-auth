//! Configuration, plugins, cookies, and the auth context.

mod callback;
mod context;
mod cookie;
mod database;
mod extensions;
mod internal_adapter;
mod oauth;
mod options;
mod partial_options;
mod plugin;
mod secret;

pub use callback::{AsyncCallback, Callback};
pub use context::*;
pub use cookie::*;
pub use database::*;
pub use extensions::Extensions;
pub use internal_adapter::*;
pub use oauth::*;
pub use options::*;
pub use partial_options::{PartialBetterAuthOptions, SourcedDatabaseHooks};
pub use plugin::*;
pub use secret::{DEFAULT_SECRET, MAX_SECRET_VERSION, SecretConfig, parse_secrets_env};

pub use crate::db::schema::{Account, AccountKey, RateLimit, Session, User, Verification};

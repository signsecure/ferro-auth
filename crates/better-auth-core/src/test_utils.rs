//! Fixtures shared by unit tests.

use std::fmt;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::json;

use crate::context::AuthEndpointContext;
use crate::db::adapter::{TransactionCallback, Where};
use crate::db::schema::{BetterAuthPluginDBSchema, PluginTableSchema};
use crate::db::{DbRecord, DbValue, SecondaryStorage, from_record};
use crate::env::Logger;
use crate::error::Result;
use crate::types::{
    Account, AccountKey, AccountOwner, AuthContext, BetterAuthOptions, CreateSessionOptions,
    InternalAdapter, ListUsersQuery, Plugin, Session, SessionWithUser, User,
    UserProvisioningSource, UserWithAccount, UserWithAccounts, Verification, require_updated_user,
};

/// Implements [`DbAdapter`] for an empty database that ignores writes, with
/// `transaction` and further methods.
macro_rules! db_adapter_stub {
    ($type:ty { $($method:item)* }) => {
        #[async_trait::async_trait]
        impl $crate::db::adapter::DbAdapter for $type {
            fn id(&self) -> &str {
                "null"
            }

            async fn create(
                &self,
                args: $crate::db::adapter::CreateArgs,
            ) -> $crate::Result<$crate::db::DbRecord> {
                Ok(args.data)
            }

            async fn find_one(
                &self,
                _args: $crate::db::adapter::FindOneArgs,
            ) -> $crate::Result<Option<$crate::db::DbRecord>> {
                Ok(None)
            }

            async fn find_many(
                &self,
                _args: $crate::db::adapter::FindManyArgs,
            ) -> $crate::Result<Vec<$crate::db::DbRecord>> {
                Ok(Vec::new())
            }

            async fn count(&self, _args: $crate::db::adapter::WhereArgs) -> $crate::Result<u64> {
                Ok(0)
            }

            async fn update(
                &self,
                _args: $crate::db::adapter::UpdateArgs,
            ) -> $crate::Result<Option<$crate::db::DbRecord>> {
                Ok(None)
            }

            async fn update_many(
                &self,
                _args: $crate::db::adapter::UpdateArgs,
            ) -> $crate::Result<u64> {
                Ok(0)
            }

            async fn delete(&self, _args: $crate::db::adapter::WhereArgs) -> $crate::Result<()> {
                Ok(())
            }

            async fn delete_many(
                &self,
                _args: $crate::db::adapter::WhereArgs,
            ) -> $crate::Result<u64> {
                Ok(0)
            }

            async fn consume_one(
                &self,
                _args: $crate::db::adapter::WhereArgs,
            ) -> $crate::Result<Option<$crate::db::DbRecord>> {
                Ok(None)
            }

            async fn increment_one(
                &self,
                _args: $crate::db::adapter::IncrementArgs,
            ) -> $crate::Result<Option<$crate::db::DbRecord>> {
                Ok(None)
            }

            $($method)*
        }
    };
}
pub(crate) use db_adapter_stub;

/// An adapter for an empty database. Transactions run directly.
pub(crate) struct NullAdapter;

db_adapter_stub!(NullAdapter {
    async fn transaction<'a>(&'a self, mut callback: TransactionCallback<'a>) -> Result<()> {
        callback(Arc::new(Self)).await
    }
});
/// Implements [`CustomAdapter`] for an empty database, with further methods.
macro_rules! custom_adapter_stub {
    ($type:ty { $($method:item)* }) => {
        #[async_trait::async_trait]
        impl $crate::db::adapter::CustomAdapter for $type {
            async fn create(
                &self,
                args: $crate::db::adapter::CustomCreateArgs,
            ) -> $crate::Result<$crate::db::DbRecord> {
                Ok(args.data)
            }

            async fn update(
                &self,
                _args: $crate::db::adapter::CustomUpdateArgs,
            ) -> $crate::Result<Option<$crate::db::DbRecord>> {
                Ok(None)
            }

            async fn update_many(
                &self,
                _args: $crate::db::adapter::CustomUpdateArgs,
            ) -> $crate::Result<u64> {
                Ok(0)
            }

            async fn find_one(
                &self,
                _args: $crate::db::adapter::CustomFindOneArgs,
            ) -> $crate::Result<Option<$crate::db::DbRecord>> {
                Ok(None)
            }

            async fn find_many(
                &self,
                _args: $crate::db::adapter::CustomFindManyArgs,
            ) -> $crate::Result<Vec<$crate::db::DbRecord>> {
                Ok(Vec::new())
            }

            async fn delete(
                &self,
                _args: $crate::db::adapter::CustomWhereArgs,
            ) -> $crate::Result<()> {
                Ok(())
            }

            async fn delete_many(
                &self,
                _args: $crate::db::adapter::CustomWhereArgs,
            ) -> $crate::Result<u64> {
                Ok(0)
            }

            async fn count(
                &self,
                _args: $crate::db::adapter::CustomWhereArgs,
            ) -> $crate::Result<u64> {
                Ok(0)
            }

            $($method)*
        }
    };
}
pub(crate) use custom_adapter_stub;

/// A secondary storage that stays empty.
pub(crate) struct NullStorage;

#[async_trait]
impl SecondaryStorage for NullStorage {
    async fn get(&self, _key: &str) -> Result<Option<String>> {
        Ok(None)
    }

    async fn get_and_delete(&self, _key: &str) -> Result<Option<String>> {
        Ok(None)
    }

    async fn increment(&self, _key: &str, _ttl: u64) -> Result<u64> {
        Ok(1)
    }

    async fn set(&self, _key: &str, _value: &str, _ttl: Option<u64>) -> Result<()> {
        Ok(())
    }

    async fn delete(&self, _key: &str) -> Result<()> {
        Ok(())
    }
}

/// An error that is its own source.
#[derive(Debug)]
pub(crate) struct CyclicError(String);

impl CyclicError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for CyclicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CyclicError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self)
    }
}

/// An internal adapter that keeps users and accounts in memory. The operations
/// no test needs are not implemented.
#[derive(Default)]
pub(crate) struct MemoryInternalAdapter {
    pub(crate) users: Mutex<Vec<User>>,
    pub(crate) accounts: Mutex<Vec<Account>>,
}

impl MemoryInternalAdapter {
    fn update(&self, matches: impl Fn(&User) -> bool, data: DbRecord) -> Result<User> {
        let mut users = self.users.lock().unwrap();
        let user = users.iter_mut().find(|user| matches(user)).map(|user| {
            if let Some(DbValue::String(name)) = data.get("name") {
                user.name.clone_from(name);
            }
            user.clone()
        });
        require_updated_user(user)
    }
}

#[async_trait]
impl InternalAdapter for MemoryInternalAdapter {
    async fn create_oauth_user(
        &self,
        user: DbRecord,
        account: DbRecord,
    ) -> Result<UserWithAccount> {
        let created = UserWithAccount {
            user: from_record(user)?,
            account: from_record(account)?,
        };
        self.users.lock().unwrap().push(created.user.clone());
        let mut accounts = self.accounts.lock().unwrap();
        accounts.push(created.account.clone());
        Ok(created)
    }

    async fn update_user(&self, user_id: &str, data: DbRecord) -> Result<User> {
        self.update(|user| user.id == user_id, data)
    }

    async fn update_user_by_email(&self, email: &str, data: DbRecord) -> Result<User> {
        self.update(|user| user.email == email, data)
    }

    async fn find_credential_account(&self, user_id: &str) -> Result<Option<Account>> {
        let accounts = self.accounts.lock().unwrap();
        let account = accounts
            .iter()
            .find(|account| account.user_id == user_id && account.provider_id == "credential");
        Ok(account.cloned())
    }

    async fn create_user(&self, _: DbRecord, _: UserProvisioningSource) -> Result<User> {
        unimplemented!()
    }

    async fn create_account(&self, _: DbRecord) -> Result<Account> {
        unimplemented!()
    }

    async fn list_sessions(&self, _: &str, _: bool) -> Result<Vec<Session>> {
        unimplemented!()
    }

    async fn list_users(&self, _: ListUsersQuery) -> Result<Vec<User>> {
        unimplemented!()
    }

    async fn count_total_users(&self, _: Vec<Where>) -> Result<u64> {
        unimplemented!()
    }

    async fn delete_user(&self, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn create_session(&self, _: &str, _: CreateSessionOptions) -> Result<Session> {
        unimplemented!()
    }

    async fn find_session(&self, _: &str) -> Result<Option<SessionWithUser>> {
        unimplemented!()
    }

    async fn find_sessions(&self, _: &[String], _: bool) -> Result<Vec<SessionWithUser>> {
        unimplemented!()
    }

    async fn update_session(&self, _: &str, _: DbRecord) -> Result<Option<Session>> {
        unimplemented!()
    }

    async fn delete_session(&self, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn delete_accounts(&self, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn delete_account(&self, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn delete_user_sessions(&self, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn delete_sessions(&self, _: &[String]) -> Result<()> {
        unimplemented!()
    }

    async fn find_account_owner_by_key(&self, _: &AccountKey) -> Result<Option<AccountOwner>> {
        unimplemented!()
    }

    async fn find_user_by_email(&self, _: &str, _: bool) -> Result<Option<UserWithAccounts>> {
        unimplemented!()
    }

    async fn find_user_by_id(&self, _: &str) -> Result<Option<User>> {
        unimplemented!()
    }

    async fn link_account(&self, _: DbRecord) -> Result<Account> {
        unimplemented!()
    }

    async fn update_password(&self, _: &str, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn find_accounts(&self, _: &str) -> Result<Vec<Account>> {
        unimplemented!()
    }

    async fn find_account_by_key(&self, _: &AccountKey) -> Result<Option<Account>> {
        unimplemented!()
    }

    async fn find_account_by_user_id(&self, _: &str) -> Result<Vec<Account>> {
        unimplemented!()
    }

    async fn update_account(&self, _: &str, _: DbRecord) -> Result<Account> {
        unimplemented!()
    }

    async fn create_verification_value(&self, _: DbRecord) -> Result<Option<Verification>> {
        unimplemented!()
    }

    async fn find_verification_value(&self, _: &str) -> Result<Option<Verification>> {
        unimplemented!()
    }

    async fn delete_verification_by_identifier(&self, _: &str) -> Result<()> {
        unimplemented!()
    }

    async fn consume_verification_value(&self, _: &str) -> Result<Option<Verification>> {
        unimplemented!()
    }

    async fn reserve_verification_value(&self, _: &str, _: &str, _: DateTime<Utc>) -> Result<bool> {
        unimplemented!()
    }

    async fn update_verification_by_identifier(
        &self,
        _: &str,
        _: DbRecord,
    ) -> Result<Option<Verification>> {
        unimplemented!()
    }

    async fn refresh_user_sessions(&self, _: &User) -> Result<()> {
        unimplemented!()
    }
}

/// A session of a user, both with ids derived from the name.
pub(crate) fn session_of(name: &str) -> SessionWithUser {
    let user = json!({
        "id": name, "name": name, "email": format!("{name}@example.com"),
    });
    let session = json!({
        "id": format!("session-{name}"), "userId": name,
        "token": format!("token-{name}"), "expiresAt": "2030-01-01T00:00:00.000Z",
    });
    SessionWithUser {
        session: serde_json::from_value(session).unwrap(),
        user: serde_json::from_value(user).unwrap(),
    }
}

struct SchemaPlugin {
    id: &'static str,
    schema: BetterAuthPluginDBSchema,
}

impl Plugin for SchemaPlugin {
    fn id(&self) -> &str {
        self.id
    }

    fn schema(&self) -> Option<BetterAuthPluginDBSchema> {
        Some(self.schema.clone())
    }
}

/// A plugin that only declares tables.
pub(crate) fn schema_plugin<const N: usize>(
    id: &'static str,
    tables: [(&str, PluginTableSchema); N],
) -> Arc<dyn Plugin> {
    let schema = tables
        .into_iter()
        .map(|(key, table)| (key.to_owned(), table))
        .collect();
    Arc::new(SchemaPlugin { id, schema })
}

/// The context of a call without a request.
pub(crate) fn endpoint_context() -> Arc<AuthEndpointContext> {
    endpoint_context_with(None)
}

/// Like [`endpoint_context`], with a logger.
pub(crate) fn endpoint_context_with(logger: Option<Logger>) -> Arc<AuthEndpointContext> {
    let options = BetterAuthOptions {
        logger,
        ..Default::default()
    };
    let context = AuthContext::new(Arc::new(options), Arc::new(NullAdapter)).unwrap();
    Arc::new(AuthEndpointContext::new(Arc::new(context)))
}

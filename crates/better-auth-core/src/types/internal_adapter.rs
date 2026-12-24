//! Operations on the core models, on top of the database and secondary
//! storage.

use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use http::StatusCode;

use super::{SessionWithUser, UserProvisioningSource};
use crate::db::DbRecord;
use crate::db::adapter::{SortBy, Where};
use crate::db::schema::{Account, AccountKey, Session, User, Verification};
use crate::error::{ApiError, BASE_ERROR_CODES, Result};
use crate::utils::redact::{names, redacted_debug};

/// Options of [`InternalAdapter::create_session`].
#[derive(Clone, Default)]
pub struct CreateSessionOptions {
    /// Creates a short session that ends with the browser session.
    pub dont_remember_me: bool,
    /// Fields to set on the session.
    pub overrides: Option<DbRecord>,
    /// Lets `overrides` replace every field, the token included.
    pub override_all: bool,
    /// Writes the secondary storage copy only after the current transaction
    /// commits, so a rollback cannot leave it cached.
    ///
    /// Ignored when secondary storage is where sessions live. The write then
    /// stays in the transaction, so its failure rolls the transaction back.
    pub defer_secondary_storage_writes: bool,
}

redacted_debug!(CreateSessionOptions {
    dont_remember_me,
    overrides => overrides.as_ref().map(names),
    override_all,
    defer_secondary_storage_writes,
});

/// The rows to return from [`InternalAdapter::list_users`].
#[derive(Debug, Clone, Default)]
pub struct ListUsersQuery {
    /// The maximum number of users.
    pub limit: Option<u64>,
    /// The number of users to skip.
    pub offset: Option<u64>,
    /// The order.
    pub sort_by: Option<SortBy>,
    /// The conditions.
    pub where_clause: Vec<Where>,
}

/// An account and the user it belongs to.
#[derive(Debug, Clone, PartialEq)]
pub enum AccountOwner {
    /// The user exists.
    Owned {
        /// The user.
        user: Box<User>,
        /// The account.
        account: Box<Account>,
    },
    /// The user no longer exists.
    Orphaned {
        /// The account.
        account: Box<Account>,
    },
}

/// A user and their accounts.
#[derive(Debug, Clone, PartialEq)]
pub struct UserWithAccounts {
    /// The user.
    pub user: User,
    /// The accounts, empty unless requested.
    pub accounts: Vec<Account>,
}

/// A user and the one account they signed up with.
#[derive(Debug, Clone, PartialEq)]
pub struct UserWithAccount {
    /// The user.
    pub user: User,
    /// The account.
    pub account: Account,
}

/// The updated user, or an error when no row was updated.
///
/// Implementations of [`InternalAdapter::update_user`] return it for the row
/// that the database reports, so that a missing user cannot pass as success.
///
/// # Errors
///
/// Fails with `USER_NOT_FOUND`, as a `404`, without a user.
pub fn require_updated_user(user: Option<User>) -> Result<User> {
    user.ok_or_else(|| {
        ApiError::from(StatusCode::NOT_FOUND, BASE_ERROR_CODES.USER_NOT_FOUND).into()
    })
}

/// Operations on the core models that also run database hooks and keep
/// secondary storage up to date.
///
/// Partial models are passed as [`DbRecord`]s, since plugins add fields.
#[async_trait]
pub trait InternalAdapter: Send + Sync {
    /// Creates a user and their first provider account.
    async fn create_oauth_user(&self, user: DbRecord, account: DbRecord)
    -> Result<UserWithAccount>;

    /// Creates a user, once `validate_user_info` admits them.
    async fn create_user(&self, user: DbRecord, source: UserProvisioningSource) -> Result<User>;

    /// Creates an account.
    async fn create_account(&self, account: DbRecord) -> Result<Account>;

    /// The sessions of a user.
    async fn list_sessions(&self, user_id: &str, only_active: bool) -> Result<Vec<Session>>;

    /// The users that match a query.
    async fn list_users(&self, query: ListUsersQuery) -> Result<Vec<User>>;

    /// The number of users that match the conditions.
    async fn count_total_users(&self, where_clause: Vec<Where>) -> Result<u64>;

    /// Deletes a user with their sessions and accounts.
    async fn delete_user(&self, user_id: &str) -> Result<()>;

    /// Creates a session.
    async fn create_session(&self, user_id: &str, options: CreateSessionOptions)
    -> Result<Session>;

    /// Finds a session and its user by session token.
    async fn find_session(&self, token: &str) -> Result<Option<SessionWithUser>>;

    /// Finds sessions and their users by session token.
    async fn find_sessions(
        &self,
        tokens: &[String],
        only_active: bool,
    ) -> Result<Vec<SessionWithUser>>;

    /// Updates a session by its token.
    async fn update_session(&self, token: &str, data: DbRecord) -> Result<Option<Session>>;

    /// Deletes a session by its token.
    async fn delete_session(&self, token: &str) -> Result<()>;

    /// Deletes every account of a user.
    async fn delete_accounts(&self, user_id: &str) -> Result<()>;

    /// Deletes an account by its primary key, not its id at the provider.
    async fn delete_account(&self, id: &str) -> Result<()>;

    /// Deletes every session of a user.
    async fn delete_user_sessions(&self, user_id: &str) -> Result<()>;

    /// Deletes sessions by their tokens.
    async fn delete_sessions(&self, tokens: &[String]) -> Result<()>;

    /// Finds an account and its user by the key at the provider.
    async fn find_account_owner_by_key(&self, key: &AccountKey) -> Result<Option<AccountOwner>>;

    /// Finds a user by email.
    async fn find_user_by_email(
        &self,
        email: &str,
        include_accounts: bool,
    ) -> Result<Option<UserWithAccounts>>;

    /// Finds a user by id.
    async fn find_user_by_id(&self, user_id: &str) -> Result<Option<User>>;

    /// Adds an account to an existing user.
    async fn link_account(&self, account: DbRecord) -> Result<Account>;

    /// Updates a user by id.
    ///
    /// # Errors
    ///
    /// Fails when there is no such user (see [`require_updated_user`]), and
    /// when a database hook cancels the update.
    async fn update_user(&self, user_id: &str, data: DbRecord) -> Result<User>;

    /// Updates a user by email. Fails like [`update_user`](Self::update_user).
    async fn update_user_by_email(&self, email: &str, data: DbRecord) -> Result<User>;

    /// Replaces the password hash of a user.
    async fn update_password(&self, user_id: &str, password_hash: &str) -> Result<()>;

    /// The accounts of a user.
    async fn find_accounts(&self, user_id: &str) -> Result<Vec<Account>>;

    /// The account that holds the password of a user.
    async fn find_credential_account(&self, user_id: &str) -> Result<Option<Account>>;

    /// Finds an account by the key at the provider.
    async fn find_account_by_key(&self, key: &AccountKey) -> Result<Option<Account>>;

    /// The accounts of a user, by user id.
    async fn find_account_by_user_id(&self, user_id: &str) -> Result<Vec<Account>>;

    /// Updates an account by its primary key.
    async fn update_account(&self, id: &str, data: DbRecord) -> Result<Account>;

    /// Stores a verification value. Returns `None` when a database hook
    /// cancelled it.
    async fn create_verification_value(&self, data: DbRecord) -> Result<Option<Verification>>;

    /// Finds the latest verification value of an identifier.
    async fn find_verification_value(&self, identifier: &str) -> Result<Option<Verification>>;

    /// Deletes the verification values of an identifier.
    async fn delete_verification_by_identifier(&self, identifier: &str) -> Result<()>;

    /// Atomically takes a single-use verification value.
    ///
    /// Only the first of several concurrent callers receives it, and the whole
    /// identifier is invalidated. Expired values are deleted and reported as
    /// `None`. Callers must only change state, such as issuing a session, when
    /// they receive a value.
    async fn consume_verification_value(&self, identifier: &str) -> Result<Option<Verification>>;

    /// Creates a value for an identifier unless there is one, and returns
    /// whether this caller created it.
    ///
    /// Use it to reject replays, for example of a JWT `jti`. It needs
    /// verification values stored in the database and fails otherwise.
    async fn reserve_verification_value(
        &self,
        identifier: &str,
        value: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool>;

    /// Updates the value of an identifier. Returns `None` when there is none,
    /// or when a database hook cancelled the update.
    async fn update_verification_by_identifier(
        &self,
        identifier: &str,
        data: DbRecord,
    ) -> Result<Option<Verification>>;

    /// Rewrites the user in the cached copies of their sessions.
    async fn refresh_user_sessions(&self, user: &User) -> Result<()>;
}

impl fmt::Debug for dyn InternalAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InternalAdapter")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::db::to_record;
    use crate::test_utils::MemoryInternalAdapter;
    use crate::utils::redact::testing::{SENTINEL, assert_redacted};

    async fn adapter_with_ada() -> (MemoryInternalAdapter, UserWithAccount) {
        let adapter = MemoryInternalAdapter::default();
        let user = json!({ "id": "ada", "name": "Ada", "email": "ada@example.com" });
        let account = json!({
            "id": "account", "userId": "ada", "providerId": "google", "accountId": "42",
        });
        let created = adapter
            .create_oauth_user(to_record(&user).unwrap(), to_record(&account).unwrap())
            .await
            .unwrap();
        (adapter, created)
    }

    #[tokio::test]
    async fn returns_the_account_an_oauth_user_was_created_with() {
        let (_, UserWithAccount { user, account }) = adapter_with_ada().await;
        assert_eq!(user.id, "ada");
        assert_eq!(account.account_id, "42");
        assert_eq!(account.user_id, user.id);
    }

    #[tokio::test]
    async fn returns_the_updated_user_or_fails() {
        let (adapter, _) = adapter_with_ada().await;
        let named = |name: &str| DbRecord::from_iter([("name".to_owned(), name.into())]);
        let user = adapter.update_user("ada", named("Countess")).await;
        assert_eq!(user.unwrap().name, "Countess");
        let user = adapter
            .update_user_by_email("ada@example.com", named("Ada"))
            .await;
        assert_eq!(user.unwrap().name, "Ada");

        for result in [
            adapter.update_user("bob", named("Bob")).await,
            adapter
                .update_user_by_email("bob@example.com", named("Bob"))
                .await,
        ] {
            let error = result.unwrap_err();
            let error = error.as_api_error().unwrap();
            assert_eq!(error.status, StatusCode::NOT_FOUND);
            assert_eq!(error.code(), Some("USER_NOT_FOUND"));
        }
    }

    #[test]
    fn hides_credentials_in_debug_output() {
        assert_redacted(&CreateSessionOptions {
            overrides: Some(DbRecord::from_iter([("token".to_owned(), SENTINEL.into())])),
            ..Default::default()
        });
    }
}

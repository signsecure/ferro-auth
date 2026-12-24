//! Finds or creates the local user behind a provider account.

use std::sync::Arc;

use better_auth_core::context::{
    AuthEndpointContext, queue_after_transaction_hook, run_with_transaction,
};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::env::is_development;
use better_auth_core::error::{ApiError, BASE_ERROR_CODES, Error, Result};
use better_auth_core::types::{
    Account, AccountKey, AccountOwner, CreateSessionOptions, EmailLink, InternalAdapter,
    OAuth2Tokens, ProviderInfo, SessionWithUser, User, UserProvisioningSource,
    ValidateUserInfoAction, ValidateUserInfoMethod,
};
use better_auth_crypto::{EncryptionPurpose, derive_purpose_key, sign_jwt, symmetric_decrypt};
use better_auth_oauth2::merge_scopes;
use chrono::{DateTime, Utc};
use http::StatusCode;
use serde_json::{Map, Value, json};

use super::cookies::store_account;
use super::errors::{default_error_url, oauth_callback_error_codes as codes, redirect_on_error};
use super::input::{InputAction, parse_additional_user_input_from_provider_profile};
use super::stored_state::StateLink;
use super::utils::{secret_key, set_token_util};
use super::validate_user_info::assert_valid_user_info;
use crate::provider::SocialUser;

/// The provider's side of an account.
#[derive(Clone, Default)]
pub struct OAuthAccountData {
    /// The provider.
    pub provider_id: String,
    /// The id of the account at the provider.
    pub account_id: String,
    /// The access token.
    pub access_token: Option<String>,
    /// The refresh token.
    pub refresh_token: Option<String>,
    /// The ID token.
    pub id_token: Option<String>,
    /// When the access token expires.
    pub access_token_expires_at: Option<DateTime<Utc>>,
    /// When the refresh token expires.
    pub refresh_token_expires_at: Option<DateTime<Utc>>,
    /// The granted scopes, separated by commas.
    pub scope: Option<String>,
}

impl OAuthAccountData {
    /// Combines an account key and the tokens of the provider.
    pub fn new(key: AccountKey, tokens: &OAuth2Tokens) -> Self {
        Self {
            provider_id: key.provider_id,
            account_id: key.account_id,
            access_token: tokens.access_token.clone(),
            refresh_token: tokens.refresh_token.clone(),
            id_token: tokens.id_token.clone(),
            access_token_expires_at: tokens.access_token_expires_at,
            refresh_token_expires_at: tokens.refresh_token_expires_at,
            scope: tokens.scopes.as_ref().map(|scopes| scopes.join(",")),
        }
    }

    fn key(&self) -> AccountKey {
        AccountKey {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id.clone(),
        }
    }

    fn is_key_of(&self, account: &Account) -> bool {
        account.provider_id == self.provider_id && account.account_id == self.account_id
    }

    /// The provider and tokens as columns. Tokens the provider did not return
    /// are left out, so that an update keeps the stored ones.
    fn token_columns(&self, ctx: &AuthEndpointContext) -> Result<DbRecord> {
        let access_token = set_token_util(self.access_token.as_deref(), &ctx.context)?;
        let refresh_token = set_token_util(self.refresh_token.as_deref(), &ctx.context)?;
        let mut columns = DbRecord::new();
        put(
            &mut columns,
            "providerId",
            Some(self.provider_id.clone().into()),
        );
        put(&mut columns, "accessToken", access_token.map(Into::into));
        put(&mut columns, "refreshToken", refresh_token.map(Into::into));
        put(
            &mut columns,
            "idToken",
            self.id_token.clone().map(Into::into),
        );
        put(
            &mut columns,
            "accessTokenExpiresAt",
            self.access_token_expires_at.map(Into::into),
        );
        put(
            &mut columns,
            "refreshTokenExpiresAt",
            self.refresh_token_expires_at.map(Into::into),
        );
        Ok(columns)
    }

    /// The columns of a new account.
    fn new_account(
        &self,
        ctx: &AuthEndpointContext,
        account_fields: Option<&DbRecord>,
        user_id: &str,
        scope: Option<String>,
    ) -> Result<DbRecord> {
        let mut columns = account_fields.cloned().unwrap_or_default();
        columns.extend(self.token_columns(ctx)?);
        columns.insert("accountId".into(), self.account_id.clone().into());
        columns.insert("userId".into(), user_id.into());
        put(&mut columns, "scope", scope.map(Into::into));
        Ok(columns)
    }
}

fn put(record: &mut DbRecord, key: &str, value: Option<DbValue>) {
    if let Some(value) = value {
        record.insert(key.to_owned(), value);
    }
}

fn email_of(user: &SocialUser) -> Option<String> {
    user.info.email.as_ref().map(|email| email.to_lowercase())
}

/// The mapped user as [`assert_valid_user_info`] takes it, with the id of the
/// local user. An id among the additional fields never survives.
fn user_to_validate(user: &SocialUser, user_id: &str, email: Option<String>) -> DbRecord {
    let mut record: DbRecord = user
        .additional
        .iter()
        .map(|(key, value)| (key.clone(), value.clone().into()))
        .collect();
    record.extend(profile_columns(user));
    record.insert("emailVerified".into(), user.info.email_verified.into());
    put(&mut record, "email", email.map(Into::into));
    record.insert("id".into(), user_id.into());
    record
}

/// The name and picture, if the provider returned them.
fn profile_columns(user: &SocialUser) -> DbRecord {
    let mut columns = DbRecord::new();
    put(&mut columns, "name", user.info.name.clone().map(Into::into));
    put(
        &mut columns,
        "image",
        user.info.image.clone().map(Into::into),
    );
    columns
}

/// The columns to copy from a provider profile, other than the email.
async fn user_columns(
    ctx: &AuthEndpointContext,
    user: &SocialUser,
    action: InputAction,
) -> Result<DbRecord> {
    let additional = user
        .additional
        .iter()
        .map(|(key, value)| (key.clone(), value.clone().into()))
        .collect();
    let additional =
        parse_additional_user_input_from_provider_profile(&ctx.context.options, additional, action)
            .await?;
    let mut columns = profile_columns(user);
    columns.extend(additional);
    Ok(columns)
}

fn conflict(code: &str, message: &str) -> Error {
    let body = json!({ "code": code, "message": message });
    ApiError::from_status(StatusCode::CONFLICT, Some(body)).into()
}

/// Whether a database hook cancelled a write. The internal adapter has no
/// code for it.
fn is_cancelled(error: &Error) -> bool {
    error
        .as_api_error()
        .is_some_and(|error| error.message() == "Operation cancelled by database hook")
}

/// Turns the error for a write that changed nothing into `None`.
fn written<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(row) => Ok(Some(row)),
        Err(error) if is_cancelled(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Like [`written`], also when the user is gone.
fn updated(result: Result<User>) -> Result<Option<User>> {
    match written(result) {
        Err(error)
            if error.as_api_error().and_then(ApiError::code)
                == Some(BASE_ERROR_CODES.USER_NOT_FOUND.code) =>
        {
            Ok(None)
        }
        result => result,
    }
}

/// Input of [`link_oauth_account`].
#[derive(Clone)]
pub struct LinkOAuthAccount {
    /// Who asked for the link, from the state.
    pub link: StateLink,
    /// The mapped profile.
    pub user_info: SocialUser,
    /// The account to link.
    pub account: OAuthAccountData,
    /// The raw profile.
    pub profile: Map<String, Value>,
    /// The granted scopes, which are added to those of an existing account.
    pub scopes: Option<Vec<String>>,
    /// The result of
    /// [`resolve_oauth_account_fields`](super::resolve_oauth_account_fields).
    pub account_fields: Option<DbRecord>,
}

/// Why an account was not linked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkFailure {
    /// The code for the redirect to the error page.
    pub code: String,
    /// The description for the redirect.
    pub message: Option<String>,
}

impl From<&str> for LinkFailure {
    fn from(code: &str) -> Self {
        Self {
            code: code.to_owned(),
            message: None,
        }
    }
}

fn is_stateful(ctx: &AuthEndpointContext) -> bool {
    let options = &ctx.context.options;
    options.database.is_some() || options.secondary_storage.is_some()
}

/// Whether the session that started a link still exists. States without a
/// session token, from before it was recorded, are not checked.
async fn is_link_session_live(ctx: &AuthEndpointContext, link: &StateLink) -> Result<bool> {
    let encrypted = link.encrypted_session_token.as_deref();
    let Some(encrypted) = encrypted.filter(|token| !token.is_empty() && is_stateful(ctx)) else {
        return Ok(true);
    };
    let key = derive_purpose_key(
        &secret_key(&ctx.context),
        EncryptionPurpose::OAuthLinkSessionToken,
    );
    let Ok(token) = symmetric_decrypt(&key, encrypted) else {
        return Ok(false);
    };
    let found = ctx
        .context
        .require_internal_adapter()?
        .find_session(&token)
        .await?;
    Ok(found.is_some_and(|found| {
        found.session.user_id == link.user_id && found.session.expires_at > Utc::now()
    }))
}

/// Links an account to the user who asked for it.
///
/// The inner error says why the link was refused.
///
/// # Errors
///
/// Fails when the database does.
pub async fn link_oauth_account(
    ctx: &Arc<AuthEndpointContext>,
    options: LinkOAuthAccount,
) -> Result<std::result::Result<(), LinkFailure>> {
    let LinkOAuthAccount {
        link,
        user_info,
        account,
        profile,
        scopes,
        account_fields,
    } = options;
    if !is_link_session_live(ctx, &link).await? {
        return Ok(Err(codes::UNABLE_TO_LINK_ACCOUNT.into()));
    }
    let source = UserProvisioningSource {
        method: ValidateUserInfoMethod::OAuth,
        oauth: Some(ProviderInfo {
            provider_id: account.provider_id.clone(),
            profile: Some(profile),
        }),
        sso: None,
    };
    let user = user_to_validate(&user_info, &link.user_id, user_info.info.email.clone());
    if let Err(error) =
        assert_valid_user_info(ctx, user, ValidateUserInfoAction::LinkAccount, &source).await
    {
        let api_error = error.as_api_error();
        let Some((code, api_error)) = api_error.and_then(|error| Some((error.code()?, error)))
        else {
            return Err(error);
        };
        return Ok(Err(LinkFailure {
            code: code.to_owned(),
            message: Some(api_error.message().to_owned()),
        }));
    }

    let context = &ctx.context;
    let linking = &context.options.account.account_linking;
    let is_trusted = context.trusted_providers.contains(&account.provider_id);
    if (!is_trusted && !user_info.info.email_verified) || linking.enabled == Some(false) {
        let logger = &context.logger;
        logger.error("Unable to link account - untrusted provider", &[]);
        return Ok(Err(codes::UNABLE_TO_LINK_ACCOUNT.into()));
    }
    if email_of(&user_info) != Some(link.email.to_lowercase())
        && linking.allow_different_emails != Some(true)
    {
        return Ok(Err(codes::EMAIL_DOES_NOT_MATCH.into()));
    }

    let adapter = context.require_internal_adapter()?;
    if let Some(existing) = adapter.find_account_by_key(&account.key()).await? {
        if existing.user_id != link.user_id {
            return Ok(Err(codes::ACCOUNT_ALREADY_LINKED_TO_DIFFERENT_USER.into()));
        }
        let scopes: Option<Vec<&str>> = scopes
            .as_ref()
            .map(|scopes| scopes.iter().map(String::as_str).collect());
        let scope = merge_scopes(existing.scope.as_deref(), scopes.as_deref());
        let mut update = account_fields.unwrap_or_default();
        update.extend(account.token_columns(ctx)?);
        let scope = Some(scope).filter(|scope| !scope.is_empty());
        put(&mut update, "scope", scope.map(Into::into));
        written(adapter.update_account(&existing.id, update).await)?;
    } else {
        let scope = scopes
            .map(|scopes| scopes.join(","))
            .or(account.scope.clone());
        let columns = account.new_account(ctx, account_fields.as_ref(), &link.user_id, scope)?;
        if written(adapter.create_account(columns).await)?.is_none() {
            return Ok(Err(codes::UNABLE_TO_LINK_ACCOUNT.into()));
        }
    }
    apply_update_user_info_on_link(ctx, &link.user_id, &user_info).await;
    Ok(Ok(()))
}

/// Copies the profile of a newly linked account to the user, if
/// `update_user_info_on_link` is enabled. Returns the updated user.
///
/// The email and whether it is verified never change, so a link cannot move
/// the user to another identity. A failure is only logged, since the account
/// is linked already.
pub async fn apply_update_user_info_on_link(
    ctx: &AuthEndpointContext,
    user_id: &str,
    user_info: &SocialUser,
) -> Option<User> {
    let context = &ctx.context;
    let linking = &context.options.account.account_linking;
    if linking.update_user_info_on_link != Some(true) {
        return None;
    }
    let update = async {
        let columns = user_columns(ctx, user_info, InputAction::Update).await?;
        let adapter = context.require_internal_adapter()?;
        updated(adapter.update_user(user_id, columns).await)
    };
    match update.await {
        Ok(user) => user,
        Err(error) => {
            let logger = &context.logger;
            logger.warn(
                "Could not update user info on account link",
                &[error.into()],
            );
            None
        }
    }
}

/// What happens to the profile of a [`SelectedUser`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectedUserProfile {
    /// It stays as it is.
    Preserve,
    /// It is replaced by the one of the provider.
    Update,
}

/// A user the application chose for the account, instead of the one with the
/// same email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedUser {
    /// The id of the user.
    pub user_id: String,
    /// What happens to the profile.
    pub profile: SelectedUserProfile,
}

/// Input of [`handle_oauth_user_info`].
#[derive(Clone, Default)]
pub struct HandleOAuthUserInfo {
    /// The mapped profile. It needs an email.
    pub user_info: SocialUser,
    /// The account.
    pub account: OAuthAccountData,
    /// Where the verification email leads to.
    pub callback_url: Option<String>,
    /// Whether to refuse new users.
    pub disable_sign_up: bool,
    /// Whether to replace the profile of an existing user.
    pub override_user_info: bool,
    /// Whether the emails of the provider are trusted without being verified,
    /// in addition to the configured
    /// [`trusted_providers`](better_auth_core::types::AuthContext).
    pub is_trusted_provider: bool,
    /// Ignores the configured trusted providers, for providers whose id is not
    /// chosen by the application.
    pub ignore_trusted_provider_ids: bool,
    /// How the user was authenticated. Defaults to OAuth without a profile.
    pub source: Option<UserProvisioningSource>,
    /// The user to sign in, whatever their email is.
    pub selected_user: Option<SelectedUser>,
    /// Leaves out writes other than those to the database, so that the caller
    /// can wrap the call in a transaction.
    pub defer_non_database_writes: bool,
    /// Fails when a database hook changes whose account it is.
    pub require_exact_account_binding: bool,
    /// The result of
    /// [`resolve_oauth_account_fields`](super::resolve_oauth_account_fields).
    pub account_fields: Option<DbRecord>,
}

/// Why no session was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum OAuthUserError {
    AccountNotLinked,
    UnableToLinkAccount,
    UnableToUpdateAccount,
    UnableToCreateUser,
    UnableToCreateSession,
    SignUpDisabled,
    EmailNotVerified,
}

impl OAuthUserError {
    /// The message for API responses.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountNotLinked => "account not linked",
            Self::UnableToLinkAccount => "unable to link account",
            Self::UnableToUpdateAccount => "unable to update account",
            Self::UnableToCreateUser => "unable to create user",
            Self::UnableToCreateSession => "unable to create session",
            Self::SignUpDisabled => "signup disabled",
            Self::EmailNotVerified => codes::EMAIL_NOT_VERIFIED,
        }
    }

    /// The code for the redirect to the error page, such as
    /// `account_not_linked`.
    pub fn code(self) -> String {
        self.as_str().replace(' ', "_")
    }
}

/// A new session.
#[derive(Debug, Clone, PartialEq)]
pub struct OAuthSignIn {
    /// The session and its user.
    pub session: SessionWithUser,
    /// Whether the user is new.
    pub is_register: bool,
    /// The account to store in the account cookie, if
    /// [`defer_non_database_writes`](HandleOAuthUserInfo::defer_non_database_writes)
    /// kept this call from doing it.
    pub account_cookie: Option<Account>,
}

/// The result of [`handle_oauth_user_info`].
#[derive(Debug, Clone, PartialEq)]
pub enum OAuthUserOutcome {
    /// The user has a session. The caller still has to set its cookie.
    SignedIn(Box<OAuthSignIn>),
    /// The user has no session.
    Rejected {
        /// The reason.
        error: OAuthUserError,
        /// Whether the user was created nevertheless.
        is_register: bool,
    },
}

impl OAuthUserOutcome {
    fn rejected(error: OAuthUserError) -> Self {
        Self::Rejected {
            error,
            is_register: false,
        }
    }

    /// The new session, if there is one.
    pub fn signed_in(self) -> Option<OAuthSignIn> {
        match self {
            Self::SignedIn(sign_in) => Some(*sign_in),
            Self::Rejected { .. } => None,
        }
    }

    /// Why there is no session.
    pub fn error(&self) -> Option<OAuthUserError> {
        match self {
            Self::SignedIn(_) => None,
            Self::Rejected { error, .. } => Some(*error),
        }
    }
}

/// How a step ends the sign-in early.
enum Stop {
    Rejected(OAuthUserError),
    Failed(Error),
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl From<OAuthUserError> for Stop {
    fn from(error: OAuthUserError) -> Self {
        Self::Rejected(error)
    }
}

type Step<T> = std::result::Result<T, Stop>;

struct ExistingUser {
    user: User,
    linked_account: Option<Account>,
}

/// Signs in the user behind a provider account.
///
/// The account is found by its key alone. Without one, the account is linked
/// to the user with the same email, if both the provider and the local user
/// verified it, or a new user is created.
///
/// # Errors
///
/// Fails with an [`ApiError`] when the application rejects the user or a
/// database hook interferes, and with a redirect to the error page when the
/// database cannot be read.
pub async fn handle_oauth_user_info(
    ctx: &Arc<AuthEndpointContext>,
    options: HandleOAuthUserInfo,
) -> Result<OAuthUserOutcome> {
    // Boxed, since the steps add up to a future that strains small stacks.
    match Box::pin(SignIn::new(ctx, options)?.run()).await {
        Ok(outcome) => Ok(outcome),
        Err(Stop::Rejected(error)) => Ok(OAuthUserOutcome::rejected(error)),
        Err(Stop::Failed(error)) => Err(error),
    }
}

struct SignIn<'a> {
    ctx: &'a Arc<AuthEndpointContext>,
    adapter: &'a Arc<dyn InternalAdapter>,
    options: HandleOAuthUserInfo,
    email: String,
    source: UserProvisioningSource,
    account_cookie: Option<Account>,
}

impl<'a> SignIn<'a> {
    fn new(ctx: &'a Arc<AuthEndpointContext>, options: HandleOAuthUserInfo) -> Result<Self> {
        let email = email_of(&options.user_info).ok_or_else(|| {
            ApiError::from(
                StatusCode::UNAUTHORIZED,
                BASE_ERROR_CODES.USER_EMAIL_NOT_FOUND,
            )
        })?;
        let source = options.source.clone();
        let source = source.unwrap_or_else(|| UserProvisioningSource {
            method: ValidateUserInfoMethod::OAuth,
            oauth: Some(ProviderInfo {
                provider_id: options.account.provider_id.clone(),
                profile: None,
            }),
            sso: None,
        });
        Ok(Self {
            adapter: ctx.context.require_internal_adapter()?,
            ctx,
            options,
            email,
            source,
            account_cookie: None,
        })
    }

    async fn run(mut self) -> Step<OAuthUserOutcome> {
        let (user, is_register) = match Box::pin(self.find_user()).await? {
            Some(existing) => (Box::pin(self.sign_in_existing(existing)).await?, false),
            None => (Box::pin(self.sign_up()).await?, true),
        };
        Box::pin(self.finish(user, is_register)).await
    }

    /// Logs a failure to read the database and redirects to the error page.
    /// API errors pass through.
    fn query_error(&self, error: Error) -> Error {
        if error.as_api_error().is_some() {
            return error;
        }
        let logger = &self.ctx.context.logger;
        logger.error(
            "Better auth was unable to query your database.\nError: ",
            &[error.into()],
        );
        redirect_on_error(&default_error_url(self.ctx), "internal_server_error", None)
    }

    async fn find_user(&self) -> Step<Option<ExistingUser>> {
        let key = self.options.account.key();
        let owner = self.adapter.find_account_owner_by_key(&key).await;
        match owner.map_err(|error| self.query_error(error))? {
            Some(AccountOwner::Orphaned { .. }) => {
                self.ctx.context.logger.error(
                    "OAuth account references a missing user. Repair the account before retrying authentication.",
                    &[],
                );
                return Err(OAuthUserError::UnableToLinkAccount.into());
            }
            Some(AccountOwner::Owned { user, account }) => {
                let selected = self.options.selected_user.as_ref();
                if selected.is_some_and(|selected| selected.user_id != user.id) {
                    return Err(conflict(
                        "account_ownership_conflict",
                        "Account is already linked to another user",
                    )
                    .into());
                }
                return Ok(Some(ExistingUser {
                    user: *user,
                    linked_account: Some(*account),
                }));
            }
            None => {}
        }
        if let Some(selected) = &self.options.selected_user {
            let user = self.adapter.find_user_by_id(&selected.user_id).await;
            let user = user.map_err(|error| self.query_error(error))?;
            let user = user.ok_or_else(|| {
                let body = json!({ "code": "user_not_found", "message": "User not found" });
                Error::from(ApiError::from_status(StatusCode::NOT_FOUND, Some(body)))
            })?;
            return Ok(Some(ExistingUser {
                user,
                linked_account: None,
            }));
        }
        let found = self.adapter.find_user_by_email(&self.email, true).await;
        let found = found.map_err(|error| self.query_error(error))?;
        Ok(found.map(|found| ExistingUser {
            linked_account: found
                .accounts
                .into_iter()
                .find(|account| self.options.account.is_key_of(account)),
            user: found.user,
        }))
    }

    async fn sign_in_existing(&mut self, existing: ExistingUser) -> Step<User> {
        let ExistingUser {
            user: found,
            linked_account,
        } = existing;
        let mut user = found.clone();
        if let Some(account) = linked_account {
            self.refresh_account(&found, account).await?;
            if let Some(promoted) = self.promote_email_verified(&found).await? {
                user = promoted;
            }
        } else {
            self.link(&found).await?;
            if let Some(promoted) = self.promote_email_verified(&found).await? {
                user = promoted;
            }
            if self.options.selected_user.is_none() {
                let user_info = &self.options.user_info;
                let updated = apply_update_user_info_on_link(self.ctx, &found.id, user_info).await;
                user = updated.unwrap_or(user);
            }
        }
        let overrides = match &self.options.selected_user {
            Some(selected) => selected.profile == SelectedUserProfile::Update,
            None => self.options.override_user_info,
        };
        if overrides {
            user = self.override_user(&found).await?.unwrap_or(user);
        }
        Ok(user)
    }

    async fn validate(&self, user: &User, action: ValidateUserInfoAction) -> Result<()> {
        let info = user_to_validate(&self.options.user_info, &user.id, Some(self.email.clone()));
        assert_valid_user_info(self.ctx, info, action, &self.source).await
    }

    /// Fails when a database hook changed whose account it is.
    fn check_binding(&self, account: &Account, user_id: &str) -> Result<()> {
        let is_required =
            self.options.selected_user.is_some() || self.options.require_exact_account_binding;
        if is_required && !(self.options.account.is_key_of(account) && account.user_id == user_id) {
            return Err(conflict(
                "account_hook_binding_conflict",
                "Account hook changed the selected authentication binding",
            ));
        }
        Ok(())
    }

    /// Stores the account cookie now or leaves it to the caller.
    fn remember_account(&mut self, account: &Account) -> Result<()> {
        if self.ctx.context.options.account.store_account_cookie != Some(true) {
            return Ok(());
        }
        if self.options.defer_non_database_writes {
            self.account_cookie = Some(account.clone());
            return Ok(());
        }
        store_account(self.ctx, account)
    }

    /// Whether the account may be linked to a user it was not linked to
    /// before.
    fn may_link(&self, user: &User) -> bool {
        if self.options.selected_user.is_some() {
            return true;
        }
        let context = &self.ctx.context;
        let linking = &context.options.account.account_linking;
        let provider_id = &self.options.account.provider_id;
        let is_trusted = self.options.is_trusted_provider
            || (!self.options.ignore_trusted_provider_ids
                && context.trusted_providers.contains(provider_id));
        (is_trusted || self.options.user_info.info.email_verified)
            && (user.email_verified || linking.require_local_email_verified == Some(false))
            && linking.enabled != Some(false)
            && linking.disable_implicit_linking != Some(true)
    }

    async fn link(&mut self, user: &User) -> Step<()> {
        let logger = &self.ctx.context.logger;
        if !self.may_link(user) {
            if is_development() {
                logger.warn(
                    &format!(
                        "User already exist but account isn't linked to {}. To read more about how account linking works in Better Auth see https://www.better-auth.com/docs/concepts/users-accounts#account-linking.",
                        self.options.account.provider_id
                    ),
                    &[],
                );
            }
            return Err(OAuthUserError::AccountNotLinked.into());
        }
        match self.create_link(user).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(OAuthUserError::UnableToLinkAccount.into()),
            Err(error) if error.as_api_error().is_some() => Err(error.into()),
            Err(error) => {
                logger.error("Unable to link account", &[error.into()]);
                Err(OAuthUserError::UnableToLinkAccount.into())
            }
        }
    }

    /// Returns whether the account was written.
    async fn create_link(&mut self, user: &User) -> Result<bool> {
        self.validate(user, ValidateUserInfoAction::LinkAccount)
            .await?;
        let account = &self.options.account;
        let columns = account.new_account(
            self.ctx,
            self.options.account_fields.as_ref(),
            &user.id,
            account.scope.clone(),
        )?;
        let Some(created) = written(self.adapter.link_account(columns).await)? else {
            return Ok(false);
        };
        self.check_binding(&created, &user.id)?;
        self.remember_account(&created)?;
        Ok(true)
    }

    /// Stores the new tokens of a linked account. The scope stays, since only
    /// an explicit link changes it.
    async fn refresh_account(&mut self, user: &User, linked: Account) -> Step<()> {
        self.validate(user, ValidateUserInfoAction::SignIn).await?;
        let updates = self.ctx.context.options.account.update_account_on_sign_in != Some(false);
        let mut update = DbRecord::new();
        if updates {
            update.extend(self.options.account_fields.clone().unwrap_or_default());
            update.extend(self.options.account.token_columns(self.ctx)?);
        }
        self.remember_account(&with_columns(&linked, &update)?)?;
        if update.is_empty() {
            return Ok(());
        }
        let updated = written(self.adapter.update_account(&linked.id, update).await)?;
        let Some(updated) = updated else {
            return Err(OAuthUserError::UnableToUpdateAccount.into());
        };
        self.check_binding(&updated, &user.id)?;
        if self.account_cookie.is_some() {
            self.account_cookie = Some(updated);
        }
        Ok(())
    }

    /// Marks the email of the user as verified once the provider verified the
    /// same address, returning the updated user when promoted.
    async fn promote_email_verified(&self, user: &User) -> Result<Option<User>> {
        if self.options.selected_user.is_none()
            && self.options.user_info.info.email_verified
            && !user.email_verified
            && self.email == user.email
        {
            let update = DbRecord::from_iter([("emailVerified".to_owned(), true.into())]);
            return updated(self.adapter.update_user(&user.id, update).await);
        }
        Ok(None)
    }

    /// Replaces the profile of the user, including the email.
    async fn override_user(&self, user: &User) -> Result<Option<User>> {
        let user_info = &self.options.user_info;
        let mut columns = user_columns(self.ctx, user_info, InputAction::Update).await?;
        let is_verified = user_info.info.email_verified;
        let keeps_verified = self.email == user.email && user.email_verified;
        columns.insert("email".into(), self.email.clone().into());
        columns.insert(
            "emailVerified".into(),
            (is_verified || keeps_verified).into(),
        );
        let updated = updated(self.adapter.update_user(&user.id, columns).await)?;
        let Some(updated) = updated else {
            self.ctx.context.logger.warn(
                "Could not update user info during OAuth sign in; preserving existing user for session.",
                &[],
            );
            return Ok(None);
        };
        let selected = self.options.selected_user.as_ref();
        if selected.is_some_and(|selected| selected.user_id != updated.id) {
            return Err(conflict(
                "user_hook_selection_conflict",
                "User hook changed the selected user",
            ));
        }
        Ok(Some(updated))
    }

    async fn sign_up(&mut self) -> Step<User> {
        if self.options.disable_sign_up {
            return Err(OAuthUserError::SignUpDisabled.into());
        }
        match self.create_user().await {
            Ok(Some(user)) => Ok(user),
            Ok(None) => Err(OAuthUserError::UnableToCreateUser.into()),
            Err(error) if error.as_api_error().is_some() => Err(error.into()),
            Err(error) => {
                let logger = &self.ctx.context.logger;
                logger.error("Unable to create OAuth user", &[error.into()]);
                Err(OAuthUserError::UnableToCreateUser.into())
            }
        }
    }

    /// Creates the user and account in one transaction. Returns `None` when a
    /// database hook cancels it.
    async fn create_user(&mut self) -> Result<Option<User>> {
        let ctx = self.ctx;
        let user_info = &self.options.user_info;
        let mut columns = user_columns(ctx, user_info, InputAction::Create).await?;
        columns.entry("name".into()).or_insert_with(|| "".into());
        columns.insert("email".into(), self.email.clone().into());
        let is_verified = user_info.info.email_verified;
        columns.insert("emailVerified".into(), is_verified.into());

        let created = {
            let (adapter, options, source) = (self.adapter, &self.options, &self.source);
            let columns = &columns;
            run_with_transaction(&ctx.context.adapter, || async move {
                let user = adapter.create_user(columns.clone(), source.clone()).await?;
                let account = options.account.new_account(
                    ctx,
                    options.account_fields.as_ref(),
                    &user.id,
                    options.account.scope.clone(),
                )?;
                let account = adapter.create_account(account).await?;
                Ok((user, account))
            })
            .await
        };
        let Some((user, account)) = written(created)? else {
            return Ok(None);
        };
        self.check_binding(&account, &user.id)?;
        self.remember_account(&account)?;
        Ok(Some(user))
    }

    async fn finish(self, user: User, is_register: bool) -> Step<OAuthUserOutcome> {
        let context = &self.ctx.context;
        let verification = &context.options.email_verification;
        let provider_id = &self.options.account.provider_id;
        let requires_verified = context
            .social_providers
            .iter()
            .find(|provider| provider.id() == provider_id)
            .is_some_and(|provider| provider.require_email_verification());

        if !user.email_verified {
            let sends = if is_register {
                verification.send_on_sign_up.unwrap_or(requires_verified)
            } else {
                requires_verified && verification.send_on_sign_in == Some(true)
            };
            if sends {
                self.send_verification_email(&user).await?;
            }
            if requires_verified {
                return Ok(OAuthUserOutcome::Rejected {
                    error: OAuthUserError::EmailNotVerified,
                    is_register,
                });
            }
        }

        let session = CreateSessionOptions {
            defer_secondary_storage_writes: self.options.defer_non_database_writes,
            ..Default::default()
        };
        let Some(session) = written(self.adapter.create_session(&user.id, session).await)? else {
            return Ok(OAuthUserOutcome::Rejected {
                error: OAuthUserError::UnableToCreateSession,
                is_register: false,
            });
        };
        let is_bound =
            self.options.selected_user.is_some() || self.options.require_exact_account_binding;
        let expected = self.options.selected_user.as_ref();
        let expected = expected.map_or(&user.id, |selected| &selected.user_id);
        if is_bound && session.user_id != *expected {
            return Err(conflict(
                "session_hook_user_conflict",
                "Session hook changed the selected user",
            )
            .into());
        }
        Ok(OAuthUserOutcome::SignedIn(Box::new(OAuthSignIn {
            session: SessionWithUser { session, user },
            is_register,
            account_cookie: self.account_cookie,
        })))
    }

    async fn send_verification_email(&self, user: &User) -> Result<()> {
        let context = self.ctx.context.clone();
        let verification = &context.options.email_verification;
        let Some(send_email) = verification.send_verification_email.clone() else {
            return Ok(());
        };
        let callback_url = self.options.callback_url.as_deref();
        let callback_url = callback_url.filter(|url| !url.is_empty()).unwrap_or("/");
        let callback_url = encode_uri_component(callback_url);
        let user = user.clone();
        let request = self.ctx.request.clone();
        let send = move || async move {
            let claims = json!({ "email": user.email.to_lowercase(), "userId": user.id });
            let expires_in = context.options.email_verification.expires_in;
            let token = match sign_jwt(&claims, &context.secret.0, expires_in.unwrap_or(3600)) {
                Ok(token) => token,
                Err(error) => {
                    let logger = &context.logger;
                    let error = Error::other(error);
                    logger.error("Failed to send OAuth verification email", &[error.into()]);
                    return Ok(());
                }
            };
            let url = format!(
                "{}/verify-email?token={token}&callbackURL={callback_url}",
                context.base_url
            );
            let email = send_email(EmailLink {
                user,
                url,
                token,
                request,
            });
            context.run_in_background_or_await(email).await;
            Ok(())
        };
        if self.options.defer_non_database_writes {
            queue_after_transaction_hook(send).await
        } else {
            send().await
        }
    }
}

/// `account` as it will be after an update.
fn with_columns(account: &Account, columns: &DbRecord) -> Result<Account> {
    let mut record = better_auth_core::db::to_record(account)?;
    record.extend(columns.clone());
    better_auth_core::db::from_record(record)
}

/// Escapes text like the JavaScript function of the same name.
fn encode_uri_component(text: &str) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => encoded.push(byte.into()),
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => {
                encoded.push(byte.into());
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

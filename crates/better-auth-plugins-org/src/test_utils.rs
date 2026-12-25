//! Helpers for tests: create users, sign them in without a password, and read
//! the codes that were sent to them.
//!
//! The plugin adds no endpoints. Still, [`TestUtils::test`] can sign anyone in,
//! so use it in an instance for tests rather than in production.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use better_auth_core::db::adapter::CreateArgs;
use better_auth_core::db::{DbRecord, DbValue, from_record, get_auth_tables, to_record};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, AuthContext, CreateSessionOptions, DatabaseHooks, HookData, InternalAdapter,
    PartialBetterAuthOptions, Plugin, PluginInit, SameSite, Session, User, UserProvisioningSource,
    ValidateUserInfoMethod,
};
use better_auth_crypto::cookies::sign_cookie_value;
use better_auth_utils::id::{generate_id, generate_random_string};
use chrono::Utc;
use http::header::COOKIE;
use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use url::Url;

use crate::organization::delete_organization_rows;
use crate::route::now;

/// Options of the test utils plugin.
#[derive(Debug, Clone, Copy, Default)]
pub struct TestUtilsOptions {
    /// Keeps the codes that are sent to users, for [`TestHelpers::otps`].
    pub capture_otp: bool,
}

/// The test utils plugin. See the [module](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct TestUtilsPlugin {
    options: TestUtilsOptions,
}

/// Creates the test utils plugin.
pub fn test_utils(options: TestUtilsOptions) -> Arc<TestUtilsPlugin> {
    Arc::new(TestUtilsPlugin { options })
}

/// The codes sent to users of an instance.
#[derive(Debug, Clone, Default)]
pub struct OtpStore(Arc<Mutex<HashMap<String, String>>>);

impl OtpStore {
    fn codes(&self) -> MutexGuard<'_, HashMap<String, String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn capture(&self, verification: &DbRecord) {
        const PREFIXES: [&str; 4] = [
            "email-verification-otp-",
            "sign-in-otp-",
            "forget-password-otp-",
            "phone-verification-otp-",
        ];
        let text = |name| verification.get(name).and_then(DbValue::as_str);
        let (Some(identifier), Some(value)) = (text("identifier"), text("value")) else {
            return;
        };
        // The number of attempts may follow the code.
        let code = value.split(':').next().unwrap_or_default();
        if identifier.is_empty() || code.is_empty() {
            return;
        }
        let mut prefixes = PREFIXES.iter();
        let recipient = prefixes.find_map(|prefix| identifier.strip_prefix(prefix));
        let recipient = recipient.unwrap_or(identifier);
        self.codes().insert(recipient.to_owned(), code.to_owned());
    }

    /// The last code sent to an email address or phone number.
    pub fn get(&self, recipient: &str) -> Option<String> {
        self.codes().get(recipient).cloned()
    }

    /// Forgets all codes.
    pub fn clear(&self) {
        self.codes().clear();
    }
}

/// What the plugin keeps in the auth context.
#[derive(Debug, Clone)]
struct State {
    otps: Option<OtpStore>,
}

#[async_trait]
impl Plugin for TestUtilsPlugin {
    fn id(&self) -> &str {
        "test-utils"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    async fn init(&self, _context: &AuthContext) -> Result<PluginInit> {
        let otps = self.options.capture_otp.then(OtpStore::default);
        let options = otps.clone().map(|otps| {
            let mut hooks = DatabaseHooks::default();
            hooks.verification.create.after =
                Some(AsyncCallback::from_async(move |hook: HookData| {
                    otps.capture(&hook.data);
                    async { Ok(()) }
                }));
            PartialBetterAuthOptions {
                database_hooks: Some(hooks),
                ..Default::default()
            }
        });
        Ok(PluginInit {
            context: Some(Box::new(move |context| {
                context.extensions.insert(State { otps });
            })),
            options,
        })
    }

    fn options(&self) -> Option<Value> {
        Some(json!({ "captureOTP": self.options.capture_otp }))
    }
}

/// Gives access to the helpers of the plugin.
pub trait TestUtils {
    /// The helpers, if the plugin is enabled.
    fn test(&self) -> Option<TestHelpers>;
}

impl TestUtils for Arc<AuthContext> {
    fn test(&self) -> Option<TestHelpers> {
        let state = self.extensions.get::<State>()?;
        Some(TestHelpers {
            context: self.clone(),
            otps: state.otps.clone(),
        })
    }
}

/// A session cookie, in the form that browser automation tools expect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCookie {
    /// The name.
    pub name: String,
    /// The signed value.
    pub value: String,
    /// The domain. Defaults to that of the base URL.
    pub domain: String,
    /// The path.
    pub path: String,
    /// Whether scripts cannot read it.
    pub http_only: bool,
    /// Whether it is only sent over HTTPS.
    pub secure: bool,
    /// When it is sent with requests from other sites.
    pub same_site: SameSite,
    /// When it expires, in seconds since the Unix epoch.
    pub expires: Option<i64>,
}

/// A signed in user.
#[derive(Debug, Clone)]
pub struct LoginResult {
    /// The new session.
    pub session: Session,
    /// The user.
    pub user: User,
    /// Headers that authenticate requests.
    pub headers: HeaderMap,
    /// The session cookie.
    pub cookies: Vec<TestCookie>,
    /// The session token.
    pub token: String,
}

/// Whom to sign in.
#[derive(Debug, Clone, Default)]
pub struct TestAuthOptions {
    /// The id of the user.
    pub user_id: String,
    /// Additional session fields. The built-in ones are ignored.
    pub session: DbRecord,
}

impl TestAuthOptions {
    /// Signs in this user.
    pub fn new(user_id: impl Into<String>) -> Self {
        Self {
            user_id: user_id.into(),
            session: DbRecord::new(),
        }
    }

    /// Sets additional session fields.
    #[must_use]
    pub fn session(mut self, fields: DbRecord) -> Self {
        self.session = fields;
        self
    }
}

/// The helpers of the test utils plugin. Get them with [`TestUtils::test`].
#[derive(Debug, Clone)]
pub struct TestHelpers {
    context: Arc<AuthContext>,
    otps: Option<OtpStore>,
}

fn new_id(context: &AuthContext, model: &str) -> String {
    let id = context.generate_id(model, None);
    id.unwrap_or_else(|| generate_id(Some(24)))
}

fn random_text(length: usize) -> String {
    generate_random_string(length, b"abcdefghijklmnopqrstuvwxyz0123456789")
}

impl TestHelpers {
    fn adapter(&self) -> Result<&Arc<dyn InternalAdapter>> {
        self.context.require_internal_adapter()
    }

    /// Makes up a user, without saving it.
    ///
    /// # Errors
    ///
    /// Fails when `overrides` give a built-in field a value of the wrong type.
    pub fn create_user(&self, overrides: DbRecord) -> Result<User> {
        let now = now();
        let mut user = record! {
            "id" => new_id(&self.context, "user"),
            "email" => format!("test-{}@example.com", random_text(8)),
            "name" => "Test User",
            "emailVerified" => true,
            "image" => DbValue::Null,
            "createdAt" => now,
            "updatedAt" => now,
        };
        user.extend(overrides);
        from_record(user)
    }

    /// Saves a user.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn save_user(&self, user: &User) -> Result<User> {
        let source = UserProvisioningSource {
            method: ValidateUserInfoMethod::Other("test".to_owned()),
            oauth: None,
            sso: None,
        };
        self.adapter()?.create_user(to_record(user)?, source).await
    }

    /// Deletes a user.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn delete_user(&self, user_id: &str) -> Result<()> {
        self.adapter()?.delete_user(user_id).await
    }

    async fn create_session(&self, options: TestAuthOptions) -> Result<Session> {
        const BUILT_IN: [&str; 8] = [
            "id",
            "createdAt",
            "updatedAt",
            "userId",
            "expiresAt",
            "token",
            "ipAddress",
            "userAgent",
        ];
        let mut fields = options.session;
        fields.retain(|name, _| !BUILT_IN.contains(&name.as_str()));
        let session = CreateSessionOptions {
            overrides: Some(fields),
            override_all: true,
            ..Default::default()
        };
        self.adapter()?
            .create_session(&options.user_id, session)
            .await
    }

    fn signed(&self, token: &str) -> Result<String> {
        let key = self.context.secret.0.as_str().into();
        sign_cookie_value(token, &key).map_err(Error::other)
    }

    fn headers(&self, token: &str) -> Result<HeaderMap> {
        let name = &self.context.auth_cookies.session_token.name;
        let cookie = format!("{name}={}", self.signed(token)?);
        let cookie = HeaderValue::try_from(cookie).map_err(Error::other)?;
        Ok(HeaderMap::from_iter([(COOKIE, cookie)]))
    }

    fn cookies(&self, token: &str, domain: Option<&str>) -> Result<Vec<TestCookie>> {
        let cookie = &self.context.auth_cookies.session_token;
        let attributes = &cookie.attributes;
        let host = Url::parse(&self.context.base_url).ok();
        let host = host.as_ref().and_then(Url::host_str);
        let domain = domain.filter(|domain| !domain.is_empty()).or(host);
        let path = attributes.path.clone().filter(|path| !path.is_empty());
        let max_age = attributes.max_age.filter(|age| *age != 0);
        Ok(vec![TestCookie {
            name: cookie.name.clone(),
            value: self.signed(token)?,
            domain: domain.unwrap_or("localhost").to_owned(),
            path: path.unwrap_or_else(|| "/".to_owned()),
            http_only: attributes.http_only.unwrap_or(true),
            secure: attributes.secure.unwrap_or(false),
            same_site: attributes.same_site.unwrap_or(SameSite::Lax),
            expires: max_age.map(|age| Utc::now().timestamp() + age),
        }])
    }

    /// Signs a user in.
    ///
    /// # Errors
    ///
    /// Fails when the user does not exist, or when the database fails.
    pub async fn login(&self, options: TestAuthOptions) -> Result<LoginResult> {
        // This comes first, so that no session without a user is left behind.
        let user = self.adapter()?.find_user_by_id(&options.user_id).await?;
        let user =
            user.ok_or_else(|| Error::msg(format!("User not found: {}", options.user_id)))?;
        let session = self.create_session(options).await?;
        let token = session.token.clone();
        Ok(LoginResult {
            headers: self.headers(&token)?,
            cookies: self.cookies(&token, None)?,
            session,
            user,
            token,
        })
    }

    /// Creates a session and returns headers that authenticate requests.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn get_auth_headers(&self, options: TestAuthOptions) -> Result<HeaderMap> {
        let session = self.create_session(options).await?;
        self.headers(&session.token)
    }

    /// Creates a session and returns its cookie, for a browser.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn get_cookies(
        &self,
        options: TestAuthOptions,
        domain: Option<&str>,
    ) -> Result<Vec<TestCookie>> {
        let session = self.create_session(options).await?;
        self.cookies(&session.token, domain)
    }

    /// The codes sent to users, when
    /// [`capture_otp`](TestUtilsOptions::capture_otp) is on.
    pub fn otps(&self) -> Option<&OtpStore> {
        self.otps.as_ref()
    }

    /// Helpers for organizations, when the organization plugin is enabled.
    pub fn organizations(&self) -> Option<OrganizationHelpers> {
        let is_enabled = self.context.has_plugin("organization");
        is_enabled.then(|| OrganizationHelpers {
            context: self.context.clone(),
        })
    }
}

/// Helpers for organizations. Get them with [`TestHelpers::organizations`].
#[derive(Debug, Clone)]
pub struct OrganizationHelpers {
    context: Arc<AuthContext>,
}

impl OrganizationHelpers {
    /// Makes up an organization, without saving it.
    pub fn create_organization(&self, overrides: DbRecord) -> DbRecord {
        let name = overrides.get("name").and_then(DbValue::as_str);
        let name = name.filter(|name| !name.is_empty());
        let name = name.unwrap_or("Test Organization").to_owned();
        let words: Vec<_> = name.split_whitespace().map(str::to_lowercase).collect();
        let mut organization = record! {
            "id" => new_id(&self.context, "organization"),
            "slug" => format!("{}-{}", words.join("-"), random_text(4)),
            "name" => name,
            "logo" => DbValue::Null,
            "metadata" => DbValue::Null,
            "createdAt" => now(),
        };
        organization.extend(overrides);
        organization
    }

    async fn create(&self, model: &str, data: DbRecord) -> Result<DbRecord> {
        let mut args = CreateArgs::new(model, data);
        args.force_allow_id = true;
        self.context.adapter.create(args).await
    }

    /// Saves an organization.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn save_organization(&self, organization: DbRecord) -> Result<DbRecord> {
        self.create("organization", organization).await
    }

    /// Deletes an organization with its members, invitations, teams, and roles.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn delete_organization(&self, id: &str) -> Result<()> {
        // Teams and roles only have tables when the plugin has them turned on.
        let tables = get_auth_tables(&self.context.options)?;
        let has_teams = tables.contains_key("team");
        let has_roles = tables.contains_key("organizationRole");
        delete_organization_rows(&*self.context.adapter, id, has_teams, has_roles).await
    }

    /// Adds a user to an organization. The role defaults to `member`.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn add_member(
        &self,
        user_id: &str,
        organization_id: &str,
        role: Option<&str>,
    ) -> Result<DbRecord> {
        let role = role.filter(|role| !role.is_empty());
        let member = record! {
            "id" => new_id(&self.context, "member"),
            "userId" => user_id,
            "organizationId" => organization_id,
            "role" => role.unwrap_or("member"),
            "createdAt" => now(),
        };
        self.create("member", member).await
    }
}

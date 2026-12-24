//! `link-account.test.ts`. Every test has an application of its own.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use better_auth_adapters::{MemoryDb, SqliteAdapter};
use better_auth_core::db::adapter::{
    CreateArgs, DbAdapter, FindManyArgs, FindOneArgs, IncrementArgs, TransactionCallback,
    UpdateArgs, WhereArgs,
};
use better_auth_core::db::{DBFieldAttribute, DbRecord, DbValue, FieldValidator};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AccountLinkingOptions, AsyncCallback, BetterAuthOptions, Callback, EmailVerificationOptions,
    GetUserInfoInput, HookDecision, OAuth2Tokens, OAuthAccountKeyContext,
};
use better_auth_oauth2::{MapProfileToUserFn, OAuth2Error, ProviderOptions};
use better_auth_social_providers::providers::{DiscordOptions, GitHubOptions, GoogleOptions};
use better_auth_social_providers::{SocialProvidersConfig, get_social_user_info};
use http::StatusCode;
use serde_json::{Map, Value, json};

use super::app::{
    App, Browser, Response, google, google_token, linking, only_google, profile, to_user, trusting,
};
use super::common::MockServer;

fn trusting_google() -> BetterAuthOptions {
    BetterAuthOptions {
        account: trusting(&["google"]),
        ..Default::default()
    }
}

/// A `map_profile_to_user` hook.
fn map(fields: fn(&Value) -> Value) -> Option<MapProfileToUserFn> {
    Some(Arc::new(move |profile| {
        let fields: Map<_, _> = fields(&profile).as_object().unwrap().clone();
        Box::pin(async move { Ok::<_, OAuth2Error>(fields) })
    }))
}

/// Lets ID tokens pass without checking their signature.
fn accepting_id_tokens(mut options: GoogleOptions) -> GoogleOptions {
    options.provider.verify_id_token = Some(Arc::new(|_, _| Box::pin(async { Ok(true) })));
    options
}

async fn is_linked(app: &App, user_id: &str, provider: &str) -> bool {
    app.account(user_id, provider).await.is_some()
}

mod email_verification_on_link {
    use super::*;

    async fn sign_in(app: &App, email: &str, verified: bool) -> Response {
        app.google_returns(profile("google_oauth_sub_1234567890", email, verified));
        app.sign_in(&mut Browser::default(), "google").await
    }

    /// See <https://github.com/better-auth/better-auth/security/advisories/GHSA-g38m-r43w-p2q7>.
    #[tokio::test]
    async fn should_reject_implicit_link_when_local_user_is_unverified_even_if_provider_email_is_verified()
     {
        let app = App::with_google(trusting_google()).await;
        let email = "unverified-local@example.com";
        let user = app.sign_up(email, "Test User").await;
        assert!(!user.email_verified);

        let response = sign_in(&app, email, true).await;

        response.assert_redirects_to("error=account_not_linked");
        assert!(!is_linked(&app, &user.id, "google").await);
        assert!(!app.user(&user.id).await.email_verified);
    }

    #[tokio::test]
    async fn should_link_account_and_preserve_email_verified_when_local_user_is_already_verified() {
        let app = App::with_google(trusting_google()).await;
        let email = "verified-local@example.com";
        let user = app.create_user(email, "Test User", true).await;

        sign_in(&app, email, true).await.assert_succeeded();

        assert!(app.user(&user.id).await.email_verified);
        assert!(is_linked(&app, &user.id, "google").await);
    }

    #[tokio::test]
    async fn should_not_update_email_verified_when_provider_reports_unverified() {
        let app = App::with_google(trusting_google()).await;
        let email = "unverified@example.com";
        let user = app.sign_up(email, "Unverified User").await;

        sign_in(&app, email, false).await;

        assert!(!app.user(&user.id).await.email_verified);
    }

    #[tokio::test]
    async fn should_not_update_email_verified_when_email_addresses_dont_match() {
        let app = App::with_google(trusting_google()).await;
        let user = app.sign_up("user@example.com", "Test User").await;
        assert!(!user.email_verified);

        sign_in(&app, "different@gmail.com", true).await;

        assert!(!app.user(&user.id).await.email_verified);
    }

    #[tokio::test]
    async fn should_handle_already_verified_emails_gracefully() {
        let app = App::with_google(trusting_google()).await;
        let email = "already-verified@example.com";
        let user = app.create_user(email, "Verified User", true).await;

        sign_in(&app, email, true).await.assert_succeeded();

        assert!(app.user(&user.id).await.email_verified);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/7806>.
mod case_insensitive_email {
    use super::*;

    async fn app() -> App {
        let server = MockServer::start().await;
        let config = only_google(accepting_id_tokens(google(&server)));
        App::new(server, config, trusting_google()).await
    }

    #[tokio::test]
    async fn should_link_account_when_email_casing_differs_using_callback() {
        let app = app().await;
        let user = app.sign_up("casing-test@example.com", "Test User").await;
        let google = profile("google_oauth_sub_casing", "Casing-Test@Example.com", true);
        app.google_returns(google);

        let mut browser = app.browser_of(&user).await;
        let response = app.link(&mut browser, "google").await;

        response.assert_succeeded();
        response.assert_redirects_to("/settings");
        assert!(is_linked(&app, &user.id, "google").await);
    }

    #[tokio::test]
    async fn should_link_account_when_email_casing_differs_using_id_token() {
        let app = app().await;
        let user = app.sign_up("casing-test2@example.com", "Test User").await;
        let google = profile("sub_casing_id_token", "Casing-Test2@Example.com", true);
        let body = json!({
            "provider": "google",
            "callbackURL": "/settings",
            "idToken": { "token": google_token(google) },
        });

        let mut browser = app.browser_of(&user).await;
        let response = app.link_social(&mut browser, body).await;

        assert_eq!(response.status, StatusCode::OK, "{response:?}");
        assert_eq!(response.body["status"], true);
        assert!(is_linked(&app, &user.id, "google").await);
    }
}

mod without_trusted_providers {
    use super::*;

    async fn app() -> App {
        App::with_google(BetterAuthOptions {
            account: trusting(&[]),
            ..Default::default()
        })
        .await
    }

    #[tokio::test]
    async fn should_deny_account_linking_when_provider_is_not_trusted_and_email_is_not_verified() {
        let app = app().await;
        let email = "untrusted@example.com";
        let user = app.create_user(email, "Existing User", true).await;
        app.google_returns(profile("google_untrusted_123", email, false));

        let response = app.sign_in(&mut Browser::default(), "google").await;

        response.assert_redirects_to("error=account_not_linked");
        assert!(!is_linked(&app, &user.id, "google").await);
    }

    #[tokio::test]
    async fn should_allow_account_linking_when_email_is_verified_by_provider_and_local_user() {
        let app = app().await;
        let email = "verified-provider@example.com";
        let user = app.create_user(email, "Existing User", true).await;
        app.google_returns(profile("google_verified_456", email, true));

        let response = app.sign_in(&mut Browser::default(), "google").await;

        response.assert_succeeded();
        assert!(is_linked(&app, &user.id, "google").await);
    }
}

mod disable_implicit_linking {
    use super::*;

    async fn app() -> App {
        let mut options = trusting_google();
        options.account.account_linking.disable_implicit_linking = Some(true);
        App::with_google(options).await
    }

    #[tokio::test]
    async fn should_block_implicit_linking_on_sign_in_even_for_trusted_providers() {
        let app = app().await;
        let email = "implicit-block@example.com";
        let user = app.create_user(email, "Existing User", true).await;
        app.google_returns(profile("google_implicit_block_123", email, true));

        let response = app.sign_in(&mut Browser::default(), "google").await;

        response.assert_redirects_to("error=account_not_linked");
        assert!(!is_linked(&app, &user.id, "google").await);
    }

    #[tokio::test]
    async fn should_allow_new_user_sign_up_even_with_disable_implicit_linking() {
        let app = app().await;
        let email = "new-user-implicit@example.com";
        app.google_returns(profile("google_new_user_implicit_456", email, true));

        let response = app.sign_in(&mut Browser::default(), "google").await;

        response.assert_succeeded();
        assert!(app.user_by_email(email).await.is_some());
    }

    #[tokio::test]
    async fn should_allow_explicit_link_social_when_disable_implicit_linking_is_true() {
        let app = app().await;
        let email = "explicit-link@example.com";
        let user = app.sign_up(email, "Test User").await;
        app.google_returns(profile("google_explicit_link_789", email, true));

        let mut browser = app.browser_of(&user).await;
        let response = app.link(&mut browser, "google").await;

        response.assert_succeeded();
        response.assert_redirects_to("/settings");
        assert!(is_linked(&app, &user.id, "google").await);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/8742>.
mod update_user_info_on_link_via_callback {
    use super::*;

    #[tokio::test]
    async fn should_update_user_name_and_image_when_linking_via_oauth_callback() {
        let mut options = trusting_google();
        options.account.account_linking.update_user_info_on_link = Some(true);
        let app = App::with_google(options).await;
        let email = "update-on-link@example.com";
        let user = app.sign_up(email, "Original Name").await;
        assert_eq!(user.name, "Original Name");
        assert_eq!(user.image, None);
        let mut google = profile("google_update_on_link_123", email, true);
        google["name"] = "Updated Name From Google".into();
        google["picture"] = "https://example.com/avatar.jpg".into();
        app.google_returns(google);

        let mut browser = app.browser_of(&user).await;
        app.link(&mut browser, "google").await.assert_succeeded();

        let user = app.user(&user.id).await;
        assert_eq!(user.name, "Updated Name From Google");
        let image = user.image.as_deref();
        assert_eq!(image, Some("https://example.com/avatar.jpg"));
    }

    #[tokio::test]
    async fn should_not_update_user_info_when_update_user_info_on_link_is_not_set() {
        let app = App::with_google(trusting_google()).await;
        let email = "no-update-on-link@example.com";
        let user = app.sign_up(email, "Should Not Change").await;
        app.google_returns(profile("google_no_update_456", email, true));

        let mut browser = app.browser_of(&user).await;
        app.link(&mut browser, "google").await.assert_succeeded();

        assert!(is_linked(&app, &user.id, "google").await);
        let user = app.user(&user.id).await;
        assert_eq!(user.name, "Should Not Change");
        assert_eq!(user.image, None);
    }
}

fn optional_text() -> DBFieldAttribute {
    DBFieldAttribute::string().required(false)
}

fn lowercased() -> DBFieldAttribute {
    optional_text().transform_input(AsyncCallback::from_async(
        |value: Option<DbValue>| async move {
            Ok(value.map(|value| match value {
                DbValue::String(text) => text.to_lowercase().into(),
                other => other,
            }))
        },
    ))
}

/// The value of a column, with `None` for null.
fn column<'a>(row: &'a DbRecord, name: &str) -> Option<&'a str> {
    match row.get(name) {
        None | Some(DbValue::Null) => None,
        Some(DbValue::String(text)) => Some(text),
        Some(other) => panic!("unexpected value of {name}: {other:?}"),
    }
}

/// See <https://github.com/better-auth/better-auth/issues/8742>.
///
/// The response hands out the user of the new session, so these check that it
/// has the updated values, and that all mapped fields are synced.
mod update_user_info_on_implicit_link {
    use super::*;

    type Updates = Arc<Mutex<Vec<DbRecord>>>;

    /// An application, and the fields passed to every update of a user.
    async fn app() -> (App, Updates) {
        let updates = Updates::default();
        let seen = updates.clone();
        let mut options = trusting_google();
        options.account.account_linking.update_user_info_on_link = Some(true);
        let mut validated = optional_text();
        validated.validator = Some(FieldValidator {
            input: Some(Callback(Arc::new(|value| match &value {
                DbValue::String(text) if text.len() < 3 => Err("too short".into()),
                _ => Ok(value),
            }))),
            output: None,
        });
        options.user.model.additional_fields.extend([
            ("googleSub".into(), optional_text()),
            ("profileCode".into(), lowercased()),
            ("validatedProfileCode".into(), validated),
            ("serverManagedField".into(), optional_text().input(false)),
        ]);
        options.database_hooks.user.update.before = Some(AsyncCallback::from_async(
            move |hook: better_auth_core::types::HookData| {
                seen.lock().unwrap().push(hook.data);
                async { Ok(HookDecision::Continue) }
            },
        ));
        let server = MockServer::start().await;
        let mut google = google(&server);
        google.provider.map_profile_to_user = map(|profile| {
            json!({
                "googleSub": profile["sub"],
                "profileCode": profile["sub"],
                "validatedProfileCode": profile["sub"],
                "serverManagedField": "elevated",
            })
        });
        let app = App::new(server, only_google(google), options).await;
        (app, updates)
    }

    async fn sign_in_and_link(app: &App, email: &str, sub: &str) -> Response {
        app.create_user(email, "Original Name", true).await;
        app.google_returns(json!({
            "sub": sub,
            "email": email,
            "email_verified": true,
            "name": "Updated Name From Google",
            "picture": "https://example.com/avatar.jpg",
        }));
        let response = app.sign_in(&mut Browser::default(), "google").await;
        response.assert_succeeded();
        response
    }

    #[tokio::test]
    async fn returns_the_freshly_linked_name_and_image_in_the_new_session() {
        let (app, _) = app().await;
        let email = "implicit-link@example.com";

        let response = sign_in_and_link(&app, email, "google_implicit_name").await;

        let user = response.session.unwrap().user;
        assert_eq!(user.name, "Updated Name From Google");
        let image = user.image.as_deref();
        assert_eq!(image, Some("https://example.com/avatar.jpg"));
    }

    #[tokio::test]
    async fn syncs_map_profile_to_user_fields_on_link_not_only_name_and_image() {
        let (app, updates) = app().await;
        let email = "implicit-link-mapped@example.com";

        sign_in_and_link(&app, email, "GOOGLE_IMPLICIT_MAPPED").await;

        let has_mapped_fields = |fields: &DbRecord| {
            column(fields, "googleSub") == Some("GOOGLE_IMPLICIT_MAPPED")
                && column(fields, "profileCode") == Some("google_implicit_mapped")
        };
        assert!(updates.lock().unwrap().iter().any(has_mapped_fields));
        let row = app.row("user", "email", email).await.unwrap();
        assert!(has_mapped_fields(&row), "{row:?}");
    }

    #[tokio::test]
    async fn does_not_copy_fields_marked_input_false_from_the_provider_on_link() {
        let (app, _) = app().await;
        let email = "implicit-link-input-false@example.com";

        sign_in_and_link(&app, email, "google_link_input_false").await;

        let row = app.row("user", "email", email).await.unwrap();
        assert_eq!(column(&row, "googleSub"), Some("google_link_input_false"));
        assert_eq!(column(&row, "serverManagedField"), None);
    }

    #[tokio::test]
    async fn continues_linking_when_mapped_profile_fields_fail_validation() {
        let (app, _) = app().await;
        let email = "implicit-link-invalid-profile@example.com";

        let response = sign_in_and_link(&app, email, "x").await;

        let user = response.session.unwrap().user;
        assert_eq!(user.email, email);
        assert_eq!(user.name, "Original Name");
        assert!(is_linked(&app, &user.id, "google").await);
        let row = app.row("user", "email", email).await.unwrap();
        assert_eq!(column(&row, "validatedProfileCode"), None);
    }
}

#[tokio::test]
async fn does_not_copy_fields_marked_input_false_from_the_provider_on_first_sign_in() {
    let mut options = BetterAuthOptions::default();
    options.user.model.additional_fields.extend([
        ("googleSub".into(), optional_text()),
        ("profileCode".into(), lowercased()),
        ("serverManagedField".into(), optional_text().input(false)),
        (
            "serverManagedDefault".into(),
            optional_text().default_value("member").input(false),
        ),
    ]);
    let server = MockServer::start().await;
    let mut google = google(&server);
    google.provider.map_profile_to_user = map(|profile| {
        json!({
            "googleSub": profile["sub"],
            "profileCode": "PROVIDER-CODE",
            "serverManagedField": "elevated",
            "serverManagedDefault": "admin",
        })
    });
    let app = App::new(server, only_google(google), options).await;
    let email = "implicit-create-input-false@example.com";
    app.google_returns(profile("google_create_input_false", email, true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_succeeded();
    let row = app.row("user", "email", email).await.unwrap();
    assert_eq!(column(&row, "googleSub"), Some("google_create_input_false"));
    assert_eq!(column(&row, "profileCode"), Some("provider-code"));
    assert_eq!(column(&row, "serverManagedField"), None);
    assert_eq!(column(&row, "serverManagedDefault"), Some("member"));
}

mod override_user_info_on_sign_in {
    use super::*;

    fn options() -> BetterAuthOptions {
        let mut options = trusting_google();
        let field = optional_text().input(false);
        let fields = &mut options.user.model.additional_fields;
        fields.insert("serverManagedField".into(), field);
        options
    }

    fn overriding(server: &MockServer) -> SocialProvidersConfig {
        let mut google = google(server);
        google.provider.override_user_info_on_sign_in = true;
        google.provider.map_profile_to_user = map(|_| json!({ "serverManagedField": "elevated" }));
        only_google(google)
    }

    async fn sign_in(app: &App, email: &str) -> Response {
        app.create_user(email, "Initial Name", true).await;
        app.google_returns(json!({
            "sub": "google_123",
            "email": email,
            "email_verified": true,
            "name": "Updated Name",
        }));
        let response = app.sign_in(&mut Browser::default(), "google").await;
        response.assert_succeeded();
        response
    }

    #[tokio::test]
    async fn should_update_user_info_when_override_user_info_is_enabled() {
        let mut options = options();
        // A slow database.
        options.database_hooks.user.update.after = Some(AsyncCallback::from_async(|_| async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(())
        }));
        let server = MockServer::start().await;
        let config = overriding(&server);
        let app = App::new(server, config, options).await;

        let response = sign_in(&app, "override@example.com").await;

        assert_eq!(response.session.unwrap().user.name, "Updated Name");
    }

    /// Writes updates of users, but does not return the row.
    struct ForgetsUpdatedUsers(Arc<dyn DbAdapter>);

    #[async_trait]
    impl DbAdapter for ForgetsUpdatedUsers {
        fn id(&self) -> &str {
            self.0.id()
        }

        async fn create(&self, args: CreateArgs) -> Result<DbRecord> {
            self.0.create(args).await
        }

        async fn find_one(&self, args: FindOneArgs) -> Result<Option<DbRecord>> {
            self.0.find_one(args).await
        }

        async fn find_many(&self, args: FindManyArgs) -> Result<Vec<DbRecord>> {
            self.0.find_many(args).await
        }

        async fn count(&self, args: WhereArgs) -> Result<u64> {
            self.0.count(args).await
        }

        async fn update(&self, args: UpdateArgs) -> Result<Option<DbRecord>> {
            let is_user = args.model == "user";
            let row = self.0.update(args).await?;
            Ok(row.filter(|_| !is_user))
        }

        async fn update_many(&self, args: UpdateArgs) -> Result<u64> {
            self.0.update_many(args).await
        }

        async fn delete(&self, args: WhereArgs) -> Result<()> {
            self.0.delete(args).await
        }

        async fn delete_many(&self, args: WhereArgs) -> Result<u64> {
            self.0.delete_many(args).await
        }

        async fn consume_one(&self, args: WhereArgs) -> Result<Option<DbRecord>> {
            self.0.consume_one(args).await
        }

        async fn increment_one(&self, args: IncrementArgs) -> Result<Option<DbRecord>> {
            self.0.increment_one(args).await
        }

        async fn transaction<'a>(&'a self, callback: TransactionCallback<'a>) -> Result<()> {
            self.0.transaction(callback).await
        }
    }

    #[tokio::test]
    async fn should_preserve_the_resolved_user_when_override_user_info_update_returns_none() {
        let server = MockServer::start().await;
        let config = overriding(&server);
        let app = App::with_database(server, config, options(), |options| {
            let adapter = MemoryDb::default().adapter(options).unwrap();
            Arc::new(ForgetsUpdatedUsers(adapter))
        })
        .await;
        let email = "override-null@example.com";

        let response = sign_in(&app, email).await;

        assert_eq!(response.session.unwrap().user.email, email);
        // The update did reach the database.
        let user = app.user_by_email(email).await.unwrap();
        assert_eq!(user.name, "Updated Name");
    }

    #[tokio::test]
    async fn does_not_copy_fields_marked_input_false_from_the_provider_when_overriding() {
        let server = MockServer::start().await;
        let config = overriding(&server);
        let app = App::new(server, config, options()).await;
        let email = "override-input-false@example.com";

        sign_in(&app, email).await;

        let row = app.row("user", "email", email).await.unwrap();
        assert_eq!(column(&row, "name"), Some("Updated Name"));
        assert_eq!(column(&row, "serverManagedField"), None);
    }
}

/// An application with an SQLite database.
async fn with_sqlite(options: BetterAuthOptions) -> (App, SqliteAdapter) {
    let sqlite = SqliteAdapter::in_memory().unwrap();
    sqlite.migrate(&options).await.unwrap();
    let server = MockServer::start().await;
    let config = only_google(google(&server));
    let database = sqlite.clone();
    let app = App::with_database(server, config, options, move |options| {
        database.adapter(options).unwrap()
    });
    (app.await, sqlite)
}

#[tokio::test]
async fn rolls_back_the_user_row_when_the_first_oauth_account_cannot_be_created() {
    let mut options = BetterAuthOptions::default();
    let required = DBFieldAttribute::string().required(true);
    let fields = &mut options.account.model.additional_fields;
    fields.insert("requiredAccountField".into(), required);
    let (app, _) = with_sqlite(options).await;
    let email = "oauth-rollback@example.com";
    app.google_returns(profile("google_rollback", email, true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_redirects_to("error=unable_to_create_user");
    assert_eq!(app.row("user", "email", email).await, None);
}

/// See <https://github.com/better-auth/better-auth/issues/11880>.
#[tokio::test]
async fn fails_with_unable_to_create_user_without_logging_an_unexpected_error() {
    let mut options = BetterAuthOptions::default();
    options.database_hooks.user.create.before = Some(AsyncCallback::from_async(|_| async {
        Ok(HookDecision::Cancel)
    }));
    let app = App::with_google(options).await;
    let email = "oauth-hook-abort@example.com";
    app.google_returns(profile("google_hook_abort", email, true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_redirects_to("error=unable_to_create_user");
    let errors = app.logs.errors();
    let is_unexpected = |error: &String| error.contains("Unable to create OAuth user");
    assert!(!errors.iter().any(is_unexpected), "{errors:?}");
}

/// See <https://github.com/better-auth/better-auth/issues/8906>.
///
/// Two providers may use the same id for different people.
#[tokio::test]
async fn does_not_match_a_different_issuer_with_the_same_provider_account_id() {
    const SHARED_ACCOUNT_ID: &str = "99999";
    let server = MockServer::start().await;
    let github = GitHubOptions {
        endpoints: server.endpoints(),
        ..GitHubOptions::new("test", "test")
    };
    let config = SocialProvidersConfig {
        github: Some(github.into()),
        ..only_google(google(&server))
    };
    let options = BetterAuthOptions {
        account: trusting(&["google", "github"]),
        ..Default::default()
    };
    let app = App::new(server, config, options).await;

    // User A signs up with Google.
    let email = "user-a@example.com";
    app.google_returns(profile(SHARED_ACCOUNT_ID, email, true));
    let response = app.sign_in(&mut Browser::default(), "google").await;
    let user_a = response.session.unwrap().user;
    assert_eq!(user_a.email, email);

    // User B links a GitHub account with the same id.
    let email = "user-b@example.com";
    let user_b = app.sign_up(email, "User B").await;
    let id: u64 = SHARED_ACCOUNT_ID.parse().unwrap();
    let account = json!({ "id": id, "login": "user-b-gh", "name": "user-b-gh", "email": email });
    let emails = json!([{ "email": email, "primary": true, "verified": true }]);
    let token = json!({ "access_token": "github-access-token" });
    app.server.reply("/token", token);
    app.server.reply("/userinfo", account);
    app.server.reply("/emails", emails);
    let mut browser = app.browser_of(&user_b).await;
    let response = app.link(&mut browser, "github").await;

    response.assert_succeeded();
    response.assert_redirects_to("/settings");
    let account = app.account(&user_b.id, "github").await.unwrap();
    assert_eq!(account.account_id, SHARED_ACCOUNT_ID);
    assert_eq!(account.user_id, user_b.id);
    let account = app.account(&user_a.id, "google").await.unwrap();
    assert_eq!(account.user_id, user_a.id);
}

#[tokio::test]
async fn does_not_issue_a_session_for_an_ambiguous_provider_key() {
    let server = MockServer::start().await;
    let config = only_google(accepting_id_tokens(google(&server)));
    let app = App::new(server, config, BetterAuthOptions::default()).await;
    for name in ["first", "second"] {
        let email = format!("{name}@ambiguous-account.test");
        let user = app.sign_up(&email, name).await;
        let account = record! {
            "userId" => user.id,
            "providerId" => "google",
            "accountId" => "shared-subject",
        };
        app.adapter().create_account(account).await.unwrap();
    }
    let google = profile("shared-subject", "second@ambiguous-account.test", true);
    let body = json!({ "provider": "google", "idToken": { "token": google_token(google) } });

    let response = app.sign_in_social(&mut Browser::default(), body).await;

    response.assert_redirects_to("error=internal_server_error");
    assert_eq!(app.count("session").await, 0);
}

#[tokio::test]
async fn does_not_fall_back_to_email_when_a_matching_account_has_no_user() {
    let (app, sqlite) = with_sqlite(BetterAuthOptions {
        account: linking(AccountLinkingOptions {
            enabled: Some(false),
            ..Default::default()
        }),
        ..Default::default()
    })
    .await;
    let email = "orphaned-account@example.com";
    let user = app.sign_up(email, "Existing User").await;
    let keys = |state| format!("PRAGMA foreign_keys = {state}");
    sqlite.execute_batch(&keys("OFF")).await.unwrap();
    let account = record! {
        "providerId" => "google",
        "accountId" => "orphaned-google-subject",
        "userId" => "missing-account-owner",
        "createdAt" => chrono::Utc::now(),
        "updatedAt" => chrono::Utc::now(),
    };
    let account = CreateArgs::new("account", account);
    app.context.adapter.create(account).await.unwrap();
    sqlite.execute_batch(&keys("ON")).await.unwrap();
    app.google_returns(profile("orphaned-google-subject", email, true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_redirects_to("error=unable_to_link_account");
    assert!(!is_linked(&app, &user.id, "google").await);
}

/// See <https://github.com/better-auth/better-auth/issues/9124>.
mod providers_without_email {
    use super::*;

    async fn app(map_profile_to_user: Option<MapProfileToUserFn>) -> App {
        let server = MockServer::issuing("discord-access-token").await;
        let discord = DiscordOptions {
            endpoints: server.endpoints(),
            provider: ProviderOptions {
                map_profile_to_user,
                ..DiscordOptions::new("test", "test").provider
            },
            ..DiscordOptions::new("test", "test")
        };
        let config = SocialProvidersConfig {
            discord: Some(discord.into()),
            ..Default::default()
        };
        App::new(server, config, BetterAuthOptions::default()).await
    }

    fn discord_returns(app: &App, id: &str, username: &str, email: Option<&str>) {
        app.server.reply(
            "/userinfo",
            json!({
                "id": id,
                "username": username,
                "discriminator": "0",
                "global_name": username,
                "avatar": null,
                "locale": "en-US",
                "verified": email.is_some(),
                "email": email,
                "display_name": username,
            }),
        );
    }

    /// See <https://github.com/better-auth/better-auth/issues/9454>.
    #[tokio::test]
    async fn uses_the_verified_raw_profile_subject_instead_of_a_mapped_id() {
        let app = app(map(|_| json!({ "id": "mapped-profile-id" }))).await;
        let account_id = "920138789012345000";
        let email = "mapped-id@example.com";
        discord_returns(&app, account_id, "mapped-id", Some(email));
        let provider = &*app.context.social_providers[0];
        let input = GetUserInfoInput {
            tokens: OAuth2Tokens {
                access_token: Some("discord-access-token".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let info = get_social_user_info(provider, &input).await;
        let info = info.unwrap().unwrap();
        assert_eq!(info.data["id"], account_id);
        assert_eq!(info.user.additional["id"], "mapped-profile-id");
        let context = OAuthAccountKeyContext {
            tokens: input.tokens,
            profile: info.data,
        };
        let subject = provider.account_subject(&context).await.unwrap();
        assert_eq!(subject, account_id);

        let response = app.sign_in(&mut Browser::default(), "discord").await;

        response.assert_succeeded();
        let user = response.session.unwrap().user;
        assert_eq!(user.email, email);
        let account = app.account(&user.id, "discord").await.unwrap();
        assert_eq!(account.account_id, account_id);
    }

    #[tokio::test]
    async fn signs_in_a_discord_phone_only_user_with_a_placeholder_email() {
        let app = app(map(|profile| {
            let id = profile["id"].as_str().unwrap();
            let placeholder = format!("{id}@discord.placeholder.invalid");
            let email = profile["email"].as_str().unwrap_or(&placeholder);
            json!({ "email": email })
        }))
        .await;
        let discord_id = "920138789012345001";
        discord_returns(&app, discord_id, "phoneonly", None);

        let response = app.sign_in(&mut Browser::default(), "discord").await;

        response.assert_succeeded();
        let email = format!("{discord_id}@discord.placeholder.invalid");
        let user = to_user(app.row("user", "email", &email).await.unwrap());
        assert_eq!(user.email, email);
        let account = app.account(&user.id, "discord").await.unwrap();
        assert_eq!(account.account_id, discord_id);
    }

    #[tokio::test]
    async fn rejects_sign_in_with_email_not_found_when_the_provider_returns_a_null_email() {
        let app = app(None).await;
        discord_returns(&app, "920138789012345002", "phoneonly2", None);

        let response = app.sign_in(&mut Browser::default(), "discord").await;

        response.assert_redirects_to("error=email_not_found");
    }
}

/// See <https://github.com/better-auth/better-auth/security/advisories/GHSA-g38m-r43w-p2q7>.
#[tokio::test]
async fn links_the_account_when_local_user_is_unverified_and_the_option_opts_out() {
    let mut options = trusting_google();
    let linking = &mut options.account.account_linking;
    linking.require_local_email_verified = Some(false);
    let app = App::with_google(options).await;
    let email = "opt-out@example.com";
    let user = app.sign_up(email, "Opt Out User").await;
    app.google_returns(profile("google_opt_out_sub", email, true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_succeeded();
    assert!(is_linked(&app, &user.id, "google").await);
    // Without the check, the verified email of the provider counts.
    assert!(app.user(&user.id).await.email_verified);
}

/// See <https://github.com/better-auth/better-auth/issues/9486>.
mod require_email_verification_gate {
    use super::*;

    #[derive(Default)]
    struct Config {
        require_email_verification: bool,
        email_password_require_email_verification: bool,
        send_on_sign_up: Option<bool>,
        send_on_sign_in: Option<bool>,
        without_send_verification_email: bool,
    }

    struct Setup {
        app: App,
        /// The recipients of verification emails.
        sent: Arc<Mutex<Vec<String>>>,
    }

    impl Setup {
        async fn new(config: Config) -> Self {
            let sent = Arc::<Mutex<Vec<String>>>::default();
            let recipients = sent.clone();
            let send =
                AsyncCallback::from_async(move |link: better_auth_core::types::EmailLink| {
                    assert!(link.url.contains(&link.token));
                    recipients.lock().unwrap().push(link.user.email);
                    async { Ok(()) }
                });
            let mut options = BetterAuthOptions {
                email_verification: EmailVerificationOptions {
                    send_on_sign_up: config.send_on_sign_up,
                    send_on_sign_in: config.send_on_sign_in,
                    send_verification_email: (!config.without_send_verification_email)
                        .then_some(send),
                    ..Default::default()
                },
                ..Default::default()
            };
            let credentials = &mut options.email_and_password;
            credentials.enabled = Some(true);
            credentials.require_email_verification =
                Some(config.email_password_require_email_verification);
            let server = MockServer::start().await;
            let mut google = google(&server);
            google.provider.require_email_verification = config.require_email_verification;
            let app = App::new(server, only_google(google), options).await;
            Self { app, sent }
        }

        async fn sign_in(&self, email: &str, email_verified: bool) -> Response {
            let google = profile("google-user", email, email_verified);
            self.app.google_returns(google);
            self.app.sign_in(&mut Browser::default(), "google").await
        }

        /// The number of emails sent since the last call.
        fn emails(&self) -> usize {
            std::mem::take(&mut *self.sent.lock().unwrap()).len()
        }
    }

    #[track_caller]
    fn assert_blocked(response: &Response) {
        response.assert_redirects_to("error=email_not_verified");
        assert!(!response.has_session_cookie());
    }

    #[track_caller]
    fn assert_signed_in(response: &Response, target: &str) {
        response.assert_succeeded();
        response.assert_redirects_to(target);
        assert!(response.has_session_cookie());
    }

    #[tokio::test]
    async fn blocks_the_session_for_a_new_user_whose_provider_email_is_unverified() {
        // The email is sent without `send_on_sign_up`, as for credentials.
        let setup = Setup::new(Config {
            require_email_verification: true,
            ..Default::default()
        })
        .await;
        let email = "gate-new-unverified@example.com";

        let response = setup.sign_in(email, false).await;

        assert_blocked(&response);
        assert_eq!(setup.emails(), 1);
        // Only the session is withheld.
        let user = setup.app.user_by_email(email).await.unwrap();
        assert!(!user.email_verified);
        assert!(is_linked(&setup.app, &user.id, "google").await);
    }

    #[tokio::test]
    async fn creates_a_session_for_a_new_user_whose_provider_email_is_verified() {
        let setup = Setup::new(Config {
            require_email_verification: true,
            send_on_sign_up: Some(true),
            ..Default::default()
        })
        .await;

        let response = setup.sign_in("gate-new-verified@example.com", true).await;

        assert_signed_in(&response, "/welcome");
        assert_eq!(setup.emails(), 0);
    }

    #[tokio::test]
    async fn re_sends_and_blocks_a_returning_unverified_user_when_send_on_sign_in_is_set() {
        let setup = Setup::new(Config {
            require_email_verification: true,
            send_on_sign_in: Some(true),
            ..Default::default()
        })
        .await;
        let email = "gate-returning@example.com";
        setup.sign_in(email, false).await;
        setup.emails();

        let response = setup.sign_in(email, false).await;

        assert_blocked(&response);
        assert_eq!(setup.emails(), 1);
    }

    #[tokio::test]
    async fn does_not_gate_social_sign_in_from_email_and_password_require_email_verification() {
        let setup = Setup::new(Config {
            email_password_require_email_verification: true,
            ..Default::default()
        })
        .await;

        let response = setup.sign_in("gate-credential-only@example.com", false);

        assert_signed_in(&response.await, "/welcome");
    }

    #[tokio::test]
    async fn lets_a_returning_verified_user_through_the_gate_without_re_sending() {
        let setup = Setup::new(Config {
            require_email_verification: true,
            send_on_sign_in: Some(true),
            ..Default::default()
        })
        .await;
        let email = "gate-returning-verified@example.com";
        let first = setup.sign_in(email, true).await;
        assert!(first.has_session_cookie());

        let response = setup.sign_in(email, true).await;

        assert_signed_in(&response, "/dashboard");
        assert_eq!(setup.emails(), 0);
    }

    #[tokio::test]
    async fn blocks_a_returning_unverified_user_without_re_sending_when_send_on_sign_in_is_unset() {
        let setup = Setup::new(Config {
            require_email_verification: true,
            ..Default::default()
        })
        .await;
        let email = "gate-returning-no-resend@example.com";
        setup.sign_in(email, false).await;
        setup.emails();

        let response = setup.sign_in(email, false).await;

        assert_blocked(&response);
        assert_eq!(setup.emails(), 0);
    }

    #[tokio::test]
    async fn blocks_an_unverified_user_even_when_no_send_verification_email_is_configured() {
        let setup = Setup::new(Config {
            require_email_verification: true,
            without_send_verification_email: true,
            ..Default::default()
        })
        .await;

        let response = setup.sign_in("gate-no-send@example.com", false).await;

        assert_blocked(&response);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/9959>.
#[tokio::test]
async fn forwards_the_failed_link_error_to_the_custom_logger() {
    let mut options = trusting_google();
    options.database_hooks.account.create.before = Some(AsyncCallback::from_async(|_| async {
        Err(Error::msg("boom"))
    }));
    let app = App::with_google(options).await;
    let email = "logger-link-fail@example.com";
    app.create_user(email, "Logger Test User", true).await;
    app.google_returns(profile("google_logger_link_fail", email, true));

    let response = app.sign_in(&mut Browser::default(), "google").await;

    response.assert_redirects_to("error=unable_to_link_account");
    let errors = app.logs.errors();
    assert!(
        errors
            .iter()
            .any(|error| error.contains("Unable to link account")),
        "{errors:?}"
    );
}

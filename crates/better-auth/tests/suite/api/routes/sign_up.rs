//! Ported from `api/routes/sign-up.test.ts`.
//!
//! The admin and email OTP plugins are not part of this crate. Plugins that
//! add the same fields and store the same value stand in for them.

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use better_auth::BASE_ERROR_CODES;
use better_auth::api::{ApiInput, ApiOutput};
use better_auth::test_utils::{TestInstance, TestResponse};
use better_auth_core::db::adapter::{AdapterAction, Where};
use better_auth_core::db::{DBFieldAttribute, DbValue, PluginTableSchema};
use better_auth_core::error::{Error, Result};
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, AuthContext, Callback, HookData, HookDecision, SyntheticUserParams, UserEvent,
    ValidateUserInfoAction, ValidateUserInfoMethod, ValidateUserInfoParams,
    ValidateUserInfoRejection,
};
use chrono::{Duration, Utc};
use http::Method;
use serde_json::{Value, json};

use crate::common::{
    Calls, Tasks, TestPlugin, TestStorage, Transactions, Watch, api_error, assert_matches,
    empty_instance, error_of, headers, instance, rows, trusting, watched_instance,
};

async fn sign_up(test: &TestInstance, body: Value) -> Result<ApiOutput> {
    test.call("signUpEmail", ApiInput::new().body(body)).await
}

fn user(email: &str) -> Value {
    json!({ "email": email, "password": "password123", "name": "Test Name" })
}

fn with(mut user: Value, field: &str, value: Value) -> Value {
    user[field] = value;
    user
}

/// The users with this address in the database.
async fn stored(test: &TestInstance, email: &str) -> Vec<better_auth_core::db::DbRecord> {
    rows(test, "user", vec![Where::eq("email", email)]).await
}

mod sign_up_with_custom_fields {
    use super::*;

    async fn custom(watch: &Watch) -> (TestInstance, Calls<better_auth_core::types::EmailLink>) {
        let emails = Calls::new();
        let test = watched_instance(watch, |options| {
            let columns = &mut options.account.model.fields;
            columns.insert("providerId".into(), "provider_id".into());
            columns.insert("accountId".into(), "account_id".into());
            let fields = &mut options.user.model.additional_fields;
            let text = || DBFieldAttribute::string().required(false);
            fields.insert("newField".into(), text());
            fields.insert("newField2".into(), text());
            let is_admin = DBFieldAttribute::boolean().default_value(true).input(false);
            fields.insert("isAdmin".into(), is_admin);
            fields.insert("role".into(), text().input(false));
            options.email_verification.send_on_sign_up = Some(true);
            options.email_verification.send_verification_email = Some(emails.callback());
        })
        .await;
        emails.clear();
        (test, emails)
    }

    async fn session(test: &TestInstance, signed_up: &ApiOutput) -> Value {
        let token = signed_up.json()["token"].as_str().unwrap();
        test.get("/get-session").bearer(token).await.json()
    }

    #[tokio::test]
    async fn should_work_with_custom_fields_on_account_table() {
        let (test, emails) = custom(&Watch::default()).await;
        let body = with(
            user("email@test.com"),
            "image",
            json!("https://picsum.photos/200"),
        );
        let signed_up = sign_up(&test, body).await.unwrap();
        assert!(signed_up.json()["token"].is_string());
        let id = signed_up.json()["user"]["id"].as_str().unwrap();
        let accounts = rows(&test, "account", vec![Where::eq("userId", id)]).await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(
            stored(&test, "email@test.com").await[0]["isAdmin"],
            DbValue::Bool(true)
        );
        assert_eq!(emails.len(), 1);
        let email = emails.last();
        assert!(!email.token.is_empty() && !email.url.is_empty());
        assert_eq!(email.user.email, "email@test.com");
        assert!(email.request.is_none());
    }

    #[tokio::test]
    async fn should_succeed_when_passing_empty_name() {
        let (test, _) = custom(&Watch::default()).await;
        let body = with(user("noname@test.com"), "name", json!(""));
        let signed_up = sign_up(&test, body).await.unwrap();
        assert_eq!(session(&test, &signed_up).await["user"]["name"], "");
    }

    #[tokio::test]
    async fn should_get_the_ip_address_and_user_agent_from_headers() {
        let (test, _) = custom(&Watch::default()).await;
        let headers = headers([
            ("x-forwarded-for", "127.0.0.1"),
            ("user-agent", "test-user-agent"),
        ]);
        let input = ApiInput::new()
            .body(user("email2@test.com"))
            .headers(headers);
        let signed_up = test.call("signUpEmail", input).await.unwrap();
        let session = session(&test, &signed_up).await;
        let expected = json!({ "userAgent": "test-user-agent", "ipAddress": "127.0.0.1" });
        assert_matches(&session["session"], &expected);
    }

    #[tokio::test]
    async fn should_rollback_when_session_creation_fails() {
        let watch = Watch::default();
        let (test, _) = custom(&watch).await;
        watch.fail(|action, model| {
            (action == AdapterAction::Create && model == "session")
                .then(|| Error::msg("Session creation failed"))
        });
        error_of(sign_up(&test, user("rollback@test.com")).await);
        assert!(stored(&test, "rollback@test.com").await.is_empty());
    }

    #[tokio::test]
    async fn should_not_allow_user_to_set_the_field_that_is_set_to_input_false() {
        let (test, _) = custom(&Watch::default()).await;
        let body = with(user("input-false@test.com"), "role", json!("admin"));
        let error = api_error(sign_up(&test, body).await);
        assert_eq!(error.message(), "role is not allowed to be set");
    }

    #[tokio::test]
    async fn should_return_additional_fields_in_sign_up_email_response() {
        let (test, _) = custom(&Watch::default()).await;
        let body = with(
            user("additional-fields@test.com"),
            "newField",
            json!("custom-value"),
        );
        let signed_up = sign_up(&test, body).await.unwrap();
        let expected = json!({ "newField": "custom-value", "isAdmin": true });
        assert_matches(&signed_up.json()["user"], &expected);
    }

    #[tokio::test]
    async fn should_throw_status_code_400_when_passing_invalid_body() {
        let (test, _) = custom(&Watch::default()).await;
        let body = json!({ "name": "Test", "email": "body-validation@test.com" });
        assert_eq!(api_error(sign_up(&test, body).await).status, 400);
    }
}

mod input_false_field_with_a_function_default_value {
    use super::*;

    fn approved() -> DBFieldAttribute {
        let field = DBFieldAttribute::boolean().required(false).input(false);
        field.default_fn(|| false.into())
    }

    #[tokio::test]
    async fn should_store_the_resolved_default_when_the_client_sends_the_key() {
        let seen = Calls::new();
        let recorded = seen.clone();
        let test = empty_instance(|options| {
            let fields = &mut options.user.model.additional_fields;
            fields.insert("approved".into(), approved());
            let before = AsyncCallback::from_async(move |hook: HookData| {
                recorded.push(hook.data.get("approved").cloned());
                async { Ok(HookDecision::Continue) }
            });
            options.database_hooks.user.create.before = Some(before);
        })
        .await;
        let email = "function-default@test.com";
        let signed_up = sign_up(&test, with(user(email), "approved", json!(true))).await;
        assert_eq!(signed_up.unwrap().json()["user"]["approved"], false);
        assert_eq!(seen.all(), [Some(DbValue::Bool(false))]);
        assert_eq!(
            stored(&test, email).await[0]["approved"],
            DbValue::Bool(false)
        );
    }

    #[tokio::test]
    async fn should_answer_an_existing_email_normally_when_the_client_sends_the_key() {
        let test = empty_instance(|options| {
            options.email_and_password.require_email_verification = Some(true);
            let fields = &mut options.user.model.additional_fields;
            fields.insert("approved".into(), approved());
        })
        .await;
        let body = user("function-default-existing@test.com");
        let first = sign_up(&test, body.clone()).await.unwrap().into_json();
        let second = sign_up(&test, with(body, "approved", json!(true))).await;
        let second = second.unwrap().into_json();
        assert_eq!(second["user"]["approved"], false);
        assert_ne!(second["user"]["id"], first["user"]["id"]);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/11642>.
mod session_caching {
    use super::*;

    const EMAIL: &str = "cache-rollback@test.com";

    #[tokio::test]
    async fn does_not_cache_the_session_when_the_sign_up_rolls_back_after_creating_it() {
        let (watch, storage) = (Watch::default(), TestStorage::new());
        let test = watched_instance(&watch, |options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
            options.session.store_session_in_database = Some(true);
        })
        .await;
        storage.clear();
        *watch.transactions.lock().unwrap() = Transactions::Fail("rolled back");
        let error = error_of(sign_up(&test, user(EMAIL)).await);
        assert!(error.to_string().contains("rolled back"), "{error}");
        assert_eq!(storage.keys(), [""; 0]);
        assert!(stored(&test, EMAIL).await.is_empty());
    }

    /// Signs up while the session cannot be cached, and checks that no user
    /// is left behind.
    async fn rolls_back_without_storage(in_database: bool) {
        let storage = TestStorage::new();
        storage.full.store(true, Ordering::Relaxed);
        let test = empty_instance(|options| {
            options.secondary_storage = Some(Arc::new(storage));
            options.session.store_session_in_database = Some(in_database);
            options.session.preserve_session_in_database = Some(in_database);
        })
        .await;
        error_of(sign_up(&test, user(EMAIL)).await);
        assert!(stored(&test, EMAIL).await.is_empty());
    }

    #[tokio::test]
    async fn rolls_back_the_user_when_secondary_storage_cannot_store_the_session() {
        rolls_back_without_storage(false).await;
    }

    #[tokio::test]
    async fn rolls_back_the_user_when_a_preserved_session_cannot_be_cached() {
        rolls_back_without_storage(true).await;
    }

    #[tokio::test]
    async fn keeps_a_session_revoked_by_its_create_after_hook_revoked() {
        let context: Arc<OnceLock<Arc<AuthContext>>> = Arc::default();
        let known = context.clone();
        let test = empty_instance(|options| {
            options.secondary_storage = Some(Arc::new(TestStorage::new()));
            options.session.store_session_in_database = Some(true);
            let after = AsyncCallback::from_async(move |hook: HookData| {
                let context = known.get().unwrap().clone();
                async move {
                    let token = hook.data["token"].as_str().unwrap();
                    context
                        .require_internal_adapter()?
                        .delete_session(token)
                        .await
                }
            });
            options.database_hooks.session.create.after = Some(after);
        })
        .await;
        let own = test.auth.context().await.unwrap();
        let context = context.get_or_init(|| own);
        let signed_up = sign_up(&test, user(EMAIL)).await.unwrap();
        let token = signed_up.json()["token"].as_str().unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        assert!(adapter.find_session(token).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn lists_the_session_when_its_cached_copy_failed_to_write() {
        let storage = TestStorage::new();
        storage.full.store(true, Ordering::Relaxed);
        let test = empty_instance(|options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
            options.session.store_session_in_database = Some(true);
        })
        .await;
        let signed_up = sign_up(&test, user(EMAIL)).await.unwrap().into_json();
        storage.full.store(false, Ordering::Relaxed);
        let context = test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let id = signed_up["user"]["id"].as_str().unwrap();
        let sessions = adapter.list_sessions(id, false).await.unwrap();
        let tokens: Vec<_> = sessions
            .iter()
            .map(|session| session.token.as_str())
            .collect();
        assert_eq!(tokens, [signed_up["token"].as_str().unwrap()]);
    }
}

mod validate_user_info {
    use super::*;

    type Validate = AsyncCallback<ValidateUserInfoParams, Option<ValidateUserInfoRejection>>;

    /// Rejects addresses at `blocked.com`.
    fn block(seen: &Calls<ValidateUserInfoParams>, description: Option<&'static str>) -> Validate {
        let seen = seen.clone();
        AsyncCallback::from_async(move |params: ValidateUserInfoParams| {
            let blocked = params.user["email"]
                .as_str()
                .unwrap()
                .ends_with("@blocked.com");
            seen.push(params);
            async move {
                Ok(blocked.then(|| ValidateUserInfoRejection {
                    error: "email_not_allowed".into(),
                    error_description: description.map(Into::into),
                }))
            }
        })
    }

    #[tokio::test]
    async fn should_allow_sign_up_when_validate_user_info_returns_nothing() {
        let seen = Calls::new();
        let test = empty_instance(|options| {
            options.user.validate_user_info = Some(block(&seen, None));
        })
        .await;
        let signed_up = sign_up(&test, user("allowed@test.com")).await.unwrap();
        assert_eq!(signed_up.json()["user"]["email"], "allowed@test.com");
        let params = seen.last();
        assert_eq!(params.action, ValidateUserInfoAction::CreateUser);
        assert_eq!(params.source.method, ValidateUserInfoMethod::EmailPassword);
        assert_eq!(params.source.method.as_str(), "email-password");
        assert_eq!(params.user["email"].as_str(), Some("allowed@test.com"));
    }

    #[tokio::test]
    async fn should_reject_sign_up_when_validate_user_info_returns_error() {
        let seen = Calls::new();
        let test = empty_instance(|options| {
            let description = "Only company emails are allowed";
            options.user.validate_user_info = Some(block(&seen, Some(description)));
        })
        .await;
        let error = api_error(sign_up(&test, user("new@blocked.com")).await);
        assert_eq!(
            seen.last().source.method,
            ValidateUserInfoMethod::EmailPassword
        );
        assert_eq!(error.status, 403);
        assert_eq!(error.code(), Some("email_not_allowed"));
        assert_eq!(error.message(), "Only company emails are allowed");
        assert!(stored(&test, "new@blocked.com").await.is_empty());
    }

    /// The policy must not tell which accounts exist: a rejected address gets
    /// the same answer as an existing one.
    #[tokio::test]
    async fn hides_gate_rejections_behind_the_generic_duplicate_response() {
        let test = empty_instance(|options| {
            options.email_and_password.auto_sign_in = Some(false);
            options.user.validate_user_info = Some(block(&Calls::new(), None));
        })
        .await;
        let signed_up = sign_up(&test, user("ghost@blocked.com")).await.unwrap();
        assert_eq!(signed_up.json()["token"], Value::Null);
        assert_eq!(signed_up.json()["user"]["email"], "ghost@blocked.com");
        assert!(stored(&test, "ghost@blocked.com").await.is_empty());
    }
}

/// See <https://github.com/better-auth/better-auth/issues/7972>.
mod user_enumeration_protection {
    use super::*;

    /// An instance that reports sign-ups with an existing address.
    async fn protected(
        auto_sign_in: Option<bool>,
        requires_verification: bool,
    ) -> (TestInstance, Calls<UserEvent>) {
        let calls = Calls::new();
        let test = empty_instance(|options| {
            let options = &mut options.email_and_password;
            options.auto_sign_in = auto_sign_in;
            options.require_email_verification = requires_verification.then_some(true);
            options.on_existing_user_sign_up = Some(calls.callback());
        })
        .await;
        (test, calls)
    }

    #[tokio::test]
    async fn should_return_success_for_existing_email_when_verification_is_required() {
        let (test, _) = protected(None, true).await;
        let body = user("existing-email@test.com");
        sign_up(&test, body.clone()).await.unwrap();
        let again = sign_up(&test, body).await.unwrap().into_json();
        assert_eq!(again["token"], Value::Null);
        assert_eq!(again["user"]["email"], "existing-email@test.com");
    }

    #[tokio::test]
    async fn should_call_on_existing_user_sign_up_when_verification_is_required() {
        let (test, calls) = protected(None, true).await;
        let body = user("callback-rev@test.com");
        sign_up(&test, body.clone()).await.unwrap();
        assert!(calls.is_empty());
        sign_up(&test, body).await.unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls.last().user.email, "callback-rev@test.com");
        assert!(calls.last().request.is_none());
    }

    #[tokio::test]
    async fn should_call_on_existing_user_sign_up_without_auto_sign_in_and_with_verification() {
        let (test, calls) = protected(Some(false), true).await;
        let body = user("callback-autosignin@test.com");
        sign_up(&test, body.clone()).await.unwrap();
        sign_up(&test, body).await.unwrap();
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn should_call_on_existing_user_sign_up_without_auto_sign_in_and_verification() {
        let (test, calls) = protected(Some(false), false).await;
        let body = user("callback-autosignin-no-verify@test.com");
        sign_up(&test, body.clone()).await.unwrap();
        let again = sign_up(&test, body).await.unwrap().into_json();
        assert_eq!(again["token"], Value::Null);
        assert!(again["user"].is_object());
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn should_not_call_on_existing_user_sign_up_when_protection_is_inactive() {
        let (test, calls) = protected(None, false).await;
        let body = user("callback-noenum@test.com");
        sign_up(&test, body.clone()).await.unwrap();
        let error = api_error(sign_up(&test, body).await);
        assert_eq!(error.code(), Some("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL"));
        assert!(calls.is_empty());
    }

    #[tokio::test]
    async fn should_not_call_on_existing_user_sign_up_for_new_user_sign_ups() {
        let (test, calls) = protected(None, true).await;
        sign_up(&test, user("brand-new-user@test.com"))
            .await
            .unwrap();
        assert!(calls.is_empty());
    }

    #[tokio::test]
    async fn should_return_synthetic_user_for_existing_email_when_auto_sign_in_is_disabled() {
        let (test, _) = protected(Some(false), false).await;
        let body = user("existing-auto-signin@test.com");
        let first = sign_up(&test, body.clone()).await.unwrap().into_json();
        let again = sign_up(&test, body).await.unwrap().into_json();
        assert_eq!(again["token"], Value::Null);
        assert_eq!(again["user"]["email"], "existing-auto-signin@test.com");
        assert_ne!(again["user"]["id"], first["user"]["id"]);
    }

    #[tokio::test]
    async fn should_return_no_token_for_new_sign_up_when_auto_sign_in_is_disabled() {
        let (test, _) = protected(Some(false), false).await;
        let signed_up = sign_up(&test, user("new-auto-signin@test.com"))
            .await
            .unwrap();
        assert_eq!(signed_up.json()["token"], Value::Null);
        assert_eq!(
            signed_up.json()["user"]["email"],
            "new-auto-signin@test.com"
        );
    }
}

/// Signs up over HTTP with these headers.
async fn submit<const N: usize>(sent: [(&str, &str); N], as_form: bool) -> TestResponse {
    let test = empty_instance(|options| {
        options.trusted_origins = trusting(&["http://localhost:3000"]);
        options.advanced.disable_csrf_check = Some(false);
    })
    .await;
    let request = test
        .request(Method::POST, "/sign-up/email")
        .headers(&headers(sent));
    if as_form {
        let form = "email=newuser%40example.com&password=password123&name=New+User";
        request
            .body("application/x-www-form-urlencoded", form)
            .await
    } else {
        request.json(&user("newuser@example.com")).await
    }
}

#[track_caller]
fn assert_blocked(response: &TestResponse) {
    assert_eq!(response.status(), 403);
    let blocked = BASE_ERROR_CODES.CROSS_SITE_NAVIGATION_LOGIN_BLOCKED;
    assert_eq!(response.json()["message"], blocked.message);
}

const CROSS_SITE: [(&str, &str); 4] = [
    ("sec-fetch-site", "cross-site"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-dest", "document"),
    ("origin", "https://evil.com"),
];

const SAME_ORIGIN: [(&str, &str); 4] = [
    ("sec-fetch-site", "same-origin"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-dest", "document"),
    ("origin", "http://localhost:3000"),
];

mod csrf_protection {
    use super::*;

    #[tokio::test]
    async fn should_block_cross_site_navigation_sign_up_attempts_without_cookies() {
        assert_blocked(&submit(CROSS_SITE, false).await);
    }

    #[tokio::test]
    async fn should_allow_same_origin_navigation_sign_up_attempts() {
        assert_eq!(submit(SAME_ORIGIN, false).await.status(), 200);
    }

    #[tokio::test]
    async fn should_allow_fetch_sign_up_requests() {
        let headers = [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
            ("origin", "http://localhost:3000"),
        ];
        assert_eq!(submit(headers, false).await.status(), 200);
    }

    #[tokio::test]
    async fn should_use_origin_validation_when_cookies_exist() {
        let headers = [
            ("cookie", "some_cookie=value"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("origin", "http://localhost:3000"),
        ];
        assert_eq!(submit(headers, false).await.status(), 200);
    }
}

mod form_data {
    use super::*;

    #[tokio::test]
    async fn should_accept_form_urlencoded_content_type() {
        let response = submit(SAME_ORIGIN, true).await;
        assert_eq!(response.status(), 200);
        assert!(response.json()["token"].is_string());
        assert_eq!(response.json()["user"]["email"], "newuser@example.com");
        assert_eq!(response.json()["user"]["name"], "New User");
    }

    #[tokio::test]
    async fn should_block_cross_site_form_submissions() {
        assert_blocked(&submit(CROSS_SITE, true).await);
    }

    #[tokio::test]
    async fn should_allow_same_site_form_submissions_from_trusted_origins() {
        let mut headers = SAME_ORIGIN;
        headers[0].1 = "same-site";
        assert_eq!(submit(headers, true).await.status(), 200);
    }
}

mod send_on_sign_up {
    use super::*;

    /// How many emails a sign-up sends when addresses must be verified.
    async fn emails_when(send_on_sign_up: Option<bool>) -> usize {
        let emails = Calls::new();
        let test = empty_instance(|options| {
            options.email_verification.send_on_sign_up = send_on_sign_up;
            options.email_verification.send_verification_email = Some(emails.callback());
            options.email_and_password.require_email_verification = Some(true);
        })
        .await;
        sign_up(&test, user("verification@test.com")).await.unwrap();
        emails.len()
    }

    #[tokio::test]
    async fn should_not_send_an_email_when_it_is_false() {
        assert_eq!(emails_when(Some(false)).await, 0);
    }

    #[tokio::test]
    async fn should_send_an_email_when_it_is_true() {
        assert_eq!(emails_when(Some(true)).await, 1);
    }

    #[tokio::test]
    async fn should_send_an_email_when_it_is_not_set_but_verification_is_required() {
        assert_eq!(emails_when(None).await, 1);
    }
}

#[track_caller]
fn keys(value: &Value) -> Vec<&String> {
    value.as_object().unwrap().keys().collect()
}

mod indistinguishable_response {
    use super::*;

    async fn protected() -> TestInstance {
        empty_instance(|options| {
            options.email_and_password.require_email_verification = Some(true);
            options.email_verification.send_verification_email = Some(Calls::new().callback());
            let fields = &mut options.user.model.additional_fields;
            fields.insert(
                "displayName".into(),
                DBFieldAttribute::string().required(false),
            );
            let is_admin = DBFieldAttribute::boolean()
                .default_value(false)
                .input(false);
            fields.insert("isAdmin".into(), is_admin);
        })
        .await
    }

    /// See <https://github.com/better-auth/better-auth/issues/9346>.
    #[tokio::test]
    async fn should_have_identical_image_when_it_is_omitted() {
        let test = protected().await;
        let body = user("image-enum-test@test.com");
        let first = sign_up(&test, body.clone()).await.unwrap().into_json();
        let second = sign_up(&test, body).await.unwrap().into_json();
        assert_eq!(first["user"].get("image"), second["user"].get("image"));
    }

    /// See <https://github.com/better-auth/better-auth/issues/9346>.
    #[tokio::test]
    async fn should_have_identical_image_in_raw_json_response_when_it_is_omitted() {
        let test = empty_instance(|options| {
            options.email_and_password.require_email_verification = Some(true);
            options.email_and_password.auto_sign_in = Some(false);
        })
        .await;
        let body = user("image-raw-test@example.com");
        let url = "http://localhost/api/auth/sign-up/email";
        let first = test.post(url, body.clone()).await.json();
        let second = test.post(url, body).await.json();
        assert!(first["user"].is_object());
        assert_eq!(first["user"].get("image"), second["user"].get("image"));
    }

    #[tokio::test]
    async fn should_return_same_keys_in_same_order_for_real_and_synthetic_user() {
        let test = protected().await;
        let body = |name: &str, display: &str| {
            json!({
                "email": "indistinguishable@test.com",
                "password": format!("password of {name}"),
                "name": name,
                "displayName": display,
            })
        };
        let first = sign_up(&test, body("First User", "FirstDisplay")).await;
        let first = first.unwrap().into_json();
        let second = sign_up(&test, body("Second Attempt", "SecondDisplay")).await;
        let second = second.unwrap().into_json();
        assert_eq!(keys(&second), keys(&first));
        assert_eq!(keys(&second["user"]), keys(&first["user"]));
        assert_eq!(second["token"], Value::Null);
        assert_ne!(second["user"]["id"], first["user"]["id"]);
        // The synthetic user reflects the request, not the database.
        let expected = json!({
            "name": "Second Attempt",
            "displayName": "SecondDisplay",
            "isAdmin": false,
        });
        assert_matches(&second["user"], &expected);
    }
}

mod custom_synthetic_user {
    use super::*;

    /// Adds the fields of the admin plugin.
    fn admin() -> TestPlugin {
        let text = || DBFieldAttribute::string().required(false).input(false);
        let banned = DBFieldAttribute::boolean().default_value(false);
        let fields = [
            ("role", text().default_fn(|| "user".into())),
            ("banned", banned.required(false).input(false)),
            ("banReason", text()),
            (
                "banExpires",
                DBFieldAttribute::date().required(false).input(false),
            ),
        ];
        let fields = fields.map(|(name, field)| (name.to_owned(), field));
        let user = PluginTableSchema {
            fields: fields.into_iter().collect(),
            ..Default::default()
        };
        TestPlugin {
            schema: Some([("user".to_owned(), user)].into_iter().collect()),
            ..TestPlugin::new("admin")
        }
    }

    fn synthetic(params: SyntheticUserParams) -> better_auth_core::db::DbRecord {
        let core = params.core_fields;
        let mut user = record! {
            "name" => core.name,
            "email" => core.email,
            "emailVerified" => core.email_verified,
            "image" => core.image,
            "createdAt" => core.created_at,
            "updatedAt" => core.updated_at,
            "role" => "user",
            "banned" => false,
            "banReason" => DbValue::Null,
            "banExpires" => DbValue::Null,
        };
        user.extend(params.additional_fields);
        user.insert("id".into(), params.id.into());
        user
    }

    #[tokio::test]
    async fn should_return_indistinguishable_response_with_admin_plugin_fields() {
        let test = empty_instance(|options| {
            options.email_and_password.require_email_verification = Some(true);
            options.email_and_password.custom_synthetic_user = Some(Callback(Arc::new(synthetic)));
            options.email_verification.send_verification_email = Some(Calls::new().callback());
            options.plugins.push(admin().build());
        })
        .await;
        let body = user("admin-enum@test.com");
        let first = sign_up(&test, body.clone()).await.unwrap().into_json();
        let second = sign_up(&test, body).await.unwrap().into_json();
        assert_eq!(keys(&second["user"]), keys(&first["user"]));
        assert_eq!(first["user"]["role"], "user");
        let expected =
            json!({ "role": "user", "banned": false, "banReason": null, "banExpires": null });
        assert_matches(&second["user"], &expected);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/12051>.
mod side_effects_run_after_the_commit {
    use super::*;

    type Known = Arc<OnceLock<Arc<AuthContext>>>;

    /// Stores a verification value for the user of an event.
    async fn remember(context: Known, identifier: String) -> Result<()> {
        let adapter = context.get().unwrap().require_internal_adapter()?;
        let value = record! {
            "identifier" => identifier,
            "value" => "notified",
            "expiresAt" => Utc::now() + Duration::seconds(60),
        };
        adapter.create_verification_value(value).await?;
        Ok(())
    }

    async fn is_remembered(context: &AuthContext, identifier: &str) -> bool {
        let adapter = context.require_internal_adapter().unwrap();
        adapter
            .find_verification_value(identifier)
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn stores_and_sends_the_email_otp_after_the_sign_up_commits() {
        let (context, tasks, sent) = (Known::default(), Tasks::default(), Calls::new());
        let test = empty_instance(|options| {
            options.email_and_password.require_email_verification = Some(true);
            options.email_verification.send_on_sign_up = Some(true);
            tasks.collect(options);
            let (context, sent) = (context.clone(), sent.clone());
            // What the email OTP plugin replaces the callback with.
            let send = move |link: better_auth_core::types::EmailLink| {
                let (context, sent) = (context.clone(), sent.clone());
                async move {
                    let email = link.user.email;
                    remember(context, format!("email-verification-otp-{email}")).await?;
                    sent.push(email);
                    Ok(())
                }
            };
            options.email_verification.send_verification_email =
                Some(AsyncCallback::from_async(send));
        })
        .await;
        let own = test.auth.context().await.unwrap();
        let _ = context.set(own.clone());
        let email = "otp-transaction@test.com";
        sign_up(&test, user(email)).await.unwrap();
        tasks.finish().await;
        assert!(is_remembered(&own, &format!("email-verification-otp-{email}")).await);
        assert_eq!(sent.all(), [email]);
    }

    #[tokio::test]
    async fn keeps_on_existing_user_sign_up_writes_made_in_the_background() {
        let (context, tasks) = (Known::default(), Tasks::default());
        let test = empty_instance(|options| {
            options.email_and_password.require_email_verification = Some(true);
            tasks.collect(options);
            let context = context.clone();
            let notify = move |event: UserEvent| {
                remember(
                    context.clone(),
                    format!("existing-sign-up-{}", event.user.id),
                )
            };
            options.email_and_password.on_existing_user_sign_up =
                Some(AsyncCallback::from_async(notify));
        })
        .await;
        let own = test.auth.context().await.unwrap();
        let _ = context.set(own.clone());
        let body = user("existing@test.com");
        sign_up(&test, body.clone()).await.unwrap();
        sign_up(&test, body).await.unwrap();
        tasks.finish().await;
        let id = stored(&test, "existing@test.com").await[0]["id"].clone();
        let identifier = format!("existing-sign-up-{}", id.as_str().unwrap());
        assert!(is_remembered(&own, &identifier).await);
    }

    #[tokio::test]
    async fn keeps_the_committed_sign_up_when_the_sender_fails() {
        let test = instance(|options| {
            options.email_and_password.require_email_verification = Some(true);
            options.email_verification.send_on_sign_up = Some(true);
            options.email_verification.send_verification_email =
                Some(AsyncCallback::from_async(|_| async {
                    Err(Error::msg("mailer down"))
                }));
        })
        .await;
        let signed_up = sign_up(&test, user("sender-throws@test.com"))
            .await
            .unwrap();
        assert_eq!(signed_up.json()["token"], Value::Null);
        assert_eq!(stored(&test, "sender-throws@test.com").await.len(), 1);
    }
}

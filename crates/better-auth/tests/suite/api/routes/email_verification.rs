//! Ported from `api/routes/email-verification.test.ts`.
//!
//! A request here is a value that can be read any number of times. What
//! remains of the tests about consumed bodies is that callbacks get the
//! request, and get it whole.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, TestResponse, cookie_setter};
use better_auth_core::error::{ApiError, RawError};
use better_auth_core::record;
use better_auth_core::types::{AsyncCallback, ChangeEmailLink, EmailLink};
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};

use crate::common::{
    Browser, Calls, TestStorage, api_error, empty_instance, instance, query_of, update_user,
};

/// Requires verified addresses, and records the emails.
fn verified(options: &mut BetterAuthOptions, emails: &Calls<EmailLink>) {
    options.email_and_password.require_email_verification = Some(true);
    options.email_verification.send_verification_email = Some(emails.callback());
}

/// An instance like that, which sends no email for the test user.
async fn quiet_instance(
    change: impl FnOnce(&mut BetterAuthOptions),
) -> (TestInstance, Calls<EmailLink>) {
    let emails = Calls::new();
    let test = instance(|options| {
        verified(options, &emails);
        options.email_verification.send_on_sign_up = Some(false);
        change(options);
    })
    .await;
    assert!(emails.is_empty());
    (test, emails)
}

fn to(email: &str) -> ApiInput {
    ApiInput::new().body(json!({ "email": email }))
}

async fn send(test: &TestInstance, email: &str) {
    let sent = test.call("sendVerificationEmail", to(email)).await;
    assert_eq!(sent.unwrap().json()["status"], true);
}

async fn verify(test: &TestInstance, token: &str) -> TestResponse {
    test.get("/verify-email").query("token", token).await
}

mod request_body {
    use super::*;

    const SIGN_UP: &str = "http://localhost:3000/api/auth/sign-up/email";

    #[track_caller]
    fn assert_whole(email: &EmailLink, url: &str, body: &Value) {
        let request = email.request.as_ref().expect("the request is passed on");
        assert_eq!(request.method(), "POST");
        assert_eq!(request.uri(), url);
        let sent: Value = serde_json::from_slice(request.body()).unwrap();
        assert_eq!(&sent, body);
    }

    /// See <https://github.com/better-auth/better-auth/issues/10335>.
    #[tokio::test]
    async fn should_pass_the_request_to_the_callback_when_nothing_else_reads_it() {
        let emails = Calls::new();
        let test = empty_instance(|options| {
            options.email_verification.send_on_sign_up = Some(true);
            options.email_verification.send_verification_email = Some(emails.callback());
        })
        .await;
        let body = json!({
            "name": "Test User",
            "email": "clone-throws@example.com",
            "password": "password123",
        });
        let response = test.post("/sign-up/email", body.clone()).await;
        assert_eq!(response.status(), 200);
        assert_eq!(emails.last().user.email, "clone-throws@example.com");
        assert_whole(&emails.last(), SIGN_UP, &body);
    }

    #[tokio::test]
    async fn should_send_the_email_without_a_request() {
        let emails = Calls::new();
        let test = instance(|options| verified(options, &emails)).await;
        emails.clear();
        send(&test, "test@test.com").await;
        assert_eq!(emails.len(), 1);
        assert_eq!(emails.last().user.email, "test@test.com");
        assert!(emails.last().url.contains("/verify-email?token="));
        assert!(emails.last().request.is_none());
    }

    #[tokio::test]
    async fn should_pass_the_request_during_sign_up() {
        let emails = Calls::new();
        let test = instance(|options| {
            verified(options, &emails);
            options.email_verification.send_on_sign_up = Some(true);
        })
        .await;
        let body = json!({
            "name": "Test User",
            "email": "newuser@example.com",
            "password": "password123",
        });
        test.post("/sign-up/email", body.clone()).await;
        assert_eq!(emails.last().user.email, "newuser@example.com");
        assert_whole(&emails.last(), SIGN_UP, &body);
    }

    #[tokio::test]
    async fn should_pass_the_request_during_sign_in() {
        let emails = Calls::new();
        let test = instance(|options| {
            verified(options, &emails);
            options.email_verification.send_on_sign_in = Some(true);
        })
        .await;
        emails.clear();
        let body = json!({ "email": "test@test.com", "password": "test123456" });
        let response = test.post("/sign-in/email", body.clone()).await;
        assert_eq!(response.code(), "EMAIL_NOT_VERIFIED");
        assert_eq!(emails.last().user.email, "test@test.com");
        let url = "http://localhost:3000/api/auth/sign-in/email";
        assert_whole(&emails.last(), url, &body);
    }
}

mod verification {
    use super::*;

    /// Sends the test user a link, and returns the token.
    async fn token(test: &TestInstance, emails: &Calls<EmailLink>) -> String {
        send(test, "test@test.com").await;
        assert_eq!(emails.len(), 1);
        emails.last().token
    }

    #[tokio::test]
    async fn should_send_a_verification_email_when_enabled() {
        let (test, emails) = quiet_instance(|_| {}).await;
        token(&test, &emails).await;
        let email = emails.last();
        assert_eq!(email.user.email, "test@test.com");
        assert!(!email.url.is_empty());
        assert!(email.request.is_none());
    }

    /// See <https://github.com/better-auth/better-auth/issues/8757>.
    #[tokio::test]
    async fn should_return_api_error_status_when_send_verification_email_fails() {
        let test = instance(|options| {
            verified(options, &Calls::new());
            options.email_verification.send_verification_email = Some(limited_to_one());
        })
        .await;
        let error = api_error(
            test.call("sendVerificationEmail", to("test@test.com"))
                .await,
        );
        assert_eq!(error.status, 429);
        assert_eq!(error.code(), Some("RATE_LIMIT_EXCEEDED"));
    }

    #[tokio::test]
    async fn should_send_an_email_if_verification_is_required_and_user_is_not_verified() {
        let (test, emails) = quiet_instance(|options| {
            options.email_verification.send_on_sign_in = Some(true);
        })
        .await;
        let body = json!({ "email": "test@test.com", "password": "test123456" });
        let response = test.post("/sign-in/email", body).await;
        assert_eq!(response.code(), "EMAIL_NOT_VERIFIED");
        assert_eq!(emails.len(), 1);
        assert_eq!(emails.last().user.email, "test@test.com");
        assert!(emails.last().request.is_some());
    }

    #[tokio::test]
    async fn should_verify_email() {
        let (test, emails) = quiet_instance(|_| {}).await;
        let token = token(&test, &emails).await;
        assert_eq!(verify(&test, &token).await.json()["status"], true);
    }

    #[tokio::test]
    async fn should_redirect_to_callback() {
        let (test, emails) = quiet_instance(|_| {}).await;
        let token = token(&test, &emails).await;
        let request = test.get("/verify-email").query("token", &token);
        let response = request.query("callbackURL", "/callback").await;
        assert!(response.is_redirect());
        assert_eq!(response.location(), "/callback");
    }

    #[tokio::test]
    async fn should_sign_in_after_verification() {
        let (test, emails) = quiet_instance(|options| {
            options.email_verification.auto_sign_in_after_verification = Some(true);
        })
        .await;
        let token = token(&test, &emails).await;

        let mut browser = Browser::new(&test);
        let body = json!({ "email": "test@test.com", "password": "test123456" });
        browser.post("/sign-in/email", body).await;
        let changes = json!({ "name": "New Name", "image": "https://example.com/image.jpg" });
        assert_eq!(browser.post("/update-user", changes).await.status(), 401);

        let request = test.get("/verify-email").query("token", &token);
        let response = browser.send(request).await;
        assert!(response.header("set-auth-token").unwrap().len() > 10);
        assert_eq!(browser.session().await["user"]["emailVerified"], true);
    }

    /// Waits for a second, since the time in a token cannot be changed.
    #[tokio::test]
    async fn should_use_custom_expires_in() {
        let (test, emails) = quiet_instance(|options| {
            options.email_verification.expires_in = Some(1);
        })
        .await;
        let token = token(&test, &emails).await;
        tokio::time::sleep(Duration::from_millis(2100)).await;
        assert_eq!(verify(&test, &token).await.code(), "TOKEN_EXPIRED");
    }

    #[tokio::test]
    async fn should_call_after_email_verification_callback_when_email_is_verified() {
        let calls = Calls::new();
        let (test, emails) = quiet_instance(|options| {
            options.email_verification.after_email_verification = Some(calls.callback());
        })
        .await;
        let token = token(&test, &emails).await;
        assert_eq!(verify(&test, &token).await.json()["status"], true);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls.last().user.email, "test@test.com");
        assert!(calls.last().request.is_some());
    }

    #[tokio::test]
    async fn should_call_before_email_verification_callback_when_email_is_verified() {
        let calls = Calls::new();
        let (test, emails) = quiet_instance(|options| {
            options.email_verification.before_email_verification = Some(calls.callback());
        })
        .await;
        let token = token(&test, &emails).await;
        assert_eq!(verify(&test, &token).await.json()["status"], true);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls.last().user.email, "test@test.com");
        assert!(calls.last().request.is_some());
    }

    #[tokio::test]
    async fn should_call_after_email_verification_callback_with_the_verified_user() {
        let calls = Calls::new();
        let (test, emails) = quiet_instance(|options| {
            options.email_verification.after_email_verification = Some(calls.callback());
        })
        .await;
        let token = token(&test, &emails).await;
        assert_eq!(verify(&test, &token).await.json()["status"], true);
        assert!(calls.last().user.email_verified);
    }

    #[tokio::test]
    async fn should_preserve_encoded_characters_in_callback_url() {
        let (test, emails) = quiet_instance(|_| {}).await;
        let token = token(&test, &emails).await;
        let callback = "/sign-in?verifiedEmail=test%2Buser%40example.com";
        let request = test.get("/verify-email").query("token", &token);
        let response = request.query("callbackURL", callback).await;
        assert_eq!(response.location(), callback);
        let email = query_of(response.location(), "verifiedEmail");
        assert_eq!(email.as_deref(), Some("test+user@example.com"));
    }

    #[tokio::test]
    async fn should_properly_encode_callback_url_with_query_parameters_in_the_email() {
        let (test, emails) = quiet_instance(|_| {}).await;
        let callback = "https://example.com/app?redirect=/dashboard&tab=settings";
        let body = json!({ "email": "test@test.com", "callbackURL": callback });
        let sent = test
            .call("sendVerificationEmail", ApiInput::new().body(body))
            .await;
        sent.unwrap();
        let sent = query_of(&emails.last().url, "callbackURL");
        assert_eq!(sent.as_deref(), Some(callback));
    }

    #[tokio::test]
    async fn should_not_send_an_email_when_a_third_party_asks_for_a_verified_user() {
        let (test, emails) = quiet_instance(|_| {}).await;
        let token = token(&test, &emails).await;
        assert!(verify(&test, &token).await.is_ok());
        emails.clear();

        // There is no session, so this could be anyone.
        let body = json!({ "email": "test@test.com" });
        let response = test.post("/send-verification-email", body).await;
        assert_eq!(response.json()["status"], true);
        assert!(emails.is_empty());
    }
}

/// Sends one email and refuses the next.
fn limited_to_one() -> AsyncCallback<EmailLink> {
    let calls = AtomicUsize::new(0);
    AsyncCallback::from_async(move |_| {
        let refuses = calls.fetch_add(1, Ordering::Relaxed) > 0;
        async move {
            if refuses {
                let error = RawError {
                    code: "RATE_LIMIT_EXCEEDED",
                    message: "Too many requests. Please try again later.",
                };
                return Err(ApiError::from(StatusCode::TOO_MANY_REQUESTS, error).into());
            }
            Ok(())
        }
    })
}

mod timing_safe_unauthenticated_path {
    use super::*;

    const FLOOR: Duration = Duration::from_millis(450);

    #[tokio::test]
    async fn should_enforce_a_constant_time_floor_for_existing_and_missing_emails() {
        let emails = Calls::new();
        let test = instance(|options| verified(options, &emails)).await;
        for email in ["test@test.com", "nonexistent@example.com"] {
            let start = Instant::now();
            send(&test, email).await;
            assert!(start.elapsed() >= FLOOR, "{email}");
        }
        assert!(
            emails
                .all()
                .iter()
                .all(|it| it.user.email == "test@test.com")
        );
        assert_eq!(emails.len(), 2);
    }

    #[tokio::test]
    async fn should_still_surface_errors_of_the_callback_after_the_minimum_delay() {
        let test = instance(|options| {
            verified(options, &Calls::new());
            options.email_verification.send_verification_email = Some(limited_to_one());
        })
        .await;
        let start = Instant::now();
        let error = api_error(
            test.call("sendVerificationEmail", to("test@test.com"))
                .await,
        );
        assert_eq!(error.status, 429);
        assert!(start.elapsed() >= FLOOR);
    }
}

mod secondary_storage {
    use super::*;

    /// Records the confirmations of a changed address with the other emails.
    fn confirm_with(emails: &Calls<EmailLink>) -> AsyncCallback<ChangeEmailLink> {
        let emails = emails.clone();
        AsyncCallback::from_async(move |change: ChangeEmailLink| {
            emails.push(change.link);
            async { Ok(()) }
        })
    }

    async fn stored() -> (TestInstance, Calls<EmailLink>) {
        let emails = Calls::new();
        let test = instance(|options| {
            options.secondary_storage = Some(std::sync::Arc::new(TestStorage::new()));
            options.email_verification.send_verification_email = Some(emails.callback());
            options.email_verification.auto_sign_in_after_verification = Some(true);
            options.user.change_email.enabled = Some(true);
            options.user.change_email.send_change_email_confirmation = Some(confirm_with(&emails));
        })
        .await;
        (test, emails)
    }

    /// Verifies a token with the headers, and returns the session the
    /// response sets.
    async fn session_after<'a>(
        test: &'a TestInstance,
        token: &str,
        headers: &HeaderMap,
    ) -> Browser<'a> {
        let request = test.get("/verify-email").query("token", token);
        let response = request.headers(headers).await;
        assert!(response.is_ok(), "{}", response.text());
        let mut headers = HeaderMap::new();
        cookie_setter(&mut headers, &response);
        Browser::with(test, headers)
    }

    #[tokio::test]
    async fn should_verify_email() {
        let (test, emails) = stored().await;
        send(&test, "test@test.com").await;
        let none = HeaderMap::new();
        let session = session_after(&test, &emails.last().token, &none)
            .await
            .session()
            .await;
        assert_eq!(session["user"]["email"], "test@test.com");
        assert_eq!(session["user"]["emailVerified"], true);
    }

    #[tokio::test]
    async fn should_change_email() {
        let (test, emails) = stored().await;
        send(&test, "test@test.com").await;
        verify(&test, &emails.last().token).await;
        let headers = test.sign_in_with_test_user().await.headers;
        let body = json!({ "newEmail": "new@email.com" });
        let input = ApiInput::new().body(body).headers(headers.clone());
        test.call("changeEmail", input).await.unwrap();

        // The first link goes to the old address, and changes nothing yet.
        let mut confirmed = session_after(&test, &emails.last().token, &headers).await;
        if confirmed.headers.is_empty() {
            confirmed.headers = headers;
        }
        assert_eq!(confirmed.session().await["user"]["email"], "test@test.com");
        assert_eq!(emails.last().user.email, "new@email.com");

        let token = emails.last().token;
        let mut changed = session_after(&test, &token, &confirmed.headers).await;
        let session = changed.session().await;
        assert_eq!(session["user"]["email"], "new@email.com");
        assert_eq!(session["user"]["emailVerified"], true);
    }

    /// Verifying in one session shows in the others.
    async fn sets_email_verified_on_all_sessions(name: &str, email: &str) {
        let (test, emails) = stored().await;
        Browser::new(&test).sign_up(email, name).await;
        let mut second = Browser::new(&test);
        second.sign_in(email, "password123456").await;
        send(&test, email).await;
        let none = HeaderMap::new();
        let mut verified = session_after(&test, &emails.last().token, &none).await;
        for browser in [&mut verified, &mut second] {
            let session = browser.session().await;
            assert_eq!(session["user"]["email"], email);
            assert_eq!(session["user"]["emailVerified"], true);
        }
    }

    #[tokio::test]
    async fn should_set_email_verified_on_all_sessions() {
        sets_email_verified_on_all_sessions("sampler", "sample@sample.com").await;
    }

    #[tokio::test]
    async fn should_set_email_verified_on_all_sessions_of_another_user() {
        sets_email_verified_on_all_sessions("sampler2", "sample2@sample.com").await;
    }

    #[tokio::test]
    async fn should_call_hooks_when_verifying_email_change() {
        let (emails, calls) = (Calls::new(), Calls::new());
        let test = instance(|options| {
            options.email_verification.send_verification_email = Some(emails.callback());
            options.email_verification.after_email_verification = Some(calls.callback());
            options.user.change_email.enabled = Some(true);
            options.user.change_email.send_change_email_confirmation = Some(confirm_with(&emails));
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        // Only a verified address makes the new one verified.
        update_user(&test, user.user_id(), record! { "emailVerified" => true }).await;
        let body = json!({ "newEmail": "newemail@example.com" });
        let input = ApiInput::new().body(body).headers(user.headers.clone());
        test.call("changeEmail", input).await.unwrap();
        session_after(&test, &emails.last().token, &user.headers).await;
        session_after(&test, &emails.last().token, &user.headers).await;
        assert_eq!(calls.last().user.email, "newemail@example.com");
        assert!(calls.last().user.email_verified);
    }

    #[tokio::test]
    async fn should_handle_email_case_insensitivity_when_sending_while_signed_in() {
        let emails = Calls::new();
        let test = instance(|options| {
            options.email_verification.send_verification_email = Some(emails.callback());
        })
        .await;
        let mut browser = Browser::new(&test);
        let email = "Test.Email.Case@Example.COM";
        let signed_up = browser.sign_up(email, "Test User").await.json();
        assert_eq!(signed_up["user"]["email"], email.to_lowercase());
        assert_eq!(signed_up["user"]["emailVerified"], false);
        let session = browser.session().await;
        assert_eq!(session["user"]["email"], email.to_lowercase());
        assert_eq!(session["user"]["emailVerified"], false);
        emails.clear();
        let input = to(&email.to_uppercase()).headers(browser.headers.clone());
        let sent = test.call("sendVerificationEmail", input).await;
        assert_eq!(sent.unwrap().json()["status"], true);
        assert_eq!(emails.len(), 1);
    }
}

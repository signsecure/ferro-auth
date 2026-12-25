//! Ported from `api/routes/sign-in.test.ts`.

use better_auth::BASE_ERROR_CODES;
use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, cookie_setter};
use better_auth_core::db::DBFieldAttribute;
use better_auth_core::env::LogLevel;
use better_auth_core::error::RawError;
use http::HeaderMap;
use serde_json::{Value, json};

use crate::common::{
    Calls, Logs, api_error, assert_matches, empty_instance, headers, instance, recorded_password,
    trusting,
};

fn credentials(test: &TestInstance) -> Value {
    json!({ "email": test.test_user.email, "password": test.test_user.password })
}

fn body(body: Value) -> ApiInput {
    ApiInput::new().body(body)
}

mod email {
    use super::*;

    #[tokio::test]
    async fn should_return_a_response_with_a_set_cookie_header() {
        let test = instance(|_| {}).await;
        let response = test
            .auth
            .api()
            .respond("signInEmail", body(credentials(&test)))
            .await;
        let headers = response.unwrap().headers().clone();
        let mut cookies = HeaderMap::new();
        better_auth_crypto::cookies::set_cookie_to_header(&mut cookies, &headers);
        let cookies = cookies["cookie"].to_str().unwrap();
        assert!(cookies.contains("better-auth.session_token="));
    }

    #[tokio::test]
    async fn should_read_the_ip_address_and_user_agent_from_the_headers() {
        let test = instance(|_| {}).await;
        let mut headers = headers([("X-Forwarded-For", "127.0.0.1"), ("User-Agent", "Test")]);
        let request = test.post("/sign-in/email", credentials(&test));
        let response = request.headers(&headers).await;
        cookie_setter(&mut headers, &response);
        let session = test
            .call("getSession", ApiInput::new().headers(headers))
            .await;
        let session = session.unwrap().into_json();
        assert_eq!(session["session"]["ipAddress"], "127.0.0.1");
        assert_eq!(session["session"]["userAgent"], "Test");
    }

    /// How many emails an instance sends in all when an unverified user signs
    /// up and then tries to sign in.
    async fn emails_after_sign_in(send_on_sign_in: bool) -> usize {
        let emails = Calls::new();
        let test = instance(|options| {
            options.email_verification.send_on_sign_in = Some(send_on_sign_in);
            options.email_verification.send_verification_email = Some(emails.callback());
            options.email_and_password.require_email_verification = Some(true);
        })
        .await;
        assert_eq!(emails.len(), 1);
        let error = api_error(test.call("signInEmail", body(credentials(&test))).await);
        assert_eq!(error.status, 403);
        assert_eq!(error.code(), Some(BASE_ERROR_CODES.EMAIL_NOT_VERIFIED.code));
        emails.len()
    }

    #[tokio::test]
    async fn verification_email_will_be_sent_if_send_on_sign_in_is_enabled() {
        assert_eq!(emails_after_sign_in(true).await, 2);
    }

    #[tokio::test]
    async fn verification_email_will_not_be_sent_if_send_on_sign_in_is_disabled() {
        assert_eq!(emails_after_sign_in(false).await, 1);
    }

    #[tokio::test]
    async fn logs_expected_auth_validation_failures_below_error_level() {
        let logs = Logs::new();
        let test = instance(|options| {
            options.email_and_password.send_reset_password = Some(Calls::new().callback());
            options.logger = Some(logs.logger_at(Some(LogLevel::Info)));
        })
        .await;
        let assert_warned = |message: &str| {
            assert!(
                logs.warnings().iter().any(|it| it.contains(message)),
                "{message}"
            );
            assert_eq!(logs.errors(), [""; 0]);
            logs.clear();
        };
        logs.clear();

        let input = json!({ "email": test.test_user.email, "password": "wrong-password" });
        let error = api_error(test.call("signInEmail", body(input)).await);
        assert_eq!(error.status, 401);
        assert_eq!(error.code(), Some("INVALID_EMAIL_OR_PASSWORD"));
        assert_warned("Invalid password");

        let input = json!({ "email": "missing-sign-in@test.com", "password": "password" });
        let error = api_error(test.call("signInEmail", body(input)).await);
        assert_eq!(error.status, 401);
        assert_eq!(error.code(), Some("INVALID_EMAIL_OR_PASSWORD"));
        assert_warned("User not found");

        let input = json!({
            "email": "short-password@test.com",
            "password": "short",
            "name": "Short Password",
        });
        let error = api_error(test.call("signUpEmail", body(input)).await);
        assert_eq!(error.status, 400);
        assert_eq!(error.code(), Some("PASSWORD_TOO_SHORT"));
        assert_warned("Password is too short");

        let input = json!({ "email": "reset-missing@test.com" });
        let reset = test.call("requestPasswordReset", body(input)).await;
        assert_eq!(reset.unwrap().json()["status"], true);
        assert_warned("Reset Password: User not found");
    }
}

mod url_checks {
    use super::*;

    #[tokio::test]
    async fn should_reject_untrusted_origins() {
        let test = instance(|options| options.advanced.disable_origin_check = Some(false)).await;
        for field in ["callbackURL", "errorCallbackURL", "newUserCallbackURL"] {
            let body = json!({ "provider": "google", field: "http://malicious.com" });
            let response = test.post("/sign-in/social", body).await;
            assert_eq!(response.status(), 403);
            assert_eq!(response.json()["message"], format!("Invalid {field}"));
        }
    }
}

mod sign_in_csrf_protection {
    use super::*;

    /// The status and body of a sign-in with these headers.
    async fn attempt<const N: usize>(headers: [(&str, &str); N]) -> (u16, Value) {
        let test = instance(|options| {
            options.trusted_origins = trusting(&["http://localhost:3000"]);
            options.advanced.disable_csrf_check = Some(false);
        })
        .await;
        let request = test.post("/sign-in/email", credentials(&test));
        let response = request.headers(&super::headers(headers)).await;
        (response.status(), response.json())
    }

    #[tokio::test]
    async fn should_block_cross_site_navigation_login_attempts_without_cookies() {
        let (status, body) = attempt([
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
            ("origin", "https://evil.com"),
        ])
        .await;
        assert_eq!(status, 403);
        let blocked = BASE_ERROR_CODES.CROSS_SITE_NAVIGATION_LOGIN_BLOCKED;
        assert_eq!(body["message"], blocked.message);
    }

    #[tokio::test]
    async fn should_allow_same_origin_navigation_login_attempts() {
        let (status, _) = attempt([
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
            ("origin", "http://localhost:3000"),
        ])
        .await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn should_allow_fetch_requests() {
        let (status, _) = attempt([
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
            ("origin", "http://localhost:3000"),
        ])
        .await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn should_use_origin_validation_when_cookies_exist() {
        let (status, _) = attempt([
            ("cookie", "some_cookie=value"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("origin", "http://localhost:3000"),
        ])
        .await;
        assert_eq!(status, 200);
    }
}

mod sign_in_with_additional_fields {
    use super::*;

    #[tokio::test]
    async fn should_return_additional_fields_in_sign_in_email_response() {
        let test = empty_instance(|options| {
            let fields = &mut options.user.model.additional_fields;
            fields.insert(
                "newField".into(),
                DBFieldAttribute::string().required(false),
            );
            let is_admin = DBFieldAttribute::boolean().default_value(true).input(false);
            fields.insert("isAdmin".into(), is_admin);
        })
        .await;
        let user = json!({
            "email": "signin-additional@test.com",
            "password": "password",
            "name": "SignIn Test",
            "newField": "signin-value",
        });
        test.call("signUpEmail", body(user)).await.unwrap();
        let user = json!({ "email": "signin-additional@test.com", "password": "password" });
        let response = test
            .call("signInEmail", body(user))
            .await
            .unwrap()
            .into_json();
        assert_eq!(response["user"]["newField"], "signin-value");
        assert_eq!(response["user"]["isAdmin"], true);
    }
}

mod sign_in_with_form_data {
    use super::*;

    const SIGN_IN: &str = "http://localhost:3000/api/auth/sign-in/email";
    const UNTRUSTED: &str = "https://untrusted.example/api/auth/sign-in/email";
    const EXPIRED: (&str, &str) = ("cookie", "better-auth.session_token=expired");

    /// Submits a form from a page, and returns the status and body.
    async fn submit_to<const N: usize>(
        url: &str,
        headers: [(&str, &str); N],
        trusted: &str,
        trusts_proxy: bool,
    ) -> (u16, Value) {
        let test = instance(|options| {
            options.trusted_origins = trusting(&[trusted]);
            options.advanced.disable_csrf_check = Some(false);
            options.advanced.disable_origin_check = Some(false);
            options.advanced.trusted_proxy_headers = trusts_proxy.then_some(true);
        })
        .await;
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("email", &test.test_user.email)
            .append_pair("password", &test.test_user.password)
            .finish();
        let request = test.request(http::Method::POST, url);
        let response = request
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
            .headers(&super::headers(headers))
            .body("application/x-www-form-urlencoded", form)
            .await;
        if response.is_ok() {
            let body = response.json();
            assert!(body["token"].is_string());
            assert_eq!(body["user"]["email"], test.test_user.email);
        }
        (response.status(), response.json())
    }

    async fn submit<const N: usize>(headers: [(&str, &str); N]) -> (u16, Value) {
        submit_to(SIGN_IN, headers, "http://localhost:3000", false).await
    }

    #[track_caller]
    fn assert_rejected((status, body): (u16, Value), error: RawError) {
        assert_eq!(status, 403);
        assert_matches(
            &body,
            &json!({ "code": error.code, "message": error.message }),
        );
    }

    #[tokio::test]
    async fn should_accept_form_urlencoded_content_type() {
        let headers = [
            ("sec-fetch-site", "same-origin"),
            ("origin", "http://localhost:3000"),
        ];
        assert_eq!(submit(headers).await.0, 200);
    }

    #[tokio::test]
    async fn accepts_a_null_origin_when_fetch_metadata_confirms_a_trusted_target() {
        let headers = [
            EXPIRED,
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
        ];
        assert_eq!(submit(headers).await.0, 200);
    }

    #[tokio::test]
    async fn accepts_a_null_origin_through_a_trusted_reverse_proxy() {
        let url = "http://internal:3000/api/auth/sign-in/email";
        let headers = [
            EXPIRED,
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
            ("x-forwarded-host", "app.example.com"),
            ("x-forwarded-proto", "https"),
        ];
        let (status, _) = submit_to(url, headers, "https://app.example.com", true).await;
        assert_eq!(status, 200);
    }

    #[tokio::test]
    async fn ignores_forwarded_origins_when_proxy_headers_are_not_trusted() {
        let headers = [
            EXPIRED,
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
            ("x-forwarded-host", "localhost:3000"),
            ("x-forwarded-proto", "http"),
        ];
        let result = submit_to(UNTRUSTED, headers, "http://localhost:3000", false).await;
        assert_rejected(result, BASE_ERROR_CODES.INVALID_ORIGIN);
    }

    #[tokio::test]
    async fn rejects_a_null_origin_when_the_same_origin_target_is_not_trusted() {
        let headers = [
            EXPIRED,
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
        ];
        let result = submit_to(UNTRUSTED, headers, "http://localhost:3000", false).await;
        assert_rejected(result, BASE_ERROR_CODES.INVALID_ORIGIN);
    }

    #[tokio::test]
    async fn rejects_a_null_origin_for_a_cross_site_form_submission() {
        let headers = [
            EXPIRED,
            ("origin", "null"),
            ("sec-fetch-site", "cross-site"),
        ];
        assert_rejected(
            submit(headers).await,
            BASE_ERROR_CODES.MISSING_OR_NULL_ORIGIN,
        );
    }

    #[tokio::test]
    async fn rejects_a_null_origin_for_a_same_site_form_submission() {
        let headers = [EXPIRED, ("origin", "null"), ("sec-fetch-site", "same-site")];
        assert_rejected(
            submit(headers).await,
            BASE_ERROR_CODES.MISSING_OR_NULL_ORIGIN,
        );
    }

    #[tokio::test]
    async fn rejects_a_null_origin_without_fetch_metadata() {
        let result = submit([EXPIRED, ("origin", "null")]).await;
        assert_rejected(result, BASE_ERROR_CODES.MISSING_OR_NULL_ORIGIN);
    }

    #[tokio::test]
    async fn rejects_a_missing_origin_even_when_fetch_metadata_says_same_origin() {
        let result = submit([EXPIRED, ("sec-fetch-site", "same-origin")]).await;
        assert_rejected(result, BASE_ERROR_CODES.MISSING_OR_NULL_ORIGIN);
    }

    #[tokio::test]
    async fn should_block_cross_site_form_submissions() {
        let headers = [
            ("sec-fetch-site", "cross-site"),
            ("origin", "https://evil.com"),
        ];
        let blocked = BASE_ERROR_CODES.CROSS_SITE_NAVIGATION_LOGIN_BLOCKED;
        assert_rejected(submit(headers).await, blocked);
    }

    #[tokio::test]
    async fn should_allow_same_site_form_submissions_from_trusted_origins() {
        let headers = [
            ("sec-fetch-site", "same-site"),
            ("origin", "http://localhost:3000"),
        ];
        assert_eq!(submit(headers).await.0, 200);
    }
}

mod email_case_insensitivity {
    use super::*;

    fn new_user(email: &str) -> ApiInput {
        body(json!({ "email": email, "password": "password123", "name": "Test User" }))
    }

    /// Sign-in works regardless of the casing of the address at sign-up.
    #[tokio::test]
    async fn should_sign_in_with_different_email_casing_than_sign_up() {
        let test = instance(|_| {}).await;
        let email = "Test.User@Example.COM";
        test.call("signUpEmail", new_user(email)).await.unwrap();
        for typed in [email.to_lowercase(), email.to_uppercase(), email.to_owned()] {
            let input = body(json!({ "email": typed, "password": "password123" }));
            let response = test.call("signInEmail", input).await.unwrap();
            assert_eq!(response.json()["user"]["email"], email.to_lowercase());
        }
    }

    #[tokio::test]
    async fn should_store_email_as_lowercase_regardless_of_input_casing() {
        let test = instance(|_| {}).await;
        let response = test
            .call("signUpEmail", new_user("Another.User@DOMAIN.com"))
            .await;
        assert_eq!(
            response.unwrap().json()["user"]["email"],
            "another.user@domain.com"
        );
    }

    #[tokio::test]
    async fn should_not_allow_duplicate_sign_ups_with_different_email_casing() {
        let test = instance(|_| {}).await;
        let email = "duplicate.test@example.com";
        test.call("signUpEmail", new_user(email)).await.unwrap();
        let again = test
            .call("signUpEmail", new_user(&email.to_uppercase()))
            .await;
        assert_eq!(
            api_error(again).code(),
            Some("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL")
        );
    }
}

/// See <https://github.com/better-auth/better-auth/issues/11323>.
mod sign_in_password_length {
    use super::*;

    /// Checks that a long password is rejected before anything is hashed.
    async fn rejects_a_long_password_for(email: &str) {
        let (password, hashed) = recorded_password();
        let test = instance(|options| {
            options.email_and_password.password = password;
        })
        .await;
        assert_eq!(hashed.len(), 1);
        hashed.clear();
        let input = body(json!({ "email": email, "password": "x".repeat(129) }));
        let error = api_error(test.call("signInEmail", input).await);
        assert_eq!(error.status, 400);
        assert_eq!(error.code(), Some("PASSWORD_TOO_LONG"));
        assert!(hashed.is_empty());
    }

    #[tokio::test]
    async fn should_reject_a_password_longer_than_max_password_length_before_hashing() {
        rejects_a_long_password_for("test@test.com").await;
    }

    #[tokio::test]
    async fn should_reject_the_same_length_for_an_unknown_email() {
        rejects_a_long_password_for("unknown-long-password@test.com").await;
    }
}

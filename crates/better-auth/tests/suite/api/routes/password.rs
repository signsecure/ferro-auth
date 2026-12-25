//! Ported from `api/routes/password.test.ts`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::{SignedIn, TestInstance, TestResponse, test_password};
use better_auth_core::db::adapter::{AdapterAction, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::error::{ApiError, Error, RawError};
use better_auth_core::types::{AsyncCallback, EmailLink, PasswordOptions, UserEvent};
use http::StatusCode;
use serde_json::json;

use crate::common::{
    Calls, TestStorage, Transactions, Watch, api_error, headers, instance, pass, query_of,
    recorded_password, rows, trusting, watched_instance,
};

const HOME: &str = "http://localhost:3000";
const EMAIL: &str = "test@test.com";
const SENT: &str = "If this email exists in our system, check your email for the reset link";

/// An instance that records the emails for resetting a password.
async fn recording(
    change: impl FnOnce(&mut BetterAuthOptions),
) -> (TestInstance, Calls<EmailLink>) {
    let emails = Calls::new();
    let test = instance(|options| {
        options.email_and_password.send_reset_password = Some(emails.callback());
        change(options);
    })
    .await;
    (test, emails)
}

async fn request(test: &TestInstance, email: &str, redirect_to: &str) -> TestResponse {
    let body = json!({ "email": email, "redirectTo": redirect_to });
    test.post("/request-password-reset", body).await
}

/// Asks for a link, and returns the token in it.
async fn token(test: &TestInstance, emails: &Calls<EmailLink>, email: &str) -> String {
    let sent = emails.len();
    assert!(request(test, email, HOME).await.is_ok());
    assert_eq!(emails.len(), sent + 1);
    let link = emails.last();
    let (path, _) = link.url.split_once('?').unwrap();
    assert!(path.ends_with(&format!("/reset-password/{}", link.token)));
    link.token
}

async fn reset(test: &TestInstance, password: &str, token: &str) -> TestResponse {
    let body = json!({ "newPassword": password });
    test.post("/reset-password", body)
        .query("token", token)
        .await
}

async fn sign_in(test: &TestInstance, email: &str, password: &str) -> TestResponse {
    test.post(
        "/sign-in/email",
        json!({ "email": email, "password": password }),
    )
    .await
}

async fn has_session(test: &TestInstance, user: &SignedIn) -> bool {
    test.get("/get-session").headers(&user.headers).await.json()["user"].is_object()
}

mod forgot_password {
    use super::*;

    #[tokio::test]
    async fn should_send_a_reset_password_email_when_enabled() {
        let (test, emails) = recording(|_| {}).await;
        assert!(token(&test, &emails, EMAIL).await.len() > 10);
    }

    #[tokio::test]
    async fn should_reject_untrusted_redirect_to() {
        let (test, _) = recording(|options| {
            options.trusted_origins = trusting(&[HOME]);
            options.advanced.disable_origin_check = Some(false);
        })
        .await;
        let response = request(&test, EMAIL, "http://malicious.com").await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["message"], "Invalid redirectURL");
    }

    #[tokio::test]
    async fn should_fail_on_invalid_password() {
        let (test, emails) = recording(|_| {}).await;
        let token = token(&test, &emails, EMAIL).await;
        assert_eq!(reset(&test, "short", &token).await.status(), 400);
    }

    #[tokio::test]
    async fn should_verify_the_token() {
        let calls: Calls<UserEvent> = Calls::new();
        let (test, emails) = recording(|options| {
            options.email_and_password.on_password_reset = Some(calls.callback());
        })
        .await;
        let token = token(&test, &emails, EMAIL).await;
        assert_eq!(
            reset(&test, "new-password", &token).await.json()["status"],
            true
        );
        assert_eq!(calls.last().user.email, EMAIL);
    }

    #[tokio::test]
    async fn should_update_updated_at_of_the_account_when_resetting_password() {
        let (test, emails) = recording(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let account = async || -> DbRecord {
            let provider = Where::eq("providerId", "credential");
            let mut accounts = rows(
                &test,
                "account",
                vec![Where::eq("userId", user.user_id()), provider],
            )
            .await;
            assert_eq!(accounts.len(), 1);
            accounts.remove(0)
        };
        let updated_at = |account: &DbRecord| match account["updatedAt"] {
            DbValue::Date(at) => at,
            ref other => panic!("not a date: {other:?}"),
        };
        let before = account().await;
        let token = token(&test, &emails, EMAIL).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let body = json!({ "newPassword": "newResetPassword123", "token": token });
        let response = test.post("/reset-password", body).await;
        assert_eq!(response.json()["status"], true);
        let after = account().await;
        assert_eq!(after["accountId"].as_str(), Some(user.user_id()));
        assert!(updated_at(&after) > updated_at(&before));
        assert!(sign_in(&test, EMAIL, "newResetPassword123").await.is_ok());
    }

    #[tokio::test]
    async fn should_sign_in_with_the_new_password() {
        let (test, emails) = recording(|_| {}).await;
        let token = token(&test, &emails, EMAIL).await;
        reset(&test, "new-password", &token).await;
        assert_eq!(
            sign_in(&test, EMAIL, &test.test_user.password)
                .await
                .status(),
            401
        );
        assert!(sign_in(&test, EMAIL, "new-password").await.json()["user"].is_object());
    }

    #[tokio::test]
    async fn should_not_allow_the_token_to_be_used_twice() {
        let (test, emails) = recording(|_| {}).await;
        let token = token(&test, &emails, EMAIL).await;
        assert!(reset(&test, "new-password", &token).await.is_ok());
        assert_eq!(reset(&test, "new-password", &token).await.status(), 400);
    }

    /// Of two requests that race with the same token, only one may change the
    /// password. Otherwise a leaked token could be replayed.
    #[tokio::test]
    async fn should_reject_a_concurrent_reset_using_the_same_token() {
        let (test, emails) = recording(|_| {}).await;
        let token = token(&test, &emails, EMAIL).await;
        let passwords = ["legitimate-password-123", "attacker-password-123"];
        let (first, second) = tokio::join!(
            reset(&test, passwords[0], &token),
            reset(&test, passwords[1], &token),
        );
        let mut statuses = [first.status(), second.status()];
        let [winner, loser] = if first.is_ok() { [0, 1] } else { [1, 0] };
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 400]);
        assert!(sign_in(&test, EMAIL, passwords[winner]).await.is_ok());
        assert_eq!(sign_in(&test, EMAIL, passwords[loser]).await.status(), 401);
    }

    #[tokio::test]
    async fn should_expire() {
        let calls = Calls::new();
        let (test, emails) = recording(|options| {
            options.email_and_password.reset_password_token_expires_in = Some(60);
            options.email_and_password.on_password_reset = Some(calls.callback());
        })
        .await;
        request(&test, EMAIL, "/sign-in").await;
        let token = emails.last().token;
        pass(&test, 50).await;
        let path = format!("/reset-password/{token}");
        let response = test.get(&path).query("callbackURL", "/cb").await;
        assert!(!response.location().contains("error"));
        assert!(response.location().contains("token"));
        assert_eq!(
            reset(&test, "new-password", &token).await.json()["status"],
            true
        );
        assert_eq!(calls.len(), 1);

        request(&test, EMAIL, "/sign-in").await;
        pass(&test, 61).await;
        let expired = reset(&test, "new-password", &emails.last().token).await;
        assert_eq!(expired.status(), 400);
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn should_allow_callback_url_to_have_multiple_query_params() {
        let (test, emails) = recording(|_| {}).await;
        let redirect_to = "http://localhost:3000?foo=bar&baz=qux";
        let response = request(&test, EMAIL, redirect_to).await;
        assert_eq!(response.json()["status"], true);
        let url = emails.last().url;
        assert!(!url.contains("foo=bar&baz=qux"));
        let encoded = "callbackURL=http%3A%2F%2Flocalhost%3A3000%3Ffoo%3Dbar%26baz%3Dqux";
        assert!(url.contains(encoded), "{url}");
        assert_eq!(query_of(&url, "callbackURL").as_deref(), Some(redirect_to));
    }

    #[tokio::test]
    async fn should_not_reveal_user_existence_on_success() {
        let (test, _) = recording(|_| {}).await;
        assert_eq!(request(&test, EMAIL, HOME).await.json()["message"], SENT);
    }

    #[tokio::test]
    async fn should_not_reveal_user_existence_on_failure() {
        let (test, emails) = recording(|_| {}).await;
        let response = request(&test, "non-existent-user@email.com", HOME).await;
        assert_eq!(response.json()["message"], SENT);
        assert!(emails.is_empty());
    }

    #[tokio::test]
    async fn should_not_reveal_failure_of_email_sending() {
        let (test, _) = recording(|options| {
            let fail = |_| async { Err(Error::msg("Failed to send email")) };
            options.email_and_password.send_reset_password = Some(AsyncCallback::from_async(fail));
        })
        .await;
        let response = request(&test, EMAIL, HOME).await;
        assert_eq!(response.json(), json!({ "status": true, "message": SENT }));
    }
}

mod revoke_sessions_on_password_reset {
    use super::*;

    #[tokio::test]
    async fn should_revoke_other_sessions_when_enabled() {
        let (test, emails) = recording(|options| {
            options.email_and_password.revoke_sessions_on_password_reset = Some(true);
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        let token = token(&test, &emails, EMAIL).await;
        assert!(reset(&test, "new-password", &token).await.is_ok());
        assert!(!has_session(&test, &user).await);
    }

    #[tokio::test]
    async fn should_not_revoke_other_sessions_by_default() {
        let (test, emails) = recording(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let token = token(&test, &emails, EMAIL).await;
        assert!(reset(&test, "new-password", &token).await.is_ok());
        assert!(has_session(&test, &user).await);
    }

    /// See <https://github.com/better-auth/better-auth/issues/11597>.
    mod when_a_step_of_the_reset_fails {
        use super::*;

        struct Setup {
            test: TestInstance,
            watch: Watch,
            emails: Calls<EmailLink>,
            user: SignedIn,
        }

        impl Setup {
            async fn new(change: impl FnOnce(&mut BetterAuthOptions)) -> Self {
                let (watch, emails) = (Watch::default(), Calls::new());
                let test = watched_instance(&watch, |options| {
                    let password = &mut options.email_and_password;
                    password.send_reset_password = Some(emails.callback());
                    password.revoke_sessions_on_password_reset = Some(true);
                    change(options);
                })
                .await;
                let user = test.sign_in_with_test_user().await;
                Self {
                    test,
                    watch,
                    emails,
                    user,
                }
            }

            /// Lets writes to a table fail.
            fn fail(&self, failing: &'static str) {
                self.watch.fail(move |action, model| {
                    use AdapterAction::{DeleteMany, Update, UpdateMany};
                    let writes = matches!(action, DeleteMany | Update | UpdateMany);
                    let message = format!("{failing} is unavailable");
                    (writes && model == failing).then(|| Error::msg(message))
                });
            }

            async fn token(&self) -> String {
                token(&self.test, &self.emails, EMAIL).await
            }

            async fn accepts(&self, password: &str) -> bool {
                sign_in(&self.test, EMAIL, password).await.is_ok()
            }

            async fn has_session(&self) -> bool {
                has_session(&self.test, &self.user).await
            }
        }

        const OLD: &str = "test123456";
        const NEW: &str = "new-password";

        #[tokio::test]
        async fn keeps_the_old_password_and_sessions_when_session_revocation_fails() {
            let setup = Setup::new(|_| {}).await;
            let token = setup.token().await;
            setup.fail("session");
            assert_eq!(reset(&setup.test, NEW, &token).await.status(), 500);
            setup.watch.recover();
            assert!(!setup.accepts(NEW).await);
            assert!(setup.accepts(OLD).await);
            assert!(setup.has_session().await);
        }

        #[tokio::test]
        async fn leaves_the_reset_token_usable_when_session_revocation_fails() {
            let setup = Setup::new(|_| {}).await;
            let token = setup.token().await;
            setup.fail("session");
            assert_eq!(reset(&setup.test, NEW, &token).await.status(), 500);
            setup.watch.recover();
            assert_eq!(reset(&setup.test, NEW, &token).await.json()["status"], true);
            assert!(setup.accepts(NEW).await);
        }

        /// See <https://github.com/better-auth/better-auth/issues/10632>.
        #[tokio::test]
        async fn leaves_the_reset_token_usable_when_the_new_password_is_rejected() {
            let setup = Setup::new(|options| {
                let hash = test_password().hash.unwrap();
                let hash = AsyncCallback::from_async(move |password: String| {
                    let hash = hash.clone();
                    async move {
                        if password == "pwned-password" {
                            let error = RawError {
                                code: "PASSWORD_COMPROMISED",
                                message: "Password is compromised",
                            };
                            return Err(ApiError::from(StatusCode::BAD_REQUEST, error).into());
                        }
                        hash(password).await
                    }
                });
                options.email_and_password.password = PasswordOptions {
                    hash: Some(hash),
                    ..test_password()
                };
            })
            .await;
            let token = setup.token().await;
            let rejected = reset(&setup.test, "pwned-password", &token).await;
            assert_eq!(rejected.status(), 400);
            assert_eq!(rejected.code(), "PASSWORD_COMPROMISED");
            assert!(reset(&setup.test, "safe-password", &token).await.is_ok());
            assert!(setup.accepts("safe-password").await);
        }

        #[tokio::test]
        async fn keeps_existing_sessions_when_the_password_write_fails() {
            let setup = Setup::new(|_| {}).await;
            let token = setup.token().await;
            setup.fail("account");
            assert_eq!(reset(&setup.test, NEW, &token).await.status(), 500);
            assert!(setup.has_session().await);
            assert!(setup.accepts(OLD).await);
        }

        #[tokio::test]
        async fn still_revokes_sessions_when_on_password_reset_fails() {
            let called = Arc::new(AtomicBool::new(false));
            let calling = called.clone();
            let setup = Setup::new(|options| {
                let fail = move |_: UserEvent| {
                    calling.store(true, Ordering::Relaxed);
                    async { Err(Error::msg("hook failed")) }
                };
                options.email_and_password.on_password_reset =
                    Some(AsyncCallback::from_async(fail));
            })
            .await;
            let token = setup.token().await;
            assert_eq!(reset(&setup.test, NEW, &token).await.status(), 500);
            assert!(called.load(Ordering::Relaxed));
            assert!(!setup.has_session().await);
            assert!(setup.accepts(NEW).await);
        }

        /// See <https://github.com/better-auth/better-auth/issues/11639>.
        #[tokio::test]
        async fn removes_cached_sessions_when_the_write_fails_without_a_transaction() {
            let setup = Setup::new(|options| {
                options.secondary_storage = Some(Arc::new(TestStorage::new()));
                options.session.store_session_in_database = Some(true);
            })
            .await;
            let token = setup.token().await;
            *setup.watch.transactions.lock().unwrap() = Transactions::Unsupported;
            setup.fail("account");
            assert_eq!(reset(&setup.test, NEW, &token).await.status(), 500);
            assert!(!setup.has_session().await);
            assert!(setup.accepts(OLD).await);
        }
    }
}

mod verify_password {
    use super::*;

    fn input(password: &str) -> ApiInput {
        ApiInput::new().body(json!({ "password": password }))
    }

    #[tokio::test]
    async fn should_verify_password_with_correct_password() {
        let test = instance(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let input = input(&test.test_user.password).headers(user.headers);
        let verified = test.call("verifyPassword", input).await.unwrap();
        assert_eq!(verified.json(), &json!({ "status": true }));
    }

    #[tokio::test]
    async fn should_fail_to_verify_password_with_incorrect_password() {
        let test = instance(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let input = input("wrong-password").headers(user.headers);
        let error = api_error(test.call("verifyPassword", input).await);
        assert_eq!(error.status, 400);
        assert_eq!(error.message(), "Invalid password");
    }

    #[tokio::test]
    async fn should_require_a_session_to_verify_password() {
        let test = instance(|_| {}).await;
        let input = input(&test.test_user.password).headers(headers([("accept", "*/*")]));
        let error = api_error(test.call("verifyPassword", input).await);
        assert_eq!(error.status, 401);
    }

    /// See <https://github.com/better-auth/better-auth/issues/11323>.
    #[tokio::test]
    async fn should_reject_a_password_longer_than_max_password_length_before_hashing() {
        let (password, hashed) = recorded_password();
        let test = instance(|options| {
            options.email_and_password.password = password;
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        hashed.clear();
        let input = input(&"x".repeat(129)).headers(user.headers);
        let error = api_error(test.call("verifyPassword", input).await);
        assert_eq!(error.status, 400);
        assert_eq!(error.code(), Some("PASSWORD_TOO_LONG"));
        assert!(hashed.is_empty());
    }
}

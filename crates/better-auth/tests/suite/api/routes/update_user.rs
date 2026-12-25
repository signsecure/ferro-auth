//! Ported from `api/routes/update-user.test.ts`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::{SignedIn, TestInstance, TestResponse, cookie_setter};
use better_auth_core::db::adapter::{AdapterAction, Where, WhereArgs};
use better_auth_core::db::{DBFieldAttribute, DbRecord, DbValue};
use better_auth_core::error::Error;
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, ChangeEmailLink, EmailLink, HookData, HookDecision, UserEvent,
};
use http::HeaderMap;
use serde_json::{Value, json};

use crate::common::{
    Browser, Calls, TestStorage, Transactions, Watch, api_error, empty_instance, instance, pass,
    query_of, recorded_password, rows, update_user, watched_instance,
};

const EMAIL: &str = "test@test.com";
const PASSWORD: &str = "test123456";

async fn sign_in(test: &TestInstance, email: &str, password: &str) -> TestResponse {
    test.post(
        "/sign-in/email",
        json!({ "email": email, "password": password }),
    )
    .await
}

async fn session(test: &TestInstance, headers: &HeaderMap) -> Value {
    test.get("/get-session").headers(headers).await.json()
}

/// The rows of a table that belong to a user.
async fn owned(test: &TestInstance, model: &str, user_id: &str) -> Vec<DbRecord> {
    rows(test, model, vec![Where::eq("userId", user_id)]).await
}

async fn exists(test: &TestInstance, user_id: &str) -> bool {
    !rows(test, "user", vec![Where::eq("id", user_id)])
        .await
        .is_empty()
}

mod profile {
    use super::*;

    #[tokio::test]
    async fn should_update_the_name_of_the_user() {
        let test = instance(|_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let changes = json!({ "name": "newName", "image": "https://example.com/image.jpg" });
        assert_eq!(
            browser.post("/update-user", changes).await.json()["status"],
            true
        );
        let session = browser.session().await;
        assert_eq!(session["user"]["name"], "newName");
        assert_eq!(session["user"]["image"], "https://example.com/image.jpg");
    }

    #[tokio::test]
    async fn should_unset_image() {
        let test = instance(|_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let image = json!({ "image": "https://example.com/image.jpg" });
        browser.post("/update-user", image).await;
        assert!(browser.session().await["user"]["image"].is_string());
        browser.post("/update-user", json!({ "image": null })).await;
        assert_eq!(browser.session().await["user"]["image"], Value::Null);
    }

    #[tokio::test]
    async fn should_change_email_only_after_confirming_both_addresses() {
        let (confirmations, verifications) = (Calls::new(), Calls::new());
        let test = instance(|options| {
            options.email_verification.send_verification_email = Some(verifications.callback());
            options.user.change_email.enabled = Some(true);
            options.user.change_email.send_change_email_confirmation =
                Some(confirmations.callback());
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        update_user(&test, user.user_id(), record! { "emailVerified" => true }).await;
        let mut browser = Browser::with(&test, user.headers);

        let body = json!({ "newEmail": "new-email@email.com" });
        browser.post("/change-email", body).await;
        assert_eq!(browser.session().await["user"]["email"], EMAIL);
        assert_eq!(confirmations.len(), 1);
        let change: ChangeEmailLink = confirmations.last();
        assert_eq!(change.link.user.email, EMAIL);
        assert_eq!(change.new_email, "new-email@email.com");
        assert!(change.link.request.is_some());

        let confirm = format!("/verify-email?token={}", change.link.token);
        assert_eq!(browser.get(&confirm).await.json()["status"], true);
        assert_eq!(verifications.len(), 1);
        assert_eq!(browser.session().await["user"]["email"], EMAIL);

        let verification: EmailLink = verifications.last();
        let verify = format!("/verify-email?token={}", verification.token);
        assert_eq!(browser.get(&verify).await.json()["status"], true);
        let session = browser.session().await;
        assert_eq!(session["user"]["email"], "new-email@email.com");
        assert_eq!(session["user"]["emailVerified"], true);
    }

    /// Replaces the password of the test user, and revokes their sessions.
    async fn change_password(test: &TestInstance, headers: &HeaderMap) -> TestResponse {
        let body = json!({
            "newPassword": "newPassword",
            "currentPassword": PASSWORD,
            "revokeOtherSessions": true,
        });
        test.post("/change-password", body).headers(headers).await
    }

    #[tokio::test]
    async fn should_update_the_password_of_the_user() {
        let test = instance(|_| {}).await;
        let headers = test.sign_in_with_test_user().await.headers;
        let changed = change_password(&test, &headers).await;
        assert!(changed.json()["token"].is_string());
        assert!(sign_in(&test, EMAIL, "newPassword").await.is_ok());
        assert_eq!(sign_in(&test, EMAIL, PASSWORD).await.status(), 401);
    }

    /// See <https://github.com/better-auth/better-auth/issues/11597>.
    mod with_revoke_other_sessions_when_a_step_fails {
        use super::*;

        struct Setup {
            test: TestInstance,
            watch: Watch,
            headers: HeaderMap,
        }

        impl Setup {
            async fn new(change: impl FnOnce(&mut BetterAuthOptions)) -> Self {
                let watch = Watch::default();
                let test = watched_instance(&watch, change).await;
                let headers = test.sign_in_with_test_user().await.headers;
                Self {
                    test,
                    watch,
                    headers,
                }
            }

            /// Changes the password while queries of a kind fail.
            async fn change_password_without(&self, action: AdapterAction, model: &'static str) {
                self.watch.fail(move |a, m| {
                    (a == action && m == model).then(|| Error::msg("database unavailable"))
                });
                assert_eq!(
                    change_password(&self.test, &self.headers).await.status(),
                    500
                );
                assert!(self.watch.count(action, model) > 0);
                self.watch.recover();
            }

            async fn assert_keeps_password(&self) {
                assert_eq!(
                    sign_in(&self.test, EMAIL, "newPassword").await.status(),
                    401
                );
                assert!(sign_in(&self.test, EMAIL, PASSWORD).await.is_ok());
            }

            async fn assert_keeps_session(&self) {
                let session = session(&self.test, &self.headers).await;
                assert_eq!(session["user"]["email"], EMAIL);
            }
        }

        #[tokio::test]
        async fn keeps_the_old_password_when_revocation_fails() {
            let setup = Setup::new(|_| {}).await;
            setup
                .change_password_without(AdapterAction::DeleteMany, "session")
                .await;
            setup.assert_keeps_password().await;
            setup.assert_keeps_session().await;
        }

        #[tokio::test]
        async fn keeps_existing_sessions_when_the_password_write_fails() {
            let setup = Setup::new(|_| {}).await;
            setup
                .change_password_without(AdapterAction::Update, "account")
                .await;
            setup.assert_keeps_session().await;
            setup.assert_keeps_password().await;
        }

        #[tokio::test]
        async fn keeps_password_and_sessions_when_the_replacement_cannot_be_created() {
            let setup = Setup::new(|_| {}).await;
            setup
                .change_password_without(AdapterAction::Create, "session")
                .await;
            setup.assert_keeps_session().await;
            setup.assert_keeps_password().await;
        }

        #[tokio::test]
        async fn keeps_the_old_password_when_storage_cannot_store_the_replacement() {
            let storage = TestStorage::new();
            let setup = Setup::new(|options| {
                options.secondary_storage = Some(Arc::new(storage.clone()));
            })
            .await;
            storage.full.store(true, Ordering::Relaxed);
            assert_eq!(
                change_password(&setup.test, &setup.headers).await.status(),
                500
            );
            storage.full.store(false, Ordering::Relaxed);
            setup.assert_keeps_password().await;
        }

        #[tokio::test]
        async fn does_not_cache_the_replacement_session_when_the_transaction_fails() {
            let storage = TestStorage::new();
            let setup = Setup::new(|options| {
                options.secondary_storage = Some(Arc::new(storage.clone()));
                options.session.store_session_in_database = Some(true);
            })
            .await;
            *setup.watch.transactions.lock().unwrap() = Transactions::Fail("commit failed");
            let before = storage.keys();
            assert_eq!(
                change_password(&setup.test, &setup.headers).await.status(),
                500
            );
            assert_eq!(storage.keys(), before);
        }
    }

    #[tokio::test]
    async fn should_update_updated_at_of_the_account_when_changing_password() {
        let test = instance(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let updated_at = async || {
            let accounts = owned(&test, "account", user.user_id()).await;
            assert_eq!(accounts.len(), 1);
            match accounts[0]["updatedAt"] {
                DbValue::Date(at) => at,
                ref other => panic!("not a date: {other:?}"),
            }
        };
        let before = updated_at().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(change_password(&test, &user.headers).await.is_ok());
        assert!(updated_at().await > before);
    }

    #[tokio::test]
    async fn should_not_update_password_if_current_password_is_wrong() {
        let test = instance(|_| {}).await;
        let headers = test.sign_in_with_test_user().await.headers;
        let body = json!({ "newPassword": "newPassword", "currentPassword": "wrongPassword" });
        let response = test.post("/change-password", body).headers(&headers).await;
        assert_eq!(response.status(), 400);
        assert_eq!(response.code(), "INVALID_PASSWORD");
        assert_eq!(sign_in(&test, EMAIL, "newPassword").await.status(), 401);
    }

    #[tokio::test]
    async fn should_revoke_other_sessions() {
        let test = instance(|_| {}).await;
        let headers = test.sign_in_with_test_user().await.headers;
        let response = change_password(&test, &headers).await;
        let mut new_headers = HeaderMap::new();
        cookie_setter(&mut new_headers, &response);
        assert_ne!(new_headers["cookie"], headers["cookie"]);
        assert_eq!(session(&test, &headers).await, Value::Null);
        assert_eq!(session(&test, &new_headers).await["user"]["email"], EMAIL);
    }

    /// See <https://github.com/better-auth/better-auth/pull/10390#discussion_r3585595438>.
    #[tokio::test]
    async fn should_preserve_the_replacement_session_in_secondary_storage() {
        let storage = TestStorage::new();
        let test = instance(|options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        let changed = change_password(&test, &user.headers).await;
        let token = changed.json()["token"].clone();
        assert!(token.is_string());
        assert_eq!(session(&test, &user.headers).await, Value::Null);

        let mut headers = HeaderMap::new();
        cookie_setter(&mut headers, &changed);
        let replacement = session(&test, &headers).await;
        assert_eq!(replacement["user"]["id"], user.user_id());
        assert_eq!(replacement["session"]["token"], token);

        let active = storage
            .value(&format!("active-sessions-{}", user.user_id()))
            .unwrap();
        let active: Vec<Value> = serde_json::from_str(&active).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0]["token"], token);
    }

    #[tokio::test]
    async fn should_not_pass_defaults() {
        let test = instance(|options| {
            let fields = &mut options.user.model.additional_fields;
            let field = DBFieldAttribute::string().default_value("default");
            fields.insert("newField".into(), field);
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        assert_eq!(user.user()["newField"], "default");
        update_user(&test, user.user_id(), record! { "newField" => "new" }).await;
        let mut browser = Browser::with(&test, user.headers);
        browser
            .post("/update-user", json!({ "name": "newName" }))
            .await;
        let session = browser.session().await;
        assert_eq!(session["user"]["name"], "newName");
        assert_eq!(session["user"]["newField"], "new");
    }

    #[tokio::test]
    async fn should_propagate_updates_across_sessions_when_secondary_storage_is_enabled() {
        let test = instance(|options| {
            options.secondary_storage = Some(Arc::new(TestStorage::new()));
        })
        .await;
        let mut first = Browser::signed_in(&test).await;
        let mut second = Browser::signed_in(&test).await;
        first
            .post("/update-user", json!({ "name": "updatedName" }))
            .await;
        for browser in [&mut second, &mut first] {
            assert_eq!(browser.session().await["user"]["name"], "updatedName");
        }
    }

    #[tokio::test]
    async fn should_write_a_session_to_secondary_storage_only_once_during_update_user() {
        let storage = TestStorage::new();
        let test = instance(|options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
        })
        .await;
        storage.clear();
        let user = test.sign_in_with_test_user().await;
        let token = user.token().to_owned();
        assert!(storage.value(&token).is_some());
        storage.ttls.clear();
        let input = ApiInput::new()
            .body(json!({ "name": "updatedName" }))
            .headers(user.headers);
        test.call("updateUser", input).await.unwrap();
        let writes = storage
            .ttls
            .all()
            .into_iter()
            .filter(|(key, _)| *key == token);
        assert_eq!(writes.count(), 1);
    }

    #[tokio::test]
    async fn should_not_allow_updating_additional_fields_that_are_not_input() {
        let test = instance(|options| {
            let field = DBFieldAttribute::string()
                .default_value("default")
                .input(false);
            options
                .user
                .model
                .additional_fields
                .insert("newField".into(), field);
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        let response = browser
            .post("/update-user", json!({ "newField": "new" }))
            .await;
        assert_eq!(response.status(), 400);
        assert_eq!(
            response.json()["message"],
            "newField is not allowed to be set"
        );
    }
}

mod delete_user {
    use super::*;

    async fn deletable(change: impl FnOnce(&mut BetterAuthOptions)) -> TestInstance {
        instance(|options| {
            options.user.delete_user.enabled = Some(true);
            change(options);
        })
        .await
    }

    #[tokio::test]
    async fn should_not_delete_user_if_delete_user_is_disabled() {
        let test = deletable(|options| options.user.delete_user.enabled = Some(false)).await;
        let mut browser = Browser::signed_in(&test).await;
        assert_eq!(browser.post("/delete-user", json!({})).await.status(), 404);
        assert_eq!(browser.session().await["user"]["email"], EMAIL);
    }

    #[tokio::test]
    async fn should_delete_the_user_with_a_fresh_session() {
        let test = deletable(|options| options.session.fresh_age = Some(1000)).await;
        let headers = test.sign_in_with_test_user().await.headers;
        let response = test.post("/delete-user", json!({})).headers(&headers).await;
        assert_eq!(response.json()["success"], true);
        assert_eq!(session(&test, &headers).await, Value::Null);
    }

    /// See <https://github.com/better-auth/better-auth/issues/8173>.
    #[tokio::test]
    async fn should_require_password_when_session_is_no_longer_fresh() {
        let test = deletable(|options| options.session.fresh_age = Some(1)).await;
        let headers = test.sign_in_with_test_user().await.headers;
        pass(&test, 5).await;
        let response = test.post("/delete-user", json!({})).headers(&headers).await;
        assert_eq!(response.status(), 400);
        assert_eq!(response.code(), "SESSION_EXPIRED");
    }

    #[tokio::test]
    async fn should_delete_every_session_from_deleted_user() {
        let storage = TestStorage::new();
        let test = deletable(|options| {
            options.secondary_storage = Some(Arc::new(storage.clone()));
        })
        .await;
        // Signing up already created one session.
        let user = test.sign_in_with_test_user().await;
        let id = user.user_id();
        let active = storage.value(&format!("active-sessions-{id}")).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<Value>>(&active).unwrap().len(),
            2
        );
        test.post("/delete-user", json!({}))
            .headers(&user.headers)
            .await;
        // What remains is when the sessions were revoked.
        assert_eq!(storage.keys(), [format!("revoked-sessions-before-{id}")]);
    }

    /// Sends the links for deleting the account.
    async fn with_links(
        change: impl FnOnce(&mut BetterAuthOptions),
    ) -> (TestInstance, Calls<EmailLink>) {
        let links = Calls::new();
        let test = deletable(|options| {
            options.user.delete_user.send_delete_account_verification = Some(links.callback());
            change(options);
        })
        .await;
        (test, links)
    }

    #[tokio::test]
    async fn should_delete_with_verification_flow_and_password() {
        let (test, links) = with_links(|_| {}).await;
        let headers = test.sign_in_with_test_user().await.headers;
        let body = json!({ "password": PASSWORD });
        let response = test.post("/delete-user", body).headers(&headers).await;
        assert_eq!(response.json()["success"], true);
        let token = links.last().token;
        assert_eq!(token.len(), 32);
        assert_eq!(session(&test, &headers).await["user"]["email"], EMAIL);
        let body = json!({ "token": token });
        let response = test.post("/delete-user", body).headers(&headers).await;
        assert_eq!(response.json()["success"], true);
        assert_eq!(session(&test, &headers).await, Value::Null);
    }

    /// See <https://github.com/better-auth/better-auth/issues/12132>.
    #[tokio::test]
    async fn stops_serving_the_cached_session_after_deleting_with_a_token() {
        let (test, links) =
            with_links(|options| options.session.cookie_cache.enabled = Some(true)).await;
        let mut browser = Browser::signed_in(&test).await;
        assert!(browser.cookie("better-auth.session_data").is_some());
        browser.post("/delete-user", json!({})).await;
        browser
            .post("/delete-user", json!({ "token": links.last().token }))
            .await;
        assert_eq!(browser.session().await, Value::Null);
    }

    /// Of two requests with the same token, one deletes the account and the
    /// other finds the token used. The hooks run once.
    #[tokio::test]
    async fn should_delete_only_once_when_the_same_token_is_used_concurrently() {
        let (before, after) = (Calls::new(), Calls::new());
        let (test, links) = with_links(|options| {
            let before = before.clone();
            // Widens the race, so that both requests look the token up before
            // one is done.
            let wait = move |event: UserEvent| {
                before.push(event);
                async {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Ok(())
                }
            };
            options.user.delete_user.before_delete = Some(AsyncCallback::from_async(wait));
            options.user.delete_user.after_delete = Some(after.callback());
        })
        .await;
        let headers = test.sign_in_with_test_user().await.headers;
        let body = json!({ "password": PASSWORD });
        assert!(
            test.post("/delete-user", body)
                .headers(&headers)
                .await
                .is_ok()
        );
        let token = links.last().token;
        let delete = || async {
            let body = json!({ "token": token });
            test.post("/delete-user", body)
                .headers(&headers)
                .await
                .is_ok()
        };
        let (first, second) = tokio::join!(delete(), delete());
        assert_ne!(first, second);
        assert_eq!((before.len(), after.len()), (1, 1));
        let identifier = Where::eq("identifier", format!("delete-account-{token}"));
        assert!(
            rows(&test, "verification", vec![identifier])
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn should_ignore_cookie_cache_for_sensitive_operations_like_change_password() {
        let test = instance(|options| {
            options.session.cookie_cache.enabled = Some(true);
            options.session.cookie_cache.max_age = Some(60);
        })
        .await;
        let headers = test.sign_in_with_test_user().await.headers;
        assert_eq!(session(&test, &headers).await["user"]["email"], EMAIL);
        let body = json!({
            "newPassword": "newSecurePassword123",
            "currentPassword": PASSWORD,
            "revokeOtherSessions": true,
        });
        let response = test.post("/change-password", body).headers(&headers).await;
        assert!(response.is_ok());
        assert_eq!(session(&test, &headers).await, Value::Null);
    }

    #[tokio::test]
    async fn rejects_the_callback_when_the_backing_session_was_revoked() {
        let (test, links) = with_links(|options| {
            options.session.cookie_cache.enabled = Some(true);
            options.session.cookie_cache.max_age = Some(60);
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        let token = browser.session().await["session"]["token"].clone();
        browser
            .post("/delete-user", json!({ "password": PASSWORD }))
            .await;
        let link = links.last();
        assert_eq!(link.token.len(), 32);

        // The cookie still has the session after its row is gone.
        let backing = Where::eq("token", token.as_str().unwrap());
        test.db()
            .await
            .delete(WhereArgs::new("session", vec![backing]))
            .await
            .unwrap();
        assert!(browser.cookie("better-auth.session_data").is_some());
        let response = browser
            .get(&format!("/delete-user/callback?token={}", link.token))
            .await;
        assert_eq!(response.status(), 404);
        assert_eq!(
            rows(&test, "user", vec![Where::eq("email", EMAIL)])
                .await
                .len(),
            1
        );
    }

    /// See <https://github.com/better-auth/better-auth/issues/11667>.
    mod when_a_database_statement_fails {
        use super::*;

        struct Outcome {
            response: TestResponse,
            exists: bool,
            /// The sessions before and after.
            sessions: (usize, usize),
            accounts: usize,
        }

        async fn delete_user_without(failing: Option<(AdapterAction, &'static str)>) -> Outcome {
            let watch = Watch::default();
            let test = watched_instance(&watch, |options| {
                options.user.delete_user.enabled = Some(true);
            })
            .await;
            let user = test.sign_in_with_test_user().await;
            let id = user.user_id();
            let before = owned(&test, "session", id).await.len();
            assert!(before > 0);
            if let Some((action, model)) = failing {
                watch.queries.clear();
                watch.fail(move |a, m| {
                    let fails = (a, m) == (action, model);
                    fails.then(|| Error::msg("database statement timed out"))
                });
            }
            let response = test
                .post("/delete-user", json!({}))
                .headers(&user.headers)
                .await;
            if let Some((action, model)) = failing {
                assert!(watch.count(action, model) > 0);
            }
            watch.recover();
            Outcome {
                response,
                exists: exists(&test, id).await,
                sessions: (before, owned(&test, "session", id).await.len()),
                accounts: owned(&test, "account", id).await.len(),
            }
        }

        #[track_caller]
        fn assert_nothing_deleted(outcome: &Outcome) {
            assert_eq!(outcome.response.status(), 500);
            assert!(outcome.exists);
            assert_eq!(outcome.sessions.0, outcome.sessions.1);
            assert_eq!(outcome.accounts, 1);
        }

        #[tokio::test]
        async fn fails_and_deletes_nothing_when_the_user_lookup_fails() {
            let outcome = delete_user_without(Some((AdapterAction::FindOne, "user"))).await;
            assert_nothing_deleted(&outcome);
        }

        #[tokio::test]
        async fn fails_and_deletes_nothing_when_the_account_lookup_fails() {
            let outcome = delete_user_without(Some((AdapterAction::FindMany, "account"))).await;
            assert_nothing_deleted(&outcome);
        }

        #[tokio::test]
        async fn keeps_the_sessions_and_accounts_when_the_user_delete_fails() {
            let outcome = delete_user_without(Some((AdapterAction::DeleteMany, "user"))).await;
            assert_nothing_deleted(&outcome);
        }

        #[tokio::test]
        async fn deletes_the_user_sessions_and_accounts_when_every_statement_succeeds() {
            let outcome = delete_user_without(None).await;
            let body = json!({ "success": true, "message": "User deleted" });
            assert_eq!(outcome.response.json(), body);
            assert!(!outcome.exists);
            assert_eq!(outcome.sessions.1, 0);
            assert_eq!(outcome.accounts, 0);
        }
    }

    /// Checks that deleting fails, and that nothing is lost.
    async fn assert_fails_to_delete(test: &TestInstance, user: &SignedIn) {
        let response = test
            .post("/delete-user", json!({}))
            .headers(&user.headers)
            .await;
        assert_eq!(response.code(), "FAILED_TO_DELETE_USER");
        assert!(exists(test, user.user_id()).await);
        assert_eq!(owned(test, "account", user.user_id()).await.len(), 1);
        assert_eq!(
            session(test, &user.headers).await["user"]["id"],
            user.user_id()
        );
    }

    /// See <https://github.com/better-auth/better-auth/issues/11667>.
    #[tokio::test]
    async fn fails_and_keeps_everything_when_a_hook_vetoes_it() {
        let deleted = Calls::new();
        let test = deletable(|options| {
            options.user.delete_user.after_delete = Some(deleted.callback());
            let veto = |_: HookData| async { Ok(HookDecision::Cancel) };
            options.database_hooks.user.delete.before = Some(AsyncCallback::from_async(veto));
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        assert_fails_to_delete(&test, &user).await;
        assert!(deleted.is_empty());
    }

    /// See <https://github.com/better-auth/better-auth/issues/11667>.
    #[tokio::test]
    async fn fails_and_keeps_everything_when_the_database_skips_the_delete() {
        let test = deletable(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let trigger = r#"create trigger keep_user before delete on "user"
            begin select raise(ignore); end"#;
        test.sqlite
            .as_ref()
            .unwrap()
            .execute_batch(trigger)
            .await
            .unwrap();
        assert_fails_to_delete(&test, &user).await;
    }
}

mod change_email {
    use super::*;

    async fn change_email(test: &TestInstance, headers: &HeaderMap, body: Value) -> TestResponse {
        test.post("/change-email", body).headers(headers).await
    }

    async fn changeable(change: impl FnOnce(&mut BetterAuthOptions)) -> TestInstance {
        instance(|options| {
            options.user.change_email.enabled = Some(true);
            change(options);
        })
        .await
    }

    async fn protected() -> TestInstance {
        changeable(|options| {
            options.email_verification.send_verification_email = Some(Calls::new().callback());
        })
        .await
    }

    #[tokio::test]
    async fn should_return_200_when_target_email_already_exists() {
        let test = protected().await;
        Browser::new(&test)
            .sign_up("other-user@test.com", "Other User")
            .await;
        let headers = test.sign_in_with_test_user().await.headers;
        let body = json!({ "newEmail": "other-user@test.com" });
        let response = change_email(&test, &headers, body).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.json()["status"], true);
    }

    #[tokio::test]
    async fn should_not_change_the_email_of_the_user() {
        let test = protected().await;
        Browser::new(&test)
            .sign_up("other-user@test.com", "Other User")
            .await;
        let headers = test.sign_in_with_test_user().await.headers;
        change_email(
            &test,
            &headers,
            json!({ "newEmail": "other-user@test.com" }),
        )
        .await;
        assert_eq!(session(&test, &headers).await["user"]["email"], EMAIL);
    }

    #[tokio::test]
    async fn should_return_the_same_error_for_any_email_without_send_verification_email() {
        let test = changeable(|_| {}).await;
        Browser::new(&test)
            .sign_up("existing-no-verif@test.com", "Existing User")
            .await;
        let headers = test.sign_in_with_test_user().await.headers;
        let existing = json!({ "newEmail": "existing-no-verif@test.com" });
        let existing = change_email(&test, &headers, existing).await;
        let missing = json!({ "newEmail": "does-not-exist@test.com" });
        let missing = change_email(&test, &headers, missing).await;
        assert_eq!((existing.status(), missing.status()), (400, 400));
        assert_eq!(existing.json(), missing.json());
    }

    #[tokio::test]
    async fn preserves_a_callback_url_that_carries_its_own_query_string() {
        let confirmations: Calls<ChangeEmailLink> = Calls::new();
        let test = changeable(|options| {
            options.email_verification.send_verification_email = Some(Calls::new().callback());
            options.user.change_email.send_change_email_confirmation =
                Some(confirmations.callback());
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        update_user(&test, user.user_id(), record! { "emailVerified" => true }).await;
        let callback = "/dashboard?tab=settings&from=email";
        let body = json!({ "newEmail": "new-email@email.com", "callbackURL": callback });
        change_email(&test, &user.headers, body).await;
        assert_eq!(confirmations.len(), 1);
        let url = confirmations.last().link.url;
        assert_eq!(query_of(&url, "callbackURL").as_deref(), Some(callback));
        assert_eq!(query_of(&url, "from"), None);
    }

    /// The confirmation leads to a second email, which could not be sent. So
    /// the request fails instead of returning a misleading success.
    #[tokio::test]
    async fn returns_400_when_send_verification_email_is_not_configured() {
        let test = changeable(|options| {
            options.user.change_email.send_change_email_confirmation =
                Some(Calls::new().callback());
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        update_user(&test, user.user_id(), record! { "emailVerified" => true }).await;
        let body = json!({ "newEmail": "unreachable@email.com" });
        assert_eq!(change_email(&test, &user.headers, body).await.status(), 400);
    }

    #[tokio::test]
    async fn keeps_one_credential_account_when_the_user_changes_their_sign_in_email() {
        let test = changeable(|options| {
            options.user.change_email.update_email_without_verification = Some(true);
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        let id = user.user_id();
        let before = owned(&test, "account", id).await;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0]["providerId"].as_str(), Some("credential"));
        assert_eq!(before[0]["accountId"].as_str(), Some(id));

        let changed = "changed-credential-email@example.com";
        let response = change_email(&test, &user.headers, json!({ "newEmail": changed })).await;
        assert_eq!(response.json()["status"], true);
        assert_eq!(sign_in(&test, EMAIL, PASSWORD).await.status(), 401);
        assert_eq!(
            sign_in(&test, changed, PASSWORD).await.json()["user"]["id"],
            id
        );

        let after = owned(&test, "account", id).await;
        assert_eq!(after.len(), 1);
        for column in ["id", "providerId", "accountId"] {
            assert_eq!(after[0][column], before[0][column]);
        }
    }

    mod token_binding {
        use super::*;

        struct Setup {
            test: TestInstance,
            links: Calls<EmailLink>,
        }

        impl Setup {
            async fn new() -> Self {
                let links = Calls::new();
                let test = empty_instance(|options| {
                    options.user.change_email.enabled = Some(true);
                    options.email_verification.send_verification_email = Some(links.callback());
                })
                .await;
                Self { test, links }
            }

            /// Returns the headers and id of the new user.
            async fn sign_up(&self, email: &str) -> (HeaderMap, String) {
                let mut browser = Browser::new(&self.test);
                let user = browser.sign_up(email, "user").await.json();
                (
                    browser.headers,
                    user["user"]["id"].as_str().unwrap().to_owned(),
                )
            }

            async fn request_change(&self, headers: &HeaderMap, new_email: &str) -> String {
                self.links.clear();
                let body = json!({ "newEmail": new_email });
                let response = change_email(&self.test, headers, body).await;
                assert_eq!(response.json()["status"], true);
                assert_eq!(self.links.last().user.email, new_email);
                self.links.last().token
            }

            async fn verify(&self, token: &str) -> TestResponse {
                self.test.get("/verify-email").query("token", token).await
            }

            async fn email_of(&self, id: &str) -> String {
                let user = rows(&self.test, "user", vec![Where::eq("id", id)]).await;
                user[0]["email"].as_str().unwrap().to_owned()
            }
        }

        #[tokio::test]
        async fn does_not_let_a_stale_token_act_on_a_later_owner_of_the_old_address() {
            let setup = Setup::new().await;
            let (headers, original) = setup.sign_up("original@example.com").await;
            let first = setup
                .request_change(&headers, "first-new@example.com")
                .await;
            let second = setup
                .request_change(&headers, "second-new@example.com")
                .await;
            assert_eq!(setup.verify(&second).await.json()["status"], true);
            assert_eq!(setup.email_of(&original).await, "second-new@example.com");

            let (_, current) = setup.sign_up("original@example.com").await;
            let response = setup.verify(&first).await;
            assert_eq!(response.status(), 401);
            assert_eq!(response.set_cookie(), "");
            assert_eq!(setup.email_of(&current).await, "original@example.com");
            assert_eq!(setup.email_of(&original).await, "second-new@example.com");
        }

        #[tokio::test]
        async fn rejects_a_token_once_the_email_of_the_account_has_changed() {
            let setup = Setup::new().await;
            let (headers, user) = setup.sign_up("start@example.com").await;
            let first = setup.request_change(&headers, "first@example.com").await;
            let second = setup.request_change(&headers, "second@example.com").await;
            assert_eq!(setup.verify(&second).await.json()["status"], true);
            assert_eq!(setup.email_of(&user).await, "second@example.com");
            assert_eq!(setup.verify(&first).await.status(), 401);
            assert_eq!(setup.email_of(&user).await, "second@example.com");
        }

        #[tokio::test]
        async fn rejects_a_token_on_second_use() {
            let setup = Setup::new().await;
            let (headers, _) = setup.sign_up("once@example.com").await;
            let token = setup.request_change(&headers, "once-new@example.com").await;
            assert_eq!(setup.verify(&token).await.json()["status"], true);
            assert_eq!(setup.verify(&token).await.status(), 401);
        }

        #[tokio::test]
        async fn completes_a_change_without_an_active_session_but_does_not_sign_in() {
            let setup = Setup::new().await;
            let (headers, user) = setup.sign_up("legit@example.com").await;
            let token = setup
                .request_change(&headers, "legit-new@example.com")
                .await;
            let mut fresh = Browser::new(&setup.test);
            let response = fresh.get(&format!("/verify-email?token={token}")).await;
            assert_eq!(response.json()["status"], true);
            assert_eq!(setup.email_of(&user).await, "legit-new@example.com");
            assert_eq!(fresh.session().await, Value::Null);
        }

        #[tokio::test]
        async fn rejects_a_token_redeemed_by_a_different_signed_in_user() {
            let setup = Setup::new().await;
            let (headers, owner) = setup.sign_up("owner@example.com").await;
            let (other, _) = setup.sign_up("other@example.com").await;
            let token = setup
                .request_change(&headers, "owner-new@example.com")
                .await;
            let path = format!("/verify-email?token={token}");
            let response = Browser::with(&setup.test, other).get(&path).await;
            assert_eq!(response.status(), 401);
            assert_eq!(setup.email_of(&owner).await, "owner@example.com");
        }
    }
}

mod set_password {
    use super::*;

    #[tokio::test]
    async fn sets_the_password_on_the_existing_passwordless_credential_account() {
        let test = instance(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let context = test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let account = adapter
            .find_credential_account(user.user_id())
            .await
            .unwrap()
            .unwrap();
        let no_password = record! { "password" => DbValue::Null };
        adapter
            .update_account(&account.id, no_password)
            .await
            .unwrap();

        let input = ApiInput::new().body(json!({ "newPassword": "new-password" }));
        let input = input.headers(user.headers.clone());
        let set = test.call("setPassword", input).await.unwrap();
        assert_eq!(set.json()["status"], true);

        let accounts = owned(&test, "account", user.user_id()).await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0]["providerId"].as_str(), Some("credential"));
        assert!(sign_in(&test, EMAIL, "new-password").await.is_ok());
    }
}

/// See <https://github.com/better-auth/better-auth/issues/11323>.
mod password_length_on_verify_only_fields {
    use super::*;

    /// Checks that an endpoint rejects a long password before hashing.
    async fn assert_rejected(endpoint: &str, body: Value) {
        let (password, hashed) = recorded_password();
        let test = instance(|options| {
            options.user.delete_user.enabled = Some(true);
            options.email_and_password.password = password;
        })
        .await;
        let headers = test.sign_in_with_test_user().await.headers;
        hashed.clear();
        let input = ApiInput::new().body(body).headers(headers);
        let error = api_error(test.call(endpoint, input).await);
        assert_eq!(error.status, 400);
        assert_eq!(error.code(), Some("PASSWORD_TOO_LONG"));
        assert!(hashed.is_empty());
    }

    #[tokio::test]
    async fn change_password_should_reject_a_current_password_that_is_too_long() {
        let body = json!({ "newPassword": "newPassword123", "currentPassword": "x".repeat(129) });
        assert_rejected("changePassword", body).await;
    }

    #[tokio::test]
    async fn delete_user_should_reject_a_password_that_is_too_long() {
        assert_rejected("deleteUser", json!({ "password": "x".repeat(129) })).await;
    }
}

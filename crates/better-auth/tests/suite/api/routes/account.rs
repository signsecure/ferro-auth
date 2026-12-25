//! Ported from `api/routes/account.test.ts`.
//!
//! The generic OAuth plugin is not part of this crate, so a provider with
//! another id stands in for it.

use std::sync::{Arc, Mutex};

use better_auth::BASE_ERROR_CODES;
use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::cookies::{parse_cookies, secret_key, set_request_cookie};
use better_auth::test_utils::{SignedIn, TestInstance, TestResponse};
use better_auth_core::db::adapter::{AdapterAction, Where, WhereArgs};
use better_auth_core::db::{DBFieldAttribute, DbRecord, DbValue};
use better_auth_core::error::RawError;
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, CookieCacheStrategy, PluginInit, RefreshCacheOption, SecretConfig,
    StoreStateStrategy, ValidateUserInfoAction, ValidateUserInfoMethod, ValidateUserInfoParams,
    ValidateUserInfoRejection, VersionedSecret,
};
use better_auth_crypto::{symmetric_decode_jwt, symmetric_encode_jwt};
use better_auth_oauth2::{OAuth2Tokens, OAuth2UserInfo, ProviderOptions, ProviderUserInfo};
use better_auth_social_providers::providers::{Cognito, CognitoOptions};
use better_auth_social_providers::{ProviderBridge, ProviderEndpoints};
use chrono::{Duration, Utc};
use http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::common::{
    Altered, Browser, Calls, MockServer, SigningKey, TestPlugin, Watch, api_error, assert_matches,
    create_account, create_user, credentials, github, google, google_claims, instance, options,
    pass, pass_in_cookie_cache, query_of, revoke_session, rows, stateless_instance, trusting,
    update_user, watched_instance, with_id_tokens, with_profile,
};

const EMAIL: &str = "test@test.com";
const ACCOUNT_COOKIE: &str = "better-auth.account_data";

/// An instance with Google, whose tokens come from the server.
async fn with_google(
    provider: impl FnOnce(&mut ProviderOptions),
    change: impl FnOnce(&mut BetterAuthOptions),
) -> (TestInstance, MockServer) {
    let server = MockServer::start().await;
    let test = instance(|options| {
        options.social_providers = vec![google(&server, |google| provider(&mut google.provider))];
        change(options);
    })
    .await;
    (test, server)
}

fn any_email(options: &mut BetterAuthOptions) {
    options.account.account_linking.allow_different_emails = Some(true);
}

fn store_cookie(options: &mut BetterAuthOptions) {
    options.account.store_account_cookie = Some(true);
}

/// What Google says about a user.
fn profile(sub: &str, email: &str) -> Option<Value> {
    let user = json!({ "name": "Provider User", "email": email, "email_verified": true });
    Some(json!({ "user": user, "data": { "sub": sub } }))
}

async fn accounts(test: &TestInstance, user_id: &str) -> Vec<DbRecord> {
    rows(test, "account", vec![Where::eq("userId", user_id)]).await
}

async fn google_accounts(test: &TestInstance) -> Vec<DbRecord> {
    rows(test, "account", vec![Where::eq("providerId", "google")]).await
}

fn json_of(row: DbRecord) -> Value {
    DbValue::Object(row).into()
}

/// The id of the listed account with a provider.
async fn listed(browser: &mut Browser<'_>, provider: &str) -> Value {
    let accounts = browser.get("/list-accounts").await.json();
    let mut accounts = accounts.as_array().unwrap().iter();
    accounts
        .find(|account| account["providerId"] == provider)
        .unwrap()
        .clone()
}

/// Asks for the access token of an account, or of the one in the cookie.
async fn access_token(browser: &mut Browser<'_>, account_id: Option<&str>) -> TestResponse {
    browser
        .post("/get-access-token", selector(account_id))
        .await
}

fn selector(account_id: Option<&str>) -> Value {
    match account_id {
        Some(id) => json!({ "accountId": id }),
        None => json!({ "useAccountCookie": true }),
    }
}

async fn account_info(browser: &mut Browser<'_>, account_id: &str) -> TestResponse {
    browser
        .get(&format!("/account-info?accountId={account_id}"))
        .await
}

#[track_caller]
fn assert_error(response: &TestResponse, status: u16, error: RawError) {
    assert_eq!(response.status(), status, "{}", response.text());
    assert_matches(
        &response.json(),
        &json!({ "code": error.code, "message": error.message }),
    );
}

mod linking {
    use super::*;

    #[tokio::test]
    async fn should_list_all_accounts() {
        let (test, _) = with_google(|_| {}, |_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let accounts = browser.get("/list-accounts").await.json();
        assert_eq!(accounts.as_array().unwrap().len(), 1);
    }

    /// Starts to link Google. Returns the state, what is stored with it, and
    /// a browser that only has the cookie of the state.
    async fn start<'a>(
        test: &'a TestInstance,
        user: &SignedIn,
    ) -> (TestResponse, String, Value, Browser<'a>) {
        let mut browser = Browser::with(test, user.headers.clone());
        let body = json!({ "provider": "google", "callbackURL": "/callback" });
        let response = browser.post("/link-social", body).await;
        let state = query_of(response.json()["url"].as_str().unwrap(), "state").unwrap();
        let context = test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let identifier = format!("auth-state:{state}");
        let stored = adapter
            .find_verification_value(&identifier)
            .await
            .unwrap()
            .unwrap();
        let mut headers = HeaderMap::new();
        let cookie = browser.cookie("better-auth.state").unwrap();
        set_request_cookie(&mut headers, "better-auth.state", &cookie);
        let stored = serde_json::from_str(&stored.value).unwrap();
        (response, identifier, stored, Browser::with(test, headers))
    }

    #[tokio::test]
    async fn does_not_link_when_the_initiating_session_was_revoked_during_the_redirect() {
        let (test, server) = with_google(|_| {}, any_email).await;
        let user = test.sign_in_with_test_user().await;
        let (response, _, stored, mut browser) = start(&test, &user).await;
        assert!(!stored.to_string().contains(user.token()));
        let token = stored["link"]["encryptedSessionToken"].as_str().unwrap();
        // It is bound to its purpose, so nothing else can decrypt it.
        let context = test.auth.context().await.unwrap();
        assert!(better_auth_crypto::symmetric_decrypt(&secret_key(&context), token).is_err());

        revoke_session(&test, user.token()).await;
        server.sign_in_as("new-provider@example.com");
        browser.callback("google", &response).await;
        assert_eq!(accounts(&test, user.user_id()).await.len(), 1);
    }

    #[tokio::test]
    async fn links_a_provider_when_the_state_carries_no_initiating_session_token() {
        let (test, server) = with_google(|_| {}, any_email).await;
        let user = test.sign_in_with_test_user().await;
        let (response, identifier, mut stored, mut browser) = start(&test, &user).await;
        // As if the redirect started before the token was recorded.
        let link = stored["link"].as_object_mut().unwrap();
        link.shift_remove("encryptedSessionToken").unwrap();
        let context = test.auth.context().await.unwrap();
        let adapter = context.require_internal_adapter().unwrap();
        let changes = record! { "value" => stored.to_string() };
        adapter
            .update_verification_by_identifier(&identifier, changes)
            .await
            .unwrap();

        server.sign_in_as("no-session-token@example.com");
        browser.callback("google", &response).await;
        assert_eq!(accounts(&test, user.user_id()).await.len(), 2);
    }

    #[tokio::test]
    async fn rejects_social_link_initiation_from_a_revoked_cached_session() {
        let (test, _) = with_google(|_| {}, cached).await;
        let mut browser = Browser::signed_in(&test).await;
        let session = browser.session().await;
        revoke_session(&test, session["session"]["token"].as_str().unwrap()).await;
        let body = json!({ "provider": "google", "callbackURL": "/callback" });
        assert_eq!(browser.post("/link-social", body).await.status(), 401);
    }

    fn cached(options: &mut BetterAuthOptions) {
        options.session.cookie_cache.enabled = Some(true);
        options.session.cookie_cache.max_age = Some(60);
        any_email(options);
    }

    /// Links an ID token. Returns the status, and the number of accounts.
    async fn link_with_id_token(revoke_source: bool) -> (u16, usize) {
        let accept = |google: &mut ProviderOptions| {
            with_id_tokens(google, true);
            with_profile(
                google,
                profile("direct-link-provider-user", "provider@example.com"),
            );
        };
        let (test, _) = with_google(accept, cached).await;
        let mut browser = Browser::signed_in(&test).await;
        let session = browser.session().await;
        if revoke_source {
            revoke_session(&test, session["session"]["token"].as_str().unwrap()).await;
        }
        let response = browser
            .post("/link-social", id_token("valid-id-token"))
            .await;
        let user_id = session["user"]["id"].as_str().unwrap();
        (response.status(), accounts(&test, user_id).await.len())
    }

    #[tokio::test]
    async fn links_an_id_token_with_a_live_session() {
        assert_eq!(link_with_id_token(false).await, (200, 2));
    }

    #[tokio::test]
    async fn refuses_to_link_an_id_token_from_a_revoked_cached_session() {
        assert_eq!(link_with_id_token(true).await, (401, 1));
    }

    /// The keys of a running instance cannot be changed here. A second one
    /// with the same database has the new keys.
    #[tokio::test]
    async fn links_a_provider_after_the_oauth_link_token_key_rotates() {
        let (server, watch) = (MockServer::start().await, Watch::default());
        let database = watch.sqlite(&options(|_| {})).await;
        let configure = |options: &mut BetterAuthOptions| {
            options.database = Some(database.clone());
            options.social_providers = vec![google(&server, |_| {})];
            options.secrets = Some(vec![VersionedSecret {
                version: 1,
                value: "old-link-secret-at-least-32-characters".into(),
            }]);
            any_email(options);
        };
        let test = instance(configure).await;
        let user = test.sign_in_with_test_user().await;
        let (response, _, stored, browser) = start(&test, &user).await;
        let token = stored["link"]["encryptedSessionToken"].as_str().unwrap();
        assert!(token.starts_with("$ba$1$"), "{token}");

        let rotated = crate::common::empty_instance(|options| {
            configure(options);
            let rotate = |_: &better_auth_core::types::AuthContext| {
                Ok(PluginInit {
                    context: Some(Box::new(|context| {
                        let config: &mut SecretConfig = context.secret_config.as_mut().unwrap();
                        config
                            .keys
                            .insert(2, "new-link-secret-at-least-32-characters".into());
                        config.current_version = 2;
                    })),
                    options: None,
                })
            };
            options
                .plugins
                .push(TestPlugin::new("rotation").init(rotate).build());
        })
        .await;
        server.sign_in_as("rotated-provider@example.com");
        Browser::with(&rotated, browser.headers)
            .callback("google", &response)
            .await;
        assert_eq!(accounts(&test, user.user_id()).await.len(), 2);
    }

    #[tokio::test]
    async fn should_link_first_account() {
        let (test, server) = with_google(|_| {}, |_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let body = json!({ "provider": "google", "callbackURL": "/callback" });
        let response = browser.post("/link-social", body).await;
        assert!(
            response.json()["url"]
                .as_str()
                .unwrap()
                .contains("google.com")
        );
        assert_eq!(response.json()["redirect"], true);
        server.sign_in_as(EMAIL);
        let response = browser.callback("google", &response).await;
        assert_eq!(response.location(), "/callback");
        let accounts = browser.get("/list-accounts").await.json();
        assert_eq!(accounts.as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn should_encrypt_access_token_and_refresh_token() {
        let (test, server) = with_google(
            |_| {},
            |options| options.account.encrypt_oauth_tokens = Some(true),
        )
        .await;
        let mut browser = Browser::signed_in(&test).await;
        server.sign_in_as(EMAIL);
        browser.link_social("google").await;
        let stored = google_accounts(&test).await.remove(0);
        for column in ["accessToken", "refreshToken"] {
            assert!(!["test", ""].contains(&stored[column].as_str().unwrap()));
        }
        let account = listed(&mut browser, "google").await;
        let token = access_token(&mut browser, account["id"].as_str()).await;
        assert_eq!(token.json()["accessToken"], "test");
    }

    #[tokio::test]
    async fn should_pass_custom_scopes_to_authorization_url() {
        let (test, _) = with_google(|_| {}, |_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let scope = "https://www.googleapis.com/auth/drive.readonly";
        let body = json!({ "provider": "google", "callbackURL": "/callback", "scopes": [scope] });
        let response = browser.post("/link-social", body).await.json();
        let url = response["url"].as_str().unwrap();
        assert!(url.contains("google.com"));
        assert!(query_of(url, "scope").unwrap().contains(scope));
    }

    /// See <https://github.com/better-auth/better-auth/issues/2351>.
    #[tokio::test]
    async fn should_forward_additional_params_and_login_hint_to_the_authorization_url() {
        let (test, _) = with_google(|_| {}, |_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let body = json!({
            "provider": "google",
            "callbackURL": "/callback",
            "loginHint": "user@example.com",
            "additionalParams": { "access_type": "offline", "prompt": "consent" },
        });
        let response = browser.post("/link-social", body).await.json();
        let url = response["url"].as_str().unwrap();
        for (name, value) in [
            ("access_type", "offline"),
            ("prompt", "consent"),
            ("login_hint", "user@example.com"),
        ] {
            assert_eq!(query_of(url, name).as_deref(), Some(value));
        }
    }

    #[tokio::test]
    async fn should_reject_additional_params_that_override_reserved_oauth_params() {
        let (test, _) = with_google(|_| {}, |_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let body = json!({
            "provider": "google",
            "callbackURL": "/callback",
            "additionalParams": { "state": "attacker-controlled" },
        });
        assert_eq!(browser.post("/link-social", body).await.status(), 400);
    }

    #[tokio::test]
    async fn should_pass_a_nonce_to_providers_that_require_redirect_nonce_binding() {
        let server = MockServer::start().await;
        let provider = Altered {
            requires_nonce: true,
            ..Altered::new(google(&server, |_| {}))
        };
        let authorizations = provider.authorizations.clone();
        let test = instance(|options| options.social_providers = vec![Arc::new(provider)]).await;
        let mut browser = Browser::signed_in(&test).await;
        let body = json!({ "provider": "google", "callbackURL": "/callback" });
        assert!(browser.post("/link-social", body).await.is_ok());
        assert!(authorizations.last().id_token_nonce.is_some());
    }

    #[tokio::test]
    async fn should_link_the_same_account_of_a_provider_only_once() {
        let (test, server) = with_google(|_| {}, any_email).await;
        let mut browser = Browser::signed_in(&test).await;
        for email in [EMAIL, "test2@test.com"] {
            server.sign_in_as(email);
            let response = browser.link_social("google").await;
            assert_eq!(response.location(), "/callback");
        }
        let accounts = browser.get("/list-accounts").await.json();
        assert_eq!(accounts.as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn should_link_another_account_with_id_token() {
        let mut calls = None;
        let accept = |google: &mut ProviderOptions| {
            let verified = with_id_tokens(google, true);
            let profiles = with_profile(google, profile("test2", "test2@gmail.com"));
            calls = Some((verified, profiles));
        };
        let (test, _) = with_google(accept, any_email).await;
        let mut browser = Browser::signed_in(&test).await;
        let user = browser.session().await["user"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        create_account(&test, &user, "google", "1234567890", DbRecord::new()).await;
        assert!(browser.post("/link-social", id_token("test")).await.is_ok());
        let (verified, profiles) = calls.unwrap();
        assert_eq!((verified.len(), profiles.len()), (1, 1));
        let accounts = browser.get("/list-accounts").await.json();
        assert_eq!(accounts.as_array().unwrap().len(), 3);
    }

    /// Links with an ID token of a user without an account subject.
    async fn link_without_subject(profile: Value) -> (TestInstance, TestResponse, usize) {
        let server = MockServer::start().await;
        let provider = google(&server, |google| {
            with_id_tokens(&mut google.provider, true);
            with_profile(&mut google.provider, Some(profile));
        });
        let provider = Altered {
            subject: Some(""),
            ..Altered::new(provider)
        };
        let test = instance(|options| options.social_providers = vec![Arc::new(provider)]).await;
        let mut browser = Browser::signed_in(&test).await;
        let body = json!({ "provider": "google", "idToken": { "token": "verified-id-token" } });
        let response = browser.post("/link-social", body).await;
        let stored = rows(&test, "account", vec![]).await.len();
        (test, response, stored)
    }

    #[tokio::test]
    async fn returns_401_when_a_linked_provider_resolves_an_invalid_account_subject() {
        let profile = profile("ignored-provider-subject", "invalid-subject@example.com");
        let (_, response, accounts) = link_without_subject(profile.unwrap()).await;
        assert_error(&response, 401, BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO);
        assert_eq!(accounts, 1);
    }

    #[tokio::test]
    async fn prioritizes_a_missing_provider_email_over_an_invalid_account_key() {
        let user = json!({ "name": "Missing Email User", "email_verified": true });
        let profile = json!({ "user": user, "data": { "sub": "ignored-provider-subject" } });
        let (_, response, _) = link_without_subject(profile).await;
        assert_error(&response, 401, BASE_ERROR_CODES.USER_EMAIL_NOT_FOUND);
    }

    /// See <https://github.com/better-auth/better-auth/issues/10214>.
    #[tokio::test]
    async fn should_keep_provider_aliases_separate_without_allowing_cross_user_linking() {
        const SUBJECT: &str = "shared-direct-link-subject";
        let server = MockServer::start().await;
        let google = google(&server, |google| {
            with_id_tokens(&mut google.provider, true);
            with_profile(
                &mut google.provider,
                profile(SUBJECT, "shared-social@example.com"),
            );
        });
        let test = instance(|options| {
            let alias = Altered {
                id: Some("google-mobile"),
                ..Altered::new(google.clone())
            };
            options.social_providers = vec![google, Arc::new(alias)];
            any_email(options);
        })
        .await;
        let link = |provider: &str| json!({ "provider": provider, "idToken": { "token": "verified-id-token" } });
        let mut first = Browser::signed_in(&test).await;
        assert!(first.post("/link-social", link("google")).await.is_ok());
        let response = first.post("/link-social", link("google-mobile")).await;
        assert_matches(
            &response.json(),
            &json!({ "status": true, "redirect": false }),
        );
        let linked = rows(&test, "account", vec![Where::eq("accountId", SUBJECT)]).await;
        let mut providers: Vec<_> = linked.iter().map(|it| it["providerId"].as_str()).collect();
        providers.sort_unstable();
        assert_eq!(providers, [Some("google"), Some("google-mobile")]);

        let mut second = Browser::new(&test);
        second
            .sign_up("second-direct-link@example.com", "Second User")
            .await;
        let response = second.post("/link-social", link("google-mobile")).await;
        assert_error(
            &response,
            409,
            BASE_ERROR_CODES.SOCIAL_ACCOUNT_ALREADY_LINKED,
        );
        let linked = rows(&test, "account", vec![Where::eq("accountId", SUBJECT)]).await;
        assert_eq!(linked.len(), 2);
    }
}

fn id_token(token: &str) -> Value {
    json!({ "provider": "google", "callbackURL": "/callback", "idToken": { "token": token } })
}

mod tokens {
    use super::*;

    #[tokio::test]
    async fn should_expose_and_select_a_linked_account_by_its_local_account_id() {
        let (test, _) = with_google(|_| {}, |_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let columns = record! { "accessToken" => "local-account-selector-token" };
        let subject = "local-account-selector-subject";
        let id = create_account(&test, user.user_id(), "google", subject, columns).await;
        let mut browser = Browser::with(&test, user.headers);
        let account = listed(&mut browser, "google").await;
        assert_eq!(account["id"], id);
        assert_eq!(account["accountId"], subject);
        assert_ne!(account["id"], account["accountId"]);
        let token = access_token(&mut browser, Some(&id)).await;
        assert_eq!(token.json()["accessToken"], "local-account-selector-token");
    }

    #[tokio::test]
    async fn should_not_expose_empty_scope_tokens_from_stored_empty_account_scope() {
        let (test, _) = with_google(|_| {}, |_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let columns = record! { "accessToken" => "access-token", "scope" => "" };
        let id = create_account(&test, user.user_id(), "google", "empty-scope", columns).await;
        let mut browser = Browser::with(&test, user.headers);
        assert_eq!(listed(&mut browser, "google").await["scopes"], json!([]));
        let token = access_token(&mut browser, Some(&id)).await;
        assert_eq!(token.json()["scopes"], json!([]));
    }

    /// An account at GitHub with an expired access token.
    async fn expired_github(server: &MockServer) -> (TestInstance, SignedIn, String) {
        let test = instance(|options| options.social_providers = vec![github(server, |_| {})]);
        let test = test.await;
        let user = test.sign_in_with_test_user().await;
        let columns = record! {
            "accessToken" => "expired-access-token",
            "refreshToken" => "spent-refresh-token",
            "accessTokenExpiresAt" => Utc::now() - Duration::seconds(60),
        };
        let id = create_account(&test, user.user_id(), "github", "github-refresh", columns).await;
        (test, user, id)
    }

    /// The error of an endpoint called by the server, and its cause.
    async fn refused(
        test: &TestInstance,
        endpoint: &str,
        account_id: &str,
        user_id: &str,
    ) -> (String, String) {
        let body = json!({ "accountId": account_id, "userId": user_id });
        let error = api_error(test.call(endpoint, ApiInput::new().body(body)).await);
        let cause = error.cause.as_ref().expect("the cause is kept").to_string();
        (error.code().unwrap().to_owned(), cause)
    }

    /// See <https://github.com/better-auth/better-auth/issues/12361>.
    #[tokio::test]
    async fn should_reject_when_the_provider_refuses_a_refresh_with_a_200_status() {
        let server = MockServer::start().await;
        let (test, user, id) = expired_github(&server).await;
        let refusal = json!({
            "error": "bad_refresh_token",
            "error_description": "The refresh token passed is incorrect or expired.",
        });
        server.reply("/token#refresh_token", refusal);
        let (code, _) = refused(&test, "getAccessToken", &id, user.user_id()).await;
        assert_eq!(code, "FAILED_TO_GET_ACCESS_TOKEN");
        let (code, _) = refused(&test, "refreshToken", &id, user.user_id()).await;
        assert_eq!(code, "FAILED_TO_REFRESH_ACCESS_TOKEN");
        assert_eq!(
            server.refreshed_with(),
            ["spent-refresh-token", "spent-refresh-token"]
        );
    }

    /// See <https://github.com/better-auth/better-auth/issues/12453>.
    mod refresh_failure_cause {
        use super::*;

        #[tokio::test]
        async fn should_keep_a_provider_server_error_as_a_server_only_cause() {
            let server = MockServer::start().await;
            let (test, user, id) = expired_github(&server).await;
            server.reply_with("/token", 502, "Bad Gateway");
            for (endpoint, expected) in [
                ("getAccessToken", "FAILED_TO_GET_ACCESS_TOKEN"),
                ("refreshToken", "FAILED_TO_REFRESH_ACCESS_TOKEN"),
            ] {
                let (code, cause) = refused(&test, endpoint, &id, user.user_id()).await;
                assert_eq!(code, expected);
                assert!(cause.contains("502"), "{cause}");
            }

            let mut browser = Browser::with(&test, user.headers);
            let response = access_token(&mut browser, Some(&id)).await;
            assert_eq!(response.status(), 400);
            let expected = json!({
                "code": "FAILED_TO_GET_ACCESS_TOKEN",
                "message": "Failed to get a valid access token",
            });
            assert_eq!(response.json(), expected);
        }

        #[tokio::test]
        async fn should_keep_a_provider_network_failure_as_the_cause() {
            let mut server = MockServer::start().await;
            // Nothing listens there.
            server.url = "http://127.0.0.1:1".into();
            let (test, user, id) = expired_github(&server).await;
            let (code, cause) = refused(&test, "getAccessToken", &id, user.user_id()).await;
            assert_eq!(code, "FAILED_TO_GET_ACCESS_TOKEN");
            assert!(cause.contains("HTTP error"), "{cause}");
        }
    }
}

mod info {
    use super::*;

    /// See <https://github.com/better-auth/better-auth/issues/8345>.
    #[tokio::test]
    async fn should_get_account_info_using_the_local_account_id() {
        let known = |google: &mut ProviderOptions| {
            with_profile(
                google,
                profile("provider-subject", "provider-user@example.com"),
            );
        };
        let (test, _) = with_google(known, |_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let columns = record! { "accessToken" => "provider-access-token" };
        let id = create_account(&test, user.user_id(), "google", "provider-subject", columns).await;
        let mut browser = Browser::with(&test, user.headers);
        let expected = json!({
            "user": { "email": "provider-user@example.com" },
            "account": { "id": id, "providerId": "google", "accountId": "provider-subject" },
            "data": { "sub": "provider-subject" },
        });
        assert_matches(&account_info(&mut browser, &id).await.json(), &expected);
    }

    #[tokio::test]
    async fn returns_an_authentication_error_when_the_provider_cannot_resolve_account_info() {
        let unknown = |google: &mut ProviderOptions| {
            with_profile(google, None);
        };
        let (test, _) = with_google(unknown, |_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let columns = record! { "accessToken" => "provider-access-token" };
        let id = create_account(&test, user.user_id(), "google", "unavailable", columns).await;
        let mut browser = Browser::with(&test, user.headers);
        let response = account_info(&mut browser, &id).await;
        assert_error(&response, 401, BASE_ERROR_CODES.FAILED_TO_GET_USER_INFO);
    }

    /// See <https://github.com/better-auth/better-auth/issues/8350>.
    #[tokio::test]
    async fn should_get_account_info_server_side_using_user_id_without_session_headers() {
        let email = "account-info-server-side@test.com";
        let known = |google: &mut ProviderOptions| {
            with_profile(google, profile("server-side-provider-subject", email));
        };
        let (test, _) = with_google(known, |_| {}).await;
        let user_id = create_user(&test, email).await;
        let subject = "server-side-provider-subject";
        let columns = record! { "accessToken" => "server-side-access-token" };
        let id = create_account(&test, &user_id, "google", subject, columns).await;
        let input = ApiInput::new()
            .query("accountId", &*id)
            .query("userId", &*user_id);
        let info = test.call("accountInfo", input).await.unwrap();
        let expected = json!({
            "user": { "email": email },
            "account": { "id": id, "providerId": "google", "accountId": subject },
            "data": { "sub": subject },
        });
        assert_matches(info.json(), &expected);
    }

    #[tokio::test]
    async fn should_reject_account_info_over_http_without_a_session_even_with_user_id() {
        let test = instance(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        let request = test
            .get("/account-info")
            .query("accountId", "any-account-id");
        let response = request.query("userId", user.user_id()).await;
        assert_eq!(response.status(), 401);
    }

    /// See <https://github.com/better-auth/better-auth/issues/9502>.
    #[tokio::test]
    async fn should_not_resolve_the_local_account_id_of_another_user() {
        let mut profiles = None;
        let known = |google: &mut ProviderOptions| {
            profiles = Some(with_profile(google, profile("subject", "a@example.com")));
        };
        let (test, _) = with_google(known, |_| {}).await;
        let other = create_user(&test, "other-account-info@example.com").await;
        let columns = record! { "accessToken" => "other-access-token" };
        let id = create_account(&test, &other, "google", "other-subject", columns).await;
        let mut browser = Browser::signed_in(&test).await;
        let response = account_info(&mut browser, &id).await;
        assert_error(&response, 400, BASE_ERROR_CODES.ACCOUNT_NOT_FOUND);
        assert!(profiles.unwrap().is_empty());
    }

    #[tokio::test]
    async fn should_select_a_local_row_when_provider_subjects_collide_across_issuers() {
        let server = MockServer::start().await;
        let mut profiles = None;
        let user = json!({ "name": "test user", "email": EMAIL, "email_verified": false });
        let profile = json!({ "user": user, "data": { "source": "github" } });
        let github = github(&server, |github| {
            profiles = Some(with_profile(&mut github.provider, Some(profile)));
        });
        let test = instance(|options| {
            options.social_providers = vec![google(&server, |_| {}), github];
            any_email(options);
        })
        .await;
        let user = test.sign_in_with_test_user().await;
        let shared = "shared-provider-account-id";
        let columns = record! { "accessToken" => "google-access-token" };
        create_account(&test, user.user_id(), "google", shared, columns).await;
        let columns = record! { "accessToken" => "github-access-token" };
        let id = create_account(&test, user.user_id(), "github", shared, columns).await;
        let mut browser = Browser::with(&test, user.headers);
        let info = account_info(&mut browser, &id).await.json();
        assert_eq!(info["data"], json!({ "source": "github" }));
        let tokens = profiles.unwrap().last();
        assert_eq!(tokens.access_token.as_deref(), Some("github-access-token"));
    }

    /// See <https://github.com/better-auth/better-auth/issues/9502>.
    #[tokio::test]
    async fn should_enforce_local_account_ownership_on_the_server_side_user_id_path() {
        let server = MockServer::start().await;
        let mut profiles = None;
        let github = github(&server, |github| {
            let profile = profile("subject", "a@example.com");
            profiles = Some(with_profile(&mut github.provider, profile));
        });
        let test = instance(|options| options.social_providers = vec![github]).await;
        let selected = create_user(&test, "server-side-disambiguate@example.com").await;
        let other = create_user(&test, "other-server-side@example.com").await;
        let columns = record! { "accessToken" => "github-access-token" };
        let id = create_account(&test, &other, "github", "other-subject", columns).await;
        let input = ApiInput::new()
            .query("accountId", &*id)
            .query("userId", &*selected);
        let error = api_error(test.call("accountInfo", input).await);
        assert_eq!(error.message(), BASE_ERROR_CODES.ACCOUNT_NOT_FOUND.message);
        assert!(profiles.unwrap().is_empty());
    }

    #[tokio::test]
    async fn should_reject_account_info_for_a_credential_account() {
        let test = instance(|_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let account = listed(&mut browser, "credential").await;
        let response = account_info(&mut browser, account["id"].as_str().unwrap()).await;
        assert_eq!(response.status(), 400);
        let message = "Account is not associated with a configured social provider.";
        assert_eq!(response.json()["message"], message);
    }
}

mod unlinking {
    use super::*;

    /// The test user with accounts at Google.
    async fn with_accounts(subjects: &[&str]) -> (TestInstance, HeaderMap) {
        let test = instance(|_| {}).await;
        let user = test.sign_in_with_test_user().await;
        for subject in subjects {
            create_account(&test, user.user_id(), "google", subject, DbRecord::new()).await;
        }
        (test, user.headers)
    }

    async fn list(browser: &mut Browser<'_>) -> Vec<Value> {
        browser
            .get("/list-accounts")
            .await
            .json()
            .as_array()
            .unwrap()
            .clone()
    }

    async fn unlink(browser: &mut Browser<'_>, account: &Value) -> TestResponse {
        browser
            .post("/unlink-account", json!({ "accountId": account["id"] }))
            .await
    }

    #[tokio::test]
    async fn should_unlink_account() {
        let (test, headers) = with_accounts(&["first", "second"]).await;
        let mut browser = Browser::with(&test, headers);
        let before = list(&mut browser).await;
        assert_eq!(before.len(), 3);
        assert_eq!(
            unlink(&mut browser, &before[1]).await.json()["status"],
            true
        );
        assert_eq!(list(&mut browser).await.len(), 2);
    }

    #[tokio::test]
    async fn should_fail_to_unlink_the_last_account() {
        let (test, headers) = with_accounts(&[]).await;
        let mut browser = Browser::with(&test, headers);
        let accounts = list(&mut browser).await;
        let response = unlink(&mut browser, &accounts[0]).await;
        assert_error(
            &response,
            400,
            BASE_ERROR_CODES.FAILED_TO_UNLINK_LAST_ACCOUNT,
        );
        assert_eq!(list(&mut browser).await.len(), 1);
    }

    #[tokio::test]
    async fn should_unlink_only_the_selected_local_account_row() {
        let (test, headers) = with_accounts(&["first", "second"]).await;
        let mut browser = Browser::with(&test, headers);
        let mut accounts = list(&mut browser).await;
        let at = accounts
            .iter()
            .position(|it| it["providerId"] == "google")
            .unwrap();
        let unlinked = accounts.remove(at);
        assert_eq!(unlink(&mut browser, &unlinked).await.json()["status"], true);
        assert_eq!(list(&mut browser).await, accounts);
    }

    #[tokio::test]
    async fn should_unlink_provider_accounts_individually_by_local_account_id() {
        let (test, headers) = with_accounts(&["123", "345", "567"]).await;
        let mut browser = Browser::with(&test, headers);
        let of_google = |accounts: Vec<Value>| -> Vec<Value> {
            let accounts = accounts.into_iter();
            accounts.filter(|it| it["providerId"] == "google").collect()
        };
        let accounts = of_google(list(&mut browser).await);
        assert_eq!(accounts.len(), 3);
        for account in &accounts[..2] {
            assert_eq!(unlink(&mut browser, account).await.json()["status"], true);
        }
        assert_eq!(of_google(list(&mut browser).await), accounts[2..]);
    }
}

mod account_cookie {
    use super::*;

    #[tokio::test]
    async fn should_store_account_data_cookie_and_retrieve_it_through_get_access_token() {
        let (test, server) = with_google(|_| {}, store_cookie).await;
        server.sign_in_as("oauth-test@test.com");
        let mut browser = Browser::new(&test);
        let response = browser.sign_in_social("google").await;
        assert_eq!(response.location(), "/callback");
        assert!(!response.cookies()[ACCOUNT_COOKIE].value.is_empty());
        let token = access_token(&mut browser, None).await;
        assert_eq!(token.json()["accessToken"], "test");
    }

    /// Signs in on a watched database, and asks for the access token by id or
    /// from the cookie. Returns how often accounts were looked up.
    async fn lookups(by_id: bool) -> usize {
        let (server, watch) = (MockServer::start().await, Watch::default());
        let test = watched_instance(&watch, |options| {
            options.social_providers = vec![google(&server, |_| {})];
            store_cookie(options);
        })
        .await;
        server.sign_in_as("account-cookie-match@test.com");
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        let account = listed(&mut browser, "google").await;
        assert_ne!(account["id"], account["accountId"]);
        watch.queries.clear();
        let id = account["id"].as_str().filter(|_| by_id);
        assert_eq!(
            access_token(&mut browser, id).await.json()["accessToken"],
            "test"
        );
        watch.count(AdapterAction::FindMany, "account")
    }

    #[tokio::test]
    async fn should_use_the_selected_account_cookie_in_get_access_token() {
        assert_eq!(lookups(false).await, 0);
    }

    /// The database decides about ids, even when the cookie has the same one.
    #[tokio::test]
    async fn should_resolve_a_local_account_id_from_the_database_instead_of_the_cookie() {
        assert_eq!(lookups(true).await, 1);
    }

    #[tokio::test]
    async fn should_not_refresh_with_a_stale_account_cookie_belonging_to_another_user() {
        let (test, server) = with_google(|_| {}, store_cookie).await;
        let tokens = json!({
            "access_token": "first-access-token",
            "refresh_token": "first-refresh-token",
        });
        let claims = json!({ "email": "first@test.com", "sub": "first-google-sub" });
        server.issue(tokens, google_claims(claims));
        // The refresh token stays the same.
        server.reply(
            "/token#refresh_token",
            json!({ "access_token": "rotated-access-token" }),
        );
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;

        let second = browser
            .sign_up("second@test.com", "Second User")
            .await
            .json();
        let id = second["user"]["id"].as_str().unwrap();
        assert_eq!(browser.session().await["user"]["email"], "second@test.com");
        let columns = record! {
            "accessToken" => "second-access-token",
            "refreshToken" => "second-refresh-token",
            "scope" => "email",
        };
        let account = create_account(&test, id, "google", "second-google-sub", columns).await;
        let response = browser
            .post("/refresh-token", selector(Some(&account)))
            .await;
        assert_eq!(server.refreshed_with(), ["second-refresh-token"]);
        assert_eq!(response.json()["refreshToken"], "second-refresh-token");
        let accounts = rows(&test, "account", vec![Where::eq("id", account)]).await;
        assert_eq!(
            accounts[0]["refreshToken"].as_str(),
            Some("second-refresh-token")
        );
    }

    /// Issues tokens that expire at once, and returns the ID token that comes
    /// with the refreshed ones.
    fn issue_expiring(server: &MockServer) -> String {
        let claims = |jti: &str| {
            google_claims(json!({ "email": "persist@test.com", "sub": "persist", "jti": jti }))
        };
        let initial = json!({
            "access_token": "initial-access-token",
            "refresh_token": "initial-refresh-token",
            "expires_in": 1,
        });
        server.issue(initial, claims("old-id-token"));
        let id_token = SigningKey::shared().sign(claims("new-id-token"));
        let refreshed = json!({
            "access_token": "refreshed-access-token",
            "refresh_token": "refreshed-refresh-token",
            "expires_in": 3600,
            "id_token": id_token,
        });
        server.reply("/token#refresh_token", refreshed);
        id_token
    }

    #[tokio::test]
    async fn should_persist_refreshed_id_token_in_database_during_auto_refresh() {
        let (test, server) = with_google(|_| {}, |_| {}).await;
        let id_token = issue_expiring(&server);
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        let account = listed(&mut browser, "google").await;
        for _ in 0..2 {
            let token = access_token(&mut browser, account["id"].as_str())
                .await
                .json();
            assert_eq!(token["accessToken"], "refreshed-access-token");
            assert_eq!(token["idToken"], id_token);
        }
        assert_eq!(server.refreshed_with(), ["initial-refresh-token"]);
        let stored = google_accounts(&test).await;
        assert_eq!(stored[0]["idToken"].as_str(), Some(&*id_token));
    }

    /// What is in the account cookie.
    async fn cookie_payload(test: &TestInstance, cookie: &str) -> Value {
        let context = test.auth.context().await.unwrap();
        symmetric_decode_jwt(cookie, &secret_key(&context), "better-auth-account").unwrap()
    }

    #[tokio::test]
    async fn should_persist_refreshed_id_token_in_account_cookie_in_stateless_mode() {
        let server = MockServer::start().await;
        let test = stateless_instance(|options| {
            options.social_providers = vec![google(&server, |_| {})];
            store_cookie(options);
        })
        .await;
        let id_token = issue_expiring(&server);
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        let first = access_token(&mut browser, None).await;
        assert_eq!(first.json()["idToken"], id_token);
        let payload = cookie_payload(&test, &first.cookies()[ACCOUNT_COOKIE].value).await;
        assert_eq!(payload["idToken"], id_token);
        let second = access_token(&mut browser, None).await;
        assert_eq!(second.json()["idToken"], id_token);
        assert_eq!(server.refreshed_with().len(), 1);
    }

    /// See <https://github.com/better-auth/better-auth/issues/8562>.
    #[tokio::test]
    async fn should_preserve_the_cognito_refresh_token_without_a_replacement() {
        let server = MockServer::start().await;
        let cognito = CognitoOptions {
            domain: "test.auth.us-east-1.amazoncognito.com".into(),
            region: "us-east-1".into(),
            user_pool_id: "us-east-1_testpool".into(),
            endpoints: ProviderEndpoints {
                authorization: None,
                ..server.endpoints()
            },
            ..CognitoOptions::from(credentials())
        };
        let cognito = ProviderBridge::built_in(Arc::new(Cognito::new(cognito).unwrap()));
        let test = stateless_instance(|options| {
            options.social_providers = vec![Arc::new(cognito)];
            store_cookie(options);
        })
        .await;
        let claims = |jti: &str| {
            json!({
                "email": "cognito-refresh@test.com",
                "email_verified": true,
                "name": "Cognito User",
                "sub": "cognito-user-sub",
                "aud": "test",
                "iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_testpool",
                "jti": jti,
            })
        };
        let initial = json!({
            "access_token": "initial-cognito-access-token",
            "refresh_token": "cognito-refresh-token",
            "expires_in": 1,
            "token_type": "Bearer",
        });
        server.issue(initial, claims("initial"));
        let id_token = SigningKey::shared().sign(claims("refreshed"));
        let refreshed = json!({
            "access_token": "refreshed-cognito-access-token",
            "expires_in": 3600,
            "id_token": id_token,
            "token_type": "Bearer",
        });
        server.reply("/token#refresh_token", refreshed);

        let mut browser = Browser::new(&test);
        browser.sign_in_social("cognito").await;
        let token = access_token(&mut browser, None).await;
        let expected =
            json!({ "accessToken": "refreshed-cognito-access-token", "idToken": id_token });
        assert_matches(&token.json(), &expected);
        assert_eq!(server.refreshed_with(), ["cognito-refresh-token"]);
        let payload = cookie_payload(&test, &token.cookies()[ACCOUNT_COOKIE].value).await;
        assert_matches(&payload, &expected);
        assert_eq!(payload["refreshToken"], "cognito-refresh-token");

        let refreshed = browser.post("/refresh-token", selector(None)).await;
        assert_eq!(refreshed.json()["refreshToken"], "cognito-refresh-token");
        assert_eq!(server.refreshed_with(), ["cognito-refresh-token"; 2]);
    }

    /// Signs in and reads the token from the cookie. Returns the names of the
    /// account cookies.
    async fn cookies_with(change: impl FnOnce(&mut BetterAuthOptions)) -> Vec<String> {
        let (test, server) = with_google(|_| {}, change).await;
        server.sign_in_as("oauth-test@test.com");
        let mut browser = Browser::new(&test);
        let response = browser.sign_in_social("google").await;
        assert_eq!(
            access_token(&mut browser, None).await.json()["accessToken"],
            "test"
        );
        let names = response
            .cookies()
            .into_iter()
            .filter(|(_, it)| !it.value.is_empty());
        names
            .map(|it| it.0)
            .filter(|name| name.contains("account_data"))
            .collect()
    }

    #[tokio::test]
    async fn should_not_chunk_account_data_cookies_below_4_kb() {
        assert_eq!(cookies_with(store_cookie).await, [ACCOUNT_COOKIE]);
    }

    #[tokio::test]
    async fn should_chunk_account_data_cookies_when_exceeding_4_kb() {
        let names = cookies_with(|options| {
            store_cookie(options);
            let large = DBFieldAttribute::string().default_value("x".repeat(5000));
            options
                .account
                .model
                .additional_fields
                .insert("largeField".into(), large);
        })
        .await;
        assert!(names.len() > 1);
        assert!(names.contains(&format!("{ACCOUNT_COOKIE}.0")), "{names:?}");
    }

    #[tokio::test]
    async fn should_encrypt_account_cookie_payload() {
        let (test, server) = with_google(|_| {}, store_cookie).await;
        server.sign_in_as("oauth-test@test.com");
        let response = Browser::new(&test).sign_in_social("google").await;
        let cookie = &response.cookies()[ACCOUNT_COOKIE].value;
        assert!(cookie.starts_with("ey"));
        let expected =
            json!({ "accessToken": "test", "refreshToken": "test", "providerId": "google" });
        assert_matches(&cookie_payload(&test, cookie).await, &expected);
    }

    #[tokio::test]
    async fn should_set_account_cookie_on_re_login_without_updates_on_sign_in() {
        let (test, server) = with_google(
            |_| {},
            |options| {
                store_cookie(options);
                options.account.update_account_on_sign_in = Some(false);
            },
        )
        .await;
        server.sign_in_as("re-login-test@test.com");
        for _ in 0..2 {
            let mut browser = Browser::new(&test);
            let response = browser.sign_in_social("google").await;
            assert!(!response.cookies()[ACCOUNT_COOKIE].value.is_empty());
            assert_eq!(
                access_token(&mut browser, None).await.json()["accessToken"],
                "test"
            );
            browser.post("/sign-out", json!({})).await;
        }
    }

    #[track_caller]
    fn assert_sets_session_and_account(response: &TestResponse) {
        let cookies = response.cookies();
        for name in [ACCOUNT_COOKIE, "better-auth.session_data"] {
            assert!(
                cookies.get(name).is_some_and(|it| !it.value.is_empty()),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn should_refresh_account_data_cookie_when_session_is_refreshed() {
        let (test, server) = with_google(
            |_| {},
            |options| {
                store_cookie(options);
                options.session.expires_in = Some(60 * 60 * 24 * 7);
                options.session.update_age = Some(10);
                options.session.cookie_cache.enabled = Some(true);
                options.session.cookie_cache.strategy = Some(CookieCacheStrategy::Jwe);
            },
        )
        .await;
        server.sign_in_as("refresh-account-cookie-test@test.com");
        let mut browser = Browser::new(&test);
        assert_sets_session_and_account(&browser.sign_in_social("google").await);
        assert!(browser.session().await["session"].is_object());
        pass(&test, 11).await;
        let refreshed = browser.get("/get-session?disableCookieCache=true").await;
        assert_sets_session_and_account(&refreshed);
    }

    #[tokio::test]
    async fn should_refresh_account_data_cookie_in_stateless_mode() {
        let server = MockServer::start().await;
        let test = stateless_instance(|options| {
            options.social_providers = vec![google(&server, |_| {})];
            let cache = &mut options.session.cookie_cache;
            cache.enabled = Some(true);
            cache.strategy = Some(CookieCacheStrategy::Jwe);
            cache.max_age = Some(300);
            cache.refresh_cache = Some(RefreshCacheOption::UpdateAge(Some(60)));
        })
        .await;
        let context = test.auth.context().await.unwrap();
        assert_eq!(context.options.account.store_account_cookie, Some(true));
        server.sign_in_as("stateless-refresh-test@test.com");
        let mut browser = Browser::new(&test);
        assert_sets_session_and_account(&browser.sign_in_social("google").await);
        let session = browser.session().await;
        revoke_session(&test, session["session"]["token"].as_str().unwrap()).await;
        pass_in_cookie_cache(&test, &mut browser.headers, 241).await;
        assert_sets_session_and_account(&browser.get("/get-session").await);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/9732>.
#[tokio::test]
async fn should_reject_account_linking_when_validate_user_info_returns_error() {
    let validated: Calls<ValidateUserInfoParams> = Calls::new();
    let calls = validated.clone();
    let (test, server) = with_google(
        |_| {},
        |options| {
            any_email(options);
            let block = move |params: ValidateUserInfoParams| {
                let links = params.action == ValidateUserInfoAction::LinkAccount;
                if links {
                    calls.push(params);
                }
                async move {
                    Ok(links.then(|| ValidateUserInfoRejection {
                        error: "domain_blocked".into(),
                        error_description: Some("This email domain is not allowed".into()),
                    }))
                }
            };
            options.user.validate_user_info = Some(AsyncCallback::from_async(block));
        },
    )
    .await;
    let user = test.sign_in_with_test_user().await;
    server.sign_in_as("blocked@example.com");
    let mut browser = Browser::with(&test, user.headers.clone());
    let response = browser.link_social("google").await;
    assert!(response.location().contains("error=domain_blocked"));
    let description = "error_description=This+email+domain+is+not+allowed";
    assert!(
        response.location().contains(description),
        "{}",
        response.location()
    );
    let params = validated.last();
    assert_eq!(params.source.method, ValidateUserInfoMethod::OAuth);
    assert_eq!(params.source.oauth.unwrap().provider_id, "google");
    assert_eq!(params.user["id"].as_str(), Some(user.user_id()));
    assert_eq!(accounts(&test, user.user_id()).await.len(), 1);
}

mod account_selector_validation {
    use super::*;

    /// The statuses of every endpoint that selects an account.
    async fn statuses(body: Value, query: &str) -> [u16; 3] {
        let test = instance(|_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        [
            browser
                .post("/get-access-token", body.clone())
                .await
                .status(),
            browser.post("/refresh-token", body).await.status(),
            browser.get(&format!("/account-info{query}")).await.status(),
        ]
    }

    #[tokio::test]
    async fn rejects_requests_that_provide_both_account_selectors_over_http() {
        let body = json!({ "accountId": "account-id", "useAccountCookie": true });
        let query = "?accountId=account-id&useAccountCookie=true";
        assert_eq!(statuses(body, query).await, [400; 3]);
    }

    #[tokio::test]
    async fn rejects_requests_that_omit_an_account_selector_over_http() {
        assert_eq!(statuses(json!({}), "").await, [400; 3]);
    }

    #[tokio::test]
    async fn does_not_select_a_signed_account_cookie_when_account_storage_is_disabled() {
        let (test, _) = with_google(
            |_| {},
            |options| options.account.store_account_cookie = Some(false),
        )
        .await;
        let mut user = test.sign_in_with_test_user().await;
        let columns = record! { "accessToken" => "stale-access-token" };
        create_account(
            &test,
            user.user_id(),
            "google",
            "stale-google-subject",
            columns,
        )
        .await;
        let account = json_of(google_accounts(&test).await.remove(0));
        let context = test.auth.context().await.unwrap();
        let secret = secret_key(&context);
        let cookie = symmetric_encode_jwt(&account, &secret, "better-auth-account", 300).unwrap();
        user.set_cookie(&context.auth_cookies.account_data.name, &cookie);
        let response = access_token(&mut Browser::with(&test, user.headers), None).await;
        assert_error(&response, 400, BASE_ERROR_CODES.ACCOUNT_NOT_FOUND);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/9967>.
#[tokio::test]
async fn get_access_token_fails_closed_after_the_session_is_revoked() {
    let test = instance(|options| {
        options.session.cookie_cache.enabled = Some(true);
        options.session.cookie_cache.max_age = Some(60);
    })
    .await;
    let mut browser = Browser::signed_in(&test).await;
    let session = browser.session().await;
    assert!(browser.cookie("better-auth.session_data").is_some());
    let context = test.auth.context().await.unwrap();
    let token = session["session"]["token"].as_str().unwrap();
    let conditions = vec![Where::eq("token", token)];
    context
        .adapter
        .delete(WhereArgs::new("session", conditions))
        .await
        .unwrap();

    assert_eq!(access_token(&mut browser, None).await.status(), 401);
    // An empty value reads as false, and must not bring the cache back.
    let path = "/get-access-token?disableCookieCache=";
    assert_eq!(browser.post(path, selector(None)).await.status(), 401);
}

mod account_resolution_in_stateless_mode {
    use super::*;

    /// One of several instances that share a secret, but no database.
    async fn stateless(server: &MockServer) -> TestInstance {
        let user_info = |tokens: OAuth2Tokens| {
            let info = ProviderUserInfo {
                user: OAuth2UserInfo {
                    name: Some("Stateless User".into()),
                    email: Some("user@stateless.test".into()),
                    email_verified: true,
                    ..Default::default()
                },
                data: json!({
                    "sub": "shared-idp-user",
                    "accessTokenSeen": tokens.access_token,
                }),
            };
            Box::pin(async { Ok(Some(info)) }) as better_auth_oauth2::BoxFuture<'static, _>
        };
        let provider = Altered {
            id: Some("idp"),
            ..Altered::new(google(server, |google| {
                google.provider.get_user_info = Some(Arc::new(user_info));
            }))
        };
        stateless_instance(|options| {
            options.social_providers = vec![Arc::new(provider)];
            options.trusted_origins = trusting(&["http://localhost:3000"]);
            options.account.store_state_strategy = Some(StoreStateStrategy::Cookie);
            store_cookie(options);
            let cache = &mut options.session.cookie_cache;
            cache.enabled = Some(true);
            cache.strategy = Some(CookieCacheStrategy::Jwe);
            cache.max_age = Some(60);
            cache.refresh_cache = Some(RefreshCacheOption::UpdateAge(Some(60 * 60)));
        })
        .await
    }

    struct Setup {
        server: MockServer,
        /// The session of one instance with the account of another.
        mixed: HeaderMap,
        user_id: String,
    }

    impl Setup {
        async fn new() -> Self {
            let server = MockServer::start().await;
            let tokens = |name: &str| {
                json!({
                    "token_type": "Bearer",
                    "access_token": format!("idp-{name}access-token"),
                    "refresh_token": format!("idp-{name}refresh-token"),
                    "expires_in": 3600,
                    "scope": "openid profile email",
                })
            };
            server.reply("/token", tokens(""));
            server.reply("/token#refresh_token", tokens("refreshed-"));
            let mut signed_in = Vec::new();
            for _ in 0..2 {
                let test = stateless(&server).await;
                let mut browser = Browser::new(&test);
                browser.sign_in_social("idp").await;
                let session = browser.session().await;
                let id = session["user"]["id"]
                    .as_str()
                    .expect("signed in")
                    .to_owned();
                signed_in.push((browser.headers, id));
            }
            let (other, other_id) = signed_in.remove(1);
            let (own, user_id) = signed_in.remove(0);
            assert_ne!(user_id, other_id);
            let mut mixed = HeaderMap::new();
            for (headers, of_account) in [(own, false), (other, true)] {
                for (name, value) in parse_cookies(headers["cookie"].to_str().unwrap()) {
                    if name.starts_with(ACCOUNT_COOKIE) == of_account {
                        set_request_cookie(&mut mixed, &name, &value);
                    }
                }
            }
            Self {
                server,
                mixed,
                user_id,
            }
        }

        fn input(&self) -> ApiInput {
            ApiInput::new().headers(self.mixed.clone())
        }

        fn body(&self) -> Value {
            json!({ "useAccountCookie": true, "userId": self.user_id })
        }
    }

    /// See <https://github.com/better-auth/better-auth/issues/9978>.
    #[tokio::test]
    async fn resolves_get_access_token_with_the_account_cookie_of_another_user_id() {
        let setup = Setup::new().await;
        let test = stateless(&setup.server).await;
        let input = setup.input().body(setup.body());
        let token = test.call("getAccessToken", input).await.unwrap();
        assert_eq!(token.json()["accessToken"], "idp-access-token");
    }

    /// See <https://github.com/better-auth/better-auth/issues/9978>.
    #[tokio::test]
    async fn resolves_account_info_with_the_account_cookie_of_another_user_id() {
        let setup = Setup::new().await;
        let test = stateless(&setup.server).await;
        let input = setup.input().query("useAccountCookie", true);
        let input = input.query("userId", &*setup.user_id);
        let info = test.call("accountInfo", input).await.unwrap();
        let expected = json!({
            "account": { "accountId": "shared-idp-user", "providerId": "idp" },
            "data": { "accessTokenSeen": "idp-access-token" },
        });
        assert_matches(info.json(), &expected);
    }

    /// See <https://github.com/better-auth/better-auth/issues/9978>.
    #[tokio::test]
    async fn refreshes_the_account_cookie_of_another_user_id() {
        let setup = Setup::new().await;
        let test = stateless(&setup.server).await;
        let input = setup.input().body(setup.body());
        let tokens = test.call("refreshToken", input).await.unwrap();
        let expected = json!({
            "accessToken": "idp-refreshed-access-token",
            "refreshToken": "idp-refreshed-refresh-token",
        });
        assert_matches(tokens.json(), &expected);
    }

    /// See <https://github.com/better-auth/better-auth/issues/9978>.
    #[tokio::test]
    async fn preserves_the_account_cookie_of_another_user_id_during_session_refresh() {
        let setup = Setup::new().await;
        let test = stateless(&setup.server).await;
        let response = test.get("/get-session").headers(&setup.mixed).await;
        assert_eq!(response.status(), 200);
        let cookies = response.cookies();
        let cookie = &cookies[ACCOUNT_COOKIE];
        assert!(!cookie.value.is_empty());
        assert_ne!(cookie.max_age, Some(0));
    }
}

/// See <https://github.com/better-auth/better-auth/issues/2272>.
mod provider_get_account_fields {
    use better_auth_core::types::Callback;
    use better_auth_oauth2::{GetAccountFieldsFn, OAuth2Error};

    use super::*;

    /// What the hook returns, and what it was called with.
    #[derive(Clone, Default)]
    struct Hook {
        returns: Arc<Mutex<Value>>,
        fails: bool,
        calls: Calls<(OAuth2Tokens, OAuth2UserInfo)>,
    }

    impl Hook {
        fn returning(value: Value) -> Self {
            let hook = Self::default();
            hook.set(value);
            hook
        }

        fn set(&self, value: Value) {
            *self.returns.lock().unwrap() = value;
        }

        fn function(&self) -> GetAccountFieldsFn {
            let hook = self.clone();
            Arc::new(move |tokens, user| {
                let mut value = hook.returns.lock().unwrap().clone();
                // Shows which user the hook was asked about.
                if value["providerEmail"] == true {
                    value["providerEmail"] = json!(user.email);
                }
                let fields: Option<Map<String, Value>> = value.as_object().cloned();
                let fails = hook.fails;
                hook.calls.push((tokens, user));
                Box::pin(async move {
                    if fails {
                        return Err(OAuth2Error::InvalidConfig("lookup failed".into()));
                    }
                    Ok(fields)
                })
            })
        }
    }

    /// Returns a value, and the address of the user.
    fn hook(value: &str) -> Hook {
        Hook::returning(returned(value))
    }

    fn returned(value: &str) -> Value {
        json!({ "someAccountField": value, "providerEmail": true })
    }

    struct Setup {
        test: TestInstance,
        server: MockServer,
        watch: Watch,
    }

    impl Setup {
        async fn new(hook: Option<&Hook>, updates: Option<bool>, profile: Option<Value>) -> Self {
            let (server, watch) = (MockServer::start().await, Watch::default());
            let test = watched_instance(&watch, |options| {
                let google = google(&server, |google| {
                    with_id_tokens(&mut google.provider, true);
                    if profile.is_some() {
                        with_profile(&mut google.provider, profile);
                    }
                    google.provider.get_account_fields = hook.map(Hook::function);
                });
                options.social_providers = vec![google];
                any_email(options);
                options.account.update_account_on_sign_in = updates;
                options.account.model.additional_fields = fields().into_iter().collect();
            })
            .await;
            Self {
                test,
                server,
                watch,
            }
        }

        async fn with(hook: &Hook) -> Self {
            Self::new(Some(hook), None, None).await
        }

        /// Returns where the callback leads.
        async fn sign_in(&self, email: &str) -> String {
            self.server.sign_in_as(email);
            let response = Browser::new(&self.test).sign_in_social("google").await;
            response.location().to_owned()
        }

        async fn sign_in_with_id_token(&self, id_token: Value) {
            let body = json!({ "provider": "google", "idToken": id_token });
            let response = self.test.post("/sign-in/social", body).await;
            assert!(response.is_ok(), "{}", response.text());
        }

        async fn link(&self, email: &str) {
            self.server.sign_in_as(email);
            let mut browser = Browser::signed_in(&self.test).await;
            let response = browser.link_social("google").await;
            assert_eq!(response.location(), "/callback");
        }

        async fn link_with_id_token(&self, id_token: Value) {
            let mut browser = Browser::signed_in(&self.test).await;
            let body = json!({ "provider": "google", "idToken": id_token });
            let response = browser.post("/link-social", body).await;
            assert!(response.is_ok(), "{}", response.text());
        }

        /// The one Google account.
        async fn account(&self) -> Value {
            let mut accounts = google_accounts(&self.test).await;
            assert_eq!(accounts.len(), 1);
            json_of(accounts.remove(0))
        }

        async fn assert_account(&self, expected: Value) {
            assert_matches(&self.account().await, &expected);
        }
    }

    fn fields() -> [(String, DBFieldAttribute); 5] {
        let text = || DBFieldAttribute::string().required(false);
        let mut checked = text().transform_input(AsyncCallback::from_async(
            |value: Option<DbValue>| async move {
                let value = value.as_ref().and_then(DbValue::as_str);
                Ok(value.map(|text| text.to_lowercase().into()))
            },
        ));
        let validator = checked.validator.get_or_insert_default();
        validator.input = Some(Callback(Arc::new(|value: DbValue| {
            let is_email = value.as_str().is_some_and(|text| text.contains('@'));
            if is_email {
                Ok(value)
            } else {
                Err("Invalid email".into())
            }
        })));
        let prefixed = text().transform_input(AsyncCallback::from_async(
            |value: Option<DbValue>| async move {
                tokio::task::yield_now().await;
                let value = value.as_ref().and_then(DbValue::as_str);
                Ok(value.map(|text| format!("prefix:{text}").into()))
            },
        ));
        [
            ("someAccountField", text()),
            ("providerEmail", text()),
            ("serverOwnedField", text().input(false)),
            ("checkedField", checked),
            ("prefixedField", prefixed),
        ]
        .map(|(name, field)| (name.to_owned(), field))
    }

    const NEW_USER: &str = "oauth-test@test.com";

    fn stored(value: &str, email: &str) -> Value {
        json!({ "someAccountField": value, "providerEmail": email })
    }

    mod creating_accounts {
        use super::*;

        #[tokio::test]
        async fn stores_the_fields_when_linking_a_new_account() {
            let setup = Setup::with(&hook("initial-value")).await;
            setup.link("test2@test.com").await;
            setup
                .assert_account(stored("initial-value", "test2@test.com"))
                .await;
        }

        #[tokio::test]
        async fn stores_the_fields_when_a_new_user_signs_in() {
            let setup = Setup::with(&hook("initial-value")).await;
            setup.sign_in(NEW_USER).await;
            setup
                .assert_account(stored("initial-value", NEW_USER))
                .await;
        }

        #[tokio::test]
        async fn stores_the_fields_when_sign_in_links_a_provider_to_an_existing_user() {
            let setup = Setup::with(&hook("initial-value")).await;
            let user = setup.test.sign_in_with_test_user().await;
            let verified = record! { "emailVerified" => true };
            update_user(&setup.test, user.user_id(), verified).await;
            setup.sign_in(EMAIL).await;
            setup.assert_account(stored("initial-value", EMAIL)).await;
        }

        #[tokio::test]
        async fn passes_the_provider_tokens_and_the_normalized_profile_to_the_hook() {
            let hook = hook("initial-value");
            Setup::with(&hook).await.sign_in(NEW_USER).await;
            assert_eq!(hook.calls.len(), 1);
            let (tokens, user) = hook.calls.last();
            assert_eq!(tokens.access_token.as_deref(), Some("test"));
            assert_eq!(tokens.refresh_token.as_deref(), Some("test"));
            assert_eq!(user.email.as_deref(), Some(NEW_USER));
            assert!(user.email_verified);
        }

        #[tokio::test]
        async fn stores_the_fields_on_id_token_sign_in_with_the_tokens_the_client_sent() {
            let hook = hook("initial-value");
            let profile = profile("id-token-sub", "id@test.com");
            let setup = Setup::new(Some(&hook), None, profile).await;
            let id_token = json!({ "token": "id-token", "accessToken": "client-access-token" });
            setup.sign_in_with_id_token(id_token).await;
            let (tokens, _) = &hook.calls.all()[0];
            assert_eq!(tokens.id_token.as_deref(), Some("id-token"));
            assert_eq!(tokens.access_token.as_deref(), Some("client-access-token"));
            setup
                .assert_account(stored("initial-value", "id@test.com"))
                .await;
        }

        #[tokio::test]
        async fn stores_the_fields_when_linking_with_an_id_token() {
            let hook = hook("initial-value");
            let setup = Setup::new(Some(&hook), None, profile("link-sub", "link@test.com")).await;
            setup
                .link_with_id_token(json!({ "token": "id-token" }))
                .await;
            setup
                .assert_account(stored("initial-value", "link@test.com"))
                .await;
            hook.set(returned("new-value"));
            setup
                .link_with_id_token(json!({ "token": "id-token" }))
                .await;
            setup
                .assert_account(stored("new-value", "link@test.com"))
                .await;
        }
    }

    mod updating_accounts {
        use super::*;

        #[tokio::test]
        async fn updates_the_fields_when_an_already_linked_account_is_linked_again() {
            let hook = hook("initial-value");
            let setup = Setup::with(&hook).await;
            setup.link("test2@test.com").await;
            hook.set(returned("new-value"));
            setup.link("test2@test.com").await;
            setup
                .assert_account(stored("new-value", "test2@test.com"))
                .await;
        }

        #[tokio::test]
        async fn updates_the_fields_when_the_user_signs_in_again() {
            let hook = hook("initial-value");
            let setup = Setup::with(&hook).await;
            setup.sign_in(NEW_USER).await;
            hook.set(returned("new-value"));
            setup.sign_in(NEW_USER).await;
            setup.assert_account(stored("new-value", NEW_USER)).await;
        }

        #[tokio::test]
        async fn updates_the_fields_on_id_token_sign_in() {
            let hook = hook("initial-value");
            let profile = profile("id-token-sub", "id@test.com");
            let setup = Setup::new(Some(&hook), None, profile).await;
            setup
                .sign_in_with_id_token(json!({ "token": "id-token" }))
                .await;
            hook.set(returned("new-value"));
            setup
                .sign_in_with_id_token(json!({ "token": "id-token" }))
                .await;
            setup
                .assert_account(json!({ "someAccountField": "new-value" }))
                .await;
        }

        #[tokio::test]
        async fn keeps_a_stored_value_when_the_hook_leaves_its_field_out() {
            let setup = Setup::with(&Hook::returning(
                json!({ "providerEmail": "kept@test.com" }),
            ))
            .await;
            setup.sign_in(NEW_USER).await;
            let account = setup.account().await;
            let context = setup.test.auth.context().await.unwrap();
            let adapter = context.require_internal_adapter().unwrap();
            let changes = record! { "someAccountField" => "stored-value" };
            adapter
                .update_account(account["id"].as_str().unwrap(), changes)
                .await
                .unwrap();
            setup.sign_in(NEW_USER).await;
            setup
                .assert_account(stored("stored-value", "kept@test.com"))
                .await;
        }
    }

    mod better_auth_owned_columns {
        use super::*;

        const EPOCH: &str = "1970-01-01T00:00:00.000Z";

        fn reserved() -> Hook {
            Hook::returning(json!({
                "id": "attacker-id",
                "userId": "attacker-user",
                "providerId": "attacker-provider",
                "accountId": "attacker-account",
                "accessToken": "attacker-access-token",
                "refreshToken": "attacker-refresh-token",
                "idToken": "attacker-id-token",
                "accessTokenExpiresAt": EPOCH,
                "refreshTokenExpiresAt": EPOCH,
                "scope": "attacker-scope",
                "password": "attacker-password",
                "createdAt": EPOCH,
                "updatedAt": EPOCH,
                "someAccountField": "kept",
            }))
        }

        async fn assert_core_columns_intact(setup: &Setup, email: &str) {
            let users = rows(&setup.test, "user", vec![Where::eq("email", email)]).await;
            let account = setup.account().await;
            let expected = json!({
                "providerId": "google",
                "accountId": "1234567890",
                "accessToken": "test",
                "refreshToken": "test",
                "userId": users[0]["id"].as_str(),
                "someAccountField": "kept",
            });
            assert_matches(&account, &expected);
            assert_eq!(account["password"], Value::Null);
            let text = account.to_string();
            assert!(
                !text.contains("attacker") && !text.contains(EPOCH),
                "{text}"
            );
        }

        #[tokio::test]
        async fn cannot_be_replaced_when_a_user_signs_in_or_signs_up() {
            let setup = Setup::with(&reserved()).await;
            for _ in 0..2 {
                setup.sign_in(NEW_USER).await;
                assert_core_columns_intact(&setup, NEW_USER).await;
            }
        }

        #[tokio::test]
        async fn cannot_be_replaced_when_an_account_is_linked() {
            let setup = Setup::with(&reserved()).await;
            for _ in 0..2 {
                setup.link("test2@test.com").await;
                assert_core_columns_intact(&setup, EMAIL).await;
            }
        }

        #[tokio::test]
        async fn cannot_be_replaced_when_an_id_token_is_linked() {
            let profile = profile("1234567890", "link@test.com");
            let setup = Setup::new(Some(&reserved()), None, profile).await;
            let id_token =
                json!({ "token": "id-token", "accessToken": "test", "refreshToken": "test" });
            setup.link_with_id_token(id_token).await;
            assert_core_columns_intact(&setup, EMAIL).await;
        }

        #[tokio::test]
        async fn ignores_fields_that_are_not_input() {
            let hook = Hook::returning(
                json!({ "serverOwnedField": "from-provider", "someAccountField": "kept" }),
            );
            let setup = Setup::with(&hook).await;
            setup.sign_in(NEW_USER).await;
            setup.sign_in(NEW_USER).await;
            let expected = json!({ "serverOwnedField": null, "someAccountField": "kept" });
            setup.assert_account(expected).await;
        }

        #[tokio::test]
        async fn ignores_keys_that_are_not_declared_account_fields() {
            let hook =
                Hook::returning(json!({ "notDeclared": "ignored", "someAccountField": "kept" }));
            let setup = Setup::with(&hook).await;
            setup.sign_in(NEW_USER).await;
            let account = setup.account().await;
            assert_eq!(account["someAccountField"], "kept");
            assert!(account.get("notDeclared").is_none());
        }
    }

    mod field_validators {
        use super::*;

        #[tokio::test]
        async fn applies_an_async_field_transform_once() {
            let setup = Setup::with(&Hook::returning(json!({ "prefixedField": "value" }))).await;
            setup.sign_in(NEW_USER).await;
            setup
                .assert_account(json!({ "prefixedField": "prefix:value" }))
                .await;
        }

        #[tokio::test]
        async fn stores_the_value_a_field_transform_returns() {
            let hook = Hook::returning(json!({ "checkedField": "Mixed.Case@Example.com" }));
            let setup = Setup::with(&hook).await;
            setup.sign_in(NEW_USER).await;
            setup
                .assert_account(json!({ "checkedField": "mixed.case@example.com" }))
                .await;
        }

        #[tokio::test]
        async fn redirects_with_the_validation_code_when_a_value_fails_its_validator() {
            let hook = Hook::returning(json!({ "checkedField": "not-an-email" }));
            let setup = Setup::with(&hook).await;
            let location = setup.sign_in(NEW_USER).await;
            assert!(location.contains("error=VALIDATION_ERROR"), "{location}");
            assert!(google_accounts(&setup.test).await.is_empty());
        }

        #[tokio::test]
        async fn redirects_to_the_error_url_when_the_hook_fails() {
            let hook = Hook {
                fails: true,
                ..Default::default()
            };
            let setup = Setup::with(&hook).await;
            let location = setup.sign_in(NEW_USER).await;
            assert!(
                location.contains("error=unable_to_get_user_info"),
                "{location}"
            );
            assert!(google_accounts(&setup.test).await.is_empty());
        }
    }

    mod when_the_hook_has_nothing_to_store {
        use super::*;

        /// Signs in twice, and returns the columns each update changes.
        async fn sign_in_twice(
            hook: Option<&Hook>,
            updates: Option<bool>,
        ) -> (Setup, Vec<Vec<String>>) {
            let setup = Setup::new(hook, updates, None).await;
            setup.sign_in(NEW_USER).await;
            setup.sign_in(NEW_USER).await;
            let updates = setup.watch.updates.all().into_iter();
            let updates = updates.filter(|(model, _)| model == "account");
            let columns = updates.map(|(_, changes)| {
                let mut columns: Vec<_> = changes.into_keys().collect();
                columns.sort_unstable();
                columns
            });
            let columns = columns.collect();
            (setup, columns)
        }

        const TOKENS: [&str; 4] = ["accessToken", "idToken", "providerId", "refreshToken"];

        #[tokio::test]
        async fn adds_no_account_fields_to_the_update_when_the_option_is_unset() {
            let (setup, updates) = sign_in_twice(None, None).await;
            assert_eq!(updates, [TOKENS]);
            let expected = json!({ "someAccountField": null, "providerEmail": null });
            setup.assert_account(expected).await;
        }

        #[tokio::test]
        async fn makes_no_update_when_the_option_is_unset_and_updates_are_off() {
            let (_, updates) = sign_in_twice(None, Some(false)).await;
            assert!(updates.is_empty());
        }

        #[tokio::test]
        async fn writes_nothing_on_sign_in_when_updates_are_off() {
            let hook = hook("initial-value");
            let (setup, updates) = sign_in_twice(Some(&hook), Some(false)).await;
            assert_eq!(hook.calls.len(), 2);
            assert!(updates.is_empty());
            setup
                .assert_account(json!({ "someAccountField": "initial-value" }))
                .await;
        }

        #[tokio::test]
        async fn still_rejects_an_invalid_value_on_sign_in_when_updates_are_off() {
            let hook = Hook::returning(json!({ "checkedField": "user@example.com" }));
            let setup = Setup::new(Some(&hook), Some(false), None).await;
            setup.sign_in(NEW_USER).await;
            hook.set(json!({ "checkedField": "not-an-email" }));
            let location = setup.sign_in(NEW_USER).await;
            assert!(location.contains("error=VALIDATION_ERROR"), "{location}");
            setup
                .assert_account(json!({ "checkedField": "user@example.com" }))
                .await;
        }

        #[tokio::test]
        async fn leaves_the_update_as_it_was_when_the_hook_returns_nothing() {
            let (_, updates) = sign_in_twice(Some(&Hook::returning(Value::Null)), None).await;
            assert_eq!(updates, [TOKENS]);
        }

        #[tokio::test]
        async fn leaves_the_update_as_it_was_when_the_hook_returns_an_empty_object() {
            let (_, updates) = sign_in_twice(Some(&Hook::returning(json!({}))), None).await;
            assert_eq!(updates, [TOKENS]);
        }

        /// Undefined values cannot be expressed. Undeclared ones come closest,
        /// since they leave an object behind that has nothing to store.
        #[tokio::test]
        async fn leaves_the_update_as_it_was_when_the_hook_returns_only_unknown_values() {
            let hook = Hook::returning(json!({ "notDeclared": "ignored" }));
            let (_, updates) = sign_in_twice(Some(&hook), None).await;
            assert_eq!(updates, [TOKENS]);
        }
    }
}

//! Ported from `social.test.ts`.
//!
//! A local server answers for the providers, see [`MockServer`]. The checks
//! upstream makes in its request handlers are made on the recorded requests.

use std::sync::Arc;

use better_auth::BetterAuthOptions;
use better_auth::api::state::get_oauth_state;
use better_auth::test_utils::{TestInstance, TestResponse};
use better_auth_core::context::try_current_endpoint_context;
use better_auth_core::db::adapter::Where;
use better_auth_core::db::schema::DBFieldAttribute;
use better_auth_core::record;
use better_auth_core::types::{
    Account, AsyncCallback, GetUserInfoInput, HookData, MiddlewareOutcome, OAuth2Tokens,
    SocialProvider, TrustedProviders, ValidateUserInfoAction, ValidateUserInfoMethod,
    ValidateUserInfoParams, ValidateUserInfoRejection,
};
use better_auth_oauth2::token_endpoint_auth::TokenEndpointAuth;
use better_auth_oauth2::{ClientIdConfig, ProviderOptions};
use better_auth_social_providers::providers::*;
use better_auth_social_providers::{
    ProviderBridge, ProviderConfig, ProviderEndpoints, SocialOAuthProvider, SocialProvidersConfig,
    create_social_providers,
};
use serde_json::{Value, json};
use url::Url;

use crate::common::{
    Altered, Browser, Calls, MockServer, SigningKey, Watch, assert_matches, credentials,
    empty_instance, google, google_claims, headers, instance, middleware, options, query_of, rows,
    stateless_instance, text, with_id_tokens, with_profile,
};

const EMAIL: &str = "user@email.com";
const DRIVE: &str = "https://www.googleapis.com/auth/drive.readonly";

fn built_in(provider: impl SocialOAuthProvider + 'static) -> Vec<Arc<dyn SocialProvider>> {
    vec![Arc::new(ProviderBridge::built_in(Arc::new(provider)))]
}

/// The endpoints of the server, except for where the user signs in.
fn endpoints_of(server: &MockServer) -> ProviderEndpoints {
    ProviderEndpoints {
        authorization: None,
        ..server.endpoints()
    }
}

/// An instance without users that has these providers.
async fn with_providers(providers: Vec<Arc<dyn SocialProvider>>) -> TestInstance {
    empty_instance(|options| options.social_providers = providers).await
}

/// Google with a server that signs in `user@email.com`.
async fn google_server() -> MockServer {
    let server = MockServer::start().await;
    server.sign_in_as(EMAIL);
    server
}

/// The URL a sign-in leads to.
async fn authorization_url(test: &TestInstance, body: Value) -> Url {
    let response = test.post("/sign-in/social", body).await;
    assert_eq!(response.status(), 200, "{}", response.text());
    let body = response.json();
    assert_eq!(body["redirect"], true);
    Url::parse(body["url"].as_str().unwrap()).unwrap()
}

fn to(provider: &str) -> Value {
    json!({ "provider": provider, "callbackURL": "/callback" })
}

fn param(url: &Url, name: &str) -> Option<String> {
    query_of(url.as_str(), name)
}

/// Signs in with an ID token.
async fn sign_in_with_token(test: &TestInstance, provider: &str, token: &str) -> TestResponse {
    let body = json!({ "provider": provider, "idToken": { "token": token } });
    test.post("/sign-in/social", body).await
}

async fn accounts_of(test: &TestInstance, user_id: &str) -> Vec<Account> {
    let context = test.auth.context().await.unwrap();
    let adapter = context.require_internal_adapter().unwrap();
    adapter.find_accounts(user_id).await.unwrap()
}

async fn update_account(test: &TestInstance, id: &str, changes: better_auth_core::db::DbRecord) {
    let context = test.auth.context().await.unwrap();
    let adapter = context.require_internal_adapter().unwrap();
    adapter.update_account(id, changes).await.unwrap();
}

fn user_id(session: &Value) -> &str {
    session["user"]["id"].as_str().unwrap()
}

#[track_caller]
fn assert_signed_in(response: &TestResponse) {
    assert_eq!(response.status(), 302);
    assert!(
        !response.cookies()["better-auth.session_token"]
            .value
            .is_empty()
    );
}

mod social_providers {
    use super::*;

    /// Google maps profiles, and the options of Apple load when needed.
    async fn setup(server: &MockServer) -> TestInstance {
        server.issue(
            json!({}),
            google_claims(json!({ "email": EMAIL, "iss": "https://appleid.apple.com" })),
        );
        let mut mapped = GoogleOptions::from(credentials());
        mapped.endpoints = endpoints_of(server);
        mapped.provider.map_profile_to_user = Some(Arc::new(|profile| {
            let user = json!({
                "firstName": profile["given_name"],
                "lastName": profile["family_name"],
                "isOAuth": true,
            });
            Box::pin(async move { Ok(user.as_object().unwrap().clone()) })
        }));
        let endpoints = endpoints_of(server);
        let apple = ProviderConfig::lazy(move || {
            let mut options = AppleOptions::from(credentials());
            options.endpoints = endpoints.clone();
            async { Ok(Some(options)) }
        });
        let config = SocialProvidersConfig {
            google: Some(mapped.into()),
            apple: Some(apple),
            ..Default::default()
        };
        let providers = create_social_providers(config).await.unwrap();
        empty_instance(|options| {
            let fields = &mut options.user.model.additional_fields;
            fields.insert("firstName".into(), DBFieldAttribute::string());
            fields.insert("lastName".into(), DBFieldAttribute::string());
            fields.insert("isOAuth".into(), DBFieldAttribute::boolean());
            options.social_providers = providers;
            options.advanced.disable_origin_check = Some(false);
        })
        .await
    }

    fn with_welcome(provider: &str) -> Value {
        let mut body = to(provider);
        body["newUserCallbackURL"] = json!("/welcome");
        body
    }

    #[tokio::test]
    async fn should_be_able_to_add_social_providers() {
        let test = setup(&MockServer::start().await).await;
        let url = authorization_url(&test, with_welcome("google")).await;
        assert_eq!(url.host_str(), Some("accounts.google.com"));
    }

    /// See <https://github.com/better-auth/better-auth/issues/5441>.
    #[tokio::test]
    async fn should_forward_additional_params_to_the_authorization_url() {
        let test = setup(&MockServer::start().await).await;
        let mut body = to("google");
        body["additionalParams"] = json!({ "access_type": "offline", "hd": "example.com" });
        let url = authorization_url(&test, body).await;
        assert_eq!(param(&url, "access_type").as_deref(), Some("offline"));
        assert_eq!(param(&url, "hd").as_deref(), Some("example.com"));
    }

    #[tokio::test]
    async fn should_reject_additional_params_that_collide_with_reserved_oauth_params() {
        let test = setup(&MockServer::start().await).await;
        let mut body = to("google");
        body["additionalParams"] = json!({ "redirect_uri": "https://attacker.example/callback" });
        assert_eq!(test.post("/sign-in/social", body).await.status(), 400);
    }

    #[tokio::test]
    async fn should_be_able_to_sign_in_with_social_providers() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        let response = Browser::new(&test)
            .sign_in_social_with(with_welcome("google"))
            .await;
        assert_signed_in(&response);
        assert_eq!(response.location(), "/welcome");
    }

    /// See <https://github.com/better-auth/better-auth/issues/9215>.
    #[tokio::test]
    async fn redirects_a_built_in_callback_with_no_state_to_state_not_found() {
        let test = setup(&MockServer::start().await).await;
        let response = test.get("/callback/google").query("code", "test").await;
        assert_eq!(response.status(), 302);
        let location = response.location();
        assert_eq!(
            query_of(location, "error").as_deref(),
            Some("state_not_found")
        );
        assert_eq!(query_of(location, "state"), None);
    }

    /// Without the state cookie the state still says where to go.
    ///
    /// See <https://github.com/better-auth/better-auth/issues/5467> and
    /// <https://github.com/better-auth/better-auth/issues/10022>.
    #[tokio::test]
    async fn redirects_to_the_error_callback_url_of_the_flow_when_state_validation_fails() {
        let test = setup(&MockServer::start().await).await;
        let mut body = to("google");
        body["errorCallbackURL"] = json!("/oauth-error?source=oauth#retry");
        let url = authorization_url(&test, body).await;
        let state = param(&url, "state").unwrap();
        let callback = test.get("/callback/google").query("state", &state);
        let response = callback.query("code", "test").await;
        assert_eq!(response.status(), 302);
        let expected = "/oauth-error?source=oauth&error=state_mismatch#retry";
        assert_eq!(response.location(), expected);
    }

    #[tokio::test]
    async fn should_be_able_to_sign_in_with_async_social_provider() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        Browser::new(&test).sign_in_social("google").await;
        let mut browser = Browser::new(&test);
        let response = browser.sign_in_social_with(with_welcome("apple")).await;
        assert_signed_in(&response);
        assert_eq!(response.location(), "/callback");
        let accounts = browser.get("/list-accounts").await.json();
        let accounts = accounts.as_array().unwrap().iter();
        let mut providers: Vec<_> = accounts.map(|it| it["providerId"].as_str()).collect();
        providers.sort_unstable();
        assert_eq!(providers, [Some("apple"), Some("google")]);
    }

    #[tokio::test]
    async fn should_use_the_callback_url_if_the_user_is_already_registered() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        Browser::new(&test)
            .sign_in_social_with(with_welcome("google"))
            .await;
        let response = Browser::new(&test)
            .sign_in_social_with(with_welcome("google"))
            .await;
        assert_signed_in(&response);
        assert_eq!(response.location(), "/callback");
    }

    #[tokio::test]
    async fn should_be_able_to_map_profile_to_user() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        let expected = json!({ "isOAuth": true, "firstName": "First", "lastName": "Last" });
        assert_matches(&browser.session().await["user"], &expected);
    }

    #[tokio::test]
    async fn should_be_protected_from_callback_url_attacks() {
        let test = setup(&MockServer::start().await).await;
        let body = json!({ "provider": "google", "callbackURL": "https://evil.com/callback" });
        let response = test.post("/sign-in/social", body).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["message"], "Invalid callbackURL");
    }

    #[tokio::test]
    async fn should_refresh_the_access_token() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        let refreshed = json!({
            "access_token": "new-access-token",
            "refresh_token": "new-refresh-token",
            "token_type": "Bearer",
            "expires_in": 3600,
        });
        server.reply("/token#refresh_token", refreshed);
        let origin = headers([("origin", "http://localhost:3000")]);
        let mut browser = Browser::with(&test, origin);
        assert_signed_in(&browser.sign_in_social("google").await);
        let accounts = browser.get("/list-accounts").await.json();
        let body = json!({ "accountId": accounts[0]["id"] });
        let tokens = browser.post("/refresh-token", body).await.json();
        assert_eq!(tokens["accessToken"], "new-access-token");
        assert_eq!(tokens["refreshToken"], "new-refresh-token");
        assert_eq!(server.refreshed_with(), ["test"]);
    }
}

mod redirect_uri {
    use super::*;

    #[tokio::test]
    async fn should_infer_the_redirect_uri() {
        let server = MockServer::start().await;
        let test = instance(|options| {
            options.base_path = Some("/custom/path".into());
            options.social_providers = vec![google(&server, |_| {})];
        })
        .await;
        let url = authorization_url(&test, to("google")).await;
        let expected = "http%3A%2F%2Flocalhost%3A3000%2Fcustom%2Fpath%2Fcallback%2Fgoogle";
        assert!(url.as_str().contains(expected), "{url}");
    }

    #[tokio::test]
    async fn should_respect_a_custom_redirect_uri() {
        let server = MockServer::start().await;
        let custom = google(&server, |options| {
            options.provider.redirect_uri = Some("https://test.com/callback".into());
        });
        let test = instance(|options| options.social_providers = vec![custom]).await;
        let url = authorization_url(&test, to("google")).await;
        let expected = "redirect_uri=https%3A%2F%2Ftest.com%2Fcallback";
        assert!(url.as_str().contains(expected), "{url}");
    }
}

mod disable_sign_up {
    use super::*;

    const DISABLED: &str = "http://localhost:3000/api/auth/error?error=signup_disabled";

    /// Where the callback leads for a new user.
    async fn callback(
        change: impl FnOnce(&mut ProviderOptions),
        request_sign_up: bool,
    ) -> TestResponse {
        let server = google_server().await;
        let provider = google(&server, |options| change(&mut options.provider));
        let test = instance(|options| options.social_providers = vec![provider]).await;
        let mut body = to("google");
        body["newUserCallbackURL"] = json!("/welcome");
        if request_sign_up {
            body["requestSignUp"] = json!(true);
        }
        let response = Browser::new(&test).sign_in_social_with(body).await;
        let users = rows(&test, "user", vec![Where::eq("email", EMAIL)]).await;
        assert_eq!(users.is_empty(), response.location().contains("error"));
        response
    }

    #[tokio::test]
    async fn should_not_create_a_user_when_implicit_sign_up_is_disabled() {
        let response = callback(|options| options.disable_implicit_sign_up = true, false).await;
        assert!(response.location().starts_with(DISABLED));
    }

    #[tokio::test]
    async fn should_create_a_user_when_implicit_sign_up_is_disabled_but_it_is_requested() {
        let response = callback(|options| options.disable_implicit_sign_up = true, true).await;
        assert_signed_in(&response);
        assert_eq!(response.location(), "/welcome");
    }

    #[tokio::test]
    async fn should_not_create_a_user_when_sign_up_is_disabled() {
        let response = callback(|options| options.disable_sign_up = true, false).await;
        assert!(response.location().starts_with(DISABLED));
    }

    /// Google that accepts every ID token as this user.
    fn accepting(server: &MockServer, email: &str, disabled: bool) -> Arc<dyn SocialProvider> {
        let profile = json!({
            "user": { "email": email, "name": "Google User", "email_verified": true },
            "data": google_claims(json!({ "email": email, "sub": "google-id-token-user" })),
        });
        google(server, |options| {
            options.provider.disable_sign_up = disabled;
            with_id_tokens(&mut options.provider, true);
            with_profile(&mut options.provider, Some(profile));
        })
    }

    #[track_caller]
    fn assert_disabled(response: &TestResponse) {
        assert_eq!(response.status(), 401);
        let expected = json!({ "code": "OAUTH_LINK_ERROR", "message": "signup disabled" });
        assert_matches(&response.json(), &expected);
    }

    async fn rejects_id_token_sign_in(request_sign_up: Option<bool>) {
        let (server, email) = (MockServer::start().await, "new-id-token-user@example.com");
        let test = with_providers(vec![accepting(&server, email, true)]).await;
        let mut body = json!({ "provider": "google", "idToken": { "token": "a.b.c" } });
        if let Some(request) = request_sign_up {
            body["requestSignUp"] = json!(request);
        }
        let response = test.post("/sign-in/social", body).await;
        assert!(rows(&test, "user", vec![]).await.is_empty());
        assert_disabled(&response);
    }

    /// See <https://github.com/better-auth/better-auth/issues/11480>.
    #[tokio::test]
    async fn rejects_id_token_sign_in_for_a_new_user_without_request_sign_up() {
        rejects_id_token_sign_in(None).await;
    }

    #[tokio::test]
    async fn rejects_id_token_sign_in_for_a_new_user_with_request_sign_up() {
        rejects_id_token_sign_in(Some(true)).await;
    }

    /// Upstream changes the options of the provider. Here a second instance
    /// uses the same database.
    #[tokio::test]
    async fn allows_an_existing_id_token_user_to_sign_in_when_sign_up_is_disabled() {
        let (server, email) = (
            MockServer::start().await,
            "existing-id-token-user@example.com",
        );
        let database = Watch::default().sqlite(&options(|_| {})).await;
        let configure = |disabled| {
            let provider = accepting(&server, email, disabled);
            empty_instance(|options| {
                options.database = Some(database.clone());
                options.social_providers = vec![provider];
            })
        };
        let first = sign_in_with_token(&configure(false).await, "google", "a.b.c").await;
        assert_eq!(first.status(), 200, "{}", first.text());
        let second = sign_in_with_token(&configure(true).await, "google", "a.b.c").await;
        assert_eq!(second.status(), 200, "{}", second.text());
        assert_matches(
            &second.json(),
            &json!({ "redirect": false, "user": { "email": email } }),
        );
    }

    #[tokio::test]
    async fn keeps_the_top_level_sign_up_restriction_for_id_token_sign_in() {
        let server = MockServer::start().await;
        let provider = accepting(&server, "top-level-id-token-user@example.com", false);
        let test = with_providers(vec![Arc::new(Altered {
            signs_up_nobody: true,
            ..Altered::new(provider)
        })])
        .await;
        assert_disabled(&sign_in_with_token(&test, "google", "a.b.c").await);
    }
}

mod sign_in {
    use super::*;

    /// Upstream sets the clock to the repeated hour of a time zone. Dates here
    /// have no time zone to get wrong, so this checks the time itself.
    ///
    /// See <https://github.com/better-auth/better-auth/issues/12046>.
    #[tokio::test]
    async fn does_not_create_oauth_state_that_is_already_expired() {
        let (server, created) = (MockServer::start().await, Calls::<HookData>::new());
        let test = instance(|options| {
            options.social_providers = vec![google(&server, |_| {})];
            options.database_hooks.verification.create.after = Some(created.callback());
        })
        .await;
        authorization_url(&test, to("google")).await;
        assert_eq!(created.len(), 1);
        let expires = created.last().data["expiresAt"].as_date().unwrap();
        let left = expires - chrono::Utc::now();
        assert!((590..=600).contains(&left.num_seconds()), "{left}");
    }

    async fn session_after_sign_in(test: &TestInstance) -> Value {
        let mut browser = Browser::new(test);
        assert_signed_in(&browser.sign_in_social("google").await);
        browser.session().await
    }

    #[tokio::test]
    async fn should_take_the_user_info_of_the_provider_during_sign_in() {
        let server = google_server().await;
        let test = instance(|options| options.social_providers = vec![google(&server, |_| {})]);
        let session = session_after_sign_in(&test.await).await;
        assert_eq!(session["user"]["name"], "First Last");
    }

    #[tokio::test]
    async fn should_allow_user_info_override_during_sign_in() {
        let server = google_server().await;
        let provider = google(&server, |options| {
            options.provider.override_user_info_on_sign_in = true;
        });
        let test = with_providers(vec![provider]).await;
        let session = session_after_sign_in(&test).await;
        assert_eq!(session["user"]["name"], "First Last");
        server.sign_in_with(json!({ "email": EMAIL, "name": "Updated User" }));
        let session = session_after_sign_in(&test).await;
        assert_eq!(session["user"]["name"], "Updated User");
    }

    /// The state in the callback of a sign-in, and the `state` parameter.
    async fn state_with(additional_data: Value) -> (Value, String) {
        let (server, states) = (google_server().await, Calls::new());
        let recorded = states.clone();
        let test = empty_instance(|options| {
            options.social_providers = vec![google(&server, |_| {})];
            options.hooks.after = Some(middleware(move |ctx| {
                let states = recorded.clone();
                async move {
                    if ctx.path == "/callback/:id" {
                        states.push(get_oauth_state().await?.unwrap());
                    }
                    Ok(MiddlewareOutcome::Continue)
                }
            }));
        })
        .await;
        let mut body = to("google");
        body["additionalData"] = additional_data;
        let mut browser = Browser::new(&test);
        let response = browser.post("/sign-in/social", body).await;
        let state = query_of(response.json()["url"].as_str().unwrap(), "state").unwrap();
        browser.callback("google", &response).await;
        (serde_json::to_value(states.last()).unwrap(), state)
    }

    #[tokio::test]
    async fn should_allow_additional_data_in_oauth_state() {
        let (mut data, state) = state_with(json!({ "invitedBy": "user-123" })).await;
        let data = data.as_object_mut().unwrap();
        assert!(data.remove("codeVerifier").unwrap().is_string());
        assert!(data.remove("expiresAt").unwrap().is_number());
        let expected = json!({
            "callbackURL": "/callback",
            "invitedBy": "user-123",
            "errorURL": "http://localhost:3000/api/auth/error",
            "oauthState": state,
        });
        assert_eq!(Value::Object(data.clone()), expected);
    }

    #[tokio::test]
    async fn should_not_allow_overriding_the_reserved_fields_of_oauth_state() {
        let spoofed = json!({
            "codeVerifier": "test-code-verifier",
            "callbackURL": "test-callback-url",
            "errorURL": "test-error-url",
            "newUserURL": "test-new-user-url",
            "link": { "email": "test-email", "userId": "test-user-id" },
            "requestSignUp": true,
            "expiresAt": chrono::Utc::now().timestamp_millis(),
            "serverContext": { "spoofed": true },
        });
        let (data, _) = state_with(spoofed.clone()).await;
        for (name, value) in spoofed.as_object().unwrap() {
            assert_ne!(data.get(name), Some(value), "{name}");
        }
        assert_eq!(data.get("serverContext"), None);
    }

    #[tokio::test]
    async fn should_not_update_the_account_on_sign_in() {
        let server = google_server().await;
        let test = instance(|options| {
            options.account.update_account_on_sign_in = Some(false);
            options.social_providers = vec![google(&server, |_| {})];
        })
        .await;
        let session = session_after_sign_in(&test).await;
        let account = accounts_of(&test, user_id(&session)).await.remove(0);
        let changes = record! { "accessToken" => "new-access-token" };
        update_account(&test, &account.id, changes).await;
        let session = session_after_sign_in(&test).await;
        let account = accounts_of(&test, user_id(&session)).await.remove(0);
        assert_eq!(account.access_token.as_deref(), Some("new-access-token"));
    }
}

/// See <https://github.com/better-auth/better-auth/issues/4498>.
mod google_with_multiple_client_ids {
    use super::*;

    const WEB: &str = "123-web.googleusercontent.com";
    const IOS: &str = "456-ios.googleusercontent.com";
    const ANDROID: &str = "789-android.googleusercontent.com";

    fn token(claims: Value) -> String {
        SigningKey::shared().sign(google_claims(claims))
    }

    fn token_for(audience: &str) -> String {
        token(json!({
            "email": "mobile-user@example.com",
            "name": "Mobile User",
            "sub": "google-sub-999",
            "aud": audience,
        }))
    }

    fn with_ids(server: &MockServer, ids: &[&str]) -> Arc<dyn SocialProvider> {
        server.publish(&[SigningKey::shared().public.clone()]);
        let ids = ids.iter().map(|&id| id.to_owned()).collect();
        google(server, |options| {
            options.provider.client_id = Some(ClientIdConfig::Multiple(ids));
        })
    }

    async fn accepts(audience: &str) {
        let server = MockServer::start().await;
        let test = with_providers(vec![with_ids(&server, &[WEB, IOS, ANDROID])]).await;
        let response = sign_in_with_token(&test, "google", &token_for(audience)).await;
        let expected = json!({
            "redirect": false,
            "user": { "email": "mobile-user@example.com" },
        });
        assert_matches(&response.json(), &expected);
    }

    #[tokio::test]
    async fn accepts_an_id_token_issued_for_the_web_client() {
        accepts(WEB).await;
    }

    #[tokio::test]
    async fn accepts_an_id_token_issued_for_the_ios_client() {
        accepts(IOS).await;
    }

    #[tokio::test]
    async fn accepts_an_id_token_issued_for_the_android_client() {
        accepts(ANDROID).await;
    }

    #[tokio::test]
    async fn rejects_an_id_token_whose_audience_is_not_configured() {
        let server = MockServer::start().await;
        let test = with_providers(vec![with_ids(&server, &[WEB, IOS])]).await;
        let token = token_for("999-unknown.googleusercontent.com");
        assert_eq!(
            sign_in_with_token(&test, "google", &token).await.status(),
            401
        );
    }

    #[tokio::test]
    async fn returns_401_when_a_verified_profile_resolves_an_invalid_account_subject() {
        let server = MockServer::start().await;
        let test = with_providers(vec![Arc::new(Altered {
            subject: Some(""),
            ..Altered::new(with_ids(&server, &[WEB]))
        })])
        .await;
        let response = sign_in_with_token(&test, "google", &token_for(WEB)).await;
        assert_eq!(response.status(), 401);
        let expected = json!({
            "code": "FAILED_TO_GET_USER_INFO",
            "message": "Failed to get user info",
        });
        assert_eq!(response.json(), expected);
    }

    #[tokio::test]
    async fn uses_the_first_client_id_for_the_authorization_url() {
        let server = MockServer::start().await;
        let test = with_providers(vec![with_ids(&server, &[WEB, IOS, ANDROID])]).await;
        let url = authorization_url(&test, to("google")).await;
        assert_eq!(param(&url, "client_id").as_deref(), Some(WEB));
        assert!(!url.as_str().contains(IOS));
    }

    #[tokio::test]
    async fn rejects_no_client_ids_at_sign_in_time() {
        let server = MockServer::start().await;
        let test = with_providers(vec![with_ids(&server, &[])]).await;
        assert_eq!(
            test.post("/sign-in/social", to("google")).await.status(),
            500
        );
    }

    #[tokio::test]
    async fn returns_403_for_an_unverified_id_token_when_verification_is_required() {
        let (server, email) = (MockServer::start().await, "mobile-unverified@example.com");
        server.publish(&[SigningKey::shared().public.clone()]);
        let provider = google(&server, |options| {
            options.provider.client_id = Some(WEB.into());
            options.provider.require_email_verification = true;
        });
        let test = empty_instance(|options| {
            options.social_providers = vec![provider];
            options.email_and_password.enabled = Some(true);
            options.email_and_password.require_email_verification = Some(false);
        })
        .await;
        let token = token(json!({ "email": email, "email_verified": false, "aud": WEB }));
        let response = sign_in_with_token(&test, "google", &token).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.code(), "EMAIL_NOT_VERIFIED");

        // The user is still created. Only the session is withheld.
        let users = rows(&test, "user", vec![Where::eq("email", email)]).await;
        assert_eq!(users[0]["emailVerified"].as_bool(), Some(false));
        assert!(rows(&test, "session", vec![]).await.is_empty());
    }

    /// The `hd` parameter is only a hint, so the claim has to be checked.
    async fn sign_in_with_domain(hd: Option<&str>) -> TestResponse {
        let server = MockServer::start().await;
        server.publish(&[SigningKey::shared().public.clone()]);
        let provider = google(&server, |options| options.hd = Some("example.com".into()));
        let test = with_providers(vec![provider]).await;
        let mut claims = json!({ "email": "hd-user@example.com" });
        if let Some(hd) = hd {
            claims["hd"] = json!(hd);
        }
        sign_in_with_token(&test, "google", &token(claims)).await
    }

    #[tokio::test]
    async fn accepts_an_id_token_of_the_configured_hosted_domain() {
        let response = sign_in_with_domain(Some("example.com")).await;
        let expected = json!({ "redirect": false, "user": { "email": "hd-user@example.com" } });
        assert_matches(&response.json(), &expected);
    }

    #[tokio::test]
    async fn rejects_an_id_token_of_a_different_hosted_domain() {
        assert_eq!(sign_in_with_domain(Some("other.com")).await.status(), 401);
    }

    #[tokio::test]
    async fn rejects_an_id_token_without_a_hosted_domain() {
        assert_eq!(sign_in_with_domain(None).await.status(), 401);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/4498>.
mod other_providers_with_multiple_client_ids {
    use super::*;

    fn with_ids(ids: &[&str]) -> ProviderOptions {
        let ids = ids.iter().map(|&id| id.to_owned()).collect();
        ProviderOptions {
            client_id: Some(ClientIdConfig::Multiple(ids)),
            ..credentials()
        }
    }

    fn apple(ids: &[&str]) -> Vec<Arc<dyn SocialProvider>> {
        built_in(Apple::new(AppleOptions::from(with_ids(ids))))
    }

    fn facebook(ids: &[&str]) -> Vec<Arc<dyn SocialProvider>> {
        built_in(Facebook::new(FacebookOptions::from(with_ids(ids))))
    }

    fn cognito(ids: &[&str]) -> Vec<Arc<dyn SocialProvider>> {
        let options = CognitoOptions {
            domain: "test.auth.us-east-1.amazoncognito.com".into(),
            region: "us-east-1".into(),
            user_pool_id: "us-east-1_testpool".into(),
            ..CognitoOptions::from(with_ids(ids))
        };
        built_in(Cognito::new(options).unwrap())
    }

    async fn uses(id: &str, providers: Vec<Arc<dyn SocialProvider>>) {
        let provider = providers[0].id().to_owned();
        let url = authorization_url(&with_providers(providers).await, to(&provider)).await;
        assert_eq!(param(&url, "client_id").as_deref(), Some(id));
    }

    async fn fails(providers: Vec<Arc<dyn SocialProvider>>) {
        let body = to(providers[0].id());
        let test = with_providers(providers).await;
        assert_eq!(test.post("/sign-in/social", body).await.status(), 500);
    }

    #[tokio::test]
    async fn apple_uses_the_first_client_id_for_the_auth_url() {
        uses("apple-web", apple(&["apple-web", "apple-ios"])).await;
    }

    #[tokio::test]
    async fn facebook_uses_the_first_client_id_for_the_auth_url() {
        uses("fb-web", facebook(&["fb-web", "fb-mobile"])).await;
    }

    #[tokio::test]
    async fn cognito_uses_the_first_client_id_for_the_auth_url() {
        uses("cog-web", cognito(&["cog-web", "cog-mobile"])).await;
    }

    #[tokio::test]
    async fn apple_rejects_no_client_ids() {
        fails(apple(&[])).await;
    }

    #[tokio::test]
    async fn facebook_rejects_no_client_ids() {
        fails(facebook(&[])).await;
    }

    #[tokio::test]
    async fn cognito_rejects_no_client_ids() {
        fails(cognito(&[])).await;
    }
}

/// See <https://github.com/better-auth/better-auth/issues/12293>.
mod kakao {
    use super::*;

    const REST_API_KEY: &str = "kakao-rest-api-key";
    const NATIVE_APP_KEY: &str = "kakao-native-app-key";
    const USER_ID: &str = "4012345678";
    const EMAIL: &str = "kakao-user@example.com";

    async fn setup(trusted: bool) -> (MockServer, TestInstance) {
        let server = MockServer::start().await;
        server.publish(&[SigningKey::shared().public.clone()]);
        let mut provider = KakaoOptions::from(credentials());
        let ids = vec![REST_API_KEY.into(), NATIVE_APP_KEY.into()];
        provider.provider.client_id = Some(ClientIdConfig::Multiple(ids));
        provider.endpoints = endpoints_of(&server);
        let test = empty_instance(|options| {
            options.social_providers = built_in(Kakao::new(provider));
            options.email_and_password.enabled = Some(true);
            if trusted {
                let providers = TrustedProviders::Static(vec!["kakao".into()]);
                options.account.account_linking.trusted_providers = Some(providers);
            }
        })
        .await;
        (server, test)
    }

    /// Tokens from the native SDKs carry the native app key as `aud`.
    async fn sign_in(test: &TestInstance) -> TestResponse {
        let token = SigningKey::shared().sign(json!({
            "nickname": "Kakao User",
            "picture": "https://example.com/kakao-thumbnail.jpg",
            "email": EMAIL,
            "iss": "https://kauth.kakao.com",
            "aud": NATIVE_APP_KEY,
            "sub": USER_ID,
        }));
        sign_in_with_token(test, "kakao", &token).await
    }

    /// Signs up with a password, and returns the id of the verified user.
    async fn sign_up(test: &TestInstance) -> String {
        let user = json!({ "email": EMAIL, "password": "kakao-password-1", "name": "Local User" });
        let response = test.post("/sign-up/email", user).await.json();
        let id = user_id(&response).to_owned();
        crate::common::update_user(test, &id, record! { "emailVerified" => true }).await;
        id
    }

    #[tokio::test]
    async fn creates_an_unverified_user_whose_account_id_is_the_kakao_user_id() {
        let (_server, test) = setup(false).await;
        let response = sign_in(&test).await.json();
        let expected = json!({
            "redirect": false,
            "user": { "email": EMAIL, "emailVerified": false },
        });
        assert_matches(&response, &expected);
        let accounts = accounts_of(&test, user_id(&response)).await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].provider_id, "kakao");
        assert_eq!(accounts[0].account_id, USER_ID);
    }

    #[tokio::test]
    async fn does_not_link_to_an_existing_user_with_the_same_email() {
        let (_server, test) = setup(false).await;
        sign_up(&test).await;
        let response = sign_in(&test).await;
        assert_eq!(response.status(), 401);
        assert_eq!(response.code(), "OAUTH_LINK_ERROR");
    }

    #[tokio::test]
    async fn links_to_an_existing_user_with_the_same_email_when_trusted() {
        let (_server, test) = setup(true).await;
        let id = sign_up(&test).await;
        assert_eq!(user_id(&sign_in(&test).await.json()), id);
    }

    #[tokio::test]
    async fn uses_the_rest_api_key_for_the_redirect_flow() {
        let (_server, test) = setup(false).await;
        let url = authorization_url(&test, to("kakao")).await;
        assert_eq!(param(&url, "client_id").as_deref(), Some(REST_API_KEY));
        assert!(!url.as_str().contains(NATIVE_APP_KEY));
    }
}

mod apple {
    use super::*;

    fn claims(sub: &str, email: &str) -> Value {
        json!({
            "sub": sub,
            "email": email,
            "email_verified": true,
            "is_private_email": true,
            "real_user_status": 2,
        })
    }

    async fn setup(server: &MockServer, change: impl FnOnce(&mut ProviderOptions)) -> TestInstance {
        let mut options = AppleOptions::from(credentials());
        options.endpoints = endpoints_of(server);
        with_id_tokens(&mut options.provider, true);
        change(&mut options.provider);
        with_providers(built_in(Apple::new(options))).await
    }

    #[tokio::test]
    async fn should_not_use_the_email_as_fallback_for_the_name() {
        let server = MockServer::start().await;
        let email = "user@privaterelay.appleid.com";
        server.issue(json!({}), claims("001341.example.1128", email));
        let test = setup(&server, |_| {}).await;
        let mut browser = Browser::new(&test);
        assert_signed_in(&browser.sign_in_social("apple").await);
        let session = browser.session().await;
        assert_eq!(session["user"]["email"], email);
        assert_eq!(session["user"]["name"], "");
    }

    #[tokio::test]
    async fn should_use_the_name_that_comes_with_the_callback() {
        let server = MockServer::start().await;
        let email = "user2@privaterelay.appleid.com";
        server.issue(json!({}), claims("001341.example.1129", email));
        let test = setup(&server, |_| {}).await;
        let mut browser = Browser::new(&test);
        let response = browser.post("/sign-in/social", to("apple")).await;
        let state = query_of(response.json()["url"].as_str().unwrap(), "state").unwrap();
        let user = json!({
            "name": { "firstName": "Better", "lastName": "Auth" },
            "email": email,
        });
        let form = json!({ "state": state, "code": "test", "user": user.to_string() });

        // Apple posts the form, which leads to the callback with a query.
        let response = browser.post("/callback/apple", form).await;
        assert_eq!(response.status(), 302);
        let location = response.location();
        assert!(location.contains("/callback/apple"), "{location}");
        assert!(query_of(location, "user").is_some(), "{location}");
        let (_, query) = location.split_once('?').unwrap();
        assert_signed_in(&browser.get(&format!("/callback/apple?{query}")).await);
        assert_eq!(browser.session().await["user"]["name"], "Better Auth");
    }

    /// Signs in with an ID token, and a user next to it.
    async fn sign_in(email: &str, user: Option<Value>) -> Value {
        let server = MockServer::start().await;
        let test = setup(&server, |_| {}).await;
        let token = SigningKey::shared().sign(claims("001341.example.idtoken", email));
        let mut body = to("apple");
        body["idToken"] = json!({ "token": token });
        if let Some(user) = user {
            body["idToken"]["user"] = user;
        }
        let response = test.post("/sign-in/social", body).await.json();
        assert_eq!(response["redirect"], false);
        assert!(response["token"].is_string());
        assert_eq!(response["user"]["email"], email);
        response["user"].clone()
    }

    #[tokio::test]
    async fn should_pass_the_name_next_to_the_id_token() {
        let email = "idtoken-user@privaterelay.appleid.com";
        let name = json!({ "firstName": "First", "lastName": "Last" });
        let user = sign_in(email, Some(json!({ "name": name, "email": email }))).await;
        assert_eq!(user["name"], "First Last");
    }

    #[tokio::test]
    async fn should_result_in_an_empty_name_when_there_is_none_next_to_the_id_token() {
        let user = sign_in("noname-user@privaterelay.appleid.com", None).await;
        assert_eq!(user["name"], "");
    }

    /// Accepts ID tokens for requests from iOS, and records the platforms.
    pub(super) fn from_ios(options: &mut ProviderOptions) -> Calls<Option<String>> {
        let seen = Calls::new();
        let recorded = seen.clone();
        options.verify_id_token = Some(Arc::new(move |_, _| {
            let platform = try_current_endpoint_context().and_then(|ctx| {
                let platform = ctx.headers.get("x-platform")?;
                Some(platform.to_str().unwrap().to_owned())
            });
            recorded.push(platform.clone());
            Box::pin(async move { Ok(platform.as_deref() == Some("ios")) })
        }));
        seen
    }

    /// The callback gets no context, but it can ask for the current one.
    ///
    /// See <https://github.com/better-auth/better-auth/issues/1214>.
    #[tokio::test]
    async fn should_have_the_request_context_in_verify_id_token_for_sign_in() {
        let server = MockServer::start().await;
        let (seen, email) = (Calls::new(), "ctx-signin@privaterelay.appleid.com");
        let recorded = seen.clone();
        let test = setup(&server, move |options| recorded.push(from_ios(options))).await;
        let platforms = seen.last();
        let token = SigningKey::shared().sign(claims("001341.example.ctx-signin", email));
        let sign_in = |platform: &str| {
            let body = json!({ "provider": "apple", "idToken": { "token": token } });
            let request = test.post("/sign-in/social", body);
            request.headers(&headers([("x-platform", platform)]))
        };
        assert_eq!(sign_in("android").await.status(), 401);
        assert_eq!(platforms.last().as_deref(), Some("android"));
        let accepted = sign_in("ios").await;
        assert_eq!(platforms.last().as_deref(), Some("ios"));
        let expected = json!({ "redirect": false, "user": { "email": email } });
        assert_matches(&accepted.json(), &expected);
    }
}

/// See <https://github.com/better-auth/better-auth/issues/1214>.
#[tokio::test]
async fn should_have_the_request_context_in_verify_id_token_for_account_linking() {
    let (server, mut platforms) = (MockServer::start().await, Calls::new());
    let provider = google(&server, |options| {
        platforms = apple::from_ios(&mut options.provider);
    });
    let test = instance(|options| options.social_providers = vec![provider]).await;
    let token = SigningKey::shared().sign(google_claims(json!({
        "email": "test@test.com",
        "sub": "ctx-link-google-sub",
    })));
    let mut browser = Browser::signed_in(&test).await;
    let body = json!({ "provider": "google", "idToken": { "token": token } });

    browser
        .headers
        .insert("x-platform", "android".parse().unwrap());
    let rejected = browser.post("/link-social", body.clone()).await;
    assert_eq!(platforms.last().as_deref(), Some("android"));
    assert_eq!(rejected.status(), 401);

    browser.headers.insert("x-platform", "ios".parse().unwrap());
    let accepted = browser.post("/link-social", body).await;
    assert_eq!(platforms.last().as_deref(), Some("ios"));
    assert_eq!(accepted.status(), 200, "{}", accepted.text());
    let accounts = browser.get("/list-accounts").await.json();
    let mut accounts = accounts.as_array().unwrap().iter();
    assert!(accounts.any(|account| account["providerId"] == "google"));
}

mod vercel {
    use super::*;

    fn profile() -> Value {
        json!({
            "sub": "vercel_user_123",
            "email": "vercel@test.com",
            "email_verified": true,
            "name": "Vercel User",
            "preferred_username": "verceluser",
            "picture": "https://vercel.com/avatar.png",
        })
    }

    async fn vercel_server(profile: Value) -> MockServer {
        let server = MockServer::start().await;
        server.issue(
            json!({ "token_type": "Bearer", "expires_in": 3600 }),
            profile.clone(),
        );
        server.reply("/userinfo", profile);
        server
    }

    fn vercel(
        server: &MockServer,
        change: impl FnOnce(&mut VercelOptions),
    ) -> Vec<Arc<dyn SocialProvider>> {
        let mut options = VercelOptions::from(credentials());
        options.endpoints = endpoints_of(server);
        change(&mut options);
        built_in(Vercel::new(options).unwrap())
    }

    fn to_dashboard() -> Value {
        json!({
            "provider": "vercel",
            "callbackURL": "/dashboard",
            "newUserCallbackURL": "/welcome",
        })
    }

    #[tokio::test]
    async fn creates_a_session_through_the_built_in_callback_using_workload_oidc() {
        const ASSERTION_TYPE: &str = "urn:vercel:params:oauth:client-assertion-type:oidc-bearer";
        let server = MockServer::start().await;
        let tokens = json!({
            "access_token": "user-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
        });
        server.reply("/token", tokens);
        let profile = json!({
            "sub": "vercel-user",
            "email": "user@example.com",
            "email_verified": true,
            "name": "Vercel User",
        });
        server.reply("/userinfo", profile);

        let issued = Calls::new();
        let recorded = issued.clone();
        let providers = vercel(&server, |options| {
            options.provider.client_id = Some("vercel-client".into());
            options.provider.client_secret = None;
            options.token_endpoint_auth = Some(TokenEndpointAuth::Custom {
                customize_request: Arc::new(move |request| {
                    recorded.push(());
                    Box::pin(async move {
                        request.body.set("client_id", "vercel-client");
                        request.body.set("client_assertion", "workload-oidc-token");
                        request.body.set("client_assertion_type", ASSERTION_TYPE);
                        Ok(())
                    })
                }),
            });
        });
        let test = with_providers(providers).await;
        let mut browser = Browser::new(&test);
        let body = json!({ "provider": "vercel", "callbackURL": "/dashboard" });
        let response = browser.post("/sign-in/social", body).await;
        assert!(issued.is_empty());
        let response = browser.callback("vercel", &response).await;
        assert_eq!(response.location(), "/dashboard");
        assert_eq!(issued.len(), 1);

        let requests = server.requests();
        let paths: Vec<_> = requests.iter().map(|it| it.path.as_str()).collect();
        assert_eq!(paths, ["/token", "/userinfo"]);
        let form = requests[0].form();
        let expected = [
            ("grant_type", "authorization_code"),
            ("client_id", "vercel-client"),
            ("client_assertion", "workload-oidc-token"),
            ("client_assertion_type", ASSERTION_TYPE),
            (
                "redirect_uri",
                "http://localhost:3000/api/auth/callback/vercel",
            ),
        ];
        for (name, value) in expected {
            assert_eq!(form[name], value);
        }
        assert!(!form["code_verifier"].is_empty());
        assert!(!form.contains_key("client_secret"));
        assert_eq!(requests[0].header("authorization"), None);
        assert_eq!(
            requests[1].header("authorization"),
            Some("Bearer user-access-token")
        );

        let session = browser.session().await;
        let expected = json!({ "email": "user@example.com", "emailVerified": true });
        assert_matches(&session["user"], &expected);
        let accounts = accounts_of(&test, user_id(&session)).await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].provider_id, "vercel");
        assert_eq!(accounts[0].account_id, "vercel-user");
    }

    #[tokio::test]
    async fn should_configure_the_provider_correctly() {
        let test = with_providers(vercel(&MockServer::start().await, |_| {})).await;
        let context = test.auth.context().await.unwrap();
        assert_eq!(context.social_providers[0].id(), "vercel");
        assert_eq!(context.social_providers[0].name(), "Vercel");
    }

    #[tokio::test]
    async fn should_initiate_the_flow_with_pkce() {
        let test = with_providers(vercel(&MockServer::start().await, |_| {})).await;
        let url = authorization_url(&test, to("vercel")).await;
        assert!(
            url.as_str()
                .starts_with("https://vercel.com/oauth/authorize"),
            "{url}"
        );
        assert!(param(&url, "code_challenge").is_some());
        assert_eq!(
            param(&url, "code_challenge_method").as_deref(),
            Some("S256")
        );
    }

    #[tokio::test]
    async fn should_complete_the_flow_and_create_a_user() {
        let server = vercel_server(profile()).await;
        let test = with_providers(vercel(&server, |_| {})).await;
        let mut browser = Browser::new(&test);
        let response = browser.sign_in_social_with(to_dashboard()).await;
        assert_signed_in(&response);
        assert_eq!(response.location(), "/welcome");
        assert!(!server.requests()[0].form()["code_verifier"].is_empty());

        let session = browser.session().await;
        let expected = json!({
            "email": "vercel@test.com",
            "name": "Vercel User",
            "image": "https://vercel.com/avatar.png",
            "emailVerified": true,
        });
        assert_matches(&session["user"], &expected);
        let accounts = accounts_of(&test, user_id(&session)).await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].provider_id, "vercel");
        assert_eq!(accounts[0].account_id, "vercel_user_123");
    }

    #[tokio::test]
    async fn should_use_preferred_username_as_fallback_for_the_name() {
        let server = vercel_server(json!({
            "sub": "vercel_user_456",
            "email": "noname@vercel.com",
            "email_verified": true,
            "preferred_username": "cooldev",
            "picture": "https://vercel.com/avatar2.png",
        }))
        .await;
        let test = with_providers(vercel(&server, |_| {})).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social_with(to_dashboard()).await;
        assert_eq!(browser.session().await["user"]["name"], "cooldev");
    }

    #[tokio::test]
    async fn should_allow_additional_scopes() {
        let scopes = ["openid", "email", "profile", "offline_access"];
        let providers = vercel(&MockServer::start().await, |options| {
            options.provider.scope = Some(scopes.map(Into::into).to_vec());
        });
        let url = authorization_url(&with_providers(providers).await, to("vercel")).await;
        let requested = param(&url, "scope").unwrap();
        for scope in scopes {
            assert!(
                requested.split(' ').any(|it| it == scope),
                "{scope} in {requested}"
            );
        }
    }

    #[tokio::test]
    async fn should_support_map_profile_to_user() {
        let server = vercel_server(profile()).await;
        let providers = vercel(&server, |options| {
            options.provider.map_profile_to_user = Some(Arc::new(|profile| {
                let user = json!({ "vercelUserId": profile["sub"] });
                Box::pin(async move { Ok(user.as_object().unwrap().clone()) })
            }));
        });
        let test = empty_instance(|options| {
            let fields = &mut options.user.model.additional_fields;
            fields.insert("vercelUserId".into(), DBFieldAttribute::string());
            options.social_providers = providers;
        })
        .await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social_with(to_dashboard()).await;
        assert_eq!(
            browser.session().await["user"]["vercelUserId"],
            "vercel_user_123"
        );
    }

    #[tokio::test]
    async fn should_redirect_existing_users_to_the_callback_url() {
        let server = vercel_server(profile()).await;
        let test = with_providers(vercel(&server, |_| {})).await;
        let mut browser = Browser::new(&test);
        let first = browser.sign_in_social_with(to_dashboard()).await;
        assert_eq!(first.location(), "/welcome");
        let second = browser.sign_in_social_with(to_dashboard()).await;
        assert_eq!(second.location(), "/dashboard");
    }
}

mod microsoft {
    use super::*;

    fn claims(tenant: &str, id: &str, email: &str, name: &str) -> Value {
        json!({
            "sub": format!("sub-{id}"),
            "iss": format!("https://login.microsoftonline.com/{tenant}/v2.0"),
            "aud": "test",
            "email": email,
            "name": name,
            "oid": id,
            "tid": tenant,
        })
    }

    async fn setup(
        server: &MockServer,
        change: impl FnOnce(&mut MicrosoftOptions),
    ) -> TestInstance {
        server.publish(&[SigningKey::shared().public.clone()]);
        let mut options = MicrosoftOptions::from(credentials());
        options.endpoints = endpoints_of(server);
        change(&mut options);
        with_providers(built_in(Microsoft::new(options).unwrap())).await
    }

    fn sign(claims: Value) -> String {
        SigningKey::shared().sign(claims)
    }

    #[tokio::test]
    async fn should_support_a_custom_function_to_verify_id_tokens() {
        let server = MockServer::start().await;
        let claims = claims(
            "ms-tenant-123",
            "ms-oid-123",
            "msuser@outlook.com",
            "Microsoft User",
        );
        server.issue(json!({}), claims);
        let test = setup(&server, |options| {
            with_id_tokens(&mut options.provider, true);
        })
        .await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("microsoft").await;
        let expected = json!({ "email": "msuser@outlook.com", "name": "Microsoft User" });
        assert_matches(&browser.session().await["user"], &expected);
    }

    #[tokio::test]
    async fn should_verify_id_tokens_with_the_published_keys() {
        let server = MockServer::start().await;
        let claims = claims(
            "ms-tenant-456",
            "ms-oid-456",
            "jwksuser@outlook.com",
            "JWKS User",
        );
        server.issue(json!({}), claims);
        let test = setup(&server, |_| {}).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("microsoft").await;
        let session = browser.session().await;
        let expected = json!({ "email": "jwksuser@outlook.com", "name": "JWKS User" });
        assert_matches(&session["user"], &expected);
        let accounts = accounts_of(&test, user_id(&session)).await;
        assert_eq!(accounts[0].provider_id, "microsoft");
        assert_eq!(accounts[0].account_id, "ms-oid-456");
    }

    #[tokio::test]
    async fn should_support_id_token_sign_in() {
        let test = setup(&MockServer::start().await, |_| {}).await;
        let email = "id-tokenuser@outlook.com";
        let token = sign(claims("ms-tenant-789", "ms-oid-789", email, "IdToken User"));
        let response = sign_in_with_token(&test, "microsoft", &token).await.json();
        assert!(response["token"].is_string());
        let expected = json!({
            "redirect": false,
            "user": { "email": email, "name": "IdToken User" },
        });
        assert_matches(&response, &expected);
        let accounts = accounts_of(&test, user_id(&response)).await;
        assert_eq!(accounts[0].account_id, "ms-oid-789");
    }

    #[tokio::test]
    async fn should_reject_id_token_sign_in_when_oid_is_missing() {
        let test = setup(&MockServer::start().await, |_| {}).await;
        let mut claims = claims(
            "ms-tenant",
            "",
            "missing-oid@outlook.com",
            "Missing Oid User",
        );
        claims.as_object_mut().unwrap().remove("oid");
        let response = sign_in_with_token(&test, "microsoft", &sign(claims)).await;
        assert_eq!(response.status(), 401);
        assert!(rows(&test, "account", vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn should_report_id_token_sign_in_as_unsupported_when_disabled() {
        let test = setup(&MockServer::start().await, |options| {
            options.provider.disable_id_token_sign_in = true;
        })
        .await;
        let token = sign(claims(
            "ms-tenant",
            "ms-oid",
            "disabled@outlook.com",
            "Disabled User",
        ));
        let response = sign_in_with_token(&test, "microsoft", &token).await;
        assert_eq!(response.status(), 404);
        assert_eq!(response.code(), "ID_TOKEN_NOT_SUPPORTED");
    }

    #[tokio::test]
    async fn should_verify_the_issuer_when_a_tenant_is_configured() {
        const TENANT: &str = "my-specific-tenant-id";
        let test = setup(&MockServer::start().await, |options| {
            options.tenant_id = Some(TENANT.into());
        })
        .await;
        let mut claims = claims(TENANT, "ms-tenant-oid", "tenant@outlook.com", "Tenant User");
        let response = sign_in_with_token(&test, "microsoft", &sign(claims.clone())).await;
        assert_eq!(response.json()["redirect"], false);
        claims["iss"] = json!("https://login.microsoftonline.com/wrong-tenant/v2.0");
        let response = sign_in_with_token(&test, "microsoft", &sign(claims)).await;
        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn builds_an_authorization_url_without_a_client_secret() {
        let test = setup(&MockServer::start().await, |options| {
            options.provider.client_id = Some("public-ms-client".into());
            options.provider.client_secret = None;
        })
        .await;
        let url = authorization_url(&test, to("microsoft")).await;
        assert_eq!(
            param(&url, "client_id").as_deref(),
            Some("public-ms-client")
        );
    }
}

/// See <https://developers.cloudflare.com/fundamentals/oauth/create-an-oauth-client/#choose-a-flow>.
mod cloudflare {
    use super::*;

    async fn cloudflare_server() -> MockServer {
        let server = MockServer::start().await;
        let tokens = json!({
            "access_token": "cloudflare_access_token",
            "refresh_token": "cloudflare_refresh_token",
            "token_type": "Bearer",
            "expires_in": 3600,
        });
        server.reply("/token", tokens);
        reply_with_user(&server, "cloudflare@test.com", "Cloudflare", Some("User"));
        server
    }

    /// Answers like the `/user` endpoint of the Cloudflare API.
    fn reply_with_user(server: &MockServer, email: &str, first: &str, last: Option<&str>) {
        let mut user = json!({ "id": "cloudflare_user_123", "email": email, "first_name": first });
        if let Some(last) = last {
            user["last_name"] = json!(last);
        }
        let body = json!({ "success": true, "errors": [], "messages": [], "result": user });
        server.reply("/userinfo", body);
    }

    async fn setup(
        server: &MockServer,
        change: impl FnOnce(&mut CloudflareOptions),
    ) -> TestInstance {
        let mut options = CloudflareOptions::from(credentials());
        options.endpoints = endpoints_of(server);
        change(&mut options);
        with_providers(built_in(Cloudflare::new(options).unwrap())).await
    }

    #[tokio::test]
    async fn should_configure_the_provider_correctly() {
        let test = setup(&MockServer::start().await, |_| {}).await;
        let context = test.auth.context().await.unwrap();
        assert_eq!(context.social_providers[0].id(), "cloudflare");
        assert_eq!(context.social_providers[0].name(), "Cloudflare");
    }

    #[tokio::test]
    async fn should_initiate_the_flow_with_pkce() {
        let test = setup(&MockServer::start().await, |_| {}).await;
        let url = authorization_url(&test, to("cloudflare")).await;
        assert!(
            url.as_str()
                .starts_with("https://dash.cloudflare.com/oauth2/auth"),
            "{url}"
        );
        let scope = param(&url, "scope").unwrap();
        assert!(scope.contains("user-details.read"), "{scope}");
        assert!(!scope.contains("openid"), "{scope}");
        assert!(param(&url, "code_challenge").is_some());
        assert_eq!(
            param(&url, "code_challenge_method").as_deref(),
            Some("S256")
        );
    }

    #[tokio::test]
    async fn should_not_send_an_empty_scope_when_default_scopes_are_disabled() {
        let test = setup(&MockServer::start().await, |options| {
            options.provider.disable_default_scope = true;
            options.provider.scope = Some(Vec::new());
        })
        .await;
        let url = authorization_url(&test, to("cloudflare")).await;
        assert_eq!(param(&url, "scope"), None);
    }

    #[tokio::test]
    async fn should_include_additional_api_scopes() {
        let test = setup(&MockServer::start().await, |options| {
            options.provider.scope = Some(vec!["workers-platform.read".into()]);
        })
        .await;
        let url = authorization_url(&test, to("cloudflare")).await;
        let scope = param(&url, "scope").unwrap();
        assert!(scope.contains("user-details.read"), "{scope}");
        assert!(scope.contains("workers-platform.read"), "{scope}");
        assert!(!scope.contains("openid"), "{scope}");
    }

    #[tokio::test]
    async fn should_complete_the_flow_and_create_a_user() {
        let server = cloudflare_server().await;
        let test = setup(&server, |_| {}).await;
        let mut browser = Browser::new(&test);
        let mut body = to("cloudflare");
        body["newUserCallbackURL"] = json!("/welcome");
        let response = browser.sign_in_social_with(body).await;
        assert_signed_in(&response);
        assert_eq!(response.location(), "/welcome");

        let requests = server.requests();
        assert!(
            requests[0]
                .header("authorization")
                .unwrap()
                .starts_with("Basic ")
        );
        let form = requests[0].form();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "test");
        assert!(form.contains_key("redirect_uri"));
        assert!(!form["code_verifier"].is_empty());
        assert!(!form.contains_key("client_secret"));
        assert!(
            requests[1]
                .header("authorization")
                .unwrap()
                .starts_with("Bearer ")
        );

        // The endpoint has no avatar.
        let session = browser.session().await;
        let expected = json!({
            "email": "cloudflare@test.com",
            "name": "Cloudflare User",
            "image": null,
            "emailVerified": false,
        });
        assert_matches(&session["user"], &expected);
        let accounts = accounts_of(&test, user_id(&session)).await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].provider_id, "cloudflare");
        assert_eq!(accounts[0].account_id, "cloudflare_user_123");
    }

    /// Signs in, and returns how the client authenticated.
    async fn authenticate(
        change: impl FnOnce(&mut CloudflareOptions),
    ) -> (Option<String>, Option<String>) {
        let server = cloudflare_server().await;
        let test = setup(&server, change).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("cloudflare").await;
        assert_eq!(
            browser.session().await["user"]["email"],
            "cloudflare@test.com"
        );
        let request = &server.requests()[0];
        assert_eq!(request.header("authorization"), None);
        let mut form = request.form();
        (form.remove("client_id"), form.remove("client_secret"))
    }

    fn in_body() -> (Option<String>, Option<String>) {
        (Some("test".into()), Some("test".into()))
    }

    #[tokio::test]
    async fn uses_the_deprecated_option_for_authentication() {
        let used = authenticate(|options| {
            options.token_endpoint_auth_method =
                Some(CloudflareTokenEndpointAuth::ClientSecretPost);
        });
        assert_eq!(used.await, in_body());
    }

    #[tokio::test]
    async fn uses_the_new_option_for_authentication() {
        let used = authenticate(|options| {
            options.token_endpoint_auth = Some(CloudflareTokenEndpointAuth::ClientSecretPost);
        });
        assert_eq!(used.await, in_body());
    }

    #[tokio::test]
    async fn prefers_the_new_option_for_authentication() {
        let used = authenticate(|options| {
            options.token_endpoint_auth_method =
                Some(CloudflareTokenEndpointAuth::ClientSecretBasic);
            options.token_endpoint_auth = Some(CloudflareTokenEndpointAuth::ClientSecretPost);
        });
        assert_eq!(used.await, in_body());
    }

    #[tokio::test]
    async fn should_support_public_clients() {
        let used = authenticate(|options| {
            options.provider.client_secret = None;
            options.token_endpoint_auth_method = Some(CloudflareTokenEndpointAuth::None);
        });
        assert_eq!(used.await, (Some("test".into()), None));
    }

    /// The OIDC `userinfo` endpoint of Cloudflare only has the `sub` claim. The
    /// server cannot tell which one is asked, since tests replace the endpoint,
    /// so this checks the format of the API and that nothing else is asked.
    ///
    /// See <https://github.com/better-auth/better-auth/pull/9908>.
    #[tokio::test]
    async fn derives_the_profile_from_the_user_endpoint_of_the_api() {
        let server = cloudflare_server().await;
        reply_with_user(&server, "first-only@test.com", "First", None);
        let test = setup(&server, |_| {}).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("cloudflare").await;
        let expected = json!({ "email": "first-only@test.com", "name": "First" });
        assert_matches(&browser.session().await["user"], &expected);
        assert_eq!(server.paths(), ["/token", "/userinfo"]);
    }
}

mod railway {
    use super::*;

    async fn setup(server: &MockServer) -> TestInstance {
        let mut options = RailwayOptions::from(credentials());
        options.endpoints = endpoints_of(server);
        with_providers(built_in(Railway::new(options))).await
    }

    #[tokio::test]
    async fn should_configure_the_provider_correctly() {
        let test = setup(&MockServer::start().await).await;
        let context = test.auth.context().await.unwrap();
        assert_eq!(context.social_providers[0].id(), "railway");
        assert_eq!(context.social_providers[0].name(), "Railway");
    }

    #[tokio::test]
    async fn should_initiate_the_flow_with_pkce() {
        let test = setup(&MockServer::start().await).await;
        let url = authorization_url(&test, to("railway")).await;
        let expected = "https://backboard.railway.com/oauth/auth";
        assert!(url.as_str().starts_with(expected), "{url}");
        let requested = param(&url, "scope").unwrap();
        for scope in ["openid", "email", "profile"] {
            assert!(requested.contains(scope), "{scope} in {requested}");
        }
        assert!(param(&url, "code_challenge").is_some());
        assert_eq!(
            param(&url, "code_challenge_method").as_deref(),
            Some("S256")
        );
    }

    #[tokio::test]
    async fn should_complete_the_flow_and_create_a_user() {
        let server = MockServer::start().await;
        let tokens = json!({
            "access_token": "railway_access_token",
            "token_type": "Bearer",
            "expires_in": 3600,
        });
        server.reply("/token", tokens);
        let profile = json!({
            "sub": "user_railway_123",
            "email": "railway@test.com",
            "name": "Railway User",
            "picture": "https://avatars.githubusercontent.com/u/12345",
        });
        server.reply("/userinfo", profile);
        let test = setup(&server).await;
        let mut browser = Browser::new(&test);
        let mut body = to("railway");
        body["newUserCallbackURL"] = json!("/welcome");
        let response = browser.sign_in_social_with(body).await;
        assert_signed_in(&response);
        assert_eq!(response.location(), "/welcome");

        let request = &server.requests()[0];
        assert!(
            request
                .header("authorization")
                .unwrap()
                .starts_with("Basic ")
        );
        let form = request.form();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "test");
        assert!(form.contains_key("redirect_uri"));
        assert!(!form["code_verifier"].is_empty());

        // Railway does not say whether the address is verified.
        let session = browser.session().await;
        let expected = json!({
            "email": "railway@test.com",
            "name": "Railway User",
            "image": "https://avatars.githubusercontent.com/u/12345",
            "emailVerified": false,
        });
        assert_matches(&session["user"], &expected);
        let accounts = accounts_of(&test, user_id(&session)).await;
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].provider_id, "railway");
        assert_eq!(accounts[0].account_id, "user_railway_123");
    }
}

mod validate_user_info {
    use super::*;

    type Validate = AsyncCallback<ValidateUserInfoParams, Option<ValidateUserInfoRejection>>;

    /// Rejects with an error code and a description, and records the calls.
    fn validate(
        check: impl Fn(&ValidateUserInfoParams) -> Option<(&'static str, Option<&'static str>)>
        + Send
        + Sync
        + 'static,
    ) -> (Option<Validate>, Calls<ValidateUserInfoParams>) {
        let calls = Calls::new();
        let recorded = calls.clone();
        let validate = AsyncCallback::from_async(move |params: ValidateUserInfoParams| {
            let rejection = check(&params).map(|(error, description)| ValidateUserInfoRejection {
                error: error.into(),
                error_description: description.map(Into::into),
            });
            recorded.push(params);
            async { Ok(rejection) }
        });
        (Some(validate), calls)
    }

    fn email(params: &ValidateUserInfoParams) -> &str {
        params.user["email"].as_str().unwrap()
    }

    fn with(
        server: &MockServer,
        validate: Option<Validate>,
    ) -> impl FnOnce(&mut BetterAuthOptions) {
        let provider = google(server, |options| {
            with_id_tokens(&mut options.provider, true);
        });
        move |options| {
            options.user.validate_user_info = validate;
            options.social_providers = vec![provider];
        }
    }

    #[tokio::test]
    async fn should_allow_sign_in_when_it_returns_nothing() {
        let server = google_server().await;
        let (allow, calls) = validate(|_| None);
        let test = empty_instance(with(&server, allow)).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        assert_eq!(browser.session().await["user"]["email"], EMAIL);
        assert_eq!(calls.len(), 1);
    }

    #[tokio::test]
    async fn should_reject_redirect_sign_in_with_source_metadata_and_raw_profile() {
        let server = MockServer::start().await;
        server.sign_in_with(json!({ "email": "user@blocked.com", "sub": "blocked-user-id" }));
        let (block, calls) = validate(|params| {
            let is_blocked = email(params).ends_with("@blocked.com");
            is_blocked.then_some(("domain_blocked", Some("Only company emails are allowed")))
        });
        let test = empty_instance(with(&server, block)).await;
        let response = Browser::new(&test).sign_in_social("google").await;
        let location = response.location();
        assert!(location.contains("error=domain_blocked"), "{location}");
        let description = "error_description=Only+company+emails+are+allowed";
        assert!(location.contains(description), "{location}");
        let params = calls.last();
        assert_eq!(params.action, ValidateUserInfoAction::CreateUser);
        assert_eq!(params.source.method, ValidateUserInfoMethod::OAuth);
        let oauth = params.source.oauth.unwrap();
        assert_eq!(oauth.provider_id, "google");
        assert_eq!(
            serde_json::to_value(oauth.profile).unwrap()["sub"],
            "blocked-user-id"
        );
    }

    #[tokio::test]
    async fn should_work_in_stateless_mode() {
        let server = google_server().await;
        let (block, calls) = validate(|params| {
            let is_allowed = email(params).ends_with("@allowed.com");
            let description = "Only allowed.com emails are permitted";
            (!is_allowed && params.source.oauth.is_some())
                .then_some(("email_not_allowed", Some(description)))
        });
        let test = stateless_instance(with(&server, block)).await;
        calls.clear();
        let response = Browser::new(&test).sign_in_social("google").await;
        assert!(response.location().contains("error=email_not_allowed"));
        let source = calls.last().source;
        assert_eq!(source.method, ValidateUserInfoMethod::OAuth);
        assert_eq!(source.oauth.unwrap().provider_id, "google");
    }

    fn token(email: &str, sub: &str) -> String {
        SigningKey::shared().sign(google_claims(json!({ "email": email, "sub": sub })))
    }

    #[tokio::test]
    async fn should_reject_id_token_sign_in_when_it_returns_an_error() {
        let server = MockServer::start().await;
        let (block, calls) = validate(|_| Some(("user_blocked", None)));
        let test = empty_instance(with(&server, block)).await;
        let token = token("blocked@email.com", "blocked-id");
        let response = sign_in_with_token(&test, "google", &token).await;
        assert_eq!(response.status(), 403);
        assert_eq!(calls.last().action, ValidateUserInfoAction::CreateUser);
        assert_eq!(calls.last().source.method, ValidateUserInfoMethod::OAuth);
    }

    #[tokio::test]
    async fn runs_for_create_user_on_first_sign_in_and_for_sign_in_on_the_return() {
        let server = google_server().await;
        let (allow, calls) = validate(|_| None);
        let test = empty_instance(with(&server, allow)).await;
        Browser::new(&test).sign_in_social("google").await;
        Browser::new(&test).sign_in_social("google").await;
        let actions: Vec<_> = calls.all().into_iter().map(|it| it.action).collect();
        let expected = [
            ValidateUserInfoAction::CreateUser,
            ValidateUserInfoAction::SignIn,
        ];
        assert_eq!(actions, expected);
    }

    fn revoke_blocked(
        params: &ValidateUserInfoParams,
    ) -> Option<(&'static str, Option<&'static str>)> {
        let is_revoked = params.action == ValidateUserInfoAction::SignIn
            && email(params).ends_with("@blocked.com");
        is_revoked.then_some(("domain_revoked", Some("Your account is no longer allowed")))
    }

    /// The hook sees what the provider says now, not the stored user, but with
    /// the id of the stored user.
    #[tokio::test]
    async fn re_validates_a_returning_user_against_the_fresh_provider_identity() {
        let server = MockServer::start().await;
        let (revoke, calls) = validate(revoke_blocked);
        let test = empty_instance(with(&server, revoke)).await;
        let allowed = json!({
            "email": "mover@allowed.com",
            "name": "Allowed Mover",
            "sub": "mover-sub",
        });
        server.sign_in_with(allowed);
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        let session = browser.session().await;
        let expected = json!({ "email": "mover@allowed.com", "name": "Allowed Mover" });
        assert_matches(&session["user"], &expected);

        let blocked = json!({
            "email": "mover@blocked.com",
            "email_verified": false,
            "name": "Blocked Mover",
            "sub": "mover-sub",
        });
        server.sign_in_with(blocked);
        let response = Browser::new(&test).sign_in_social("google").await;
        assert!(response.location().contains("error=domain_revoked"));
        let seen = calls.last().user;
        assert_eq!(text(&seen, "email"), "mover@blocked.com");
        assert_eq!(text(&seen, "name"), "Blocked Mover");
        assert_eq!(seen["emailVerified"].as_bool(), Some(false));
        assert_eq!(text(&seen, "id"), user_id(&session));
    }

    #[tokio::test]
    async fn re_validates_a_returning_user_who_signs_in_with_an_id_token() {
        let server = MockServer::start().await;
        let test = empty_instance(with(&server, validate(revoke_blocked).0)).await;
        let allowed = token("mover@allowed.com", "idtoken-mover");
        let created = sign_in_with_token(&test, "google", &allowed).await;
        assert_eq!(created.status(), 200, "{}", created.text());
        let blocked = token("mover@blocked.com", "idtoken-mover");
        let blocked = sign_in_with_token(&test, "google", &blocked).await;
        assert_eq!(blocked.status(), 403);
        assert_eq!(blocked.code(), "domain_revoked");
    }

    #[tokio::test]
    async fn reports_link_account_for_an_implicit_link_and_stores_nothing_when_rejected() {
        let (server, address) = (MockServer::start().await, "implicit-link@example.com");
        server.sign_in_as(address);
        let (block, calls) = validate(|params| {
            let is_link = params.action == ValidateUserInfoAction::LinkAccount;
            is_link.then_some(("linking_blocked", None))
        });
        let configure = with(&server, block);
        let test = empty_instance(|options| {
            configure(options);
            options.email_and_password.enabled = Some(true);
            let linking = &mut options.account.account_linking;
            linking.trusted_providers = Some(TrustedProviders::Static(vec!["google".into()]));
            linking.require_local_email_verified = Some(false);
        })
        .await;
        let mut existing = Browser::new(&test);
        existing.sign_up(address, "Existing User").await;

        let response = Browser::new(&test).sign_in_social("google").await;
        assert_eq!(calls.last().action, ValidateUserInfoAction::LinkAccount);
        assert!(response.location().contains("error=linking_blocked"));
        let accounts = existing.get("/list-accounts").await.json();
        let accounts = accounts.as_array().unwrap().iter();
        let providers: Vec<_> = accounts.map(|account| &account["providerId"]).collect();
        assert_eq!(providers, ["credential"]);
    }
}

/// Reddit has no addresses. Its `oauth_client_id` names the app, so it must
/// never become the address of a user.
mod reddit {
    use super::*;

    async fn user_info(
        change: impl FnOnce(&mut ProviderOptions),
    ) -> better_auth_core::types::OAuth2UserInfo {
        let server = MockServer::start().await;
        let profile = json!({
            "id": "reddit-user-123",
            "name": "reddit_user",
            "icon_img": "https://example.com/avatar.png?x=1",
            "has_verified_email": true,
            "oauth_client_id": "shared-reddit-oauth-client-id",
            "verified": true,
        });
        server.reply("/userinfo", profile);
        let mut options = RedditOptions::from(credentials());
        options.endpoints = endpoints_of(&server);
        change(&mut options.provider);
        let provider = built_in(Reddit::new(options)).remove(0);
        let input = GetUserInfoInput {
            tokens: OAuth2Tokens {
                access_token: Some("reddit-access-token".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        provider.get_user_info(&input).await.unwrap().unwrap().user
    }

    #[tokio::test]
    async fn never_uses_the_oauth_client_id_and_falls_back_to_a_unique_email() {
        let user = user_info(|_| {}).await;
        let expected = "reddit-user-123@reddit.placeholder.invalid";
        assert_eq!(user.email.as_deref(), Some(expected));
        assert!(!user.email_verified);
    }

    #[tokio::test]
    async fn uses_the_email_supplied_by_map_profile_to_user() {
        let user = user_info(|options| {
            options.map_profile_to_user = Some(Arc::new(|profile| {
                let name = profile["name"].as_str().unwrap();
                let user = json!({ "email": format!("{name}@example.com") });
                Box::pin(async move { Ok(user.as_object().unwrap().clone()) })
            }));
        })
        .await;
        assert_eq!(user.email.as_deref(), Some("reddit_user@example.com"));
        assert!(!user.email_verified);
    }
}

/// The stored scopes are all that were granted. Linking adds to them, and
/// neither signing in again nor refreshing narrows them.
///
/// See <https://github.com/better-auth/better-auth/pull/3013>.
mod account_scope {
    use super::*;

    const FULL: &str = "openid email profile https://www.googleapis.com/auth/drive.readonly";

    fn grant(server: &MockServer, scope: &str) {
        server.issue(
            json!({ "scope": scope }),
            google_claims(json!({ "email": EMAIL })),
        );
    }

    async fn setup(server: &MockServer) -> TestInstance {
        with_providers(vec![google(server, |_| {})]).await
    }

    async fn account_of(browser: &mut Browser<'_>) -> Account {
        let session = browser.session().await;
        accounts_of(browser.test, user_id(&session)).await.remove(0)
    }

    fn scopes(account: &Account) -> Vec<&str> {
        let mut scopes: Vec<_> = account.scope.as_deref().unwrap().split(',').collect();
        scopes.sort_unstable();
        scopes
    }

    #[tokio::test]
    async fn preserves_the_stored_scope_when_signing_in_again_with_a_narrower_one() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        let mut browser = Browser::new(&test);
        grant(&server, FULL);
        browser.sign_in_social("google").await;
        assert!(scopes(&account_of(&mut browser).await).contains(&DRIVE));
        grant(&server, "openid email");
        browser.sign_in_social("google").await;
        assert!(scopes(&account_of(&mut browser).await).contains(&DRIVE));
    }

    #[tokio::test]
    async fn adds_newly_granted_scopes_when_linking() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        let mut browser = Browser::new(&test);
        grant(&server, "openid email profile");
        browser.sign_in_social("google").await;
        let account = account_of(&mut browser).await;
        assert_eq!(scopes(&account), ["email", "openid", "profile"]);

        grant(&server, DRIVE);
        let mut body = to("google");
        body["scopes"] = json!([DRIVE]);
        let response = browser.post("/link-social", body).await;
        browser.callback("google", &response).await;
        let account = account_of(&mut browser).await;
        assert_eq!(scopes(&account), ["email", DRIVE, "openid", "profile"]);
    }

    fn refresh_narrowly(server: &MockServer) {
        let tokens = json!({
            "access_token": "refreshed-access-token",
            "refresh_token": "refreshed-refresh-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid email",
        });
        server.reply("/token#refresh_token", tokens);
    }

    #[tokio::test]
    async fn preserves_the_stored_scope_when_the_refresh_response_is_narrower() {
        let server = MockServer::start().await;
        let test = setup(&server).await;
        let mut browser = Browser::new(&test);
        grant(&server, FULL);
        browser.sign_in_social("google").await;
        let account = account_of(&mut browser).await;
        assert!(scopes(&account).contains(&DRIVE));

        refresh_narrowly(&server);
        let body = json!({ "accountId": account.id });
        let refreshed = browser.post("/refresh-token", body).await.json();
        assert!(
            refreshed["scope"].as_str().unwrap().contains(DRIVE),
            "{refreshed}"
        );
        let account = account_of(&mut browser).await;
        assert_eq!(
            account.access_token.as_deref(),
            Some("refreshed-access-token")
        );
        assert!(scopes(&account).contains(&DRIVE));
    }

    /// The account cookie still has the narrower scope of the sign-in.
    #[tokio::test]
    async fn does_not_write_the_stale_scope_of_the_account_cookie_on_refresh() {
        const ALL: &str = "openid,email,profile,https://www.googleapis.com/auth/drive.readonly";
        let server = MockServer::start().await;
        let test = setup(&server).await;
        let mut browser = Browser::new(&test);
        grant(&server, "openid email");
        browser.sign_in_social("google").await;
        let account = account_of(&mut browser).await;
        update_account(&test, &account.id, record! { "scope" => ALL }).await;

        refresh_narrowly(&server);
        let body = json!({ "accountId": account.id });
        let refreshed = browser.post("/refresh-token", body).await.json();
        assert_eq!(refreshed["scope"], ALL);
        assert_eq!(account_of(&mut browser).await.scope.as_deref(), Some(ALL));
    }
}

/// See <https://github.com/better-auth/better-auth/issues/9326>.
mod include_granted_scopes {
    use super::*;

    async fn url(option: Option<bool>, change: impl FnOnce(&mut Value)) -> Url {
        let server = MockServer::start().await;
        let provider = google(&server, |options| {
            if let Some(include) = option {
                options.include_granted_scopes = include.into();
            }
        });
        let mut body = to("google");
        change(&mut body);
        authorization_url(&with_providers(vec![provider]).await, body).await
    }

    fn included(url: &Url) -> Option<String> {
        param(url, "include_granted_scopes")
    }

    #[tokio::test]
    async fn is_included_by_default() {
        assert_eq!(included(&url(None, |_| {}).await).as_deref(), Some("true"));
    }

    #[tokio::test]
    async fn is_included_when_explicitly_enabled() {
        assert_eq!(
            included(&url(Some(true), |_| {}).await).as_deref(),
            Some("true")
        );
    }

    #[tokio::test]
    async fn can_be_disabled_for_a_single_flow() {
        let url = url(None, |body| {
            body["additionalParams"] = json!({ "include_granted_scopes": "false" });
        });
        assert_eq!(included(&url.await).as_deref(), Some("false"));
    }

    #[tokio::test]
    async fn is_omitted_when_disabled() {
        let scope = "https://www.googleapis.com/auth/drive.file";
        let url = url(Some(false), |body| body["scopes"] = json!([scope])).await;
        assert_eq!(included(&url), None);
        let requested = param(&url, "scope").unwrap();
        assert!(requested.contains("openid"), "{requested}");
        assert!(requested.contains(scope), "{requested}");
    }

    #[tokio::test]
    async fn can_be_enabled_for_a_single_flow() {
        let url = url(Some(false), |body| {
            body["additionalParams"] = json!({ "include_granted_scopes": "true" });
        });
        assert_eq!(included(&url.await).as_deref(), Some("true"));
    }
}

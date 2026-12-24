//! Flows through the redirect to the provider and back, beyond the cases of
//! upstream's `state.test.ts`, which are unit tests in `src/oauth2`.

use std::sync::Arc;

use better_auth_core::context::{AuthEndpointContext, RequestStateStore, run_with_request_state};
use better_auth_core::types::{BetterAuthOptions, StoreStateStrategy};
use better_auth_social_providers::oauth2::{
    GenerateStateOptions, StateData, StateErrorCode, StateSettings, add_oauth_server_context,
    generate_generic_state, generate_state, get_oauth_server_context, get_oauth_state, parse_state,
};
use serde_json::json;

use super::app::{App, Browser, profile, trusting};

const STRATEGIES: [StoreStateStrategy; 2] =
    [StoreStateStrategy::Database, StoreStateStrategy::Cookie];

async fn app(strategy: StoreStateStrategy) -> App {
    let mut options = BetterAuthOptions {
        account: trusting(&["google"]),
        ..Default::default()
    };
    options.account.store_state_strategy = Some(strategy);
    let app = App::with_google(options).await;
    app.google_returns(profile("google-user", "user@example.com", true));
    app
}

fn flow() -> serde_json::Value {
    json!({
        "provider": "google",
        "callbackURL": "/dashboard",
        "errorCallbackURL": "/oauth-error?source=expo",
    })
}

#[tokio::test]
async fn signs_in_with_both_ways_of_storing_the_state() {
    for strategy in STRATEGIES {
        let app = app(strategy).await;
        let response = app.sign_in(&mut Browser::default(), "google").await;
        response.assert_succeeded();
        assert!(response.has_session_cookie());
        assert_eq!(app.count("verification").await, 0);
    }
}

#[tokio::test]
async fn accepts_a_state_only_once() {
    for strategy in STRATEGIES {
        let app = app(strategy).await;
        let mut browser = Browser::default();
        let state = app.sign_in_social(&mut browser, flow()).await.state();
        let first = app.callback(&mut browser, "google", &state).await;
        first.assert_succeeded();

        let second = app.callback(&mut browser, "google", &state).await;

        second.assert_redirects_to("error=state_mismatch");
    }
}

#[tokio::test]
async fn refuses_the_state_of_another_browser() {
    for (strategy, target) in STRATEGIES.into_iter().zip([
        // The database still has the state, and with it the error page.
        "/oauth-error?source=expo&error=state_mismatch",
        "http://localhost:3000/api/auth/error?error=state_mismatch",
    ]) {
        let app = app(strategy).await;
        let started = app.sign_in_social(&mut Browser::default(), flow()).await;

        let mut other = Browser::default();
        let state = started.state();
        let response = app.callback(&mut other, "google", &state).await;

        assert_eq!(response.location, target);
        assert_eq!(app.count("user").await, 0);
    }
}

#[tokio::test]
async fn refuses_another_state_than_the_one_of_the_cookie() {
    let app = app(StoreStateStrategy::Cookie).await;
    let mut browser = Browser::default();
    app.sign_in_social(&mut browser, flow()).await;

    let response = app.callback(&mut browser, "google", "forged").await;

    let target = "/oauth-error?source=expo&error=state_mismatch";
    assert_eq!(response.location, target);
}

#[tokio::test]
async fn reports_a_missing_state() {
    let app = app(StoreStateStrategy::Database).await;
    let response = app.callback(&mut Browser::default(), "google", "").await;
    response.assert_redirects_to("error=state_not_found");
}

#[tokio::test]
async fn refuses_an_expired_state() {
    for strategy in STRATEGIES {
        let app = app(strategy).await;
        let mut browser = Browser::default();
        let started = app.call(
            &mut browser,
            |_| (),
            |ctx| async move {
                let data = StateData {
                    callback_url: "/dashboard".into(),
                    code_verifier: "verifier".into(),
                    error_url: Some("/expired".into()),
                    expires_at: chrono::Utc::now().timestamp_millis() - 1,
                    ..Default::default()
                };
                let generated =
                    generate_generic_state(&ctx, &data, StateSettings::default()).await?;
                Ok(generated.state.into())
            },
        );
        let state = started.await.body;

        let response = app.callback(&mut browser, "google", state.as_str().unwrap());

        assert_eq!(response.await.location, "/expired?error=state_mismatch");
    }
}

#[tokio::test]
async fn hides_the_state_in_the_cookie() {
    let app = app(StoreStateStrategy::Cookie).await;
    let response = app.sign_in_social(&mut Browser::default(), flow()).await;
    assert!(response.set_cookie.contains("better-auth.oauth_state="));
    assert!(!response.set_cookie.contains("dashboard"));
    assert!(!response.set_cookie.contains(&response.state()));
}

/// Additional data comes from the client, so it must not replace the fields of
/// the state, and the server context must stay apart from it.
#[tokio::test]
async fn keeps_client_data_apart_from_trusted_data() {
    for strategy in STRATEGIES {
        let app = app(strategy).await;
        let mut browser = Browser::default();
        let prepare = |ctx: &mut AuthEndpointContext| ctx.body = flow();
        let started = app.call(&mut browser, prepare, |ctx| async move {
            add_oauth_server_context(
                [("plugin".to_owned(), json!("trusted"))]
                    .into_iter()
                    .collect(),
            )
            .await?;
            let additional = json!({
                "invitation": "abc",
                "callbackURL": "https://evil.example",
                "link": { "email": "victim@example.com", "userId": "victim" },
                "serverContext": { "plugin": "forged" },
            });
            let options = GenerateStateOptions {
                additional_data: additional.as_object().cloned(),
                ..Default::default()
            };
            Ok(generate_state(&ctx, options).await?.state.into())
        });
        let state = started.await.body;

        let prepare = |ctx: &mut AuthEndpointContext| {
            ctx.query.insert("state".into(), state);
        };
        let parsed = app.call(&mut browser, prepare, |ctx| async move {
            let data = parse_state(&ctx).await?;
            assert_eq!(get_oauth_state().await?, Some(data.clone()));
            // Holds only what this request added.
            assert_eq!(get_oauth_server_context().await?, None);
            Ok(json!({
                "callback": data.callback_url,
                "additional": data.additional,
                "server": data.server_context,
                "is_link": data.link.is_some(),
            }))
        });

        let expected = json!({
            "callback": "/dashboard",
            "additional": { "invitation": "abc" },
            "server": { "plugin": "trusted" },
            "is_link": false,
        });
        assert_eq!(parsed.await.body, expected);
    }
}

/// A browser that lost its session must not finish a link.
#[tokio::test]
async fn does_not_link_after_the_session_ended() {
    let app = app(StoreStateStrategy::Database).await;
    let user = app.sign_up("user@example.com", "User").await;
    let mut browser = app.browser_of(&user).await;
    let started = app.link_social(&mut browser, flow()).await;
    app.adapter().delete_user_sessions(&user.id).await.unwrap();

    let state = started.state();
    let response = app.callback(&mut browser, "google", &state).await;

    response.assert_redirects_to("error=");
    assert!(app.account(&user.id, "google").await.is_none());
}

#[tokio::test]
async fn needs_a_callback_or_base_url() {
    let app = app(StoreStateStrategy::Database).await;
    let mut context = (*app.context).clone();
    context.options = Arc::new(BetterAuthOptions {
        base_url: None,
        ..(*context.options).clone()
    });
    let ctx = AuthEndpointContext::new(Arc::new(context));
    let store = Arc::new(RequestStateStore::new());
    let state = generate_state(&ctx, GenerateStateOptions::default());
    let error = run_with_request_state(store, state).await.unwrap_err();
    let error = error.as_api_error().unwrap();
    assert_eq!(error.status, 400);
    assert_eq!(error.code(), Some("CALLBACK_URL_REQUIRED"));
}

#[test]
fn names_the_error_codes() {
    assert_eq!(
        StateErrorCode::GenerationError.as_str(),
        "state_generation_error"
    );
}

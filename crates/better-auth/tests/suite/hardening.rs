//! Not part of the upstream suite: regressions found in security reviews.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use better_auth::BetterAuthOptions;
use better_auth::api::routes::session::{GetSessionOptions, get_session_from_ctx};
use better_auth::api::{ApiInput, PeerAddr, get_request_ip};
use better_auth::cookies::decode_cookie_cache;
use better_auth::test_utils::{TestInstance, TestResponse};
use better_auth_core::context::{AuthEndpointContext, RequestState, define_request_state};
use better_auth_core::db::DBFieldAttribute;
use better_auth_core::db::adapter::{AdapterAction, Where, WhereArgs};
use better_auth_core::db::schema::PluginTableSchema;
use better_auth_core::error::ApiError;
use better_auth_core::record;
use better_auth_core::types::{
    AsyncCallback, AuthContext, AuthMiddleware, AuthRequest, AuthResponse, CookieCacheStrategy,
    CustomRateLimitRule, EndpointContextPatch, HookData, HookDecision, HttpMethod,
    MiddlewareOutcome, PluginInit, RateLimitRule, RequestOutcome, ResponseOutcome,
};
use http::header::SET_COOKIE;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Value, json};

use crate::common::{
    Browser, Calls, MockServer, TestPlugin, Watch, api_error, create_user, empty_instance,
    endpoint, google, headers, instance, middleware, observe, pass, revoke_session, rows,
    stateless_instance, watched_instance,
};

const CACHE_COOKIE: &str = "better-auth.session_data";
const TOKEN_COOKIE: &str = "better-auth.session_token";

fn add_cookie(ctx: &AuthEndpointContext, cookie: &'static str) {
    ctx.append_header(SET_COOKIE, HeaderValue::from_static(cookie));
}

fn cached(options: &mut BetterAuthOptions) {
    options.session.cookie_cache.enabled = Some(true);
    options.session.cookie_cache.max_age = Some(60);
}

fn token(session: &Value) -> String {
    let token = session["session"]["token"].as_str();
    token.expect("there is a session").to_owned()
}

mod authoritative_sessions {
    use super::*;

    /// Reads the session from the cookie cache before every endpoint, as a
    /// plugin may do.
    fn read_from_cache() -> AuthMiddleware {
        middleware(|ctx| async move {
            get_session_from_ctx(&ctx, GetSessionOptions::default()).await;
            Ok(MiddlewareOutcome::Continue)
        })
    }

    /// Signs in, and revokes the session. A hook still finds it in the cache.
    async fn revoked(test: &TestInstance) -> Browser<'_> {
        let mut browser = Browser::signed_in(test).await;
        let session = browser.session().await;
        assert!(browser.cookie(CACHE_COOKIE).is_some());
        revoke_session(test, &token(&session)).await;
        browser
    }

    #[tokio::test]
    async fn a_hook_cannot_bring_back_a_revoked_session_for_provider_tokens() {
        let test = instance(|options| {
            cached(options);
            options.hooks.before = Some(read_from_cache());
        })
        .await;
        let browser = revoked(&test).await;
        let body = json!({ "accountId": "any" });
        for path in ["/get-access-token", "/refresh-token"] {
            let mut browser = browser.clone();
            assert_eq!(browser.post(path, body.clone()).await.status(), 401);
        }
        let info = browser.clone().get("/account-info?accountId=any").await;
        assert_eq!(info.status(), 401);
    }

    #[tokio::test]
    async fn a_hook_cannot_bring_back_a_revoked_session_for_deleting_the_user() {
        let links = Calls::new();
        let test = instance(|options| {
            cached(options);
            options.hooks.before = Some(read_from_cache());
            options.user.delete_user.enabled = Some(true);
            options.user.delete_user.send_delete_account_verification = Some(links.callback());
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        let session = browser.session().await;
        assert!(browser.post("/delete-user", json!({})).await.is_ok());
        revoke_session(&test, &token(&session)).await;

        let path = format!("/delete-user/callback?token={}", links.last().token);
        assert_eq!(browser.get(&path).await.status(), 404);
        assert_eq!(rows(&test, "user", vec![]).await.len(), 1);
    }

    /// The option holds however the session got into the context.
    #[tokio::test]
    async fn disabling_the_cookie_cache_looks_the_session_up_again() {
        let test = instance(cached).await;
        let user = test.sign_in_with_test_user().await;
        let context = test.auth.context().await.unwrap();
        let mut ctx = AuthEndpointContext::new(context.clone());
        ctx.headers.clone_from(&user.headers);
        let adapter = context.require_internal_adapter().unwrap();
        let session = adapter.find_session(user.token()).await.unwrap();
        ctx.set_session(session);
        revoke_session(&test, user.token()).await;

        let default = GetSessionOptions::default();
        assert!(get_session_from_ctx(&ctx, default).await.is_some());
        let strict = GetSessionOptions {
            disable_cookie_cache: true,
            ..default
        };
        assert!(get_session_from_ctx(&ctx, strict).await.is_none());
        assert!(ctx.session().is_none());
    }

    #[tokio::test]
    async fn a_revoked_cached_session_cannot_list_sessions() {
        let test = instance(cached).await;
        let mut browser = revoked(&test).await;
        assert_eq!(browser.get("/list-sessions").await.status(), 401);
    }

    #[tokio::test]
    async fn the_list_of_sessions_is_not_stored() {
        let test = instance(|_| {}).await;
        let mut browser = Browser::signed_in(&test).await;
        let response = browser.get("/list-sessions").await;
        assert!(!response.json().as_array().unwrap().is_empty());
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("pragma"), Some("no-cache"));
    }
}

mod session_cache {
    use super::*;

    #[tokio::test]
    async fn a_deferred_refresh_does_not_trust_the_cache_of_the_get_before_it() {
        let watch = Watch::default();
        let test = watched_instance(&watch, |options| {
            cached(options);
            options.session.defer_session_refresh = Some(true);
            options.session.update_age = Some(0);
        })
        .await;
        let mut browser = Browser::signed_in(&test).await;
        pass(&test, 100).await;
        let read = browser.get("/get-session?disableCookieCache=true").await;
        assert_eq!(read.json()["needsRefresh"], true);
        assert!(!read.cookies()[CACHE_COOKIE].value.is_empty());
        watch.queries.clear();

        let refreshed = browser.post("/get-session", json!({})).await;
        assert_eq!(watch.count(AdapterAction::Update, "session"), 1);
        assert!(refreshed.cookies().contains_key(TOKEN_COOKIE));
        let expires_at = |response: &TestResponse| {
            let date = response.json()["session"]["expiresAt"].take();
            date.as_str().unwrap().to_owned()
        };
        assert!(expires_at(&refreshed) > expires_at(&read));
        // The cache still serves reads.
        watch.queries.clear();
        browser.get("/get-session").await;
        assert_eq!(watch.count(AdapterAction::FindOne, "session"), 0);
    }

    #[tokio::test]
    async fn no_strategy_caches_fields_that_a_plugin_hides() {
        for strategy in [
            CookieCacheStrategy::Compact,
            CookieCacheStrategy::Jwt,
            CookieCacheStrategy::Jwe,
        ] {
            let field = |value: &str| DBFieldAttribute::string().default_value(value);
            let fields = [
                ("riskScore", field("hidden-by-plugin").returned(false)),
                ("region", field("visible")),
            ];
            let mut plugin = TestPlugin::new("risk");
            let table = ("session".to_owned(), PluginTableSchema::new(fields));
            plugin.schema = Some([table].into_iter().collect());
            let test = instance(|options| {
                cached(options);
                options.session.cookie_cache.strategy = Some(strategy);
                options.plugins = vec![plugin.build()];
            })
            .await;
            let browser = Browser::signed_in(&test).await;
            let stored = rows(&test, "session", vec![]).await;
            assert_eq!(stored[0]["riskScore"].as_str(), Some("hidden-by-plugin"));

            let context = test.auth.context().await.unwrap();
            let ctx = AuthEndpointContext::new(context);
            let cookie = browser.cookie(CACHE_COOKIE).unwrap();
            let cache = decode_cookie_cache(&ctx, &cookie).await.unwrap().unwrap();
            let session = serde_json::to_value(&cache.payload.session).unwrap();
            assert_eq!(session["region"], "visible", "{strategy:?}");
            assert!(session.get("riskScore").is_none(), "{strategy:?}");
        }
    }
}

mod vetoed_revocation {
    use super::*;

    async fn vetoing() -> TestInstance {
        instance(|options| {
            let veto = |_: HookData| async { Ok(HookDecision::Cancel) };
            options.database_hooks.session.delete.before = Some(AsyncCallback::from_async(veto));
        })
        .await
    }

    #[tokio::test]
    async fn does_not_report_that_all_sessions_were_revoked() {
        let test = vetoing().await;
        let mut browser = Browser::signed_in(&test).await;
        let response = browser.post("/revoke-sessions", json!({})).await;
        assert_eq!(response.json(), json!({ "status": false }));
        // The session is still valid, so the browser keeps it.
        assert!(!response.cookies().contains_key(TOKEN_COOKIE));
        assert!(browser.session().await["session"].is_object());
    }

    #[tokio::test]
    async fn does_not_report_that_other_sessions_were_revoked() {
        let test = vetoing().await;
        let mut other = Browser::signed_in(&test).await;
        let mut browser = Browser::signed_in(&test).await;
        let response = browser.post("/revoke-other-sessions", json!({})).await;
        assert_eq!(response.json(), json!({ "status": false }));
        assert!(other.session().await["session"].is_object());
    }

    #[tokio::test]
    async fn reports_success_once_the_sessions_are_gone() {
        let test = instance(|_| {}).await;
        let mut other = Browser::signed_in(&test).await;
        let mut browser = Browser::signed_in(&test).await;
        for path in ["/revoke-other-sessions", "/revoke-sessions"] {
            let response = browser.post(path, json!({})).await;
            assert_eq!(response.json(), json!({ "status": true }), "{path}");
            assert_eq!(other.session().await, Value::Null);
        }
        assert_eq!(browser.session().await, Value::Null);
        assert!(rows(&test, "session", vec![]).await.is_empty());
    }
}

mod account_selection {
    use super::*;

    async fn signed_in_with_google(server: &MockServer) -> TestInstance {
        server.sign_in_as("account-cookie@test.com");
        instance(|options| {
            options.social_providers = vec![google(server, |_| {})];
            options.account.store_account_cookie = Some(true);
        })
        .await
    }

    #[tokio::test]
    async fn account_info_reads_the_account_cookie_flag_from_the_url() {
        let server = MockServer::start().await;
        let test = signed_in_with_google(&server).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        let info = browser.get("/account-info?useAccountCookie=true").await;
        assert_eq!(info.status(), 200, "{}", info.text());
        assert_eq!(info.json()["account"]["providerId"], "google");
        assert_eq!(info.json()["user"]["email"], "account-cookie@test.com");
        for value in ["false", "", "1", "TRUE"] {
            let path = format!("/account-info?useAccountCookie={value}");
            assert_eq!(browser.get(&path).await.status(), 400, "{value}");
        }
    }

    #[tokio::test]
    async fn json_bodies_need_a_real_boolean() {
        let server = MockServer::start().await;
        let test = signed_in_with_google(&server).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        for path in ["/get-access-token", "/refresh-token"] {
            for (flag, status) in [(json!(true), 200), (json!("true"), 400)] {
                server.reply("/token#refresh_token", json!({ "access_token": "new" }));
                let body = json!({ "useAccountCookie": flag });
                let response = browser.post(path, body).await;
                assert_eq!(response.status(), status, "{path} {flag}");
            }
        }
    }

    #[tokio::test]
    async fn an_empty_refresh_token_does_not_replace_the_current_one() {
        let server = MockServer::start().await;
        let test = signed_in_with_google(&server).await;
        let mut browser = Browser::new(&test);
        browser.sign_in_social("google").await;
        let tokens = json!({ "access_token": "new", "refresh_token": "" });
        server.reply("/token#refresh_token", tokens);
        for _ in 0..2 {
            let body = json!({ "useAccountCookie": true });
            let refreshed = browser.post("/refresh-token", body).await.json();
            assert_eq!(refreshed["accessToken"], "new");
            assert_eq!(refreshed["refreshToken"], "test");
        }
        assert_eq!(server.refreshed_with(), ["test"; 2]);
    }

    /// A client without headers is still a client.
    #[tokio::test]
    async fn empty_headers_do_not_make_a_call_one_of_the_server() {
        let test = instance(|_| {}).await;
        let user_id = create_user(&test, "victim@test.com").await;
        let body = json!({ "accountId": "any", "userId": user_id });
        let input = ApiInput::new().body(body);
        let error = api_error(test.call("getAccessToken", input.clone()).await);
        assert_eq!(error.code(), Some("ACCOUNT_NOT_FOUND"));
        let input = input.headers(HeaderMap::new());
        let error = api_error(test.call("getAccessToken", input).await);
        assert_eq!(error.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn empty_headers_satisfy_endpoints_that_require_headers() {
        let test = instance(|_| {}).await;
        let error = api_error(test.call("getSession", ApiInput::new()).await);
        assert_eq!(error.code(), Some("VALIDATION_ERROR"));
        let input = ApiInput::new().headers(HeaderMap::new());
        let session = test.call("getSession", input).await.unwrap();
        assert_eq!(session.json(), &Value::Null);
    }
}

#[tokio::test]
async fn updates_a_user_that_exists_only_in_the_session() {
    let test = stateless_instance(cached).await;
    let mut browser = Browser::signed_in(&test).await;
    let before = browser.session().await;
    // Another instance signed the user in, so this one has no row.
    let everyone = WhereArgs::new("user", vec![Where::eq("email", "test@test.com")]);
    test.db().await.delete(everyone).await.unwrap();

    let changes = json!({ "name": "New Name" });
    let response = browser.post("/update-user", changes).await;
    assert_eq!(response.json(), json!({ "status": true }));
    let after = browser.session().await;
    assert_eq!(after["user"]["name"], "New Name");
    for field in ["id", "email", "createdAt"] {
        assert_eq!(after["user"][field], before["user"][field]);
    }
    assert_eq!(token(&after), token(&before));
}

/// A plugin that writes while it starts must not get around the hooks.
#[tokio::test]
async fn database_hooks_see_what_plugins_write_while_they_start() {
    let created = Calls::new();
    let mut plugin = TestPlugin::new("seed");
    plugin.init = Some(AsyncCallback::from_async(
        |context: AuthContext| async move {
            let adapter = context.require_internal_adapter()?;
            let account = record! {
                "userId" => "seeded",
                "providerId" => "credential",
                "accountId" => "seeded",
            };
            adapter.create_account(account).await?;
            Ok(PluginInit::default())
        },
    ));
    let calls = created.clone();
    let test = stateless_instance(|options| {
        options.plugins = vec![plugin.build()];
        let hook = move |data: HookData| {
            calls.push(format!("{data:?}"));
            async { Ok(HookDecision::Continue) }
        };
        options.database_hooks.account.create.before = Some(AsyncCallback::from_async(hook));
    })
    .await;
    // The second is that of the test user.
    assert_eq!(created.len(), 2);
    let seeded = vec![Where::eq("accountId", "seeded")];
    assert_eq!(rows(&test, "account", seeded).await.len(), 1);
}

mod router_middlewares {
    use super::*;

    fn patch_query(name: &str, value: &str) -> MiddlewareOutcome {
        let query = [(name.to_owned(), json!(value))].into_iter().collect();
        MiddlewareOutcome::Patch(Box::new(EndpointContextPatch {
            query: Some(query),
            ..Default::default()
        }))
    }

    /// Three middlewares of which each builds on the one before. The last one
    /// decides by the `end` header.
    async fn chained() -> TestInstance {
        let first = middleware(|ctx| async move {
            add_cookie(&ctx, "first=1");
            ctx.set_header("x-first".parse().unwrap(), HeaderValue::from_static("1"));
            Ok(patch_query("step", "one"))
        });
        let second = middleware(|ctx| async move {
            assert_eq!(ctx.query["step"], "one");
            assert_eq!(ctx.params["_"], "chain/42");
            assert_eq!(ctx.response_headers()["x-first"], "1");
            add_cookie(&ctx, "second=2");
            Ok(patch_query("step", "two"))
        });
        let third = middleware(|ctx| async move {
            assert_eq!(ctx.query["step"], "two");
            assert_eq!(ctx.params["number"], "42");
            match ctx.headers.get("end").and_then(|end| end.to_str().ok()) {
                Some("respond") => Ok(MiddlewareOutcome::Respond(json!("ended").into())),
                Some("fail") => Err(ApiError::with_message(StatusCode::CONFLICT, "failed").into()),
                _ => Ok(MiddlewareOutcome::Continue),
            }
        });
        let echo = endpoint("/chain/:id", HttpMethod::Get, |ctx| async move {
            add_cookie(&ctx, "endpoint=3");
            Ok(json!({ "query": ctx.query, "params": ctx.params }))
        });
        let one = TestPlugin::new("one").middleware("/**", first);
        let two = TestPlugin::new("two").middleware("/**", second);
        let three = TestPlugin::new("three")
            .middleware("/chain/:number", third)
            .endpoint("chain", echo);
        empty_instance(|options| {
            options.plugins = vec![one.build(), two.build(), three.build()];
        })
        .await
    }

    #[track_caller]
    fn assert_cookies(response: &TestResponse, expected: &[&str]) {
        let cookies = response.cookies();
        assert_eq!(cookies.keys().collect::<Vec<_>>(), expected);
        assert_eq!(response.header("x-first"), Some("1"));
    }

    #[tokio::test]
    async fn pass_changes_on_to_each_other_and_the_endpoint() {
        let test = chained().await;
        let response = test.get("/chain/42?step=zero").await;
        assert_eq!(response.status(), 200, "{}", response.text());
        let expected = json!({ "query": { "step": "two" }, "params": { "id": "42" } });
        assert_eq!(response.json(), expected);
        assert_cookies(&response, &["first", "second", "endpoint"]);
    }

    #[tokio::test]
    async fn keep_earlier_headers_when_a_later_one_answers_or_fails() {
        let test = chained().await;
        for (end, status) in [("respond", 200), ("fail", 409)] {
            let response = test.get("/chain/42").header("end", end).await;
            assert_eq!(response.status(), status);
            assert_cookies(&response, &["first", "second"]);
        }
    }
}

mod request_lifecycle {
    use std::sync::LazyLock;

    use better_auth_core::context::has_request_state;
    use futures::FutureExt;

    use super::*;

    static STEPS: LazyLock<RequestState<Arc<AtomicUsize>>> =
        LazyLock::new(|| define_request_state(|| async { Ok(Arc::default()) }));

    /// The number of steps before this one in the same request.
    fn step() -> usize {
        assert!(has_request_state());
        let steps = STEPS.get().now_or_never().expect("nothing to wait for");
        steps.unwrap().fetch_add(1, Ordering::Relaxed)
    }

    #[tokio::test]
    async fn every_step_shares_the_state_of_the_request() {
        let steps = Calls::new();
        let record = |name: &'static str| {
            let steps = steps.clone();
            move || steps.push((name, step()))
        };
        let (on_request, on_response) = (record("onRequest"), record("onResponse"));
        let (matched, handler) = (record("middleware"), record("handler"));
        let plugin = TestPlugin::new("steps")
            .on_request(move |request| {
                on_request();
                async { Ok(RequestOutcome::Continue(request)) }
            })
            .middleware("/steps", observe(move |_| matched()))
            .endpoint(
                "steps",
                endpoint("/steps", HttpMethod::Get, move |_| {
                    handler();
                    async { Ok(json!({})) }
                }),
            )
            .on_response(move |response| {
                on_response();
                ResponseOutcome::Continue(response)
            });
        let test = empty_instance(|options| options.plugins = vec![plugin.build()]).await;
        for _ in 0..2 {
            assert_eq!(test.get("/steps").await.status(), 200);
            let expected = [
                ("onRequest", 0),
                ("middleware", 1),
                ("handler", 2),
                ("onResponse", 3),
            ];
            assert_eq!(steps.all(), expected);
            steps.clear();
        }
    }

    /// Two plugins that append their name to a header. Returns the header.
    async fn respond_with(first: fn(AuthResponse) -> ResponseOutcome) -> Vec<String> {
        let mark = |mut response: AuthResponse, name: &'static str| {
            let name = HeaderValue::from_static(name);
            response.headers_mut().append("x-plugin", name);
            response
        };
        let a = TestPlugin::new("a").on_response(move |response| first(mark(response, "a")));
        let b = TestPlugin::new("b")
            .on_response(move |response| ResponseOutcome::Continue(mark(response, "b")));
        let plugins = vec![a.build(), b.build()];
        let test = empty_instance(|options| options.plugins = plugins).await;
        let response = test.get("/ok").await;
        let marks = response.headers().get_all("x-plugin").iter();
        marks.map(|it| it.to_str().unwrap().to_owned()).collect()
    }

    #[tokio::test]
    async fn a_replaced_response_does_not_reach_later_plugins() {
        assert_eq!(respond_with(ResponseOutcome::Respond).await, ["a"]);
        assert_eq!(respond_with(ResponseOutcome::Continue).await, ["a", "b"]);
    }

    #[tokio::test]
    async fn after_hooks_do_not_run_for_a_full_response() {
        let after = Calls::new();
        let calls = after.clone();
        let raw = endpoint("/raw", HttpMethod::Get, |_| async {
            Ok(AuthResponse::new("raw".into()))
        });
        let value = endpoint("/value", HttpMethod::Get, |_| async { Ok(json!({})) });
        let plugin = TestPlugin::new("raw")
            .endpoint("raw", raw)
            .endpoint("value", value);
        let test = empty_instance(|options| {
            options.plugins = vec![plugin.build()];
            options.hooks.before = Some(observe(|ctx| add_cookie(ctx, "before=1")));
            options.hooks.after = Some(middleware(move |ctx| {
                calls.push(ctx.path.clone());
                async { Ok(MiddlewareOutcome::Respond(json!("replaced").into())) }
            }));
        })
        .await;
        let response = test.get("/raw").await;
        assert_eq!(response.text(), "raw");
        assert_eq!(response.cookies()["before"].value, "1");
        assert!(after.is_empty());
        assert_eq!(test.get("/value").await.text(), "replaced");
        assert_eq!(after.all(), ["/value"]);
    }

    /// An instance whose hooks set headers in every way, and then fail.
    async fn failing(throw: bool) -> TestInstance {
        empty_instance(|options| {
            options.on_api_error.throw = Some(throw);
            options.hooks.before = Some(middleware(|ctx| async move {
                add_cookie(&ctx, "hook=1");
                let mut error = ApiError::with_message(StatusCode::FORBIDDEN, "blocked");
                *error.headers = headers([("x-error", "1"), ("set-cookie", "error=1")]);
                Err(error.into())
            }));
        })
        .await
    }

    #[tokio::test]
    async fn an_error_keeps_the_headers_of_hooks_and_its_own() {
        for throw in [false, true] {
            let response = failing(throw).await.get("/ok").await;
            assert_eq!(response.status(), 403);
            assert_eq!(response.json()["message"], "blocked");
            assert_eq!(response.header("x-error"), Some("1"));
            let cookies = response.cookies();
            assert_eq!(cookies.keys().collect::<Vec<_>>(), ["hook", "error"]);
            assert_eq!(response.headers().get_all(SET_COOKIE).iter().count(), 2);
        }
    }

    #[tokio::test]
    async fn try_handler_returns_api_errors_when_told_to_throw() {
        let test = failing(true).await;
        let error = api_error(test.auth.try_handler(test.get("/ok").build()).await);
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        // Errors of the router itself count too.
        let malformed = test.request(Method::POST, "/sign-out");
        let malformed = malformed.body("application/json", "{").build();
        let error = api_error(test.auth.try_handler(malformed).await);
        assert_eq!(error.status, StatusCode::BAD_REQUEST);

        let test = failing(false).await;
        let response = test.auth.try_handler(test.get("/ok").build()).await;
        assert_eq!(response.unwrap().status(), 403);
    }
}

mod request_path {
    use super::*;

    const SIGN_IN: &str = "/api/auth/sign-in/email";

    /// Signs in with a path and headers as they are, the way an HTTP server
    /// passes them on.
    async fn sign_in(test: &TestInstance, path: &str, hosts: &[&str]) -> u16 {
        let user = &test.test_user;
        let body = json!({ "email": user.email, "password": user.password });
        let mut request = AuthRequest::new(body.to_string().into());
        *request.method_mut() = Method::POST;
        *request.uri_mut() = path.parse().unwrap();
        *request.headers_mut() = headers([("content-type", "application/json")]);
        for host in hosts {
            let host = HeaderValue::from_str(host).unwrap();
            request.headers_mut().append("host", host);
        }
        test.auth.handler(request).await.status().as_u16()
    }

    #[tokio::test]
    async fn a_malformed_host_is_refused() {
        let test = instance(|_| {}).await;
        for host in ["localhost:3000", "example.com", "[::1]:3000", ""] {
            assert_eq!(sign_in(&test, SIGN_IN, &[host]).await, 200, "{host}");
        }
        for host in [
            "localhost/ok?",
            "localhost?",
            "localhost#",
            "localhost\\x",
            "user@localhost",
            "localhost:99999",
            "local host",
        ] {
            assert_eq!(sign_in(&test, SIGN_IN, &[host]).await, 400, "{host}");
        }
        let hosts = ["localhost", "example.com"];
        assert_eq!(sign_in(&test, SIGN_IN, &hosts).await, 400);
    }

    #[tokio::test]
    async fn no_spelling_of_a_disabled_path_reaches_its_endpoint() {
        let test = instance(|options| options.disabled_paths = vec!["/sign-in/email".into()]).await;
        for path in [
            SIGN_IN,
            "/api/auth/sign-in/email/",
            "/api/auth/./sign-in/email",
            "/api/auth/%2e/sign-in/email",
            "/api/auth/x/%2E%2e/sign-in/email",
            "/api/auth/sign-in\\email",
            "/api/x/../auth/sign-in/email",
            "http://localhost:3000/api/auth/./sign-in/email",
        ] {
            let status = sign_in(&test, path, &["localhost:3000"]).await;
            assert_eq!(status, 404, "{path}");
        }
        for host in ["localhost/ok?", "localhost:99999", "localhost#"] {
            assert_eq!(sign_in(&test, SIGN_IN, &[host]).await, 400, "{host}");
        }
    }

    #[tokio::test]
    async fn every_spelling_of_a_path_counts_toward_the_same_limit() {
        let test = instance(|options| {
            options.rate_limit.enabled = Some(true);
            let rule = CustomRateLimitRule::Rule(RateLimitRule { window: 60, max: 2 });
            options.rate_limit.custom_rules = [("/sign-in/email".to_owned(), rule)].into();
        })
        .await;
        for (path, status) in [
            (SIGN_IN, 200),
            ("/api/auth/./sign-in/email", 200),
            ("/api/auth/sign-in/x/%2e%2e/email", 429),
            ("/api/auth/sign-in\\email", 429),
            (SIGN_IN, 429),
        ] {
            assert_eq!(sign_in(&test, path, &[]).await, status, "{path}");
        }
    }

    /// Exempts one path from the origin check, and asks for it from elsewhere.
    #[tokio::test]
    async fn the_origin_check_skips_the_path_that_is_routed() {
        let ok = |path: &str| endpoint(path, HttpMethod::Post, |_| async { Ok(json!({})) });
        let plugin = TestPlugin::new("open")
            .endpoint("open", ok("/open"))
            .endpoint("closed", ok("/closed"));
        let test = empty_instance(|options| {
            options.plugins = vec![plugin.build()];
            let skipped = better_auth_core::types::SkipOriginCheck::Paths(vec!["/open".into()]);
            options.advanced.disable_origin_check = None;
            let init = move |_: &AuthContext| {
                let skipped = skipped.clone();
                Ok(PluginInit {
                    context: Some(Box::new(move |context| context.skip_origin_check = skipped)),
                    options: None,
                })
            };
            options
                .plugins
                .push(TestPlugin::new("skip").init(init).build());
        })
        .await;
        for (path, status) in [
            ("/api/auth/open", 200),
            ("/api/auth/closed/../open", 200),
            ("/api/auth/closed", 403),
            ("/api/auth/open/../closed", 403),
        ] {
            let sent = headers([("cookie", "a=1"), ("origin", "https://evil.example")]);
            let mut request = test.post("/open", json!({})).headers(&sent).build();
            *request.uri_mut() = path.parse().unwrap();
            let response = test.auth.handler(request).await;
            assert_eq!(response.status(), status, "{path}");
        }
    }

    #[tokio::test]
    async fn a_plugin_can_send_a_request_to_another_path() {
        let plugin = TestPlugin::new("rewrite").on_request(|mut request| async {
            if request.uri().path().ends_with("/health") {
                *request.uri_mut() = "/api/auth/ok".parse().unwrap();
            }
            Ok(RequestOutcome::Continue(request))
        });
        let test = empty_instance(|options| options.plugins = vec![plugin.build()]).await;
        assert_eq!(test.get("/health").await.json(), json!({ "ok": true }));
        assert_eq!(test.get("/unknown").await.status(), 404);
    }
}

mod client_address {
    use super::*;

    async fn context(change: impl FnOnce(&mut BetterAuthOptions)) -> Arc<AuthContext> {
        let test = empty_instance(change).await;
        test.auth.context().await.unwrap()
    }

    fn address(context: &AuthContext, peer: Option<&str>, forwarded: &str) -> Option<String> {
        let mut request = AuthRequest::default();
        *request.headers_mut() = headers([("x-forwarded-for", forwarded)]);
        if let Some(peer) = peer {
            let peer = PeerAddr(peer.parse().unwrap());
            request.extensions_mut().insert(peer);
        }
        get_request_ip(context, &request)
    }

    #[tokio::test]
    async fn headers_count_only_from_trusted_proxies_when_the_peer_is_known() {
        let context = context(|options| {
            let proxies = ["10.0.0.0/8", "not-an-address"].map(String::from);
            options.advanced.ip_address.trusted_proxies = Some(proxies.into());
        })
        .await;
        let read = |peer, forwarded| address(&context, Some(peer), forwarded);
        let client = Some("203.0.113.7".to_owned());
        assert_eq!(read("10.0.0.1", "203.0.113.7"), client);
        assert_eq!(read("::ffff:10.0.0.1", "203.0.113.7"), client);
        assert_eq!(read("10.0.0.1", "1.1.1.1, 203.0.113.7, 10.0.0.2"), client);
        assert_eq!(read("203.0.113.7", "1.1.1.1"), client);
        assert_eq!(read("203.0.113.7", "1.1.1.1, 10.0.0.1"), client);
        // A trusted proxy that does not tell the client.
        assert_eq!(read("10.0.0.1", "garbage"), Some("10.0.0.1".into()));
        assert_eq!(address(&context, None, "203.0.113.7"), client);
    }

    #[tokio::test]
    async fn no_header_counts_without_trusted_proxies_when_the_peer_is_known() {
        for proxies in [None, Some(vec![]), Some(vec!["invalid".to_owned()])] {
            let context = context(|options| {
                options.advanced.ip_address.trusted_proxies = proxies;
            })
            .await;
            let read = address(&context, Some("203.0.113.7"), "1.1.1.1");
            assert_eq!(read.as_deref(), Some("203.0.113.7"));
        }
    }

    #[tokio::test]
    async fn is_not_read_when_tracking_is_disabled() {
        let context = context(|options| {
            options.advanced.ip_address.disable_ip_tracking = Some(true);
        })
        .await;
        assert_eq!(address(&context, Some("203.0.113.7"), "1.1.1.1"), None);
    }
}

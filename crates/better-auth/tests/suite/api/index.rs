//! Ported from `api/index.test.ts`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use better_auth_core::error::Error;
use better_auth_core::types::{
    AsyncCallback, AuthResponse, EndpointResponse, HttpMethod, MiddlewareOutcome, Plugin,
    RequestOutcome, ResponseOutcome,
};
use http::{Method, StatusCode};
use serde_json::{Value, json};

use crate::common::{Calls, Logs, TestPlugin, endpoint, instance, middleware, observe};

mod get_endpoints {
    use super::*;

    /// The context is created on demand, so a request can be the first to need
    /// it. The middleware must see the finished one.
    #[tokio::test]
    async fn should_await_the_context_before_passing_it_to_middleware() {
        let seen = Calls::new();
        let calls = seen.clone();
        let plugin = TestPlugin::new("test-plugin")
            .endpoint(
                "test",
                endpoint("/test", HttpMethod::Get, |_| async { Ok(json!({})) }),
            )
            .middleware(
                "/test",
                middleware(move |ctx| {
                    calls.push((ctx.context.base_url.clone(), ctx.query.clone()));
                    async { Ok(MiddlewareOutcome::Continue) }
                }),
            );
        let auth = better_auth::better_auth(crate::common::options(|options| {
            options.base_url = Some("http://localhost:3000".into());
            options.plugins = vec![plugin.build()];
        }));
        let request = http::Request::get("http://localhost:3000/api/auth/test?custom=value");
        let response = auth
            .handler(request.body(Default::default()).unwrap())
            .await;

        assert_eq!(response.status(), StatusCode::OK);
        let (base_url, query) = seen.last();
        assert_eq!(base_url, "http://localhost:3000/api/auth");
        assert_eq!(query["custom"], "value");
    }
}

mod on_request_chain {
    use super::*;

    fn adds_header(
        id: &'static str,
        name: &'static str,
        order: &Calls<&'static str>,
    ) -> TestPlugin {
        let order = order.clone();
        TestPlugin::new(id).on_request(move |mut request| {
            order.push(id);
            request.headers_mut().insert(name, "true".parse().unwrap());
            async { Ok(RequestOutcome::Continue(request)) }
        })
    }

    fn responds(id: &'static str, status: StatusCode, order: &Calls<&'static str>) -> TestPlugin {
        let order = order.clone();
        TestPlugin::new(id).on_request(move |_| {
            order.push(id);
            let mut response = AuthResponse::new(format!("Answered by {id}").into());
            *response.status_mut() = status;
            async { Ok(RequestOutcome::Respond(response)) }
        })
    }

    async fn sign_in(plugins: Vec<Arc<dyn Plugin>>) -> u16 {
        let test = instance(|options| options.plugins = plugins).await;
        let user = &test.test_user;
        let body = json!({ "email": user.email, "password": user.password });
        test.post("/sign-in/email", body).await.status()
    }

    #[tokio::test]
    async fn should_execute_all_plugins_on_request_handlers_in_chain() {
        let order = Calls::new();
        let calls = order.clone();
        let last = TestPlugin::new("plugin-c").on_request(move |request| {
            calls.push("plugin-c");
            async { Ok(RequestOutcome::Continue(request)) }
        });
        sign_in(vec![
            adds_header("plugin-a", "x-plugin-a", &order).build(),
            adds_header("plugin-b", "x-plugin-b", &order).build(),
            last.build(),
        ])
        .await;
        assert_eq!(order.all(), ["plugin-a", "plugin-b", "plugin-c"]);
    }

    #[tokio::test]
    async fn should_pass_modified_request_from_previous_plugin_to_next_plugin() {
        let received = Calls::new();
        let calls = received.clone();
        let second = TestPlugin::new("plugin-b").on_request(move |request| {
            calls.push(request.headers().get("x-from-plugin-a").cloned());
            async { Ok(RequestOutcome::Continue(request)) }
        });
        sign_in(vec![
            adds_header("plugin-a", "x-from-plugin-a", &Calls::new()).build(),
            second.build(),
        ])
        .await;
        assert_eq!(received.last().unwrap(), "true");
    }

    #[tokio::test]
    async fn should_stop_chain_when_response_is_returned() {
        let order = Calls::new();
        let status = sign_in(vec![
            responds("plugin-a", StatusCode::FORBIDDEN, &order).build(),
            responds("plugin-b", StatusCode::OK, &order).build(),
        ])
        .await;
        assert_eq!(order.all(), ["plugin-a"]);
        assert_eq!(status, 403);
    }
}

mod plugin_lifecycle {
    use super::*;

    /// Not part of the upstream suite: the order of every step of a request.
    #[tokio::test]
    async fn runs_every_step_in_order() {
        let order = Calls::new();
        let record = |step: &'static str| {
            let order = order.clone();
            move || order.push(step)
        };
        let (on_request, on_response) = (record("onRequest"), record("onResponse"));
        let (before, handler) = (record("before"), record("handler"));
        let (after, matched) = (record("after"), record("middleware"));
        let plugin = TestPlugin::new("steps")
            .endpoint(
                "steps",
                endpoint("/steps", HttpMethod::Get, move |_| {
                    handler();
                    async { Ok(json!({ "from": "handler" })) }
                }),
            )
            .middleware("/steps", observe(move |_| matched()))
            .before(observe(move |_| before()))
            .after(middleware(move |ctx| {
                after();
                let Some(Ok(EndpointResponse::Json(returned))) = ctx.returned.clone() else {
                    panic!("the endpoint returned a value")
                };
                let changed = json!({ "from": "after", "was": returned["from"] });
                async { Ok(MiddlewareOutcome::Respond(changed.into())) }
            }))
            .on_request(move |request| {
                on_request();
                async { Ok(RequestOutcome::Continue(request)) }
            })
            .on_response(move |mut response| {
                on_response();
                response
                    .headers_mut()
                    .insert("x-step", "last".parse().unwrap());
                ResponseOutcome::Continue(response)
            });
        let test = crate::common::empty_instance(|options| {
            options.plugins = vec![plugin.build()];
        })
        .await;

        let response = test.get("/steps").await;
        assert_eq!(
            response.json(),
            json!({ "from": "after", "was": "handler" })
        );
        assert_eq!(response.header("x-step"), Some("last"));
        let steps = [
            "onRequest",
            "middleware",
            "before",
            "handler",
            "after",
            "onResponse",
        ];
        assert_eq!(order.all(), steps);
    }
}

mod skip_trailing_slashes_option {
    use super::*;

    #[tokio::test]
    async fn should_return_404_for_trailing_slash_requests_by_default() {
        let test = instance(|_| {}).await;
        assert_eq!(test.get("/ok/").await.status(), 404);
    }

    #[tokio::test]
    async fn should_handle_trailing_slash_requests_when_skip_trailing_slashes_is_enabled() {
        let test = instance(|options| options.advanced.skip_trailing_slashes = Some(true)).await;
        let response = test.get("/ok/").await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.json(), json!({ "ok": true }));
    }

    #[tokio::test]
    async fn should_work_with_post_requests_with_trailing_slash() {
        let test = instance(|options| options.advanced.skip_trailing_slashes = Some(true)).await;
        let body = json!({
            "email": "test2@example.com",
            "password": "password123",
            "name": "Test User 2",
        });
        assert_eq!(test.post("/sign-up/email/", body).await.status(), 200);
    }
}

mod base_path_leading_prefix_enforcement {
    use super::*;

    #[tokio::test]
    async fn rejects_a_path_where_base_path_is_not_a_leading_prefix() {
        let test = instance(|options| options.base_path = Some("/api/auth".into())).await;
        let response = test.get("http://localhost:3000/x/api/auth/ok").await;
        assert_eq!(response.status(), 404);
    }

    #[tokio::test]
    async fn rejects_a_path_before_base_path_that_targets_a_disabled_route() {
        let test = instance(|options| {
            options.base_path = Some("/api/auth".into());
            options.disabled_paths = vec!["/sign-up/email".into()];
        });
        // The test user is created directly, which disabled paths do not affect.
        let test = test.await;
        let body = json!({
            "email": "user@example.com",
            "password": "password12345",
            "name": "Test User",
        });
        let blocked = test.post("/sign-up/email", body.clone()).await;
        assert_eq!(blocked.status(), 404);
        let confused = "http://localhost:3000/x/api/auth/sign-up/email";
        assert_eq!(test.post(confused, body).await.status(), 404);
    }
}

mod on_api_error_on_error {
    use super::*;

    fn failing_plugin() -> Arc<dyn Plugin> {
        let fail = endpoint("/fail", HttpMethod::Get, |_| async {
            Err::<Value, _>(Error::msg("unexpected failure"))
        });
        TestPlugin::new("failing").endpoint("fail", fail).build()
    }

    #[tokio::test]
    async fn waits_for_an_async_hook_before_responding() {
        let finished = Arc::new(AtomicBool::new(false));
        let hook = finished.clone();
        let test = instance(|options| {
            options.plugins = vec![failing_plugin()];
            options.on_api_error.on_error = Some(AsyncCallback::from_async(move |_| {
                let finished = hook.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    finished.store(true, Ordering::SeqCst);
                    Ok(())
                }
            }));
        })
        .await;
        assert_eq!(test.get("/fail").await.status(), 500);
        assert!(finished.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn logs_a_rejected_hook_and_keeps_the_original_error_response() {
        let logs = Logs::new();
        let test = instance(|options| {
            options.plugins = vec![failing_plugin()];
            options.logger = Some(logs.logger());
            options.on_api_error.on_error = Some(AsyncCallback::from_async(|_| async {
                Err(Error::msg("reporter unavailable"))
            }));
        })
        .await;
        assert_eq!(test.get("/fail").await.status(), 500);
        let mut errors = logs.errors().into_iter();
        assert!(errors.any(|error| error.contains("onAPIError.onError")));
    }
}

/// See <https://www.rfc-editor.org/rfc/rfc9110#section-8.6> and
/// <https://github.com/better-auth/better-auth/issues/10588>.
mod requests_without_content {
    use super::*;

    /// Bodies arrive in full here, so an empty stream is an empty body.
    #[tokio::test]
    async fn accepts_a_post_without_content() {
        let test = instance(|_| {}).await;
        let without_length = test.request(Method::POST, "/sign-out");
        assert_eq!(without_length.await.status(), 200);
        let with_length = test.request(Method::POST, "/sign-out");
        assert_eq!(
            with_length.header("content-length", "0").await.status(),
            200
        );
    }

    #[tokio::test]
    async fn refuses_a_cross_site_post_without_content_that_carries_cookies() {
        let test = instance(|options| {
            options.advanced.disable_origin_check = Some(false);
        })
        .await;
        let request = test.request(Method::POST, "/sign-out");
        let request = request.header("cookie", "better-auth.session_token=token");
        let response = request.header("origin", "https://attacker.example").await;
        assert_eq!(response.status(), 403);
    }

    #[tokio::test]
    async fn rejects_content_without_content_type() {
        let test = instance(|_| {}).await;
        let mut request = test.request(Method::POST, "/sign-out").build();
        *request.body_mut() = "{}".into();
        assert_eq!(test.auth.handler(request).await.status(), 415);
    }
}

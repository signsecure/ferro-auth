//! Ported from `api/to-auth-endpoints.test.ts`.
//!
//! Upstream wraps bare endpoints. Here a plugin adds them to an instance, which
//! wraps them the same way. A call with `asResponse` is `Api::respond`.

use std::sync::Arc;

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, TestResponse};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::ApiError;
use better_auth_core::types::{
    AsyncCallback, AuthMiddleware, AuthResponse, EndpointContextPatch, EndpointDef, HttpMethod,
    MiddlewareOutcome,
};
use http::header::SET_COOKIE;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::common::{
    Calls, TestPlugin, api_error, assert_matches, empty_instance, endpoint, headers, instance,
    middleware, observe,
};

use HttpMethod::{Get, Post};

/// An instance with these endpoints.
async fn api(
    endpoints: Vec<(&str, EndpointDef)>,
    change: impl FnOnce(&mut BetterAuthOptions),
) -> TestInstance {
    let plugin = TestPlugin::new("endpoints");
    let plugin = endpoints
        .into_iter()
        .fold(plugin, |plugin, (name, it)| plugin.endpoint(name, it));
    empty_instance(|options| {
        options.plugins.push(plugin.build());
        change(options);
    })
    .await
}

async fn call(test: &TestInstance, name: &str, input: ApiInput) -> Value {
    test.call(name, input).await.unwrap().into_json()
}

async fn respond(test: &TestInstance, name: &str, input: ApiInput) -> TestResponse {
    TestResponse(test.auth.api().respond(name, input).await.unwrap())
}

fn set_header(ctx: &AuthEndpointContext, name: &'static str, value: &str) {
    ctx.set_header(name.parse().unwrap(), value.parse().unwrap());
}

fn add_cookie(ctx: &AuthEndpointContext, cookie: &str) {
    ctx.append_header(SET_COOKIE, HeaderValue::from_str(cookie).unwrap());
}

/// An endpoint that returns a value.
fn returns(path: &str, method: HttpMethod, value: Value) -> EndpointDef {
    endpoint(path, method, move |_| {
        let value = value.clone();
        async { Ok(value) }
    })
}

/// An endpoint that returns what `f` gets from the context.
fn echo(
    path: &str,
    method: HttpMethod,
    f: impl Fn(&AuthEndpointContext) -> Value + Send + Sync + 'static,
) -> EndpointDef {
    endpoint(path, method, move |ctx| {
        let value = f(&ctx);
        async { Ok(value) }
    })
}

/// An endpoint that fails with what `f` returns.
fn fails(
    path: &str,
    method: HttpMethod,
    f: impl Fn(&AuthEndpointContext) -> ApiError + Send + Sync + 'static,
) -> EndpointDef {
    endpoint(path, method, move |ctx| {
        let error = f(&ctx);
        async { Err::<Value, _>(error.into()) }
    })
}

fn header_json(headers: &HeaderMap) -> Value {
    let headers = headers.iter();
    let headers = headers.map(|(name, value)| (name.to_string(), value.to_str().unwrap().into()));
    Value::Object(headers.collect())
}

fn patch(patch: EndpointContextPatch) -> MiddlewareOutcome {
    MiddlewareOutcome::Patch(Box::new(patch))
}

fn answer(value: Value) -> MiddlewareOutcome {
    MiddlewareOutcome::Respond(value.into())
}

mod before_hook {
    use super::*;

    mod context {
        use super::*;

        async fn echoes() -> TestInstance {
            let endpoints = vec![
                ("query", echo("/query", Get, |c| json!(c.query))),
                ("body", echo("/body", Post, |c| c.body.clone())),
                ("params", echo("/params", Get, |c| json!(c.params))),
                (
                    "headers",
                    echo("/headers", Get, |c| header_json(&c.headers)),
                ),
            ];
            api(endpoints, |options| {
                options.hooks.before = Some(middleware(|c| async move {
                    Ok(patch(match c.path.as_str() {
                        "/body" => EndpointContextPatch {
                            body: Some(json!({ "name": "body" })),
                            ..Default::default()
                        },
                        "/params" => EndpointContextPatch {
                            params: Some(IndexMap::from([("name".into(), "params".into())])),
                            ..Default::default()
                        },
                        "/headers" => EndpointContextPatch {
                            headers: Some(headers([("name", "headers")])),
                            ..Default::default()
                        },
                        _ => EndpointContextPatch {
                            query: Some(IndexMap::from([("name".into(), json!("query"))])),
                            ..Default::default()
                        },
                    }))
                }));
            })
            .await
        }

        #[tokio::test]
        async fn should_return_hook_set_query() {
            let test = echoes().await;
            assert_eq!(call(&test, "query", ApiInput::new()).await["name"], "query");
            let input = ApiInput::new().query("key", "value");
            let expected = json!({ "name": "query", "key": "value" });
            assert_matches(&call(&test, "query", input).await, &expected);
        }

        #[tokio::test]
        async fn should_return_hook_set_body() {
            let test = echoes().await;
            assert_eq!(call(&test, "body", ApiInput::new()).await["name"], "body");
            let input = ApiInput::new().body(json!({ "key": "value" }));
            let expected = json!({ "name": "body", "key": "value" });
            assert_matches(&call(&test, "body", input).await, &expected);
        }

        #[tokio::test]
        async fn should_return_hook_set_param() {
            let test = echoes().await;
            assert_eq!(
                call(&test, "params", ApiInput::new()).await["name"],
                "params"
            );
            let input = ApiInput::new().param("key", "value");
            let expected = json!({ "name": "params", "key": "value" });
            assert_matches(&call(&test, "params", input).await, &expected);
        }

        #[tokio::test]
        async fn should_return_hook_set_headers() {
            let test = echoes().await;
            let input = ApiInput::new().headers(headers([("key", "value")]));
            let expected = json!({ "name": "headers", "key": "value" });
            assert_matches(&call(&test, "headers", input).await, &expected);
        }

        #[tokio::test]
        async fn should_replace_existing_array_when_hook_provides_another_array() {
            let body = echo("/body-array-replace", Post, |c| c.body.clone());
            let test = api(vec![("body", body)], |options| {
                options.hooks.before = Some(middleware(|_| async {
                    Ok(patch(EndpointContextPatch {
                        body: Some(json!({ "tags": ["a"] })),
                        ..Default::default()
                    }))
                }));
            })
            .await;
            let input = ApiInput::new().body(json!({ "tags": ["b", "c"] }));
            assert_eq!(call(&test, "body", input).await["tags"], json!(["a"]));
        }
    }

    mod response {
        use super::*;

        async fn answered() -> TestInstance {
            let endpoints = vec![
                (
                    "response",
                    returns("/response", Get, json!({ "response": true })),
                ),
                ("json", returns("/json", Get, json!({ "response": true }))),
            ];
            api(endpoints, |options| {
                options.hooks.before = Some(middleware(|c| async move {
                    let before = json!({ "before": true });
                    if c.path == "/json" {
                        return Ok(answer(before));
                    }
                    let response = AuthResponse::new(before.to_string().into());
                    Ok(MiddlewareOutcome::Respond(response.into()))
                }));
            })
            .await
        }

        #[tokio::test]
        async fn should_return_response_object() {
            use better_auth_core::types::EndpointResponse;

            let test = answered().await;
            let output = test.call("response", ApiInput::new()).await.unwrap();
            assert!(matches!(output.response, EndpointResponse::Response(_)));
        }

        #[tokio::test]
        async fn should_return_the_hook_response() {
            let test = answered().await;
            let response = call(&test, "json", ApiInput::new()).await;
            assert_matches(&response, &json!({ "before": true }));
        }
    }
}

mod after_hook {
    use super::*;

    mod response {
        use super::*;

        const CLEARED: &str = "auth=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT";

        async fn hooked() -> TestInstance {
            let bad_request =
                |_: &AuthEndpointContext| ApiError::from_status(StatusCode::BAD_REQUEST, None);
            let endpoints = vec![
                (
                    "changeResponse",
                    returns("/change-response", Get, json!({ "hello": "world" })),
                ),
                ("throwError", fails("/throw-error", Post, bad_request)),
                (
                    "multipleHooks",
                    returns("/multi-hooks", Get, json!({ "return": "1" })),
                ),
            ];
            let plugin = TestPlugin::new("test").after(middleware(|c| async move {
                Ok(match c.path.as_str() {
                    "/multi-hooks" => answer(json!({ "return": "3" })),
                    _ => MiddlewareOutcome::Continue,
                })
            }));
            api(endpoints, |options| {
                options.plugins.push(plugin.build());
                options.hooks.after = Some(middleware(|c| async move {
                    if c.path == "/change-response" {
                        return Ok(answer(json!({ "hello": "auth" })));
                    }
                    if c.path == "/multi-hooks" {
                        return Ok(answer(json!({ "return": "2" })));
                    }
                    if c.query.contains_key("throwHook") {
                        set_header(&c, "set-cookie", CLEARED);
                        let status = StatusCode::BAD_REQUEST;
                        return Err(ApiError::with_message(status, "from after hook").into());
                    }
                    Ok(MiddlewareOutcome::Continue)
                }));
            })
            .await
        }

        #[tokio::test]
        async fn should_change_the_response_object_from_hello_world_to_hello_auth() {
            let test = hooked().await;
            let response = call(&test, "changeResponse", ApiInput::new()).await;
            assert_matches(&response, &json!({ "hello": "auth" }));
        }

        #[tokio::test]
        async fn should_return_the_last_hook_returned_response() {
            let test = hooked().await;
            let response = call(&test, "multipleHooks", ApiInput::new()).await;
            assert_matches(&response, &json!({ "return": "3" }));
        }

        #[tokio::test]
        async fn should_return_error_as_response() {
            let test = hooked().await;
            let response = respond(&test, "throwError", ApiInput::new()).await;
            assert_eq!(response.status(), 400);
        }

        #[tokio::test]
        async fn should_throw_the_last_error() {
            let test = hooked().await;
            let input = ApiInput::new().query("throwHook", true);
            let error = api_error(test.call("throwError", input.clone()).await);
            assert_eq!(error.message(), "from after hook");
            let response = respond(&test, "throwError", input).await;
            assert_eq!(response.set_cookie(), CLEARED);
        }
    }

    mod cookies {
        use super::*;

        async fn with_cookies() -> TestInstance {
            let endpoints = vec![
                (
                    "cookies",
                    echo("/cookies", Post, |c| {
                        add_cookie(c, "session=value");
                        json!({ "hello": "world" })
                    }),
                ),
                (
                    "cookieOverride",
                    echo("/cookie", Get, |c| {
                        add_cookie(c, "data=1");
                        Value::Null
                    }),
                ),
                ("noCookie", returns("/no-cookie", Get, Value::Null)),
            ];
            api(endpoints, |options| {
                options.hooks.after = Some(observe(|c| {
                    set_header(c, "key", "value");
                    add_cookie(c, "data=2");
                }));
            })
            .await
        }

        #[tokio::test]
        async fn set_cookies_from_both_hook() {
            let test = with_cookies().await;
            let cookies = respond(&test, "cookies", ApiInput::new())
                .await
                .set_cookie();
            assert!(cookies.contains("session=value"), "{cookies}");
            assert!(cookies.contains("data=2"), "{cookies}");
        }

        #[tokio::test]
        async fn should_override_cookie() {
            let test = with_cookies().await;
            let response = respond(&test, "cookieOverride", ApiInput::new()).await;
            assert_eq!(response.cookies()["data"].value, "2");
        }

        #[tokio::test]
        async fn should_only_set_the_hook_cookie() {
            let test = with_cookies().await;
            let response = respond(&test, "noCookie", ApiInput::new()).await;
            assert!(response.set_cookie().contains("data=2"));
        }

        #[tokio::test]
        async fn should_return_cookies_from_return_headers() {
            let test = with_cookies().await;
            let output = test.call("noCookie", ApiInput::new()).await.unwrap();
            let cookie = output.headers[SET_COOKIE].to_str().unwrap();
            assert!(cookie.contains("data=2"), "{cookie}");
            let cookies = respond(&test, "cookies", ApiInput::new())
                .await
                .set_cookie();
            assert!(cookies.contains("session=value"), "{cookies}");
            assert!(cookies.contains("data=2"), "{cookies}");
        }

        #[tokio::test]
        async fn should_return_a_response_when_invoked_with_a_request_context() {
            let test = with_cookies().await;
            let request = test.request(Method::POST, "http://localhost:3000/cookies");
            let input = ApiInput::new().request(Arc::new(request.build()));
            let response = respond(&test, "cookies", input).await;
            assert_matches(&response.json(), &json!({ "hello": "world" }));
            let cookies = response.set_cookie();
            assert!(cookies.contains("session=value"), "{cookies}");
            assert!(cookies.contains("data=2"), "{cookies}");
        }
    }
}

mod disabled_paths {
    use super::*;

    async fn without_sign_in() -> TestInstance {
        instance(|options| options.disabled_paths = vec!["/sign-in/email".into()]).await
    }

    async fn sign_in(test: &TestInstance, url: &str) -> u16 {
        let user = &test.test_user;
        let body = json!({ "email": user.email, "password": user.password });
        test.post(url, body).await.status()
    }

    /// Posts to a URL as it is, without normalizing it.
    async fn sign_in_raw(test: &TestInstance, path: &str) -> Option<u16> {
        let mut request = test.post("/sign-in/email", json!({})).build();
        let user = &test.test_user;
        let body = json!({ "email": user.email, "password": user.password });
        *request.body_mut() = body.to_string().into();
        *request.uri_mut() = format!("http://localhost:3000/api/auth{path}")
            .parse()
            .ok()?;
        Some(test.auth.handler(request).await.status().as_u16())
    }

    #[tokio::test]
    async fn should_return_404_for_disabled_paths() {
        let test = without_sign_in().await;
        assert_eq!(test.get("/ok").await.json(), json!({ "ok": true }));
        assert_eq!(sign_in(&test, "/sign-in/email").await, 404);
    }

    #[tokio::test]
    async fn should_return_404_for_when_base_path_is_slash() {
        let test = instance(|options| {
            options.base_path = Some("/".into());
            options.disabled_paths = vec!["/sign-in/email".into()];
        })
        .await;
        let url = "http://localhost:3000/sign-in/email";
        assert_eq!(sign_in(&test, url).await, 404);
        let ok = test.get("http://localhost:3000/ok").await;
        assert_eq!(ok.status(), 200);
    }

    #[tokio::test]
    async fn should_return_404_for_disabled_paths_with_a_trailing_slash() {
        let test = without_sign_in().await;
        for path in ["/sign-in/email%2F", "/sign-inemail"] {
            let response = test.request(Method::POST, path).await;
            assert_eq!(response.status(), 404, "{path}");
        }
    }

    #[tokio::test]
    async fn should_return_404_for_encoded_paths() {
        let test = without_sign_in().await;
        let response = test.request(Method::POST, "/sign-in/email%2F").await;
        assert_eq!(response.status(), 404);
    }

    #[tokio::test]
    async fn should_block_url_encoded_slash_bypass_attempts() {
        let test = without_sign_in().await;
        for path in ["/sign-in%2Femail", "/sign-in%252Femail", "/sign-in%2femail"] {
            assert_eq!(sign_in_raw(&test, path).await, Some(404), "{path}");
        }
    }

    #[tokio::test]
    async fn should_block_path_traversal_attempts() {
        let test = without_sign_in().await;
        for path in [
            "/sign-in/../sign-in/email",
            "/./sign-in/email",
            "/sign-in/./email",
            "/sign-in//email",
            "/sign-in///email",
        ] {
            assert_eq!(sign_in_raw(&test, path).await, Some(404), "{path}");
        }
    }

    #[tokio::test]
    async fn should_handle_unicode_and_special_characters_in_disabled_paths() {
        let test = without_sign_in().await;
        for path in [
            "/sign-in%00/email",
            "/sign-in\u{0}/email",
            "/sign-in/email%09",
            "/sign-in/email%20",
        ] {
            // Some are not URLs at all.
            if let Some(status) = sign_in_raw(&test, path).await {
                assert!([404, 400].contains(&status), "{path}: {status}");
            }
        }
    }

    #[tokio::test]
    async fn should_not_be_affected_by_case_sensitivity_bypass() {
        let test = without_sign_in().await;
        for path in ["/Sign-In/Email", "/SIGN-IN/EMAIL", "/Sign-in/email"] {
            assert_ne!(sign_in_raw(&test, path).await, Some(200), "{path}");
        }
    }
}

mod trusted_proxy_headers_security {
    use super::*;

    async fn trusting(trusted: bool, base_url: &str) -> (TestInstance, Calls<String>) {
        let seen = Calls::new();
        let calls = seen.clone();
        let test = empty_instance(|options| {
            options.base_url = Some(base_url.into());
            options.advanced.trusted_proxy_headers = Some(trusted);
            options.hooks.before = Some(observe(move |ctx| {
                calls.push(ctx.context.base_url.clone());
            }));
        });
        (test.await, seen)
    }

    fn forwarded(host: &str, proto: &str) -> HeaderMap {
        headers([("x-forwarded-host", host), ("x-forwarded-proto", proto)])
    }

    #[tokio::test]
    async fn should_not_use_x_forwarded_headers_when_trusted_proxy_headers_is_false() {
        let (test, seen) = trusting(false, "").await;
        test.get("/ok")
            .headers(&forwarded("evil.com", "https"))
            .await;
        assert_eq!(seen.last(), "http://localhost:3000/api/auth");
    }

    #[tokio::test]
    async fn should_validate_x_forwarded_headers_when_trusted_proxy_headers_is_true() {
        let (test, seen) = trusting(true, "").await;
        let sent = forwarded("trusted-proxy.com", "https");
        test.get("/ok").headers(&sent).await;
        assert_eq!(seen.last(), "https://trusted-proxy.com/api/auth");
    }

    #[tokio::test]
    async fn should_not_trust_partial_x_forwarded_headers() {
        for header in [
            ("x-forwarded-host", "evil.com"),
            ("x-forwarded-proto", "https"),
        ] {
            let (test, seen) = trusting(true, "").await;
            let response = test.get("/ok").header(header.0, header.1).await;
            assert_eq!(response.status(), 200);
            assert_eq!(seen.last(), "http://localhost:3000/api/auth", "{header:?}");
        }
    }

    #[tokio::test]
    async fn should_handle_malformed_x_forwarded_headers_gracefully() {
        let (test, _) = trusting(true, "http://localhost:3000").await;
        for (host, proto) in [
            ("../../../../etc/passwd", "http"),
            ("evil.com:99999", "http"),
            ("evil.com", "javascript"),
            ("evil.com", "file"),
            ("", "http"),
            (" ", "http"),
        ] {
            let response = test.get("/ok").headers(&forwarded(host, proto)).await;
            assert_eq!(response.status(), 200, "{host} {proto}");
        }
    }
}

/// Errors have no stack trace in Rust, so these tests check that the log level
/// leaves the error as it is.
mod debug_mode_stack_trace {
    use super::*;
    use better_auth_core::env::LogLevel;

    use crate::common::Logs;

    async fn failing(
        level: LogLevel,
        before: Option<AuthMiddleware>,
        error: impl Fn() -> ApiError + Send + Sync + 'static,
    ) -> TestInstance {
        let endpoint = fails("/test-error", Get, move |_| error());
        api(vec![("testEndpoint", endpoint)], |options| {
            options.logger = Some(Logs::new().logger_at(Some(level)));
            options.hooks.before = before;
        })
        .await
    }

    async fn assert_kept(level: LogLevel, status: StatusCode, message: &'static str) {
        let error = move || ApiError::with_message(status, message);
        let test = failing(level, None, error).await;
        let error = api_error(test.call("testEndpoint", ApiInput::new()).await);
        assert_eq!((error.status, error.message()), (status, message));
    }

    #[tokio::test]
    async fn should_preserve_the_error_when_logger_is_in_debug_mode() {
        assert_kept(LogLevel::Debug, StatusCode::BAD_REQUEST, "Test error").await;
    }

    #[tokio::test]
    async fn should_not_modify_the_error_when_logger_is_not_in_debug_mode() {
        assert_kept(LogLevel::Error, StatusCode::BAD_REQUEST, "Test error").await;
    }

    #[tokio::test]
    async fn should_keep_the_cause_in_debug_mode() {
        let test = failing(LogLevel::Debug, None, || {
            let status = StatusCode::INTERNAL_SERVER_ERROR;
            ApiError::with_message(status, "Internal error occurred")
                .with_cause(Arc::new(std::io::Error::other("the disk is full")))
        })
        .await;
        let error = api_error(test.call("testEndpoint", ApiInput::new()).await);
        assert_eq!(error.message(), "Internal error occurred");
        assert_eq!(error.cause.unwrap().to_string(), "the disk is full");
    }

    #[tokio::test]
    async fn should_handle_api_error_in_hooks_with_debug_mode() {
        let forbidden = middleware(|_| async {
            Err(ApiError::with_message(StatusCode::FORBIDDEN, "Forbidden action").into())
        });
        let test = failing(LogLevel::Debug, Some(forbidden), || unreachable!()).await;
        let error = api_error(test.call("testEndpoint", ApiInput::new()).await);
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(error.message(), "Forbidden action");
    }

    #[tokio::test]
    async fn should_handle_response_containing_api_error_in_debug_mode() {
        let unauthorized =
            || ApiError::with_message(StatusCode::UNAUTHORIZED, "Unauthorized access");
        let test = failing(LogLevel::Debug, None, unauthorized).await;
        let response = respond(&test, "testEndpoint", ApiInput::new()).await;
        assert_eq!(response.status(), 401);
        let error = api_error(test.call("testEndpoint", ApiInput::new()).await);
        assert_eq!(error.message(), "Unauthorized access");
    }
}

/// See <https://github.com/better-auth/better-auth/issues/9105>.
mod dynamic_base_url_resolution {
    use super::*;
    use better_auth_core::types::{
        BaseUrlConfig, BaseUrlProtocol, DynamicBaseUrlConfig, TrustedOrigins, TrustedProviders,
    };

    fn dynamic(hosts: &[&str]) -> DynamicBaseUrlConfig {
        DynamicBaseUrlConfig {
            allowed_hosts: hosts.iter().map(|&host| host.into()).collect(),
            ..Default::default()
        }
    }

    fn https(hosts: &[&str]) -> DynamicBaseUrlConfig {
        DynamicBaseUrlConfig {
            protocol: Some(BaseUrlProtocol::Https),
            ..dynamic(hosts)
        }
    }

    async fn with_url(
        base_url: impl Into<BaseUrlConfig>,
        change: impl FnOnce(&mut BetterAuthOptions),
    ) -> TestInstance {
        let read = echo("/read-base-url", Get, |c| json!(c.context.base_url));
        api(vec![("readBaseURL", read)], |options| {
            options.base_url = Some(base_url.into());
            change(options);
        })
        .await
    }

    async fn with_config(config: DynamicBaseUrlConfig) -> TestInstance {
        with_url(BaseUrlConfig::Dynamic(config), |_| {}).await
    }

    fn from_host(host: &str) -> ApiInput {
        ApiInput::new().headers(headers([("host", host)]))
    }

    async fn read(test: &TestInstance, input: ApiInput) -> Value {
        call(test, "readBaseURL", input).await
    }

    #[tokio::test]
    async fn should_resolve_dynamic_base_url_from_headers_for_direct_calls() {
        let test = with_config(https(&["example.com"])).await;
        let url = read(&test, from_host("example.com")).await;
        assert_eq!(url, "https://example.com/api/auth");
    }

    #[tokio::test]
    async fn should_leave_base_url_untouched_for_static_string_config() {
        let test = with_url("https://static.example.com", |_| {}).await;
        let url = read(&test, from_host("other.example.com")).await;
        assert_eq!(url, "https://static.example.com/api/auth");
    }

    /// Upstream passes the kind of request a Node.js server gets, whose URL is
    /// only a path. Requests of an HTTP server in Rust look the same.
    #[tokio::test]
    async fn should_accept_the_requests_of_an_http_server() {
        let test = with_config(https(&["example.com"])).await;
        let request = http::Request::get("/read-base-url").header("host", "example.com");
        let request = Arc::new(request.body(Default::default()).unwrap());
        let input = from_host("example.com").request(request);
        assert_eq!(read(&test, input).await, "https://example.com/api/auth");
    }

    #[tokio::test]
    async fn should_not_mutate_the_shared_context_across_calls() {
        let hosts = ["tenant-a.example.com", "tenant-b.example.com"];
        let test = with_config(https(&hosts)).await;
        let (a, b) = tokio::join!(
            read(&test, from_host(hosts[0])),
            read(&test, from_host(hosts[1]))
        );
        assert_eq!(a, "https://tenant-a.example.com/api/auth");
        assert_eq!(b, "https://tenant-b.example.com/api/auth");
        assert_eq!(test.auth.context().await.unwrap().base_url, "");
    }

    /// See <https://github.com/better-auth/better-auth/pull/9134>.
    #[tokio::test]
    async fn should_ignore_x_forwarded_headers_when_trusted_proxy_headers_is_not_configured() {
        let test = with_config(dynamic(&["example.com", "proxy.example.com"])).await;
        let input = ApiInput::new().headers(headers([
            ("host", "example.com"),
            ("x-forwarded-host", "proxy.example.com"),
            ("x-forwarded-proto", "http"),
        ]));
        assert_eq!(read(&test, input).await, "https://example.com/api/auth");
    }

    async fn forwarded(trusted: bool, forwarded: &str) -> Value {
        let config = BaseUrlConfig::Dynamic(https(&["example.com", forwarded]));
        let test = with_url(config, |options| {
            options.advanced.trusted_proxy_headers = Some(trusted);
        })
        .await;
        let sent = headers([("host", "example.com"), ("x-forwarded-host", forwarded)]);
        read(&test, ApiInput::new().headers(sent)).await
    }

    #[tokio::test]
    async fn should_ignore_x_forwarded_host_when_trusted_proxy_headers_is_explicitly_disabled() {
        assert_eq!(
            forwarded(false, "evil.com").await,
            "https://example.com/api/auth"
        );
    }

    #[tokio::test]
    async fn should_honor_x_forwarded_host_when_trusted_proxy_headers_is_enabled() {
        let url = forwarded(true, "proxy.example.com").await;
        assert_eq!(url, "https://proxy.example.com/api/auth");
    }

    #[tokio::test]
    async fn should_throw_api_error_when_the_host_is_not_in_allowed_hosts() {
        let test = with_config(https(&["example.com"])).await;
        api_error(test.call("readBaseURL", from_host("not-allowed.com")).await);
    }

    #[tokio::test]
    async fn should_throw_api_error_when_called_with_no_source_and_no_fallback() {
        let test = with_config(https(&["example.com"])).await;
        api_error(test.call("readBaseURL", ApiInput::new()).await);
    }

    #[tokio::test]
    async fn should_use_fallback_when_source_is_missing() {
        let test = with_config(DynamicBaseUrlConfig {
            fallback: Some("https://default.example.com".into()),
            ..https(&["example.com"])
        })
        .await;
        let url = read(&test, ApiInput::new()).await;
        assert_eq!(url, "https://default.example.com/api/auth");
    }

    fn host_of(request: &Option<Arc<http::Request<bytes::Bytes>>>) -> Option<String> {
        let host = request.as_ref()?.headers().get("host")?;
        Some(host.to_str().unwrap().to_owned())
    }

    #[tokio::test]
    async fn should_expose_a_request_to_a_user_defined_trusted_origins_callback() {
        let hosts = Calls::new();
        let calls = hosts.clone();
        let config = BaseUrlConfig::Dynamic(https(&["example.com"]));
        let test = with_url(config, |options| {
            let origins = AsyncCallback::from_async(move |request| {
                calls.push(host_of(&request));
                async { Ok(vec![]) }
            });
            options.trusted_origins = Some(TrustedOrigins::Dynamic(origins));
        })
        .await;
        read(&test, from_host("example.com")).await;
        assert_eq!(hosts.last().as_deref(), Some("example.com"));
    }

    /// There is only one type of request here, so this is a plain one.
    #[tokio::test]
    async fn should_return_a_response_for_request_inputs() {
        let test = with_config(https(&["example.com"])).await;
        let request = test.get("https://example.com/api/auth/read-base-url");
        let input = ApiInput::new().request(Arc::new(request.build()));
        let response = respond(&test, "readBaseURL", input).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.text(), "https://example.com/api/auth");
    }

    #[tokio::test]
    async fn should_infer_http_for_loopback_hosts_on_the_headers_only_path() {
        let test = with_config(dynamic(&["localhost:3000"])).await;
        let url = read(&test, from_host("localhost:3000")).await;
        assert_eq!(url, "http://localhost:3000/api/auth");
    }

    #[tokio::test]
    async fn should_rehydrate_trusted_providers_per_call_when_configured_as_a_function() {
        let seen = Calls::new();
        let calls = seen.clone();
        let hosts = ["tenant-a.example.com", "tenant-b.example.com"];
        let test = with_url(BaseUrlConfig::Dynamic(https(&hosts)), |options| {
            let providers = AsyncCallback::from_async(move |request| {
                if let Some(host) = host_of(&request) {
                    calls.push(host);
                }
                async { Ok(vec!["google".into()]) }
            });
            let linking = &mut options.account.account_linking;
            linking.trusted_providers = Some(TrustedProviders::Dynamic(providers));
        })
        .await;
        for host in hosts {
            read(&test, from_host(host)).await;
        }
        assert_eq!(seen.all(), hosts);
    }
}

mod custom_response_code {
    use super::*;

    async fn created() -> TestInstance {
        let created = echo("/response-with-status", Get, |c| {
            c.set_status(StatusCode::CREATED);
            json!({ "success": true })
        });
        api(vec![("responseWithStatus", created)], |_| {}).await
    }

    #[tokio::test]
    async fn should_return_response_with_custom_status() {
        let test = created().await;
        let response = respond(&test, "responseWithStatus", ApiInput::new()).await;
        assert_eq!(response.status(), 201);
    }

    #[tokio::test]
    async fn should_return_status_code() {
        let test = created().await;
        let output = test
            .call("responseWithStatus", ApiInput::new())
            .await
            .unwrap();
        assert_eq!(output.status, Some(StatusCode::CREATED));
        assert_eq!(output.json(), &json!({ "success": true }));
    }
}

/// See <https://github.com/better-auth/better-auth/issues/8576>.
mod response_headers_on_api_error {
    use super::*;

    fn clear(ctx: &AuthEndpointContext, name: &str) {
        add_cookie(ctx, &format!("{name}=; Max-Age=0"));
    }

    fn redirect(location: &str) -> ApiError {
        ApiError::with_message(StatusCode::FOUND, "redirect")
            .with_headers(headers([("location", location)]))
    }

    async fn throwing() -> TestInstance {
        let endpoints = vec![
            (
                "setCookieThenThrow",
                fails("/set-cookie-then-throw", Post, |c| {
                    clear(c, "session");
                    clear(c, "session_data");
                    ApiError::with_message(StatusCode::UNAUTHORIZED, "cleared")
                }),
            ),
            (
                "setCookieThenThrowWithExplicitHeaders",
                fails("/set-cookie-then-throw-with-explicit-headers", Post, |c| {
                    clear(c, "session");
                    redirect("/login")
                }),
            ),
            (
                "setCookieThenRedirect",
                fails("/set-cookie-then-redirect", Get, |c| {
                    clear(c, "session");
                    clear(c, "session_data");
                    // What the redirects of the routes do.
                    set_header(c, "location", "/dashboard");
                    redirect("/dashboard")
                }),
            ),
        ];
        api(endpoints, |_| {}).await
    }

    #[tokio::test]
    async fn preserves_set_cookie_headers_when_the_endpoint_throws_api_error() {
        let test = throwing().await;
        let response = respond(&test, "setCookieThenThrow", ApiInput::new()).await;
        assert_eq!(response.status(), 401);
        let cookies = response.cookies();
        for name in ["session", "session_data"] {
            assert_eq!(cookies[name].value, "");
            assert_eq!(cookies[name].max_age, Some(0));
        }
    }

    #[tokio::test]
    async fn merges_response_headers_with_explicit_api_error_headers_so_both_survive() {
        let test = throwing().await;
        let name = "setCookieThenThrowWithExplicitHeaders";
        let response = respond(&test, name, ApiInput::new()).await;
        assert_eq!(response.status(), 302);
        assert_eq!(response.header("location"), Some("/login"));
        assert_eq!(response.cookies()["session"].value, "");
    }

    #[tokio::test]
    async fn attaches_merged_headers_to_the_thrown_api_error_on_the_non_response_path() {
        let test = throwing().await;
        let name = "setCookieThenThrowWithExplicitHeaders";
        let error = api_error(test.call(name, ApiInput::new()).await);
        let merged = error.response_headers.unwrap();
        assert_eq!(merged["location"], "/login");
        assert!(
            merged[SET_COOKIE]
                .to_str()
                .unwrap()
                .starts_with("session=;")
        );
    }

    #[tokio::test]
    async fn does_not_duplicate_set_cookie_when_a_redirect_reuses_the_response_headers() {
        let test = throwing().await;
        let response = respond(&test, "setCookieThenRedirect", ApiInput::new()).await;
        assert_eq!(response.status(), 302);
        assert_eq!(response.header("location"), Some("/dashboard"));
        let cookies: Vec<_> = response.headers().get_all(SET_COOKIE).iter().collect();
        assert_eq!(cookies.len(), 2);
        for name in ["session=", "session_data="] {
            let mut cookies = cookies.iter();
            assert!(cookies.any(|it| it.to_str().unwrap().starts_with(name)));
        }
    }
}

/// See <https://github.com/better-auth/better-auth/issues/9887>.
///
/// Hooks run once per request or direct call, and not again for endpoints that
/// use each other.
mod hook_dispatch_boundary {
    use super::*;

    #[tokio::test]
    async fn does_not_re_run_configured_hooks_for_internal_get_session_calls() {
        let (before, after) = (Calls::new(), Calls::new());
        let record = |calls: &Calls<String>| {
            let calls = calls.clone();
            observe(move |ctx| calls.push(ctx.path.clone()))
        };
        let test = instance(|options| {
            options.hooks.before = Some(record(&before));
            options.hooks.after = Some(record(&after));
        })
        .await;
        let input = ApiInput::new().headers(test.sign_in_with_test_user().await.headers);
        before.clear();
        after.clear();

        test.call("listSessions", input.clone()).await.unwrap();
        assert_eq!(before.all(), ["/list-sessions"]);
        assert_eq!(after.all(), ["/list-sessions"]);

        before.clear();
        test.call("getSession", input).await.unwrap();
        assert_eq!(before.all(), ["/get-session"]);
    }
}

mod before_hook_response_headers {
    use super::*;

    #[tokio::test]
    async fn serializes_the_response_headers_a_short_circuiting_before_hook_set() {
        let guarded = returns("/guarded", Get, json!({ "handler": true }));
        let test = api(vec![("guarded", guarded)], |options| {
            options.hooks.before = Some(middleware(|c| async move {
                set_header(&c, "x-before", "yes");
                add_cookie(&c, "from_before=1");
                Ok(answer(json!({ "shortCircuited": true })))
            }));
        })
        .await;
        let response = respond(&test, "guarded", ApiInput::new()).await;
        assert_matches(&response.json(), &json!({ "shortCircuited": true }));
        assert_eq!(response.header("x-before"), Some("yes"));
        assert!(response.set_cookie().contains("from_before=1"));
    }
}

/// See <https://github.com/better-auth/better-auth/issues/8789>.
mod before_hook_response_headers_without_short_circuit {
    use super::*;

    async fn with_headers() -> TestInstance {
        let overlap = echo("/overlap", Get, |c| {
            set_header(c, "x-shared", "handler");
            add_cookie(c, "shared=handler");
            json!({ "ok": true })
        });
        let endpoints = vec![
            ("fine", returns("/fine", Get, json!({ "ok": true }))),
            ("overlap", overlap),
        ];
        api(endpoints, |options| {
            options.hooks.before = Some(observe(|c| {
                set_header(c, "x-before", "yes");
                set_header(c, "x-shared", "before");
                add_cookie(c, "from_before=1");
                add_cookie(c, "shared=before");
            }));
        })
        .await
    }

    #[tokio::test]
    async fn keeps_headers_and_cookies_a_before_hook_set_on_the_response() {
        let test = with_headers().await;
        let response = respond(&test, "fine", ApiInput::new()).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.header("x-before"), Some("yes"));
        assert!(response.set_cookie().contains("from_before=1"));
    }

    #[tokio::test]
    async fn keeps_headers_and_cookies_a_before_hook_set_with_return_headers() {
        let test = with_headers().await;
        let headers = test.call("fine", ApiInput::new()).await.unwrap().headers;
        assert_eq!(headers["x-before"], "yes");
        assert_eq!(headers[SET_COOKIE], "from_before=1");
    }

    #[tokio::test]
    async fn lets_the_handler_win_when_it_sets_the_same_header_or_cookie() {
        let test = with_headers().await;
        let headers = test.call("overlap", ApiInput::new()).await.unwrap().headers;
        assert_eq!(headers["x-before"], "yes");
        assert_eq!(headers["x-shared"], "handler");
        let mut response = AuthResponse::default();
        *response.headers_mut() = headers;
        let cookies = TestResponse(response).cookies();
        assert_eq!(cookies["from_before"].value, "1");
        assert_eq!(cookies["shared"].value, "handler");
    }
}

mod after_hook_error_headers {
    use super::*;

    #[tokio::test]
    async fn merges_accumulated_cookies_with_explicit_api_error_headers_from_an_after_hook() {
        let fine = returns("/fine", Get, json!({ "ok": true }));
        let test = api(vec![("fine", fine)], |options| {
            options.hooks.after = Some(middleware(|c| async move {
                add_cookie(&c, "from_after=1");
                let error = ApiError::with_message(StatusCode::BAD_REQUEST, "after rejected");
                Err(error.with_headers(headers([("location", "/login")])).into())
            }));
        })
        .await;
        let response = respond(&test, "fine", ApiInput::new()).await;
        assert_eq!(response.status(), 400);
        assert_eq!(response.header("location"), Some("/login"));
        assert!(response.set_cookie().contains("from_after=1"));
    }
}

mod before_hook_request_headers {
    use super::*;

    #[tokio::test]
    async fn merges_hook_provided_request_headers_when_the_call_has_none() {
        let echo = echo("/echo-headers", Get, |c| header_json(&c.headers));
        let test = api(vec![("echoHeaders", echo)], |options| {
            options.hooks.before = Some(middleware(|_| async {
                Ok(patch(EndpointContextPatch {
                    headers: Some(headers([("injected", "yes")])),
                    ..Default::default()
                }))
            }));
        })
        .await;
        let sent = call(&test, "echoHeaders", ApiInput::new()).await;
        assert_matches(&sent, &json!({ "injected": "yes" }));
    }
}

/// The header is a list, so a challenge that exposes `WWW-Authenticate` must
/// keep the names that were already exposed. See
/// <https://fetch.spec.whatwg.org/#http-access-control-expose-headers>.
mod access_control_expose_headers_on_api_error {
    use super::*;

    const EXPOSE: &str = "access-control-expose-headers";

    fn challenge() -> ApiError {
        ApiError::with_message(StatusCode::UNAUTHORIZED, "no token").with_headers(headers([
            ("www-authenticate", "Bearer"),
            (EXPOSE, "WWW-Authenticate"),
        ]))
    }

    async fn assert_exposed(name: &str) {
        let expose = fails("/expose-then-throw", Get, |c| {
            set_header(c, EXPOSE, "X-Request-Id");
            challenge()
        });
        let endpoints = vec![
            ("exposeThenThrow", expose),
            (
                "throwAfterHook",
                fails("/throw-after-hook", Get, |_| challenge()),
            ),
        ];
        let test = api(endpoints, |options| {
            options.hooks.before = Some(observe(|c| {
                if c.path == "/throw-after-hook" {
                    set_header(c, EXPOSE, "X-Request-Id");
                }
            }));
        })
        .await;
        let response = respond(&test, name, ApiInput::new()).await;
        assert_eq!(response.header("www-authenticate"), Some("Bearer"));
        assert_eq!(
            response.header(EXPOSE),
            Some("X-Request-Id, WWW-Authenticate")
        );
    }

    #[tokio::test]
    async fn keeps_the_names_the_endpoint_exposed_before_it_threw() {
        assert_exposed("exposeThenThrow").await;
    }

    #[tokio::test]
    async fn keeps_the_names_a_before_hook_exposed() {
        assert_exposed("throwAfterHook").await;
    }
}

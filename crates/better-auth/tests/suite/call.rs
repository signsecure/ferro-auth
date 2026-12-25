//! Ported from `call.test.ts`.

use std::sync::Arc;

use better_auth::api::ApiInput;
use better_auth::test_utils::{TestInstance, TestResponse};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::{ApiError, Error, Result};
use better_auth_core::types::{
    EndpointContextPatch, EndpointDef, EndpointMetadata, EndpointResponse, EndpointScope,
    HookEndpointContext, HttpMethod, MiddlewareOutcome, Plugin,
};
use http::StatusCode;
use http::header::{LOCATION, SET_COOKIE};
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::common::{
    TestPlugin, api_error, empty_instance, endpoint, error_of, headers, middleware,
};

fn param<'a>(ctx: &'a AuthEndpointContext, name: &str) -> Option<&'a str> {
    ctx.query.get(name).and_then(Value::as_str)
}

fn message(ctx: &AuthEndpointContext) -> &str {
    param(ctx, "message").unwrap_or_default()
}

fn bad_request(message: &str) -> Error {
    ApiError::with_message(StatusCode::BAD_REQUEST, message).into()
}

fn answer(body: Value) -> Result<MiddlewareOutcome> {
    Ok(MiddlewareOutcome::Respond(EndpointResponse::Json(body)))
}

fn set_cookie(ctx: &AuthEndpointContext, name: &str, value: &str) {
    let cookie = format!("{name}={value}");
    ctx.append_header(SET_COOKIE, cookie.parse().unwrap());
}

fn throws(ctx: &AuthEndpointContext) -> Error {
    let redirect = || {
        ctx.set_header(LOCATION, "/test".parse().unwrap());
        ApiError::with_message(StatusCode::FOUND, "")
            .with_headers(headers([("location", "/test")]))
            .into()
    };
    match message(ctx) {
        "throw-api-error" => bad_request("Test error"),
        "throw-error" => Error::msg("Test error"),
        "throw redirect" => redirect(),
        "redirect with additional header" => {
            ctx.set_header("key".parse().unwrap(), "value".parse().unwrap());
            redirect()
        }
        message => bad_request(message),
    }
}

fn scoped(path: &str, scope: EndpointScope) -> EndpointDef {
    let mut endpoint = endpoint(path, HttpMethod::Get, |_| async { Ok(json!("ok")) });
    endpoint.metadata = EndpointMetadata {
        scope: Some(scope),
        ..Default::default()
    };
    endpoint
}

fn endpoints() -> Arc<dyn Plugin> {
    let test = |ctx: Arc<AuthEndpointContext>| async move {
        Ok(json!({ "success": param(&ctx, "message").unwrap_or("true") }))
    };
    let mut without_path = endpoint("", HttpMethod::Get, |_| async { Ok(json!("ok")) });
    without_path.path = None;
    let cookies = |ctx: Arc<AuthEndpointContext>| async move {
        for cookie in ctx.body["cookies"].as_array().into_iter().flatten() {
            let field = |name: &str| cookie[name].as_str().unwrap();
            set_cookie(&ctx, field("name"), field("value"));
        }
        Ok(json!({ "success": true }))
    };
    let throw = |ctx: Arc<AuthEndpointContext>| async move { Err::<Value, _>(throws(&ctx)) };
    TestPlugin::new("test")
        .endpoint("test", endpoint("/test", HttpMethod::Get, test))
        .endpoint("testVirtual", without_path)
        .endpoint(
            "testServerScoped",
            scoped("/test-server-scoped", EndpointScope::Server),
        )
        .endpoint(
            "testHTTPScoped",
            scoped("/test-http-scoped", EndpointScope::Http),
        )
        .endpoint(
            "testCookies",
            endpoint("/test/cookies", HttpMethod::Post, cookies),
        )
        .endpoint("testThrow", endpoint("/test/throw", HttpMethod::Get, throw))
        .build()
}

/// The error an after hook sees.
fn returned_error(ctx: &HookEndpointContext) -> Option<&ApiError> {
    ctx.returned.as_ref()?.as_ref().err()
}

fn hooks() -> Arc<dyn Plugin> {
    let before = middleware(|ctx| async move {
        if param(&ctx, "testBeforeHook").is_some() {
            return answer(json!({ "before": "test" }));
        }
        let Some(message) = param(&ctx, "testContext") else {
            return Ok(MiddlewareOutcome::Continue);
        };
        let query = IndexMap::from([("message".to_owned(), json!(message))]);
        Ok(MiddlewareOutcome::Patch(Box::new(EndpointContextPatch {
            query: Some(query),
            ..Default::default()
        })))
    });
    let replace = middleware(|ctx| async move {
        match param(&ctx, "testAfterHook") {
            Some(_) => answer(json!({ "after": "test" })),
            None => Ok(MiddlewareOutcome::Continue),
        }
    });
    let add_cookie = middleware(|ctx| async move {
        if param(&ctx, "testAfterHook").is_some() {
            set_cookie(&ctx, "after", "test");
        }
        Ok(MiddlewareOutcome::Continue)
    });
    let throw = middleware(|ctx| async move {
        if message(&ctx) == "throw-chained-hook" {
            return Err(bad_request("from chained hook 1"));
        }
        match returned_error(&ctx) {
            Some(_) => Err(bad_request("from after hook")),
            None => Ok(MiddlewareOutcome::Continue),
        }
    });
    let throw_again = middleware(|ctx| async move {
        match returned_error(&ctx) {
            Some(error) => Err(bad_request(&error.to_string().replace('1', "2"))),
            None => Ok(MiddlewareOutcome::Continue),
        }
    });
    TestPlugin::new("test2")
        .before_if(|ctx| ctx.path == "/test", before)
        .after_if(|ctx| ctx.path == "/test", replace)
        .after_if(|ctx| ctx.path == "/test/cookies", add_cookie)
        .after_if(
            |ctx| {
                (ctx.path == "/test/throw" && message(ctx) == "throw-after-hook")
                    || message(ctx) == "throw-chained-hook"
            },
            throw,
        )
        .after_if(
            |ctx| ctx.path == "/test/throw" && message(ctx) == "throw-chained-hook",
            throw_again,
        )
        .build()
}

async fn setup() -> TestInstance {
    empty_instance(|options| {
        options.plugins = vec![endpoints(), hooks()];
        options.email_and_password.enabled = Some(true);
        options.hooks.before = Some(middleware(|ctx| async move {
            if ctx.path == "/sign-up/email" {
                let mut body = ctx.body.clone();
                body["email"] = json!("changed@email.com");
                return Ok(MiddlewareOutcome::Patch(Box::new(EndpointContextPatch {
                    body: Some(body),
                    ..Default::default()
                })));
            }
            match param(&ctx, "testBeforeGlobal") {
                Some(_) => answer(json!({ "before": "global" })),
                None => Ok(MiddlewareOutcome::Continue),
            }
        }));
        options.hooks.after = Some(middleware(|ctx| async move {
            match param(&ctx, "testAfterGlobal") {
                Some(_) => answer(json!({ "after": "global" })),
                None => Ok(MiddlewareOutcome::Continue),
            }
        }));
    })
    .await
}

/// Calls the `test` endpoint with a query parameter.
async fn call_test(name: &str, value: &str) -> Value {
    let input = ApiInput::new().query(name, value);
    setup().await.call("test", input).await.unwrap().into_json()
}

async fn call_throw(message: &str) -> Error {
    let input = ApiInput::new().query("message", message);
    error_of(setup().await.call("testThrow", input).await)
}

fn cookies() -> Value {
    json!({ "cookies": [{ "name": "test-cookie", "value": "test-value" }] })
}

#[tokio::test]
async fn should_call_api() {
    let output = setup().await.call("test", ApiInput::new()).await.unwrap();
    assert_eq!(*output.json(), json!({ "success": "true" }));
}

#[tokio::test]
async fn should_call_server_scoped_endpoint() {
    let test = setup().await;
    let output = test
        .call("testServerScoped", ApiInput::new())
        .await
        .unwrap();
    assert_eq!(*output.json(), json!("ok"));
}

#[tokio::test]
async fn should_set_cookies() {
    let input = ApiInput::new().body(cookies());
    let output = setup().await.call("testCookies", input).await.unwrap();
    assert_eq!(output.headers[SET_COOKIE], "test-cookie=test-value");
}

#[tokio::test]
async fn should_intercept_on_before_hook() {
    assert_eq!(
        call_test("testBeforeHook", "true").await,
        json!({ "before": "test" })
    );
}

#[tokio::test]
async fn should_change_context_on_before_hook() {
    let response = call_test("testContext", "context-changed").await;
    assert_eq!(response, json!({ "success": "context-changed" }));
}

#[tokio::test]
async fn should_intercept_on_after_hook() {
    assert_eq!(
        call_test("testAfterHook", "true").await,
        json!({ "after": "test" })
    );
}

#[tokio::test]
async fn should_return_a_response() {
    let test = setup().await;
    let response = test
        .auth
        .api()
        .respond("test", ApiInput::new())
        .await
        .unwrap();
    let response = TestResponse(response);
    assert_eq!(response.status(), 200);
    assert_eq!(response.json(), json!({ "success": "true" }));
}

#[tokio::test]
async fn should_set_cookies_on_after_hook() {
    let input = ApiInput::new()
        .body(cookies())
        .query("testAfterHook", "true");
    let output = setup().await.call("testCookies", input).await.unwrap();
    let set: Vec<_> = output.headers.get_all(SET_COOKIE).iter().collect();
    assert_eq!(set, ["test-cookie=test-value", "after=test"]);
}

#[tokio::test]
async fn should_throw_api_error() {
    let error = api_error::<()>(Err(call_throw("throw-api-error").await));
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    assert_eq!(error.message(), "Test error");
}

#[tokio::test]
async fn should_throw_error() {
    let error = call_throw("throw-error").await;
    assert!(error.as_api_error().is_none());
    assert_eq!(error.to_string(), "Test error");
}

#[tokio::test]
async fn should_redirect() {
    let error = api_error::<()>(Err(call_throw("throw redirect").await));
    assert_eq!(error.status, StatusCode::FOUND);
    assert_eq!(error.headers[LOCATION], "/test");
}

/// The error itself has only its own headers. Those of the endpoint are next
/// to them.
#[tokio::test]
async fn should_include_base_headers_with_redirect() {
    let error = call_throw("redirect with additional header").await;
    let error = api_error::<()>(Err(error));
    assert_eq!(error.status, StatusCode::FOUND);
    let headers = error.response_headers.unwrap();
    assert_eq!(headers[LOCATION], "/test");
    assert_eq!(headers["key"], "value");
}

#[tokio::test]
async fn should_throw_from_after_hook() {
    let error = api_error::<()>(Err(call_throw("throw-after-hook").await));
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    assert_eq!(error.message(), "from after hook");
}

#[tokio::test]
async fn should_throw_from_chained_hook() {
    let error = api_error::<()>(Err(call_throw("throw-chained-hook").await));
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    assert_eq!(error.message(), "from chained hook 2");
}

#[tokio::test]
async fn should_intercept_on_global_before_hook() {
    assert_eq!(
        call_test("testBeforeGlobal", "true").await,
        json!({ "before": "global" })
    );
}

#[tokio::test]
async fn should_intercept_on_global_after_hook() {
    assert_eq!(
        call_test("testAfterGlobal", "true").await,
        json!({ "after": "global" })
    );
}

#[tokio::test]
async fn global_before_hook_should_change_the_context() {
    let test = setup().await;
    let user = json!({ "email": "my-email@test.com", "password": "password", "name": "test" });
    let signed_up = test
        .call("signUpEmail", ApiInput::new().body(user))
        .await
        .unwrap();
    let token = format!("Bearer {}", signed_up.json()["token"].as_str().unwrap());
    let input = ApiInput::new().headers(headers([("authorization", &token)]));
    let session = test.call("getSession", input).await.unwrap();
    assert_eq!(session.json()["user"]["email"], "changed@email.com");
}

#[tokio::test]
async fn should_fetch_over_http() {
    let response = setup().await.get("/ok").await;
    assert_eq!(response.json()["ok"], true);
}

#[tokio::test]
async fn should_fetch_over_http_with_query() {
    let response = setup().await.get("/test").query("message", "test").await;
    assert_eq!(response.json(), json!({ "success": "test" }));
}

#[tokio::test]
async fn should_set_cookies_over_http() {
    let response = setup().await.post("/test/cookies", cookies()).await;
    assert_eq!(response.cookies()["test-cookie"].value, "test-value");
}

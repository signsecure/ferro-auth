//! Ported from `instrumentation.endpoint.test.ts`.

use better_auth::BetterAuthOptions;
use better_auth::api::ApiInput;
use better_auth::test_utils::TestInstance;
use better_auth_core::instrumentation::{
    ATTR_CONTEXT, ATTR_HOOK_TYPE, ATTR_HTTP_RESPONSE_STATUS_CODE, ATTR_HTTP_ROUTE,
    ATTR_OPERATION_ID, AttributeValue,
};
use better_auth_core::types::{AsyncCallback, HookDecision, HttpMethod};
use serde_json::{Value, json};

use crate::common::{Spans, TestPlugin, endpoint, headers, instance, observe, rows, traced};

const PLUGIN: &str = "plugin:test-plugin";

async fn traced_instance(change: impl FnOnce(&mut BetterAuthOptions)) -> TestInstance {
    let handler = |_| async { Ok(json!({ "ok": true })) };
    let route = endpoint("/route-with-params/:slug", HttpMethod::Get, handler);
    let plugin = TestPlugin::new("test-plugin")
        .endpoint("routeWithParams", route)
        .middleware("/**", observe(|_| {}));
    instance(|options| {
        options.hooks.before = Some(observe(|_| {}));
        options.hooks.after = Some(observe(|_| {}));
        options.plugins = vec![plugin.build()];
        change(options);
    })
    .await
}

/// The spans of a request.
async fn spans_of(path: &str) -> Spans {
    let test = traced_instance(|_| {}).await;
    let (response, spans) = traced(async { test.get(path).await }).await;
    assert_eq!(response.status(), 200);
    spans
}

#[tokio::test]
async fn disables_instrumentation_per_instance_while_preserving_application_spans() {
    let enabled = traced_instance(|_| {}).await;
    let (_, spans) = traced(async { enabled.get("/get-session").await }).await;
    spans.get("GET /get-session");

    let disabled = traced_instance(|options| {
        options.experimental.instrumentation.enabled = Some(false);
        let hooks = &mut options.database_hooks.user.create;
        hooks.before = Some(AsyncCallback::from_async(|_| async {
            Ok(HookDecision::Continue)
        }));
        hooks.after = Some(AsyncCallback::from_async(|_| async { Ok(()) }));
    })
    .await;
    let (_, spans) = traced(async {
        let user = json!({
            "email": "disabled@example.com",
            "password": "password123456",
            "name": "Disabled tracing",
        });
        let response = disabled.post("/sign-up/email", user).await;
        assert_eq!(response.status(), 200);
        let input = ApiInput::new().headers(headers([("accept", "*/*")]));
        let session = disabled.call("getSession", input).await.unwrap();
        assert_eq!(*session.json(), Value::Null);
        assert_eq!(rows(&disabled, "user", vec![]).await.len(), 2);
    })
    .await;
    assert_eq!(spans.names(), ["application"]);

    let (_, spans) = traced(async {
        let requests =
            async { tokio::join!(enabled.get("/get-session"), disabled.get("/get-session")) };
        requests.await
    })
    .await;
    let names = spans.names();
    let endpoints = names.iter().filter(|name| **name == "GET /get-session");
    assert_eq!(endpoints.count(), 1);
}

#[tokio::test]
async fn emits_a_parent_span_for_each_endpoint() {
    let spans = spans_of("/get-session").await;
    let attributes = [
        (ATTR_OPERATION_ID, "getSession"),
        (ATTR_HTTP_ROUTE, "/get-session"),
    ];
    spans.assert("GET /get-session", &attributes);
}

#[tokio::test]
async fn emits_a_span_for_the_endpoint_handler() {
    let spans = spans_of("/get-session").await;
    let attributes = [
        (ATTR_OPERATION_ID, "getSession"),
        (ATTR_HTTP_ROUTE, "/get-session"),
    ];
    spans.assert("handler /get-session", &attributes);
}

#[tokio::test]
async fn emits_spans_for_plugin_originated_hooks() {
    let attributes = [
        (ATTR_HOOK_TYPE, "after"),
        (ATTR_CONTEXT, "plugin:bearer"),
        (ATTR_OPERATION_ID, "getSession"),
    ];
    let spans = spans_of("/get-session").await;
    spans.assert("hook after /get-session plugin:bearer", &attributes);
}

#[tokio::test]
async fn emits_spans_for_global_hooks() {
    let spans = spans_of("/get-session").await;
    for hook in ["before", "after"] {
        let attributes = [
            (ATTR_HOOK_TYPE, hook),
            (ATTR_CONTEXT, "user"),
            (ATTR_OPERATION_ID, "getSession"),
        ];
        spans.assert(&format!("hook {hook} /get-session user"), &attributes);
    }
}

#[tokio::test]
async fn emits_a_span_for_each_middleware() {
    let spans = spans_of("/get-session").await;
    let attributes = [
        (ATTR_HOOK_TYPE, "middleware"),
        (ATTR_CONTEXT, PLUGIN),
        (ATTR_HTTP_ROUTE, "/**"),
    ];
    spans.assert("middleware /** test-plugin", &attributes);
}

#[tokio::test]
async fn emits_a_span_for_on_request_hooks() {
    let spans = spans_of("/get-session").await;
    let attributes = [(ATTR_HOOK_TYPE, "onRequest"), (ATTR_CONTEXT, PLUGIN)];
    spans.assert("onRequest test-plugin", &attributes);
    assert_eq!(
        spans.get("onRequest test-plugin").text(ATTR_HTTP_ROUTE),
        None
    );
}

#[tokio::test]
async fn emits_a_span_for_on_response_hooks() {
    let spans = spans_of("/get-session").await;
    let attributes = [(ATTR_HOOK_TYPE, "onResponse"), (ATTR_CONTEXT, PLUGIN)];
    spans.assert("onResponse test-plugin", &attributes);
    let span = spans.get("onResponse test-plugin");
    let status = span.attributes.get(ATTR_HTTP_RESPONSE_STATUS_CODE);
    assert_eq!(status, Some(&AttributeValue::Int(200)));
    assert_eq!(span.text(ATTR_HTTP_ROUTE), None);
}

#[tokio::test]
async fn uses_the_route_template_for_parameterized_endpoints() {
    let spans = spans_of("/route-with-params/acme-segment").await;
    let route = "/route-with-params/:slug";
    spans.assert("GET /route-with-params/:slug", &[(ATTR_HTTP_ROUTE, route)]);
}

//! Ported from `api/check-endpoint-conflicts.test.ts`.

use std::sync::Arc;

use better_auth::api::{
    EndpointOptions, check_endpoint_conflicts, create_auth_endpoint, create_server_only_endpoint,
};
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{
    BetterAuthOptions, EndpointDef, EndpointMetadata, HttpMethod, Plugin,
};
use serde_json::{Value, json};

use crate::common::{Logs, TestPlugin, endpoint, instance};

use HttpMethod::{Any, Delete, Get, Post};

async fn ok(_: Arc<AuthEndpointContext>) -> Result<Value> {
    Ok(json!({ "ok": true }))
}

fn at(path: &str, method: HttpMethod) -> EndpointDef {
    endpoint(path, method, ok)
}

fn with_methods(path: &str, methods: &[HttpMethod]) -> EndpointDef {
    let options = EndpointOptions {
        methods: methods.to_vec(),
        ..EndpointOptions::new(Get)
    };
    create_auth_endpoint(path, options, ok)
}

fn server_only(method: HttpMethod) -> EndpointDef {
    create_server_only_endpoint(EndpointOptions::new(method), ok)
}

fn plugin(id: &str, endpoints: Vec<(&str, EndpointDef)>) -> Arc<dyn Plugin> {
    let plugin = TestPlugin::new(id);
    let plugin = endpoints
        .into_iter()
        .fold(plugin, |plugin, (name, it)| plugin.endpoint(name, it));
    plugin.build()
}

fn check(plugins: Vec<Arc<dyn Plugin>>) -> Logs {
    let logs = Logs::new();
    check_endpoint_conflicts(&plugins, &logs.logger());
    logs
}

#[track_caller]
fn only(messages: Vec<String>) -> String {
    let [message] = &messages[..] else {
        panic!("not a single message: {messages:?}")
    };
    message.clone()
}

#[test]
fn should_not_log_errors_when_there_are_no_endpoint_conflicts() {
    let logs = check(vec![
        plugin(
            "plugin1",
            vec![
                ("endpoint1", at("/api/endpoint1", Get)),
                ("endpoint2", at("/api/endpoint2", Post)),
            ],
        ),
        plugin(
            "plugin2",
            vec![
                ("endpoint3", at("/api/endpoint3", Get)),
                ("endpoint4", at("/api/endpoint4", Post)),
            ],
        ),
    ]);
    assert!(logs.errors().is_empty());
}

#[test]
fn should_not_log_an_error_when_two_plugins_use_the_same_endpoint_path_with_different_methods() {
    let logs = check(vec![
        plugin("plugin1", vec![("endpoint1", at("/api/shared", Get))]),
        plugin("plugin2", vec![("endpoint2", at("/api/shared", Post))]),
    ]);
    assert!(logs.errors().is_empty());
}

#[test]
fn should_log_an_error_when_two_plugins_use_the_same_endpoint_path_with_the_same_method() {
    let logs = check(vec![
        plugin("plugin1", vec![("endpoint1", at("/api/shared", Get))]),
        plugin("plugin2", vec![("endpoint2", at("/api/shared", Get))]),
    ]);
    let error = only(logs.errors());
    assert!(
        error.contains("Endpoint path conflicts detected"),
        "{error}"
    );
    let conflict = r#""/api/shared" [GET] used by plugins: plugin1, plugin2"#;
    assert!(error.contains(conflict), "{error}");
}

#[test]
fn should_not_detect_conflicts_when_plugins_use_different_methods_on_same_paths() {
    let logs = check(vec![
        plugin(
            "plugin1",
            vec![
                ("endpoint1", at("/api/resource1", Get)),
                ("endpoint2", at("/api/resource2", Post)),
            ],
        ),
        plugin("plugin2", vec![("endpoint3", at("/api/resource1", Post))]),
        plugin("plugin3", vec![("endpoint4", at("/api/resource2", Get))]),
    ]);
    assert!(logs.errors().is_empty());
}

#[test]
fn should_detect_conflicts_when_plugins_use_the_same_method_on_the_same_path() {
    let logs = check(vec![
        plugin("plugin1", vec![("endpoint1", at("/api/conflict", Get))]),
        plugin("plugin2", vec![("endpoint2", at("/api/conflict", Get))]),
    ]);
    let error = only(logs.errors());
    let conflict = r#""/api/conflict" [GET] used by plugins: plugin1, plugin2"#;
    assert!(error.contains(conflict), "{error}");
}

#[test]
fn should_allow_multiple_endpoints_from_the_same_plugin_using_the_same_path_with_different_methods()
{
    let logs = check(vec![plugin(
        "plugin1",
        vec![
            ("endpoint1", at("/api/same", Get)),
            ("endpoint2", at("/api/same", Post)),
        ],
    )]);
    assert!(logs.errors().is_empty());
}

/// Not part of the upstream suite.
#[test]
fn an_endpoint_that_lists_a_method_twice_does_not_conflict_with_itself() {
    let twice = plugin("a", vec![("one", with_methods("/api/same", &[Get, Get]))]);
    assert!(check(vec![twice.clone()]).errors().is_empty());
    let wildcard = plugin("a", vec![("one", with_methods("/api/same", &[Any, Any]))]);
    assert!(check(vec![wildcard]).errors().is_empty());
    let other = plugin("b", vec![("two", at("/api/same", Get))]);
    let error = only(check(vec![twice, other]).errors());
    assert!(error.contains("[GET] used by plugins: a, b"), "{error}");
}

#[test]
fn should_detect_conflicts_when_same_plugin_has_duplicate_methods_on_same_path() {
    let logs = check(vec![plugin(
        "plugin1",
        vec![
            ("endpoint1", at("/api/same", Get)),
            ("endpoint2", at("/api/same", Get)),
        ],
    )]);
    let error = only(logs.errors());
    let conflict = r#""/api/same" [GET] used by plugins: plugin1"#;
    assert!(error.contains(conflict), "{error}");
}

#[test]
fn should_allow_three_plugins_on_the_same_path_with_different_methods() {
    let logs = check(vec![
        plugin("plugin1", vec![("endpoint1", at("/api/resource", Get))]),
        plugin("plugin2", vec![("endpoint2", at("/api/resource", Post))]),
        plugin("plugin3", vec![("endpoint3", at("/api/resource", Delete))]),
    ]);
    assert!(logs.errors().is_empty());
}

#[test]
fn should_detect_conflicts_when_endpoints_dont_specify_a_method_wildcard() {
    let logs = check(vec![
        plugin("plugin1", vec![("endpoint1", at("/api/wildcard", Any))]),
        plugin("plugin2", vec![("endpoint2", at("/api/wildcard", Get))]),
    ]);
    let error = only(logs.errors());
    assert!(error.contains(r#""/api/wildcard""#), "{error}");
}

mod plugin_endpoint_keys {
    use super::*;

    #[tokio::test]
    async fn serves_the_later_endpoint_without_logging_when_the_route_is_unchanged() {
        let logs = Logs::new();
        let plugin = |id: &'static str| {
            let keys = endpoint(
                "/keys",
                Get,
                move |_| async move { Ok(json!({ "from": id })) },
            );
            plugin(id, vec![("getKeys", keys)])
        };
        let test = instance(|options| {
            options.plugins = vec![plugin("first"), plugin("second")];
            options.logger = Some(logs.logger());
        })
        .await;

        assert_eq!(test.get("/keys").await.json(), json!({ "from": "second" }));
        assert!(logs.is_empty(), "{:?}", logs.all());
    }

    #[test]
    fn reports_a_conflict_between_the_replacing_endpoint_and_another_key() {
        let logs = check(vec![
            plugin("first", vec![("getKeys", at("/keys", Get))]),
            plugin("second", vec![("getKeys", at("/keys", Get))]),
            plugin("third", vec![("listKeys", at("/keys", Get))]),
        ]);
        assert!(logs.warnings().is_empty());
        let error = only(logs.errors());
        let conflict = "\"/keys\" [GET] used by plugins: second, third\n";
        assert!(error.contains(conflict), "{error}");
    }

    #[test]
    fn warns_when_a_key_is_reused_for_a_different_path() {
        let logs = check(vec![
            plugin("first", vec![("getKeys", at("/old", Get))]),
            plugin("second", vec![("getKeys", at("/new", Get))]),
            plugin("third", vec![("listKeys", at("/old", Get))]),
        ]);
        let warning = only(logs.warnings());
        let replaced = r#"Plugin "second" replaces endpoint "getKeys" from plugin "first""#;
        assert!(warning.contains(replaced), "{warning}");
        assert!(logs.errors().is_empty());
    }

    #[test]
    fn ignores_the_order_and_duplicates_of_methods_when_comparing_routes() {
        let logs = check(vec![
            plugin("first", vec![("keys", with_methods("/keys", &[Get, Post]))]),
            plugin(
                "second",
                vec![("keys", with_methods("/keys", &[Post, Get, Get]))],
            ),
        ]);
        assert!(logs.warnings().is_empty());
    }

    #[test]
    fn warns_when_a_key_is_replaced_by_a_server_only_endpoint() {
        let logs = check(vec![
            plugin("first", vec![("getKeys", at("/keys", Get))]),
            plugin("second", vec![("getKeys", server_only(Get))]),
        ]);
        let warning = only(logs.warnings());
        let replaced = r#"Plugin "second" replaces endpoint "getKeys" from plugin "first" with a different route."#;
        assert!(warning.contains(replaced), "{warning}");
    }

    #[test]
    fn does_not_warn_when_one_unrouted_endpoint_replaces_another() {
        let mut unrouted = at("/unrouted", Post);
        unrouted.path = None;
        let logs = check(vec![
            plugin("first", vec![("getKeys", unrouted)]),
            plugin("second", vec![("getKeys", server_only(Get))]),
        ]);
        assert!(logs.warnings().is_empty());
    }

    #[test]
    fn does_not_report_a_conflict_for_a_server_only_endpoint_on_the_same_path() {
        let options = EndpointOptions::new(Get).metadata(EndpointMetadata {
            server_only: true,
            ..Default::default()
        });
        let logs = check(vec![
            plugin("first", vec![("read", at("/old", Get))]),
            plugin(
                "second",
                vec![("read", create_auth_endpoint("/old", options, ok))],
            ),
            plugin("third", vec![("list", at("/old", Get))]),
        ]);
        only(logs.warnings());
        assert!(logs.errors().is_empty());
    }
}

#[test]
fn lists_only_plugins_whose_methods_conflict() {
    let logs = check(vec![
        plugin("first", vec![("read", at("/keys", Get))]),
        plugin("second", vec![("list", at("/keys", Get))]),
        plugin("writer", vec![("write", at("/keys", Post))]),
    ]);
    let error = only(logs.errors());
    let conflict = "\"/keys\" [GET] used by plugins: first, second\n";
    assert!(error.contains(conflict), "{error}");
}

#[test]
fn should_handle_plugins_with_no_endpoints() {
    let logs = check(vec![plugin("plugin1", vec![]), plugin("plugin2", vec![])]);
    assert!(logs.errors().is_empty());
}

#[test]
fn should_handle_options_with_no_plugins() {
    let options = BetterAuthOptions::default();
    assert!(check(options.plugins).errors().is_empty());
}

#[test]
fn should_handle_options_with_empty_plugins_array() {
    let options = BetterAuthOptions {
        plugins: vec![],
        ..Default::default()
    };
    assert!(check(options.plugins).errors().is_empty());
}

#[test]
fn should_handle_plugins_with_endpoints_that_dont_have_a_path() {
    let logs = check(vec![plugin(
        "plugin1",
        vec![
            ("endpoint1", server_only(Get)),
            ("endpoint2", server_only(Get)),
        ],
    )]);
    assert!(logs.errors().is_empty());
}

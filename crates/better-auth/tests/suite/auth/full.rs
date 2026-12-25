//! Ported from `auth/full.test.ts`. The test of the default TypeScript type has
//! no counterpart.

use better_auth::test_utils::TestInstance;
use better_auth::{BetterAuthOptions, better_auth};
use better_auth_core::error::RawError;
use better_auth_core::types::{
    BaseUrlConfig, BaseUrlProtocol, CrossSubDomainCookies, DynamicBaseUrlConfig, HttpMethod,
};
use serde_json::json;

use crate::common::{Calls, TestPlugin, empty_instance, endpoint, error_of, observe, options};

mod auth_type {
    use super::*;

    #[test]
    fn error_codes_in_auth() {
        let mut plugin = TestPlugin::new("custom-plugin");
        plugin.error_codes = vec![RawError::new("CUSTOM_ERROR", "Custom error message")];
        let auth = better_auth(options(|options| options.plugins = vec![plugin.build()]));
        let codes = auth.error_codes();
        assert_eq!(codes["CUSTOM_ERROR"], "Custom error message");
        assert_eq!(codes["USER_NOT_FOUND"], "User not found");
    }

    #[tokio::test]
    async fn plugin_endpoints() {
        let hello = json!({ "data": { "message": "Hello, World!" } });
        let returned = hello.clone();
        let get_session = endpoint("/get-session", HttpMethod::Get, move |_| {
            let hello = hello.clone();
            async { Ok(hello) }
        });
        let plugin = TestPlugin::new("custom-plugin").endpoint("getSession", get_session);
        let test = empty_instance(|options| options.plugins = vec![plugin.build()]).await;
        let output = test.call("getSession", Default::default()).await.unwrap();
        assert_eq!(output.json(), &returned);
        assert_eq!(test.get("/get-session").await.json(), returned);
    }
}

/// What a hook sees of the context.
#[derive(Debug, Clone, PartialEq)]
struct Seen {
    base_url: String,
    options_base_url: Option<BaseUrlConfig>,
    trusted_origins: Vec<String>,
    cookie_domain: Option<String>,
}

async fn watched(change: impl FnOnce(&mut BetterAuthOptions)) -> (TestInstance, Calls<Seen>) {
    let seen = Calls::new();
    let calls = seen.clone();
    let test = empty_instance(|options| {
        options.hooks.before = Some(observe(move |ctx| {
            calls.push(Seen {
                base_url: ctx.context.base_url.clone(),
                options_base_url: ctx.context.options.base_url.clone(),
                trusted_origins: ctx.context.trusted_origins.clone(),
                cookie_domain: ctx
                    .context
                    .auth_cookies
                    .session_token
                    .attributes
                    .domain
                    .clone(),
            });
        }));
        change(options);
    })
    .await;
    (test, seen)
}

async fn ok_from(test: &TestInstance, host: &str, proto: &str) -> u16 {
    let request = test.get("/ok").header("x-forwarded-host", host);
    request.header("x-forwarded-proto", proto).await.status()
}

mod auth_with_trusted_proxy_headers {
    use super::*;

    async fn base_url(trusted: bool) -> String {
        let (test, seen) = watched(|options| {
            options.base_url = Some("".into());
            options.advanced.trusted_proxy_headers = Some(trusted);
        })
        .await;
        ok_from(&test, "localhost:3001", "http").await;
        seen.last().base_url
    }

    #[tokio::test]
    async fn should_infer_base_url_from_proxy_headers_if_trusted() {
        assert_eq!(base_url(true).await, "http://localhost:3001/api/auth");
    }

    #[tokio::test]
    async fn shouldnt_infer_base_url_from_proxy_headers_if_not_trusted() {
        assert_eq!(base_url(false).await, "http://localhost:3000/api/auth");
    }
}

/// See <https://github.com/better-auth/better-auth/issues/4151>.
mod auth_with_dynamic_base_url {
    use super::*;

    fn dynamic(hosts: &[&str]) -> DynamicBaseUrlConfig {
        DynamicBaseUrlConfig {
            allowed_hosts: hosts.iter().map(|&host| host.into()).collect(),
            ..Default::default()
        }
    }

    async fn trusting(config: DynamicBaseUrlConfig) -> (TestInstance, Calls<Seen>) {
        watched(|options| {
            options.base_url = Some(BaseUrlConfig::Dynamic(config));
            options.advanced.trusted_proxy_headers = Some(true);
        })
        .await
    }

    #[tokio::test]
    async fn should_throw_error_for_empty_allowed_hosts_array() {
        let auth = better_auth(options(|options| {
            options.base_url = Some(BaseUrlConfig::Dynamic(dynamic(&[])));
        }));
        let error = error_of(auth.context().await);
        let message = "baseURL.allowedHosts cannot be empty";
        assert!(error.to_string().contains(message), "{error}");
    }

    #[tokio::test]
    async fn should_resolve_base_url_from_allowed_host() {
        let hosts = dynamic(&["myapp.com", "*.vercel.app", "localhost:*"]);
        let (test, seen) = trusting(hosts).await;
        ok_from(&test, "preview-123.vercel.app", "https").await;
        let seen = seen.last();
        assert_eq!(seen.base_url, "https://preview-123.vercel.app/api/auth");
        let origin = "https://preview-123.vercel.app";
        assert_eq!(seen.options_base_url, Some(origin.into()));
    }

    #[tokio::test]
    async fn should_reject_disallowed_host_and_throw_error() {
        let (test, seen) = trusting(dynamic(&["myapp.com"])).await;
        let request = || {
            let request = test.get("/ok").header("x-forwarded-host", "evil.com");
            request.header("x-forwarded-proto", "https")
        };
        let error = error_of(test.auth.try_handler(request().build()).await);
        let message = r#"Host "evil.com" is not in the allowed hosts list"#;
        assert!(error.to_string().contains(message), "{error}");
        assert!(seen.is_empty());
        // A server that cannot pass the error on answers with an empty 500.
        let response = request().await;
        assert_eq!((response.status(), response.text()), (500, String::new()));
    }

    #[tokio::test]
    async fn should_use_fallback_for_disallowed_host() {
        let (test, seen) = watched(|options| {
            options.base_url = Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
                fallback: Some("https://myapp.com".into()),
                ..dynamic(&["myapp.com"])
            }));
        })
        .await;
        ok_from(&test, "evil.com", "https").await;
        assert_eq!(seen.last().base_url, "https://myapp.com/api/auth");
    }

    #[tokio::test]
    async fn should_respect_protocol_config() {
        let (test, seen) = trusting(DynamicBaseUrlConfig {
            protocol: Some(BaseUrlProtocol::Https),
            ..dynamic(&["myapp.com"])
        })
        .await;
        ok_from(&test, "myapp.com", "http").await;
        assert_eq!(seen.last().base_url, "https://myapp.com/api/auth");
    }

    #[tokio::test]
    async fn should_work_with_wildcard_patterns_for_vercel_deployments() {
        let hosts = [
            "myapp.com",
            "www.myapp.com",
            "*.vercel.app",
            "preview-*.myapp.com",
        ];
        let (test, seen) = trusting(dynamic(&hosts)).await;
        for host in [
            "my-app-abc123-team.vercel.app",
            "preview-feature-branch.myapp.com",
        ] {
            ok_from(&test, host, "https").await;
            assert_eq!(seen.last().base_url, format!("https://{host}/api/auth"));
        }
    }

    #[tokio::test]
    async fn should_isolate_per_request_context_for_concurrent_requests() {
        let hosts = ["tenant-a.example.com", "tenant-b.example.com"];
        let (test, seen) = trusting(dynamic(&hosts)).await;
        tokio::join!(
            ok_from(&test, hosts[0], "https"),
            ok_from(&test, hosts[1], "https")
        );
        let mut urls: Vec<_> = seen.all().into_iter().map(|it| it.base_url).collect();
        urls.sort();
        assert_eq!(urls, hosts.map(|host| format!("https://{host}/api/auth")));
    }

    #[tokio::test]
    async fn should_include_all_allowed_hosts_in_trusted_origins() {
        let (test, seen) = watched(|options| {
            options.base_url = Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
                fallback: Some("https://fallback.example.com".into()),
                ..dynamic(&["myapp.com", "*.vercel.app", "localhost:3000"])
            }));
        })
        .await;
        ok_from(&test, "myapp.com", "https").await;
        let trusted = seen.last().trusted_origins;
        for origin in [
            "https://myapp.com",
            "https://*.vercel.app",
            "https://localhost:3000",
            "http://localhost:3000",
            "https://fallback.example.com",
        ] {
            assert!(
                trusted.iter().any(|it| it == origin),
                "{origin}: {trusted:?}"
            );
        }
    }

    #[tokio::test]
    async fn should_set_cookie_domain_dynamically_with_cross_sub_domain_cookies() {
        let hosts = ["auth.example1.com", "auth.example2.com"];
        let (test, seen) = watched(|options| {
            options.base_url = Some(BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
                protocol: Some(BaseUrlProtocol::Https),
                ..dynamic(&hosts)
            }));
            options.advanced.trusted_proxy_headers = Some(true);
            options.advanced.cross_sub_domain_cookies = Some(CrossSubDomainCookies {
                enabled: true,
                ..Default::default()
            });
        })
        .await;
        for host in hosts {
            ok_from(&test, host, "https").await;
            assert_eq!(seen.last().cookie_domain.as_deref(), Some(host));
        }
    }

    #[tokio::test]
    async fn create_an_auth_context_per_request_which_contains_the_internal_adapter() {
        let validate = endpoint("/validate-context", HttpMethod::Get, |ctx| async move {
            let has_adapter = ctx.context.internal_adapter.is_some();
            Ok(json!({ "hasAdapter": has_adapter, "baseURL": ctx.context.base_url }))
        });
        let plugin = TestPlugin::new("custom-plugin").endpoint("validateContext", validate);
        let (test, _) = watched(|options| {
            let hosts = dynamic(&["myapp.com", "*.vercel.app", "localhost:*"]);
            options.base_url = Some(BaseUrlConfig::Dynamic(hosts));
            options.advanced.trusted_proxy_headers = Some(true);
            options.plugins = vec![plugin.build()];
        })
        .await;
        let request = test
            .get("/validate-context")
            .header("x-forwarded-host", "preview-123.vercel.app")
            .header("x-forwarded-proto", "https");
        let expected = json!({
            "hasAdapter": true,
            "baseURL": "https://preview-123.vercel.app/api/auth",
        });
        assert_eq!(request.await.json(), expected);
    }
}

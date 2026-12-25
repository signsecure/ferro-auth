//! Ported from `api/middlewares/origin-check.test.ts`.

use std::sync::Arc;

use better_auth::BetterAuthOptions;
use better_auth::api::middlewares::origin_check;
use better_auth::test_utils::{TestConfig, TestInstance, TestResponse, get_test_instance_with};
use better_auth_core::env::Env;
use better_auth_core::types::{
    AsyncCallback, HttpMethod, PluginInit, RequestOutcome, SkipOriginCheck, TrustedOrigins,
};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::common::{Calls, Logs, TestPlugin, endpoint_with, headers, instance, options, trusting};

/// Enables both checks, which tests skip otherwise.
fn enable_checks(options: &mut BetterAuthOptions) {
    options.advanced.disable_csrf_check = Some(false);
    options.advanced.disable_origin_check = Some(false);
}

/// Signs the test user in, optionally with a callback URL.
async fn sign_in<const N: usize>(
    test: &TestInstance,
    sent: [(&str, &str); N],
    callback_url: Option<&str>,
) -> TestResponse {
    sign_in_at(test, "/sign-in/email", sent, callback_url).await
}

async fn sign_in_at<const N: usize>(
    test: &TestInstance,
    url: &str,
    sent: [(&str, &str); N],
    callback_url: Option<&str>,
) -> TestResponse {
    let user = &test.test_user;
    let mut body = json!({ "email": user.email, "password": user.password });
    if let Some(url) = callback_url {
        body["callbackURL"] = json!(url);
    }
    test.post(url, body).headers(&headers(sent)).await
}

#[track_caller]
fn assert_signed_in(response: &TestResponse) {
    assert_eq!(response.status(), 200, "{}", response.text());
    assert!(response.json()["user"].is_object());
}

mod origin_check_of_requests {
    use super::*;

    async fn test_instance() -> TestInstance {
        instance(|options| {
            enable_checks(options);
            options.trusted_origins = trusting(&[
                "http://localhost:5000",
                "https://trusted.com",
                "*.my-site.com",
            ]);
            options.email_and_password.send_reset_password = Some(Calls::new().callback());
        })
        .await
    }

    #[tokio::test]
    async fn should_allow_trusted_origins() {
        let test = test_instance().await;
        let origin = [("origin", "http://localhost:3000")];
        let url = Some("http://localhost:3000/callback");
        assert_signed_in(&sign_in(&test, origin, url).await);
    }

    #[tokio::test]
    async fn should_not_allow_untrusted_origins() {
        let test = test_instance().await;
        let response = sign_in(&test, [], Some("http://malicious.com")).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["message"], "Invalid callbackURL");
    }

    #[tokio::test]
    async fn should_reject_untrusted_origin_headers() {
        let test = test_instance().await;
        let sent = [("origin", "malicious.com"), ("cookie", "session=123")];
        assert_eq!(sign_in(&test, sent, None).await.status(), 403);
    }

    #[tokio::test]
    async fn should_reject_untrusted_origin_even_without_cookies() {
        let test = test_instance().await;
        let origin = [("origin", "http://sub-domain.trusted.com")];
        assert_eq!(sign_in(&test, origin, None).await.status(), 403);
    }

    async fn request_reset(test: &TestInstance, redirect_to: &str) -> TestResponse {
        let body = json!({ "email": test.test_user.email, "redirectTo": redirect_to });
        let request = test.post("/request-password-reset", body);
        request.header("origin", "https://trusted.com").await
    }

    #[tokio::test]
    async fn should_reject_untrusted_redirect_to() {
        let test = test_instance().await;
        let response = request_reset(&test, "http://malicious.com").await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["message"], "Invalid redirectURL");
    }

    #[tokio::test]
    async fn should_work_with_list_of_trusted_origins() {
        let test = test_instance().await;
        let response = request_reset(&test, "http://localhost:5000/reset-password").await;
        assert_eq!(response.json()["status"], true);

        let url = "/sign-in/email?currentURL=http://localhost:5000";
        let origin = [("origin", "https://trusted.com")];
        assert_signed_in(&sign_in_at(&test, url, origin, None).await);
    }

    #[tokio::test]
    async fn should_work_with_wildcard_trusted_origins() {
        let test = test_instance().await;
        let site = "https://sub-domain.my-site.com";
        let url = format!("{site}/api/auth/sign-in/email");
        let callback = format!("{site}/callback");
        let response = sign_in_at(&test, &url, [("origin", site)], Some(&callback)).await;
        assert_signed_in(&response);
    }

    #[tokio::test]
    async fn should_work_with_get_requests() {
        let test = test_instance().await;
        let request = test.get("https://sub-domain.my-site.com/api/auth/ok");
        let request = request.header("origin", "https://google.com");
        let response = request.header("cookie", "value").await;
        assert_eq!(response.json(), json!({ "ok": true }));
    }

    #[tokio::test]
    async fn should_handle_post_requests_with_proper_origin_validation() {
        let test = test_instance().await;
        let sent = [
            ("origin", "http://localhost:5000"),
            ("cookie", "session=123"),
        ];
        assert_signed_in(&sign_in(&test, sent, None).await);
        let sent = [
            ("origin", "http://untrusted-domain.com"),
            ("cookie", "session=123"),
        ];
        assert_eq!(sign_in(&test, sent, None).await.status(), 403);
    }

    /// The closest to a null in a list of strings is an empty one.
    #[tokio::test]
    async fn should_filter_out_empty_values_from_trusted_origins_callback() {
        let test = instance(|options| {
            enable_checks(options);
            options.trusted_origins = Some(TrustedOrigins::Dynamic(AsyncCallback::from_async(
                |request: Option<Arc<http::Request<bytes::Bytes>>>| async move {
                    let Some(request) = request else {
                        return Ok(vec![]);
                    };
                    let custom = request.headers().get("x-custom-origin");
                    let custom = custom.map(|it| it.to_str().unwrap().to_owned());
                    Ok(vec![
                        "http://valid-origin.com".into(),
                        custom.unwrap_or_default(),
                    ])
                },
            )));
        })
        .await;
        let origin = [("origin", "http://valid-origin.com")];
        assert_signed_in(&sign_in(&test, origin, None).await);
    }
}

mod fetch_metadata_csrf_protection {
    use super::*;

    const BLOCKED: &str =
        "Cross-site navigation login blocked. This request appears to be a CSRF attack.";

    async fn test_instance() -> TestInstance {
        instance(|options| {
            enable_checks(options);
            options.trusted_origins =
                trusting(&["http://localhost:3000", "https://app.example.com"]);
        })
        .await
    }

    fn navigation<'a>(site: &'a str, origin: &'a str) -> [(&'a str, &'a str); 4] {
        [
            ("sec-fetch-site", site),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
            ("origin", origin),
        ]
    }

    #[tokio::test]
    async fn should_block_cross_site_navigation_on_first_login() {
        let test = test_instance().await;
        let sent = navigation("cross-site", "https://evil.com");
        let response = sign_in(&test, sent, None).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["message"], BLOCKED);
    }

    #[tokio::test]
    async fn should_allow_same_origin_navigation_on_first_login() {
        let test = test_instance().await;
        let sent = navigation("same-origin", "http://localhost:3000");
        assert_signed_in(&sign_in(&test, sent, None).await);
    }

    #[tokio::test]
    async fn should_allow_same_site_navigation_on_first_login() {
        let test = test_instance().await;
        let sent = navigation("same-site", "https://app.example.com");
        assert_signed_in(&sign_in(&test, sent, None).await);
    }

    #[tokio::test]
    async fn should_fallback_to_origin_validation_when_fetch_metadata_is_missing() {
        let test = test_instance().await;
        let origin = [("origin", "http://localhost:3000")];
        assert_signed_in(&sign_in(&test, origin, None).await);
    }

    #[tokio::test]
    async fn should_reject_an_untrusted_origin_when_fetch_metadata_is_missing() {
        let test = test_instance().await;
        let origin = [("origin", "https://evil.com")];
        assert_eq!(sign_in(&test, origin, None).await.status(), 403);
    }

    #[tokio::test]
    async fn should_reject_an_untrusted_referer_when_fetch_metadata_is_missing() {
        let test = test_instance().await;
        let referer = [("referer", "https://evil.com")];
        assert_eq!(sign_in(&test, referer, None).await.status(), 403);
    }

    #[tokio::test]
    async fn should_allow_a_request_that_sends_no_cookies_fetch_metadata_or_origin() {
        let test = test_instance().await;
        assert_signed_in(&sign_in(&test, [], None).await);
    }

    async fn sign_in_with_cookie(test: &TestInstance, token: &str) -> TestResponse {
        let cookie = format!("better-auth.session_token={token}");
        let sent = [
            ("cookie", cookie.as_str()),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("origin", "http://localhost:3000"),
        ];
        sign_in(test, sent, None).await
    }

    #[tokio::test]
    async fn should_use_existing_origin_validation_when_session_cookie_exists() {
        let test = test_instance().await;
        let cookies = sign_in(&test, [], None).await.cookies();
        let token = &cookies["better-auth.session_token"].value;
        assert_signed_in(&sign_in_with_cookie(&test, token).await);
    }

    #[tokio::test]
    async fn should_block_cross_site_navigation_for_sign_up_endpoint() {
        let test = test_instance().await;
        let body = json!({
            "email": "attacker@evil.com",
            "password": "password123",
            "name": "Attacker",
        });
        let sent = headers(navigation("cross-site", "https://evil.com"));
        let response = test.post("/sign-up/email", body).headers(&sent).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["message"], BLOCKED);
    }

    #[tokio::test]
    async fn should_allow_cors_mode_requests() {
        let test = test_instance().await;
        let sent = [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
            ("origin", "http://localhost:3000"),
        ];
        assert_signed_in(&sign_in(&test, sent, None).await);
    }

    #[tokio::test]
    async fn should_allow_requests_with_expired_session_cookie() {
        let test = test_instance().await;
        let response = sign_in_with_cookie(&test, "expired_or_invalid_token").await;
        assert_signed_in(&response);
    }
}

mod origin_check_middleware {
    use super::*;

    /// A plugin whose endpoints return the callback URL once it was checked.
    fn plugin(paths: &[&str], skipped: Option<&'static str>) -> TestPlugin {
        let mut plugin = TestPlugin::new("test");
        if let Some(path) = skipped {
            plugin = plugin.init(move |_| {
                let skip = SkipOriginCheck::Paths(vec![path.into()]);
                Ok(PluginInit {
                    context: Some(Box::new(move |context| context.skip_origin_check = skip)),
                    ..Default::default()
                })
            });
        }
        for path in paths {
            let check = origin_check(|ctx| {
                let url = ctx.query["callbackURL"].as_str();
                vec![url.unwrap().to_owned()]
            });
            let endpoint = endpoint_with(path, HttpMethod::Get, vec![check], |ctx| async move {
                Ok(ctx.query["callbackURL"].clone())
            });
            plugin = plugin.endpoint(path, endpoint);
        }
        plugin
    }

    async fn with_plugin(plugin: TestPlugin) -> TestInstance {
        instance(|options| {
            options.advanced.disable_origin_check = Some(false);
            options.trusted_origins = trusting(&["https://trusted-site.com"]);
            options.plugins = vec![plugin.build()];
        })
        .await
    }

    async fn get(test: &TestInstance, path: &str, url: &str) -> TestResponse {
        test.get(path).query("callbackURL", url).await
    }

    #[tokio::test]
    async fn should_return_invalid_origin() {
        let test = with_plugin(plugin(&["/test"], None)).await;
        let invalid = get(&test, "/test", "https://malicious-site.com").await;
        assert_eq!(invalid.status(), 403);
        for url in ["/dashboard", "https://trusted-site.com/path"] {
            assert_eq!(get(&test, "/test", url).await.text(), url);
        }
        let of_core = "/verify-email?token=xyz";
        let invalid = get(&test, of_core, "https://malicious-site.com").await;
        assert_eq!(invalid.status(), 403);
    }

    #[tokio::test]
    async fn should_skip_origin_check_for_matched_paths_when_it_is_set_to_a_list() {
        let paths = ["/public/data", "/protected/data"];
        let test = with_plugin(plugin(&paths, Some("/public/data"))).await;
        let skipped = get(&test, paths[0], "https://malicious.com").await;
        assert_eq!(skipped.text(), "https://malicious.com");
        let blocked = get(&test, paths[1], "https://malicious.com").await;
        assert_eq!(blocked.status(), 403);
    }

    #[tokio::test]
    async fn should_not_skip_origin_check_for_a_path_that_only_shares_a_prefix() {
        let path = "/public/database";
        let test = with_plugin(plugin(&[path], Some("/public/data"))).await;
        let blocked = get(&test, path, "https://malicious.com").await;
        assert_eq!(blocked.status(), 403);
    }

    #[tokio::test]
    async fn should_reject_a_non_string_redirect_parameter_with_400_not_500() {
        let test = instance(|options| {
            enable_checks(options);
            options.trusted_origins = trusting(&["http://localhost:3000"]);
        })
        .await;
        let origin = "http://localhost:3000";
        let mut body = json!({ "email": "test@test.com", "password": "password12345" });
        // Parameters that are given twice arrive as a list.
        let path = "/sign-in/email?callbackURL=/a&callbackURL=/b";
        let response = test.post(path, body.clone()).header("origin", origin).await;
        assert_eq!(response.status(), 400);

        body["callbackURL"] = json!({ "object": true });
        let response = test.post("/sign-in/email", body);
        assert_eq!(response.header("origin", origin).await.status(), 400);
    }
}

mod trusted_origins_with_base_url_inferred_from_request {
    use super::*;

    async fn inferring(origins: &[&str], env: &str) -> TestInstance {
        let options = options(|options| {
            enable_checks(options);
            options.base_url = Some("".into());
            options.trusted_origins = trusting(origins);
        });
        let vars = [("NODE_ENV", "test"), ("BETTER_AUTH_TRUSTED_ORIGINS", env)];
        let config = TestConfig {
            env: Some(Env::from_vars(vars)),
            ..Default::default()
        };
        get_test_instance_with(options, config).await
    }

    async fn sign_in_from(test: &TestInstance, origin: &str) -> TestResponse {
        let callback = format!("{origin}/dashboard");
        let sent = [("origin", origin), ("cookie", "session=test")];
        sign_in(test, sent, Some(&callback)).await
    }

    #[tokio::test]
    async fn should_respect_trusted_origins_when_base_url_is_not_in_config() {
        let test = inferring(&["http://my-frontend.com"], "").await;
        assert_signed_in(&sign_in_from(&test, "http://my-frontend.com").await);
    }

    #[tokio::test]
    async fn should_reject_untrusted_origins_even_when_base_url_is_inferred() {
        let test = inferring(&["http://my-frontend.com"], "").await;
        let sent = [
            ("origin", "http://evil-site.com"),
            ("cookie", "session=test"),
        ];
        assert_eq!(sign_in(&test, sent, None).await.status(), 403);
    }

    #[tokio::test]
    async fn should_respect_the_env_when_base_url_is_not_in_config() {
        let test = inferring(&[], "http://env-frontend.com").await;
        assert_signed_in(&sign_in_from(&test, "http://env-frontend.com").await);
    }

    #[tokio::test]
    async fn should_allow_requests_from_inferred_base_url_origin() {
        let test = inferring(&[], "").await;
        assert_signed_in(&sign_in_from(&test, "http://localhost:3000").await);
    }

    #[tokio::test]
    async fn should_support_both_config_and_env_together_when_base_url_is_inferred() {
        let test = inferring(&["http://config-origin.com"], "http://env-origin.com").await;
        assert_signed_in(&sign_in_from(&test, "http://config-origin.com").await);
        assert_signed_in(&sign_in_from(&test, "http://env-origin.com").await);
    }
}

mod disable_csrf_check_and_disable_origin_check_separation {
    use super::*;

    const EVIL: [(&str, &str); 2] = [
        ("origin", "http://evil-site.com"),
        ("cookie", "session=test"),
    ];

    async fn disabling(csrf: Option<bool>, origin: Option<bool>) -> (TestInstance, Logs) {
        let logs = Logs::new();
        let test = instance(|options| {
            options.trusted_origins = trusting(&["http://localhost:3000"]);
            options.advanced.disable_csrf_check = csrf;
            options.advanced.disable_origin_check = origin;
            options.logger = Some(logs.logger());
        });
        (test.await, logs)
    }

    #[tokio::test]
    async fn disable_csrf_check_should_allow_untrusted_origins_with_cookies() {
        let (test, _) = disabling(Some(true), Some(false)).await;
        let url = Some("http://localhost:3000/dashboard");
        assert_signed_in(&sign_in(&test, EVIL, url).await);
    }

    #[tokio::test]
    async fn disable_csrf_check_should_still_validate_callback_url() {
        let (test, _) = disabling(Some(true), Some(false)).await;
        let response = sign_in(&test, EVIL, Some("http://malicious-site.com/steal")).await;
        assert_eq!(response.status(), 403);
        assert_eq!(response.json()["message"], "Invalid callbackURL");
    }

    #[tokio::test]
    async fn disable_origin_check_should_allow_untrusted_callback_url() {
        let (test, _) = disabling(Some(false), Some(true)).await;
        let sent = [
            ("origin", "http://localhost:3000"),
            ("cookie", "session=test"),
        ];
        let response = sign_in(&test, sent, Some("http://any-site.com/redirect")).await;
        assert_signed_in(&response);
    }

    #[tokio::test]
    async fn disable_origin_check_also_disables_csrf_for_backward_compatibility() {
        let (test, logs) = disabling(None, Some(true)).await;
        assert!(logs.warnings().is_empty());
        for _ in 0..2 {
            let response = sign_in(&test, EVIL, Some("http://any-site.com/redirect")).await;
            assert_signed_in(&response);
            let warnings = logs.warnings();
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].starts_with("[Deprecation]"), "{warnings:?}");
        }
    }

    #[tokio::test]
    async fn disable_csrf_check_should_bypass_fetch_metadata_csrf_protection() {
        let (test, _) = disabling(Some(true), Some(false)).await;
        let sent = [
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
            ("origin", "https://evil.com"),
        ];
        assert_signed_in(&sign_in(&test, sent, None).await);
    }

    #[tokio::test]
    async fn both_flags_disabled_should_bypass_all_checks() {
        let (test, _) = disabling(Some(true), Some(true)).await;
        let response = sign_in(&test, EVIL, Some("http://malicious-site.com/steal")).await;
        assert_signed_in(&response);
    }
}

#[tokio::test]
async fn does_not_let_trusted_origins_of_one_request_bleed_into_a_concurrent_request() {
    let is_tenant_a = |headers: &http::HeaderMap| headers["x-tenant"] == "a";
    let (paused, resume) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (reached, waiting) = (paused.clone(), resume.clone());
    let pause = TestPlugin::new("pause-tenant-a").on_request(move |request| {
        let (reached, waiting) = (reached.clone(), waiting.clone());
        async move {
            if is_tenant_a(request.headers()) {
                reached.notify_one();
                waiting.notified().await;
            }
            Ok(RequestOutcome::Continue(request))
        }
    });
    let test = instance(|options| {
        enable_checks(options);
        options.plugins = vec![pause.build()];
        options.trusted_origins = Some(TrustedOrigins::Dynamic(AsyncCallback::from_async(
            move |request: Option<Arc<http::Request<bytes::Bytes>>>| async move {
                let a = request.is_some_and(|request| is_tenant_a(request.headers()));
                let origin = if a {
                    "https://a.example"
                } else {
                    "https://b.example"
                };
                Ok(vec![origin.to_owned()])
            },
        )));
    })
    .await;

    // Tenant A sends the origin of tenant B.
    let request = |tenant: &str| {
        let body = json!({ "email": format!("{tenant}@example.com"), "password": "password1234" });
        let request = test.post("/sign-in/email", body).header("x-tenant", tenant);
        request
            .header("origin", "https://b.example")
            .header("cookie", "x=1")
    };
    let (a, ()) = tokio::join!(request("a").into_future(), async {
        paused.notified().await;
        assert_eq!(request("b").await.status(), 401);
        resume.notify_one();
    });
    assert_eq!(a.status(), 403);
}

#[tokio::test]
async fn does_not_reuse_the_host_of_one_request_for_the_links_of_a_later_one() {
    let emails = Calls::new();
    let test = instance(|options| {
        options.base_url = Some("".into());
        options.email_and_password.send_reset_password = Some(emails.callback());
    })
    .await;
    for host in ["https://untrusted.example", "https://app.example"] {
        let body: Value = json!({ "email": test.test_user.email, "redirectTo": "/" });
        let path = format!("{host}/api/auth/request-password-reset");
        assert_eq!(test.post(&path, body).await.status(), 200);
    }
    let url = emails.last().url;
    assert!(url.starts_with("https://app.example"), "{url}");
}

//! Complete port of `packages/better-auth/src/auth/trusted-origins.test.ts`.

use std::sync::{Arc, Mutex};

use better_auth_utils::url::{
    BaseUrlConfig, BaseUrlProtocol, DynamicBaseUrlConfig, OriginMatchSettings,
    TrustedOriginsConfig, UrlRequestSource, get_origin, get_trusted_origins,
    get_trusted_origins_with_config, is_trusted_origin, merge_trusted_origins,
};
use http::HeaderMap;
use url::Url;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    key: &'static str,
    prev: Option<String>,
}

impl EnvGuard {
    fn set(key: &'static str, val: Option<&str>) -> Self {
        let prev = std::env::var(key).ok();
        // SAFETY: serialized via ENV_LOCK across all env-mutating tests in this binary.
        unsafe {
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self { key, prev }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        // SAFETY: serialized via ENV_LOCK across all env-mutating tests in this binary.
        unsafe {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

fn check(
    url: &str,
    base_origin: Option<&str>,
    extra: &[&str],
    allow_relative: Option<bool>,
) -> bool {
    let mut origins: Vec<String> = Vec::new();
    if let Some(base) = base_origin {
        origins.push(base.to_string());
    }
    for &e in extra {
        origins.push(e.to_string());
    }
    let settings = allow_relative.map(|allow_relative_paths| OriginMatchSettings {
        allow_relative_paths,
    });
    is_trusted_origin(url, &origins, settings)
}

#[test]
fn trusted_origins_list_support() {
    assert!(check(
        "http://localhost:3000",
        Some("http://localhost:3000"),
        &[],
        None
    ));
    assert!(check(
        "http://localhost:3000/some/path",
        Some("http://localhost:3000"),
        &[],
        None
    ));

    // Inferred from request when baseURL is None
    let _env_guard = ENV_LOCK.lock().unwrap();
    let _clear_envs = [
        EnvGuard::set("BETTER_AUTH_URL", None),
        EnvGuard::set("NEXT_PUBLIC_BETTER_AUTH_URL", None),
        EnvGuard::set("PUBLIC_BETTER_AUTH_URL", None),
        EnvGuard::set("NUXT_PUBLIC_BETTER_AUTH_URL", None),
        EnvGuard::set("NUXT_PUBLIC_AUTH_URL", None),
        EnvGuard::set("BASE_URL", None),
    ];
    let req =
        UrlRequestSource::from_request("http://localhost:3000/api/auth/test", HeaderMap::new());
    let origins = get_trusted_origins(None, Some("/api/auth"), &[], Some(&req), Some("")).unwrap();
    assert!(is_trusted_origin("http://localhost:3000", &origins, None));
    assert!(is_trusted_origin(
        "http://localhost:3000/some/path",
        &origins,
        None
    ));
    drop(_clear_envs);
    drop(_env_guard);

    // Prefix / subdomain attacks rejected
    assert!(!check(
        "https://trusted.com.malicious.com",
        Some("http://localhost:3000"),
        &["https://trusted.com"],
        None
    ));
    assert!(!check(
        "http://sub-domain.trusted.com",
        Some("http://localhost:3000"),
        &["https://trusted.com"],
        None
    ));
    assert!(check(
        "https://trusted.com",
        Some("http://localhost:3000"),
        &["https://trusted.com"],
        None
    ));
    assert!(check(
        "https://trusted.com/some/path",
        Some("http://localhost:3000"),
        &["https://trusted.com"],
        None
    ));
}

#[test]
fn relative_paths_support() {
    assert!(!check("/", Some("http://localhost:3000"), &[], None));
    assert!(!check(
        "/some-absolute-url",
        Some("http://localhost:3000"),
        &[],
        None
    ));

    assert!(check("/", Some("http://localhost:3000"), &[], Some(true)));
    assert!(check(
        "/dashboard",
        Some("http://localhost:3000"),
        &[],
        Some(true)
    ));
    assert!(check(
        "/dashboard?email=123@email.com",
        Some("http://localhost:3000"),
        &[],
        Some(true)
    ));
    assert!(check(
        "/dashboard+page?test=123+456",
        Some("http://localhost:3000"),
        &[],
        Some(true)
    ));

    // Issue #10022: tildes
    assert!(!check(
        "/my-team/~settings/account",
        Some("http://localhost:3000"),
        &[],
        None
    ));
    assert!(!check(
        "/my-team/~settings/account",
        Some("http://localhost:3000"),
        &[],
        Some(false)
    ));
    assert!(check(
        "/my-team/~settings/account",
        Some("http://localhost:3000"),
        &[],
        Some(true)
    ));
    assert!(check(
        "/~settings?next=/~account",
        Some("http://localhost:3000"),
        &[],
        Some(true)
    ));

    // Empty origin list returns false even for relative URLs when allow_relative_paths is true
    let empty: &[&str] = &[];
    assert!(!is_trusted_origin(
        "/dashboard",
        empty,
        Some(OriginMatchSettings {
            allow_relative_paths: true,
        })
    ));

    // Standards-compliant relative URLs
    for url in [
        "/docs/!$&'()*+,;=:@~",
        "/café#profile",
        "/search?next=/settings?tab=security",
        "/callback?next=%2Fdashboard",
        "/profile#section?tab=security",
        "/#%2f%2fevil.com",
    ] {
        assert!(
            check(url, Some("http://localhost:3000"), &[], Some(true)),
            "should allow {url}"
        );
    }

    // Ambiguous path prefixes
    for url in ["//evil.com", "///evil.com", "/\\evil.com"] {
        assert!(
            !check(url, Some("http://localhost:3000"), &[], Some(true)),
            "should reject {url}"
        );
    }

    // Encoded malicious content and control chars
    let malicious = [
        "/%2f/evil.com",
        "/%2F/evil.com",
        "/%5c/evil.com",
        "/%5C/evil.com",
        "/safe/%2f/evil.com",
        "/safe/%2F/evil.com",
        "/safe/%5c/evil.com",
        "/safe/%5C/evil.com",
        "/%2f/evil.com#section",
        "/\\/\\/evil.com",
        "/..%2F..%2Fevil.com",
        "/\u{0000}evil.com",
        "/\u{007f}evil.com",
        "/\u{0085}evil.com",
        "/\t/evil.com",
        "/\n/evil.com",
        "/\r/evil.com",
        "javascript:alert('xss')",
        "data:text/html,<script>alert('xss')</script>",
    ];
    for pattern in malicious {
        assert!(
            !check(pattern, Some("http://localhost:3000"), &[], Some(true)),
            "should reject {pattern:?}"
        );
    }
}

#[test]
fn wildcards_support() {
    assert!(check(
        "https://sub-domain.my-site.com",
        Some("http://localhost:3000"),
        &["*.my-site.com"],
        None
    ));
    assert!(check(
        "https://sub-domain.my-site.com/callback",
        Some("http://localhost:3000"),
        &["*.my-site.com"],
        None
    ));
    assert!(check(
        "https://another-sub.my-site.com",
        Some("http://localhost:3000"),
        &["*.my-site.com"],
        None
    ));
    assert!(check(
        "https://another-sub.my-site.com/callback",
        Some("http://localhost:3000"),
        &["*.my-site.com"],
        None
    ));

    assert!(!check(
        "malicious.com?.example.com",
        Some("http://localhost:3000"),
        &["*.example.com"],
        None
    ));

    assert!(check(
        "https://api.protocol-site.com",
        Some("http://localhost:3000"),
        &["https://*.protocol-site.com"],
        None
    ));
    assert!(!check(
        "http://api.protocol-site.com",
        Some("http://localhost:3000"),
        &["https://*.protocol-site.com"],
        None
    ));

    let expo = [
        "exp://10.0.0.*:*/*",
        "exp://192.168.*.*:*/*",
        "exp://172.*.*.*:*/*",
    ];
    assert!(check(
        "exp://10.0.0.29:8081/--/",
        Some("http://localhost:3000"),
        &expo,
        None
    ));
    assert!(check(
        "exp://192.168.1.100:8081/--/",
        Some("http://localhost:3000"),
        &expo,
        None
    ));
    assert!(check(
        "exp://172.16.0.1:8081/--/",
        Some("http://localhost:3000"),
        &expo,
        None
    ));
    assert!(!check(
        "exp://203.0.113.0:8081/--/",
        Some("http://localhost:3000"),
        &expo,
        None
    ));
}

#[test]
fn custom_scheme_origin_matching() {
    let q_cases = [
        ("myapp://h?st/cb", "myapp://h/other", false),
        ("myapp://h?st/cb", "myapp://h/cb", false),
        ("myapp://h?st/cb", "myapp://host/cb", true),
        ("myapp://h?st/cb", "myapp://host/cb?next=/other", true),
        ("myapp://h?st/cb", "myapp://host/cb/../other", false),
        ("myapp://h?st/cb", "myapp://host@other/cb", false),
        ("myapp://host/c?b", "myapp://host/c", false),
        ("myapp://host/c?b", "myapp://host/cab", true),
        ("myapp://host/c?b", "myapp://host/c/b", false),
    ];
    for (pattern, url, expected) in q_cases {
        assert_eq!(
            check(url, Some("http://localhost:3000"), &[pattern], None),
            expected,
            "pattern={pattern} url={url}"
        );
    }

    let ipv4_wildcard_cases = [
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.attacker.com:80/--/",
            false,
        ),
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.1.attacker.com:80/--/",
            false,
        ),
        ("exp://192.168.*.*:*/**", "exp://10.0.0.29:8081/path", false),
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.1.100:8081/path",
            true,
        ),
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.50.200:19000/auth/callback",
            true,
        ),
        (
            "http://192.168.*.*:*",
            "http://192.168.attacker.com:8080",
            false,
        ),
        ("http://192.168.*.*:*", "http://192.168.1.20:8080", true),
        ("192.168.*.*:*", "https://192.168.attacker.com:8080", false),
        ("192.168.*.*:*", "https://192.168.1.20:8080", true),
        (
            "exp://192.168.*:*/**",
            "exp://192.168.attacker.com:80/--/",
            false,
        ),
        ("exp://192.168.*:*/**", "exp://192.168.1.20:8081/--/", true),
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.999.999:8081/--/",
            false,
        ),
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.1.256:8081/--/",
            false,
        ),
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.010.1:8081/--/",
            false,
        ),
        (
            "exp://192.168.*.*:*/**",
            "exp://192.168.255.0:8081/--/",
            true,
        ),
        ("http://192.168.*.*:*", "http://192.168.999.999:8080", false),
        ("10.*", "https://10.attacker.com", false),
        ("10.*", "https://10.0.0.5", true),
        ("http://*.example.com", "http://api.app.example.com", true),
        (
            "https://**.example.com",
            "https://api.app.example.com",
            true,
        ),
    ];
    for (pattern, url, expected) in ipv4_wildcard_cases {
        assert_eq!(
            check(url, Some("http://localhost:3000"), &[pattern], None),
            expected,
            "pattern={pattern} url={url}"
        );
    }

    assert!(!check(
        "myapp://callback.attacker.tld",
        None,
        &["myapp://callback"],
        None
    ));
    assert!(!check(
        "myapp://callback.attacker.tld/path",
        None,
        &["myapp://callback"],
        None
    ));

    for url in [
        "myapp://callback",
        "myapp://callback/",
        "myapp://callback/path",
        "myapp://callback?token=x",
        "myapp://callback#frag",
    ] {
        assert!(check(url, None, &["myapp://callback"], None), "url={url}");
    }

    let control_url = format!("myapp://callback?{}\n\n", "#".repeat(10_000));
    assert!(!check(&control_url, None, &["myapp://callback"], None));

    assert!(check("myapp:/", None, &["myapp:/"], None));
    assert!(check("myapp://", None, &["myapp:/"], None));
    assert!(check("myapp:/auth/callback", None, &["myapp:/"], None));

    assert!(!check(
        "otherapp://callback",
        None,
        &["myapp://callback"],
        None
    ));

    assert!(check(
        "exp://192.168.1.100:8081/--/",
        None,
        &["exp://192.168.*.*:*/*"],
        None
    ));
    assert!(!check(
        "exp://10.0.0.1:8081/--/",
        None,
        &["exp://192.168.*.*:*/*"],
        None
    ));

    // Host-less custom-scheme patterns
    let hostless = ["exp://", "myapp://"];
    assert!(check("exp://192.168.1.5:8081/--/", None, &hostless, None));
    assert!(check("exp://localhost:8081/--/", None, &hostless, None));
    assert!(check("myapp://callback", None, &hostless, None));
    assert!(check("myapp://other-host/path", None, &hostless, None));
    assert!(!check("evil://anything", None, &hostless, None));

    // Case-insensitive custom-scheme host
    assert!(check("myapp://CALLBACK", None, &["myapp://callback"], None));
    assert!(check("MyApp://Callback", None, &["myapp://callback"], None));

    // Path-pinned custom scheme and traversal protection
    assert!(check("myapp://host/cb", None, &["myapp://host/cb"], None));
    assert!(check(
        "myapp://host/cb/extra",
        None,
        &["myapp://host/cb"],
        None
    ));
    assert!(!check("myapp://host/cbx", None, &["myapp://host/cb"], None));
    assert!(!check(
        "myapp://host/other",
        None,
        &["myapp://host/cb"],
        None
    ));
    assert!(!check(
        "myapp://host/cb/../evil",
        None,
        &["myapp://host/cb"],
        None
    ));
    assert!(!check(
        "myapp://host/cb/%2e%2e/evil",
        None,
        &["myapp://host/cb"],
        None
    ));
    assert!(!check(
        "myapp://host/cb%2f..%2fevil",
        None,
        &["myapp://host/cb"],
        None
    ));
}

#[test]
fn dynamic_base_url_protocol_trusted_origins() {
    let origins = get_trusted_origins(
        Some(&BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec![
                "staging.example.com".to_string(),
                "dev.example.local".to_string(),
            ],
            protocol: Some(BaseUrlProtocol::Http),
            fallback: Some("https://app.example.com".to_string()),
        })),
        None,
        &[],
        None,
        Some(""),
    )
    .unwrap();
    assert!(origins.contains(&"http://staging.example.com".to_string()));
    assert!(origins.contains(&"http://dev.example.local".to_string()));
    assert!(!origins.contains(&"https://staging.example.com".to_string()));
    assert!(!origins.contains(&"https://dev.example.local".to_string()));
    assert!(origins.contains(&"https://app.example.com".to_string()));

    let origins = get_trusted_origins(
        Some(&BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec![
                "staging.example.com".to_string(),
                "app.example.com".to_string(),
            ],
            protocol: Some(BaseUrlProtocol::Https),
            fallback: None,
        })),
        None,
        &[],
        None,
        Some(""),
    )
    .unwrap();
    assert!(origins.contains(&"https://staging.example.com".to_string()));
    assert!(origins.contains(&"https://app.example.com".to_string()));
    assert!(!origins.contains(&"http://staging.example.com".to_string()));
    assert!(!origins.contains(&"http://app.example.com".to_string()));

    let origins = get_trusted_origins(
        Some(&BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec!["staging.example.com".to_string()],
            protocol: Some(BaseUrlProtocol::Auto),
            fallback: None,
        })),
        None,
        &[],
        None,
        Some(""),
    )
    .unwrap();
    assert!(origins.contains(&"https://staging.example.com".to_string()));
    assert!(origins.contains(&"http://staging.example.com".to_string()));

    let origins = get_trusted_origins(
        Some(&BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec![
                "staging.example.com".to_string(),
                "localhost:3000".to_string(),
            ],
            protocol: None,
            fallback: None,
        })),
        None,
        &[],
        None,
        Some(""),
    )
    .unwrap();
    assert!(origins.contains(&"https://staging.example.com".to_string()));
    assert!(!origins.contains(&"http://staging.example.com".to_string()));
    assert!(origins.contains(&"https://localhost:3000".to_string()));
    assert!(origins.contains(&"http://localhost:3000".to_string()));

    let origins = get_trusted_origins(
        Some(&BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec![
                "http://already-specified.example.com".to_string(),
                "staging.example.com".to_string(),
            ],
            protocol: Some(BaseUrlProtocol::Http),
            fallback: None,
        })),
        None,
        &[],
        None,
        Some(""),
    )
    .unwrap();
    assert!(origins.contains(&"http://already-specified.example.com".to_string()));
    assert!(origins.contains(&"http://staging.example.com".to_string()));

    let origins = get_trusted_origins(
        Some(&BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
            allowed_hosts: vec!["localhost:3000".to_string(), "127.0.0.1:8080".to_string()],
            protocol: Some(BaseUrlProtocol::Https),
            fallback: None,
        })),
        None,
        &[],
        None,
        Some(""),
    )
    .unwrap();
    assert!(origins.contains(&"https://localhost:3000".to_string()));
    assert!(origins.contains(&"http://localhost:3000".to_string()));
    assert!(origins.contains(&"https://127.0.0.1:8080".to_string()));
    assert!(origins.contains(&"http://127.0.0.1:8080".to_string()));
}

#[test]
fn get_trusted_origins_reads_env_and_propagates_invalid_base_url() {
    let _lock = ENV_LOCK.lock().unwrap();
    let _url_guard = EnvGuard::set(
        "BETTER_AUTH_URL",
        Some("https://env-app.example.com/api/auth"),
    );
    let _origins_guard = EnvGuard::set(
        "BETTER_AUTH_TRUSTED_ORIGINS",
        Some("https://env-a.example.com,https://env-b.example.com"),
    );

    let origins = get_trusted_origins(None, None, &[], None, None).unwrap();
    assert!(origins.contains(&"https://env-app.example.com".to_string()));
    assert!(origins.contains(&"https://env-a.example.com".to_string()));
    assert!(origins.contains(&"https://env-b.example.com".to_string()));

    // Invalid static base URL propagates Err instead of silently returning empty
    let err = get_trusted_origins(
        Some(&BaseUrlConfig::Static("not-a-valid-url".to_string())),
        None,
        &[],
        None,
        Some(""),
    )
    .unwrap_err();
    assert!(err.to_string().contains("Invalid base URL"));
}

#[test]
fn dynamic_trusted_origins_callback_and_merged_plugin_origins() {
    // 1. Dynamic callback returning origin derived from incoming request
    let dynamic_allow = TrustedOriginsConfig::Dynamic(Arc::new(|req| {
        let Some(url_str) = req.and_then(|r| r.url()) else {
            return vec![];
        };
        let Ok(parsed) = Url::parse(url_str) else {
            return vec![];
        };
        let target = parsed
            .query_pairs()
            .find(|(k, _)| k == "url")
            .map(|(_, v)| v.into_owned());
        target.and_then(|t| get_origin(&t)).into_iter().collect()
    }));

    let req = UrlRequestSource::from_request(
        "http://localhost:3000/test?url=http%3A%2F%2Flocalhost%3A5000%2Fcallback",
        HeaderMap::new(),
    );
    let origins = get_trusted_origins_with_config(
        Some(&BaseUrlConfig::Static("http://localhost:3000".to_string())),
        None,
        Some(&dynamic_allow),
        Some(&req),
        Some(""),
    )
    .unwrap();
    assert!(is_trusted_origin(
        "http://localhost:5000/callback",
        &origins,
        None
    ));

    // 2. Dynamic callback returning empty list denies unknown origin
    let dynamic_deny = TrustedOriginsConfig::Dynamic(Arc::new(|_| vec![]));
    let origins = get_trusted_origins_with_config(
        Some(&BaseUrlConfig::Static("http://localhost:3000".to_string())),
        None,
        Some(&dynamic_deny),
        Some(&req),
        Some(""),
    )
    .unwrap();
    assert!(!is_trusted_origin(
        "http://localhost:5000/callback",
        &origins,
        None
    ));

    // 3. Merged plugin trustedOrigins (user dynamic + plugin-a static + plugin-b dynamic)
    let merged_cfg = merge_trusted_origins(vec![
        TrustedOriginsConfig::Dynamic(Arc::new(|_| vec!["https://user-dynamic.com".to_string()])),
        TrustedOriginsConfig::Static(vec!["https://plugin-static.com".to_string()]),
        TrustedOriginsConfig::Dynamic(Arc::new(|_| vec!["https://plugin-fn.com".to_string()])),
    ]);
    let merged_origins = get_trusted_origins_with_config(
        Some(&BaseUrlConfig::Static("http://localhost:3000".to_string())),
        None,
        Some(&merged_cfg),
        None,
        Some("https://env-origin.com"),
    )
    .unwrap();

    assert!(is_trusted_origin(
        "https://user-dynamic.com",
        &merged_origins,
        None
    ));
    assert!(is_trusted_origin(
        "https://plugin-static.com",
        &merged_origins,
        None
    ));
    assert!(is_trusted_origin(
        "https://plugin-fn.com",
        &merged_origins,
        None
    ));
    assert!(is_trusted_origin(
        "https://env-origin.com",
        &merged_origins,
        None
    ));
    assert!(!is_trusted_origin(
        "https://unknown.com",
        &merged_origins,
        None
    ));
}

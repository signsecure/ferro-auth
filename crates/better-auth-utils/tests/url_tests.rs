//! Complete port of `packages/better-auth/src/utils/url.test.ts`.

use better_auth_utils::url::{
    BaseUrlConfig, BaseUrlProtocol, DynamicBaseUrlConfig, ProxyHeaderType, UrlRequestSource,
    get_base_url, get_host_from_source, get_protocol_from_source, is_dynamic_base_url_config,
    matches_host_pattern, resolve_base_url, resolve_dynamic_base_url, trim_trailing_slashes,
    validate_proxy_header,
};
use http::{HeaderMap, HeaderName, HeaderValue};

fn make_request(url: &str, headers: &[(&str, &str)]) -> UrlRequestSource {
    let mut map = HeaderMap::new();
    for &(k, v) in headers {
        map.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    UrlRequestSource::from_request(url, map)
}

#[test]
fn trim_trailing_slashes_tests() {
    assert_eq!(
        trim_trailing_slashes("https://example.com///"),
        "https://example.com"
    );
    assert_eq!(trim_trailing_slashes("///"), "");

    let value = format!("https://example.com/{}a", "/".repeat(10_000));
    assert_eq!(trim_trailing_slashes(&value), value);
}

#[test]
fn get_base_url_and_trusted_proxy_headers_validation() {
    assert_eq!(
        get_base_url(
            Some("https://example.com////"),
            Some("/auth"),
            None,
            false,
            false
        )
        .unwrap()
        .as_deref(),
        Some("https://example.com/auth")
    );

    // Reject malicious protocol
    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "example.com"),
            ("x-forwarded-proto", "javascript"),
        ],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );

    // Reject file protocol
    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "example.com"),
            ("x-forwarded-proto", "file"),
        ],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );

    // Reject path traversal
    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "../../../etc/passwd"),
            ("x-forwarded-proto", "http"),
        ],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );

    // Reject null bytes
    assert!(HeaderValue::from_str("evil.com\0.example.com").is_err());
    assert!(!validate_proxy_header(
        "evil.com\0.example.com",
        ProxyHeaderType::Host
    ));

    // Reject HTML injection
    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "<script>alert('xss')</script>"),
            ("x-forwarded-proto", "http"),
        ],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );

    // Reject empty and whitespace-only host
    for host in ["", "   "] {
        let req = make_request(
            "http://localhost:3000/test",
            &[("x-forwarded-host", host), ("x-forwarded-proto", "http")],
        );
        assert_eq!(
            get_base_url(None, Some("/auth"), Some(&req), false, true)
                .unwrap()
                .as_deref(),
            Some("http://localhost:3000/auth")
        );
    }

    // Valid hostnames, IPv4, IPv6, localhost, subdomains
    let valid_cases = [
        ("example.com:8080", "https", "https://example.com:8080/auth"),
        ("192.168.1.1", "https", "https://192.168.1.1/auth"),
        ("192.168.1.1:3000", "http", "http://192.168.1.1:3000/auth"),
        ("[2001:db8::1]", "https", "https://[2001:db8::1]/auth"),
        ("localhost", "http", "http://localhost/auth"),
        ("localhost:8080", "http", "http://localhost:8080/auth"),
        ("api.example.com", "https", "https://api.example.com/auth"),
        (
            "api.v1.staging.example.com",
            "https",
            "https://api.v1.staging.example.com/auth",
        ),
    ];
    for (host, proto, expected) in valid_cases {
        let req = make_request(
            "http://localhost:3000/test",
            &[("x-forwarded-host", host), ("x-forwarded-proto", proto)],
        );
        assert_eq!(
            get_base_url(None, Some("/auth"), Some(&req), false, true)
                .unwrap()
                .as_deref(),
            Some(expected)
        );
    }

    // Reject invalid port numbers
    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "example.com:999999"),
            ("x-forwarded-proto", "http"),
        ],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );

    // Only accept http or https protocols
    for proto in ["ftp", "ws", "wss", "data", "blob", "javascript"] {
        let req = make_request(
            "http://localhost:3000/test",
            &[
                ("x-forwarded-host", "example.com"),
                ("x-forwarded-proto", proto),
            ],
        );
        assert_eq!(
            get_base_url(None, Some("/auth"), Some(&req), false, true)
                .unwrap()
                .as_deref(),
            Some("http://localhost:3000/auth")
        );
    }

    // Ignore when trustedProxyHeaders is false
    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "evil.com"),
            ("x-forwarded-proto", "https"),
        ],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req), false, false)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );

    // Require both headers
    let req1 = make_request(
        "http://localhost:3000/test",
        &[("x-forwarded-host", "example.com")],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req1), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );
    let req2 = make_request(
        "http://localhost:3000/test",
        &[("x-forwarded-proto", "https")],
    );
    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req2), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );
}

#[test]
fn matches_host_pattern_tests() {
    assert!(matches_host_pattern("myapp.com", "myapp.com"));
    assert!(matches_host_pattern("localhost:3000", "localhost:3000"));
    assert!(matches_host_pattern("MyApp.COM", "myapp.com"));
    assert!(matches_host_pattern("myapp.com", "MyApp.COM"));
    assert!(!matches_host_pattern("evil.com", "myapp.com"));

    assert!(matches_host_pattern(
        "preview-123.vercel.app",
        "*.vercel.app"
    ));
    assert!(matches_host_pattern(
        "my-app-abc.vercel.app",
        "*.vercel.app"
    ));
    assert!(!matches_host_pattern("vercel.app", "*.vercel.app"));

    assert!(matches_host_pattern(
        "preview-123.myapp.com",
        "preview-*.myapp.com"
    ));
    assert!(matches_host_pattern(
        "preview-abc.myapp.com",
        "preview-*.myapp.com"
    ));
    assert!(!matches_host_pattern(
        "staging-123.myapp.com",
        "preview-*.myapp.com"
    ));

    assert!(matches_host_pattern(
        "api-v1-staging.myapp.com",
        "api-*-staging.myapp.com"
    ));
    assert!(matches_host_pattern(
        "api-v2-staging.myapp.com",
        "api-*-staging.myapp.com"
    ));

    assert!(matches_host_pattern("api1.myapp.com", "api?.myapp.com"));
    assert!(matches_host_pattern("api2.myapp.com", "api?.myapp.com"));
    assert!(!matches_host_pattern("api12.myapp.com", "api?.myapp.com"));

    assert!(matches_host_pattern("https://myapp.com", "myapp.com"));
    assert!(matches_host_pattern("myapp.com", "https://myapp.com"));
    assert!(matches_host_pattern("myapp.com/api/auth", "myapp.com"));

    assert!(!matches_host_pattern("", "myapp.com"));
    assert!(!matches_host_pattern("myapp.com", ""));
    assert!(!matches_host_pattern("", ""));
}

#[test]
fn get_host_and_protocol_from_source_tests() {
    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "myapp.vercel.app"),
            ("host", "localhost:3000"),
        ],
    );
    assert_eq!(
        get_host_from_source(&req, true).as_deref(),
        Some("myapp.vercel.app")
    );
    assert_eq!(
        get_host_from_source(&req, false).as_deref(),
        Some("localhost:3000")
    );

    let req = make_request("http://localhost:3000/test", &[("host", "localhost:3000")]);
    assert_eq!(
        get_host_from_source(&req, true).as_deref(),
        Some("localhost:3000")
    );

    let req = make_request("http://example.com:8080/test", &[]);
    assert_eq!(
        get_host_from_source(&req, false).as_deref(),
        Some("example.com:8080")
    );

    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "../../../etc/passwd"),
            ("host", "localhost:3000"),
        ],
    );
    assert_eq!(
        get_host_from_source(&req, true).as_deref(),
        Some("localhost:3000")
    );

    let req = make_request("http://localhost:3000/test", &[]);
    assert_eq!(
        get_protocol_from_source(&req, Some(BaseUrlProtocol::Https), false),
        "https"
    );
    assert_eq!(
        get_protocol_from_source(&req, Some(BaseUrlProtocol::Http), false),
        "http"
    );

    let req = make_request(
        "http://localhost:3000/test",
        &[("x-forwarded-proto", "https")],
    );
    assert_eq!(
        get_protocol_from_source(&req, Some(BaseUrlProtocol::Auto), true),
        "https"
    );
    assert_eq!(
        get_protocol_from_source(&req, Some(BaseUrlProtocol::Auto), false),
        "http"
    );

    let req = make_request("https://example.com/test", &[]);
    assert_eq!(
        get_protocol_from_source(&req, Some(BaseUrlProtocol::Auto), false),
        "https"
    );
    let req = make_request("http://localhost:3000/test", &[]);
    assert_eq!(
        get_protocol_from_source(&req, Some(BaseUrlProtocol::Auto), false),
        "http"
    );
}

#[test]
fn dynamic_base_url_config_and_resolution_tests() {
    let dyn_cfg = DynamicBaseUrlConfig {
        allowed_hosts: vec![
            "myapp.com".to_string(),
            "*.vercel.app".to_string(),
            "preview-*.myapp.com".to_string(),
        ],
        protocol: Some(BaseUrlProtocol::Https),
        fallback: None,
    };

    assert!(is_dynamic_base_url_config(Some(&BaseUrlConfig::Dynamic(
        dyn_cfg.clone()
    ))));
    assert!(!is_dynamic_base_url_config(Some(&BaseUrlConfig::Static(
        "https://myapp.com".to_string()
    ))));
    assert!(!is_dynamic_base_url_config(None));

    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "preview-123.vercel.app"),
            ("x-forwarded-proto", "https"),
        ],
    );
    assert_eq!(
        resolve_dynamic_base_url(&dyn_cfg, &req, "/api/auth", true).unwrap(),
        "https://preview-123.vercel.app/api/auth"
    );

    let req = make_request("http://localhost:3000/test", &[("host", "myapp.com")]);
    assert_eq!(
        resolve_dynamic_base_url(&dyn_cfg, &req, "/api/auth", false).unwrap(),
        "https://myapp.com/api/auth"
    );

    let req = make_request(
        "http://localhost:3000/test",
        &[("host", "preview-abc123.myapp.com")],
    );
    assert_eq!(
        resolve_dynamic_base_url(&dyn_cfg, &req, "/api/auth", false).unwrap(),
        "https://preview-abc123.myapp.com/api/auth"
    );

    let req = make_request("http://localhost:3000/test", &[("host", "evil.com")]);
    let err = resolve_dynamic_base_url(&dyn_cfg, &req, "/api/auth", false).unwrap_err();
    assert!(
        err.to_string()
            .contains("Host \"evil.com\" is not in the allowed hosts list")
    );

    let cfg_with_fallback = DynamicBaseUrlConfig {
        allowed_hosts: vec!["myapp.com".to_string()],
        protocol: None,
        fallback: Some("https://myapp.com".to_string()),
    };
    assert_eq!(
        resolve_dynamic_base_url(&cfg_with_fallback, &req, "/api/auth", false).unwrap(),
        "https://myapp.com/api/auth"
    );

    let req = make_request(
        "http://preview.vercel.app/test",
        &[
            ("x-forwarded-host", "myapp.com"),
            ("host", "preview.vercel.app"),
        ],
    );
    assert_eq!(
        resolve_dynamic_base_url(&dyn_cfg, &req, "/api/auth", false).unwrap(),
        "https://preview.vercel.app/api/auth"
    );

    // resolveBaseURL
    assert_eq!(
        resolve_base_url(
            Some(&BaseUrlConfig::Static("https://myapp.com".to_string())),
            "/api/auth",
            None,
            false,
            false
        )
        .unwrap()
        .as_deref(),
        Some("https://myapp.com/api/auth")
    );

    let req = make_request(
        "http://localhost:3000/test",
        &[
            ("x-forwarded-host", "preview.vercel.app"),
            ("x-forwarded-proto", "https"),
        ],
    );
    assert_eq!(
        resolve_base_url(
            Some(&BaseUrlConfig::Dynamic(DynamicBaseUrlConfig {
                allowed_hosts: vec!["myapp.com".to_string(), "*.vercel.app".to_string()],
                protocol: None,
                fallback: None,
            })),
            "/api/auth",
            Some(&req),
            false,
            true
        )
        .unwrap()
        .as_deref(),
        Some("https://preview.vercel.app/api/auth")
    );

    let req = make_request("http://example.com:3000/test", &[]);
    assert_eq!(
        resolve_base_url(None, "/api/auth", Some(&req), false, false)
            .unwrap()
            .as_deref(),
        Some("http://example.com:3000/api/auth")
    );
}

#[test]
fn duplicate_forwarded_host_and_proto_headers_are_rejected() {
    // H2: Duplicate X-Forwarded-Host headers join to "evil.com, good.com", failing validation
    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-host", HeaderValue::from_static("evil.com"));
    headers.append("x-forwarded-host", HeaderValue::from_static("good.com"));
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    headers.insert("host", HeaderValue::from_static("localhost:3000"));
    let req = UrlRequestSource::from_request("http://localhost:3000/test", headers);

    assert_eq!(
        get_base_url(None, Some("/auth"), Some(&req), false, true)
            .unwrap()
            .as_deref(),
        Some("http://localhost:3000/auth")
    );
    assert_eq!(
        get_host_from_source(&req, true).as_deref(),
        Some("localhost:3000")
    );

    // Duplicate X-Forwarded-Proto headers also join and fail validation
    let mut proto_headers = HeaderMap::new();
    proto_headers.insert("x-forwarded-host", HeaderValue::from_static("example.com"));
    proto_headers.append("x-forwarded-proto", HeaderValue::from_static("https"));
    proto_headers.append("x-forwarded-proto", HeaderValue::from_static("http"));
    let proto_req = UrlRequestSource::from_request("http://localhost:3000/test", proto_headers);
    assert_eq!(
        get_protocol_from_source(&proto_req, Some(BaseUrlProtocol::Auto), true),
        "http"
    );

    // Non-ASCII digits must not match IPv4 proxy host regex
    assert!(!validate_proxy_header("١.٢.٣.٤", ProxyHeaderType::Host));
}

//! Ported from `packages/better-auth/src/auth/trusted-origins.test.ts`.

use super::*;

#[track_caller]
fn check(cases: &[(&str, &str, bool)]) {
    for (pattern, url, trusted) in cases {
        assert_eq!(
            matches_origin_pattern(url, pattern, false),
            *trusted,
            "pattern {pattern}, url {url}"
        );
    }
}

#[test]
fn compares_the_origin_of_a_url_and_ignores_its_path() {
    check(&[
        ("https://trusted.com", "https://trusted.com", true),
        (
            "https://trusted.com",
            "https://trusted.com/some/path?q=1#f",
            true,
        ),
        ("https://trusted.com", "https://trusted.com:443/path", true),
        ("https://trusted.com", "https://TRUSTED.com/", true),
        ("https://trusted.com", "https://trusted.com:8443", false),
        ("https://trusted.com", "http://trusted.com", false),
        (
            "https://trusted.com",
            "https://trusted.com.malicious.com",
            false,
        ),
        (
            "https://trusted.com",
            "http://sub-domain.trusted.com",
            false,
        ),
        ("https://trusted.com", "https://trusted.com@evil.com", false),
        (
            "http://localhost:3000",
            "http://localhost:3000/some/path",
            true,
        ),
    ]);
}

#[test]
fn never_trusts_a_malformed_url() {
    for url in [
        "",
        "not a url",
        "trusted.com",
        "https://",
        "https://[::1",
        "http://a b",
        "malicious.com?.trusted.com",
        "?https://trusted.com",
    ] {
        // Even a pattern with the same text.
        for pattern in [
            url,
            "https://trusted.com",
            "*.trusted.com",
            "https://*",
            "*",
        ] {
            assert!(
                !matches_origin_pattern(url, pattern, true),
                "pattern {pattern}, url {url}"
            );
        }
    }
}

#[test]
fn never_trusts_script_and_data_urls() {
    for url in [
        "javascript:alert('xss')",
        "JavaScript:alert(1)",
        "data:text/html,<script>alert('xss')</script>",
        "vbscript:msgbox",
    ] {
        for pattern in ["https://trusted.com", "*.trusted.com", "https://*", "*"] {
            assert!(!matches_origin_pattern(url, pattern, true), "{url}");
        }
    }
}

#[test]
fn rejects_relative_paths_unless_allowed() {
    for url in ["/", "/dashboard", "/my-team/~settings/account"] {
        assert!(!matches_origin_pattern(url, "https://trusted.com", false));
        assert!(matches_origin_pattern(url, "https://trusted.com", true));
    }
}

#[test]
fn allows_standards_compliant_relative_urls() {
    for url in [
        "/dashboard?email=123@email.com",
        "/dashboard+page?test=123+456",
        "/~settings?next=/~account",
        "/docs/!$&'()*+,;=:@~",
        "/café#profile",
        "/search?next=/settings?tab=security",
        "/callback?next=%2Fdashboard",
        "/profile#section?tab=security",
        "/#%2f%2fevil.com",
    ] {
        assert!(matches_origin_pattern(url, "https://x.com", true), "{url}");
    }
}

#[test]
fn rejects_relative_urls_that_can_leave_the_origin() {
    for url in [
        "//evil.com",
        "///evil.com",
        "/\\evil.com",
        "/%2f/evil.com",
        "/%2F/evil.com",
        "/%5c/evil.com",
        "/%5C/evil.com",
        "/safe/%2f/evil.com",
        "/safe/%5C/evil.com",
        "/%2f/evil.com#section",
        "/\\/\\/evil.com",
        "/..%2F..%2Fevil.com",
        "/\u{0}evil.com",
        "/\u{7f}evil.com",
        "/\u{85}evil.com",
        "/\t/evil.com",
        "/\n/evil.com",
        "/\r/evil.com",
    ] {
        assert!(!matches_origin_pattern(url, "*", true), "{url:?}");
    }
}

#[test]
fn matches_wildcard_hosts_and_origins() {
    check(&[
        (
            "*.my-site.com",
            "https://sub-domain.my-site.com/callback",
            true,
        ),
        ("*.my-site.com", "http://another-sub.my-site.com", true),
        ("*.my-site.com", "https://my-site.com", false),
        ("*.my-site.com", "https://my-site.com.evil.com", false),
        ("*.my-site.com", "https://evil.com/.my-site.com", false),
        (
            "https://*.protocol-site.com",
            "https://api.protocol-site.com/x",
            true,
        ),
        (
            "https://*.protocol-site.com",
            "http://api.protocol-site.com",
            false,
        ),
        ("https://app?.example.com", "https://app1.example.com", true),
        (
            "https://app?.example.com",
            "https://app12.example.com",
            false,
        ),
        ("http://*.example.com", "http://api.app.example.com", true),
        (
            "https://**.example.com",
            "https://api.app.example.com",
            true,
        ),
    ]);
}

#[test]
fn matches_ip_wildcards_only_with_addresses() {
    check(&[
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
        ("exp://10.0.0.*:*/*", "exp://10.0.0.29:8081/--/", true),
        ("exp://172.*.*.*:*/*", "exp://203.0.113.0:8081/--/", false),
    ]);
}

#[test]
fn keeps_question_mark_restrictions_for_custom_schemes() {
    check(&[
        ("myapp://h?st/cb", "myapp://h/other", false),
        ("myapp://h?st/cb", "myapp://h/cb", false),
        ("myapp://h?st/cb", "myapp://host/cb", true),
        ("myapp://h?st/cb", "myapp://host/cb?next=/other", true),
        ("myapp://h?st/cb", "myapp://host/cb/../other", false),
        ("myapp://h?st/cb", "myapp://host@other/cb", false),
        ("myapp://host/c?b", "myapp://host/c", false),
        ("myapp://host/c?b", "myapp://host/cab", true),
        ("myapp://host/c?b", "myapp://host/c/b", false),
    ]);
}

#[test]
fn matches_custom_schemes_by_scheme_host_and_path() {
    check(&[
        ("myapp://callback", "myapp://callback.attacker.tld", false),
        (
            "myapp://callback",
            "myapp://callback.attacker.tld/path",
            false,
        ),
        ("myapp://callback", "myapp://callback", true),
        ("myapp://callback", "myapp://callback/", true),
        ("myapp://callback", "myapp://callback/path", true),
        ("myapp://callback", "myapp://callback?token=x", true),
        ("myapp://callback", "myapp://callback#frag", true),
        ("myapp://callback", "myapp://callback?#\n\n", false),
        ("myapp://callback", "otherapp://callback", false),
        ("myapp://callback", "MyApp://CALLBACK", true),
        ("myapp:/", "myapp:/", true),
        ("myapp:/", "myapp://", true),
        ("myapp:/", "myapp:/auth/callback", true),
        ("exp://", "exp://192.168.1.5:8081/--/", true),
        ("exp://", "evil://anything", false),
        ("myapp://host/cb", "myapp://host/cb", true),
        ("myapp://host/cb", "myapp://host/cb/extra", true),
        ("myapp://host/cb", "myapp://host/cbx", false),
        ("myapp://host/cb", "myapp://host/other", false),
        ("myapp://host/cb", "myapp://host/cb/../evil", false),
        ("myapp://host/cb", "myapp://host/cb/%2e%2e/evil", false),
        ("myapp://host/cb", "myapp://host/cb%2f..%2fevil", false),
    ]);
}

#[test]
fn matches_globs_by_segment() {
    for (pattern, text, matches) in [
        ("/organization/*", "/organization/create", true),
        ("/organization/*", "/organization/a/b", false),
        ("/organization/**", "/organization/a/b", true),
        ("/a.b", "/axb", false),
        ("a\\*b", "a*b", true),
        ("a\\*b", "axb", false),
    ] {
        assert_eq!(wildcard_match(pattern, text), matches, "{pattern} {text}");
    }
}

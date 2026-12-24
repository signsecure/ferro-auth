//! Complete port of `packages/core/src/utils/url.test.ts`.

use better_auth_utils::redirect_uri::{
    is_native_private_use_redirect_uri, is_reverse_domain_private_use_redirect_uri,
    validate_redirect_uri_syntax, validate_safe_url,
};
use better_auth_utils::url::{append_query_params, is_safe_url_scheme, normalize_pathname};
use url::Url;

#[test]
fn append_query_params_tests() {
    let params = [("error", "access denied")];
    assert_eq!(
        append_query_params("/login#step2", params).unwrap(),
        "/login?error=access+denied#step2"
    );
    assert_eq!(
        append_query_params("https://example.com/login?lang=ko#step2", params).unwrap(),
        "https://example.com/login?lang=ko&error=access+denied#step2"
    );
    assert_eq!(
        append_query_params("myapp://callback#step2", params).unwrap(),
        "myapp://callback?error=access+denied#step2"
    );

    let params2 = [("error", "access_denied")];
    assert_eq!(
        append_query_params("/search?q=hello%20world&next=~#results", params2).unwrap(),
        "/search?q=hello%20world&next=~&error=access_denied#results"
    );
    assert_eq!(
        append_query_params("/login?source=oauth&#retry", params2).unwrap(),
        "/login?source=oauth&error=access_denied#retry"
    );
    assert_eq!(
        append_query_params("/login#", params2).unwrap(),
        "/login?error=access_denied#"
    );
    assert_eq!(
        append_query_params("https://example.com/login#", params2).unwrap(),
        "https://example.com/login?error=access_denied#"
    );
    assert_eq!(
        append_query_params("/callback?next=\\foo#\\bar", params2).unwrap(),
        "/callback?next=\\foo&error=access_denied#\\bar"
    );
    assert_eq!(
        append_query_params("/login?#step2", Vec::<(&str, &str)>::new()).unwrap(),
        "/login?#step2"
    );

    for params in [vec![("error", "access_denied")], vec![]] {
        for input in [
            "//evil.example.com",
            "//better-auth.invalid/path",
            "/\\better-auth.invalid/path",
        ] {
            let err = append_query_params(input, params.clone()).unwrap_err();
            assert!(
                err.to_string()
                    .contains("Expected an absolute or root-relative URL")
            );
        }
    }
}

#[test]
fn is_safe_url_scheme_tests() {
    assert!(!is_safe_url_scheme("javascript:alert(1)"));
    assert!(!is_safe_url_scheme(
        "data:text/html,<script>alert(1)</script>"
    ));
    assert!(!is_safe_url_scheme("vbscript:msgbox(1)"));

    assert!(!is_safe_url_scheme("JavaScript:alert(1)"));
    assert!(!is_safe_url_scheme("JAVASCRIPT:alert(1)"));

    assert!(is_safe_url_scheme("https://example.com/callback"));
    assert!(is_safe_url_scheme("http://localhost:3000/callback"));
    assert!(is_safe_url_scheme("/dashboard"));
    assert!(is_safe_url_scheme("myapp://callback"));
}

#[test]
fn normalize_pathname_tests() {
    assert_eq!(
        normalize_pathname("http://localhost:3000/api/auth/sign-in", "/api/auth"),
        "/sign-in"
    );
    assert_eq!(
        normalize_pathname("http://localhost:3000/api/auth/sign-in", "/api/auth/"),
        "/sign-in"
    );
    assert_eq!(
        normalize_pathname("http://localhost:3000/api/auth", "/api/auth/"),
        "/"
    );
    assert_eq!(
        normalize_pathname("http://localhost:3000/sign-in/", "/"),
        "/sign-in"
    );
    assert_eq!(
        normalize_pathname("http://localhost:3000/sign-in", ""),
        "/sign-in"
    );
    assert_eq!(
        normalize_pathname("http://localhost:3000/api/authevil/x", "/api/auth"),
        "/api/authevil/x"
    );
    assert_eq!(normalize_pathname("not a url", "/api/auth"), "/");
}

#[test]
fn safe_url_schema_tests() {
    assert!(validate_safe_url("javascript:alert(1)").is_err());
    assert!(validate_safe_url("data:text/html,x").is_err());
    assert!(validate_safe_url("vbscript:x").is_err());

    assert!(validate_safe_url("http://example.com/cb").is_err());
    assert!(validate_safe_url("https://example.com/cb").is_ok());

    assert!(validate_safe_url("http://localhost:3000/cb").is_ok());
    assert!(validate_safe_url("http://127.0.0.1/cb").is_ok());

    assert!(validate_safe_url("https://example.com/cb#token").is_err());
    assert!(validate_safe_url("https://example.com/cb#").is_err());
    assert!(validate_safe_url("https://example.com/cb").is_ok());
}

#[test]
fn redirect_uri_syntax_schema_tests() {
    assert!(validate_redirect_uri_syntax("http://192.168.1.50/cb").is_ok());
    assert!(validate_redirect_uri_syntax("javascript:alert(1)").is_err());
    assert!(validate_redirect_uri_syntax("http://192.168.1.50/cb#x").is_err());
}

#[test]
fn reverse_domain_and_native_private_use_redirect_uri_tests() {
    assert!(is_reverse_domain_private_use_redirect_uri(
        &Url::parse("com.example.app:/callback").unwrap()
    ));
    assert!(!is_reverse_domain_private_use_redirect_uri(
        &Url::parse("com.example.app:callback").unwrap()
    ));
    assert!(!is_reverse_domain_private_use_redirect_uri(
        &Url::parse("com.example.app:///callback").unwrap()
    ));
    assert!(!is_reverse_domain_private_use_redirect_uri(
        &Url::parse("cursor://anysphere.cursor-mcp/oauth/callback").unwrap()
    ));

    for uri in [
        "cursor://anysphere.cursor-mcp/oauth/callback",
        "com.example.app://host/callback",
        "com.example.app:/callback",
    ] {
        assert!(
            is_native_private_use_redirect_uri(&Url::parse(uri).unwrap()),
            "should accept {uri}"
        );
    }

    for uri in [
        "cursor://anysphere.cursor-mcp",
        "cursor://anysphere.cursor-mcp?x=1",
        "myapp:/callback",
    ] {
        assert!(
            !is_native_private_use_redirect_uri(&Url::parse(uri).unwrap()),
            "should reject {uri}"
        );
    }

    for uri in [
        "https://example.com/cb",
        "file://host/callback",
        "ws://host/callback",
        "wss://host/callback",
        "blob://host/callback",
        "about://host/callback",
        "view-source://host/callback",
    ] {
        assert!(
            !is_native_private_use_redirect_uri(&Url::parse(uri).unwrap()),
            "should reject reserved scheme {uri}"
        );
    }
}

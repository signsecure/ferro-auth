//! The path of a request, which the router shares with every check that
//! depends on it.
//!
//! If each of them read the path on its own, a request could look harmless to
//! a check and still reach the endpoint the check protects.

use std::str::FromStr;

use better_auth_core::error::ApiError;
use better_auth_core::types::AuthRequest;
use better_auth_utils::normalize_pathname;
use http::StatusCode;
use http::header::HOST;
use http::uri::Authority;
use serde_json::json;
use url::Url;

/// The path of a request below the base path of the instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequestPath {
    /// What it was read from.
    source: String,
    base_path: String,
    /// The path that checks compare, without trailing slashes. It is the full
    /// path for requests outside of the base path.
    normalized: String,
    /// The path that is routed, or `None` when no endpoint can have it.
    route: Option<String>,
}

impl RequestPath {
    fn new(source: &str, base_path: &str) -> Self {
        // The host has no part in this, so that a `Host` header cannot change
        // the path.
        let url = format!("http://localhost{source}");
        let pathname = match Url::parse(&url) {
            Ok(url) if source.starts_with('/') => url.path().to_owned(),
            _ => String::new(),
        };
        let route = pathname
            .strip_prefix(base_path.trim_end_matches('/'))
            .filter(|route| route.starts_with('/') && !route.contains("//"));
        Self {
            source: source.to_owned(),
            base_path: base_path.to_owned(),
            normalized: normalize_pathname(&url, base_path),
            route: route.map(str::to_owned),
        }
    }

    /// The path of a request, as [`attach`](Self::attach) left it. It is read
    /// again only if the request got another URL since.
    pub(crate) fn of(request: &AuthRequest, base_path: &str) -> Self {
        let source = request.uri().path();
        match request.extensions().get::<Self>() {
            Some(path) if path.source == source && path.base_path == base_path => path.clone(),
            _ => Self::new(source, base_path),
        }
    }

    /// Stores the path in the request for everything that follows.
    pub(crate) fn attach(request: &mut AuthRequest, base_path: &str) {
        let path = Self::of(request, base_path);
        request.extensions_mut().insert(path);
    }

    /// The path for comparisons, such as with the disabled paths.
    pub(crate) fn normalized(&self) -> &str {
        &self.normalized
    }

    /// The path to find the endpoint with.
    pub(crate) fn route(&self) -> Option<&str> {
        self.route.as_deref()
    }
}

fn is_valid_authority(authority: &str) -> bool {
    if authority.contains('@') || Authority::from_str(authority).is_err() {
        return false;
    }
    Url::parse(&format!("http://{authority}"))
        .is_ok_and(|url| url.path() == "/" && url.query().is_none() && url.fragment().is_none())
}

/// Refuses requests whose host is malformed or ambiguous. Their URL could be
/// read in more than one way.
///
/// # Errors
///
/// Fails with `BAD_REQUEST`.
pub(crate) fn check_authority(request: &AuthRequest) -> Result<(), ApiError> {
    let mut hosts = request.headers().get_all(HOST).iter();
    let host = hosts.next().map(http::HeaderValue::to_str);
    let is_valid_header = match host {
        None | Some(Ok("")) => true,
        Some(Ok(host)) => is_valid_authority(host),
        Some(Err(_)) => false,
    };
    let authority = request.uri().authority();
    let is_valid_url = authority.is_none_or(|authority| is_valid_authority(authority.as_str()));
    if is_valid_header && is_valid_url && hosts.next().is_none() {
        return Ok(());
    }
    let body = json!({ "message": "Malformed host", "code": "BAD_REQUEST" });
    Err(ApiError::from_status(StatusCode::BAD_REQUEST, Some(body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(source: &str) -> (String, Option<String>) {
        let path = RequestPath::new(source, "/api/auth");
        (path.normalized, path.route)
    }

    fn both(path: &str) -> (String, Option<String>) {
        (path.into(), Some(path.into()))
    }

    #[test]
    fn reads_one_path_for_checks_and_routing() {
        assert_eq!(path("/api/auth/sign-in/email"), both("/sign-in/email"));
        assert_eq!(
            path("/api/auth/./sign-in/x/../email"),
            both("/sign-in/email")
        );
        assert_eq!(path("/api/auth/%2e/sign-in/email"), both("/sign-in/email"));
        assert_eq!(path("/api/auth/sign-in\\email"), both("/sign-in/email"));
        assert_eq!(path("/api/auth/sign-in%2Femail"), both("/sign-in%2Femail"));
        let (normalized, route) = path("/api/auth/ok/");
        assert_eq!((&*normalized, route.as_deref()), ("/ok", Some("/ok/")));
    }

    #[test]
    fn routes_nothing_outside_of_the_base_path() {
        for source in [
            "/api/auth",
            "/api/authentic/ok",
            "/api/auth/../ok",
            "/x/api/auth/ok",
            "/api/auth//ok",
            "//api/auth/ok",
            "*",
            "",
        ] {
            assert_eq!(path(source).1, None, "{source}");
        }
        assert_eq!(RequestPath::new("/ok", "/").route(), Some("/ok"));
    }

    #[test]
    fn reads_the_path_again_when_the_url_changes() {
        let mut request = AuthRequest::default();
        *request.uri_mut() = "/api/auth/ok".parse().unwrap();
        RequestPath::attach(&mut request, "/api/auth");
        assert_eq!(RequestPath::of(&request, "/api/auth").normalized(), "/ok");
        assert_eq!(RequestPath::of(&request, "/api").normalized(), "/auth/ok");
        *request.uri_mut() = "/api/auth/error".parse().unwrap();
        assert_eq!(
            RequestPath::of(&request, "/api/auth").normalized(),
            "/error"
        );
    }

    #[test]
    fn recognizes_malformed_hosts() {
        for host in ["localhost:3000", "example.com", "[::1]:3000", "127.0.0.1"] {
            assert!(is_valid_authority(host), "{host}");
        }
        for host in [
            "example.com/ok?",
            "example.com#",
            "example.com?x=",
            "example.com\\ok",
            "user@example.com",
            "example.com:99999",
            "example com",
            "[::1",
            ":3000",
        ] {
            assert!(!is_valid_authority(host), "{host}");
        }
    }
}

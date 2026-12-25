//! Turning what an endpoint returned into a response.

use better_auth_core::error::ApiError;
use better_auth_core::types::{AuthResponse, EndpointResponse};
use bytes::Bytes;
use http::header::{ACCESS_CONTROL_EXPOSE_HEADERS, CONTENT_TYPE, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde_json::Value;

/// Headers of requests and connections, which must not be part of a response.
const REQUEST_ONLY_HEADERS: [&str; 27] = [
    "host",
    "user-agent",
    "referer",
    "from",
    "expect",
    "authorization",
    "proxy-authorization",
    "cookie",
    "origin",
    "accept-charset",
    "accept-encoding",
    "accept-language",
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
    "if-range",
    "range",
    "max-forwards",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "upgrade",
    "trailer",
    "proxy-connection",
    "content-length",
];

/// The names in a list header.
fn names_in(headers: &HeaderMap, name: &HeaderName) -> Vec<String> {
    let lists = headers.get_all(name).iter();
    lists
        .filter_map(|list| list.to_str().ok())
        .flat_map(|list| list.split(','))
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect()
}

/// Adds headers to `target`. Cookies accumulate, exposed header names form a
/// union, and any other header replaces its earlier value.
pub(crate) fn merge_headers(target: &mut HeaderMap, source: &HeaderMap) {
    for name in source.keys() {
        if *name == SET_COOKIE {
            for value in source.get_all(name) {
                target.append(name, value.clone());
            }
        } else if *name == ACCESS_CONTROL_EXPOSE_HEADERS {
            let mut exposed = names_in(target, name);
            for header in names_in(source, name) {
                if !exposed
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(&header))
                {
                    exposed.push(header);
                }
            }
            if let Ok(value) = HeaderValue::from_str(&exposed.join(", ")) {
                target.insert(name, value);
            }
        } else {
            target.remove(name);
            for value in source.get_all(name) {
                target.append(name, value.clone());
            }
        }
    }
}

/// Like [`merge_headers`], but leaves out cookies that `target` sets to the
/// same value already.
pub(crate) fn merge_new_headers(target: &mut HeaderMap, source: &HeaderMap) {
    let mut added = source.clone();
    added.remove(SET_COOKIE);
    for cookie in source.get_all(SET_COOKIE) {
        if !target.get_all(SET_COOKIE).iter().any(|set| set == cookie) {
            added.append(SET_COOKIE, cookie.clone());
        }
    }
    merge_headers(target, &added);
}

fn without_request_headers(mut headers: HeaderMap) -> HeaderMap {
    for name in REQUEST_ONLY_HEADERS {
        headers.remove(name);
    }
    headers
}

/// An empty response with this status.
pub(crate) fn empty_response(status: StatusCode) -> AuthResponse {
    let mut response = AuthResponse::new(Bytes::new());
    *response.status_mut() = status;
    response
}

fn body_response(body: Option<&Value>, headers: HeaderMap, status: StatusCode) -> AuthResponse {
    let (content_type, bytes) = match body {
        None => ("application/json", Bytes::new()),
        Some(Value::String(text)) if text.is_empty() => ("application/json", Bytes::new()),
        Some(Value::String(text)) => ("text/plain", text.clone().into()),
        Some(value) => ("application/json", value.to_string().into()),
    };
    let mut response = AuthResponse::new(bytes);
    *response.status_mut() = status;
    *response.headers_mut() = without_request_headers(headers);
    let content_type = HeaderValue::from_static(content_type);
    response.headers_mut().insert(CONTENT_TYPE, content_type);
    response
}

/// The response for what an endpoint returned.
pub fn to_response(
    returned: EndpointResponse,
    headers: HeaderMap,
    status: Option<StatusCode>,
) -> AuthResponse {
    match returned {
        EndpointResponse::Json(body) => {
            body_response(Some(&body), headers, status.unwrap_or_default())
        }
        EndpointResponse::Response(mut response) => {
            merge_headers(response.headers_mut(), &without_request_headers(headers));
            response
        }
    }
}

/// Every header an error brings: those the call set until it failed, and its
/// own. The former already contain the latter when hooks ran after the error,
/// and may then be newer.
fn headers_of(error: &ApiError) -> HeaderMap {
    let mut headers = error.response_headers.as_deref().cloned();
    let headers = headers.get_or_insert_default();
    let mut own = (*error.headers).clone();
    for name in headers.keys() {
        if *name != SET_COOKIE && *name != ACCESS_CONTROL_EXPOSE_HEADERS {
            own.remove(name);
        }
    }
    merge_new_headers(headers, &own);
    std::mem::take(headers)
}

/// The response for an error. Without `headers` it carries those of the error,
/// including the ones that hooks and the endpoint set before it.
pub fn error_to_response(error: &ApiError, headers: Option<HeaderMap>) -> AuthResponse {
    let headers = headers.unwrap_or_else(|| headers_of(error));
    let body = error.public_body();
    body_response(body.as_deref(), headers, error.status)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(entries: &[(&'static str, &'static str)]) -> HeaderMap {
        let entries = entries.iter().map(|&(name, value)| {
            let name = HeaderName::from_static(name);
            (name, HeaderValue::from_static(value))
        });
        let mut headers = HeaderMap::new();
        entries.for_each(|(name, value)| {
            headers.append(name, value);
        });
        headers
    }

    #[test]
    fn merges_both_kinds_of_error_headers() {
        let mut error =
            ApiError::from_status(StatusCode::FORBIDDEN, None).with_headers(headers(&[
                ("set-cookie", "a=1"),
                ("set-cookie", "b=1"),
                ("x-own", "error"),
                ("x-both", "error"),
            ]));
        error.response_headers = Some(Box::new(headers(&[
            ("set-cookie", "a=0"),
            ("set-cookie", "a=1"),
            ("x-hook", "hook"),
            ("x-both", "hook"),
        ])));
        let response = error_to_response(&error, None);
        let cookies: Vec<_> = response.headers().get_all(SET_COOKIE).iter().collect();
        assert_eq!(cookies, ["a=0", "a=1", "b=1"]);
        for (name, value) in [("x-own", "error"), ("x-hook", "hook"), ("x-both", "hook")] {
            assert_eq!(response.headers()[name], value);
        }
        let response = error_to_response(&error, Some(HeaderMap::new()));
        assert!(!response.headers().contains_key(SET_COOKIE));
    }
}

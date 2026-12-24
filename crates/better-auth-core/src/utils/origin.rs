//! Matching of URLs with trusted origins.
//!
//! Ported from `packages/better-auth/src/auth/trusted-origins.ts` and
//! `packages/better-auth/src/utils/wildcard.ts`.

use std::net::Ipv4Addr;

use percent_encoding::percent_decode_str;
use regex::Regex;
use url::Url;

const RELATIVE_URL_BASE: &str = "https://better-auth.invalid";

/// The origin of a URL, or `None` for an invalid URL and for schemes without
/// origins.
pub fn origin_of(url: &str) -> Option<String> {
    let origin = Url::parse(url).ok()?.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// The host of a URL with its port, unless that is the default one.
fn host_of(url: &str) -> Option<String> {
    let url = Url::parse(url).ok()?;
    let host = url.host_str().filter(|host| !host.is_empty())?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

/// Translates a glob to a regular expression. `*` and `?` do not match
/// slashes, and `**` as a whole segment matches any number of segments.
fn wildcard_regex(pattern: &str) -> String {
    const SEPARATOR: &str = r"[/\\]";
    const WILDCARD: &str = r"[^/\\]";

    let segments: Vec<&str> = pattern.split('/').collect();
    let mut regex = String::from("^");
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() && index > 0 {
            continue;
        }
        let separator = match segments.get(index + 1) {
            None => format!("{SEPARATOR}*?"),
            Some(&"**") => String::new(),
            Some(_) => format!("{SEPARATOR}+?"),
        };
        if *segment == "**" {
            if !separator.is_empty() {
                if index > 0 {
                    regex.push_str(&separator);
                }
                regex.push_str(&format!("(?:{WILDCARD}*?{separator})*?"));
            }
            continue;
        }
        let mut chars = segment.chars();
        while let Some(char) = chars.next() {
            match char {
                '?' => regex.push_str(WILDCARD),
                '*' => {
                    regex.push_str(WILDCARD);
                    regex.push_str("*?");
                }
                char => {
                    // A backslash escapes the next character.
                    let literal = if char == '\\' {
                        chars.next()
                    } else {
                        Some(char)
                    };
                    if let Some(literal) = literal {
                        regex.push_str(&regex::escape(literal.encode_utf8(&mut [0; 4])));
                    }
                }
            }
        }
        regex.push_str(&separator);
    }
    regex.push('$');
    regex
}

/// Whether a text matches a glob pattern as a whole.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    Regex::new(&wildcard_regex(pattern)).is_ok_and(|regex| regex.is_match(text))
}

/// A wildcard host made only of digits, dots, and wildcards, such as
/// `192.168.*.*`, names an address range, so it only admits an IPv4 address. A
/// `*` would otherwise cross dots and let `192.168.attacker.com` match.
fn is_allowed_ipv4_host(pattern_authority: &str, authority: &str) -> bool {
    let host = |authority: &str| authority.split(':').next().unwrap_or_default().to_owned();
    let pattern = host(pattern_authority);
    let names_a_range = pattern.contains(|c: char| c.is_ascii_digit())
        && pattern
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '*' | '?' | '.'));
    !names_a_range || host(authority).parse::<Ipv4Addr>().is_ok()
}

/// Decodes a component, or returns `None` when the encoding is malformed.
fn decode_component(text: &str) -> Option<String> {
    let is_malformed = text.match_indices('%').any(|(index, _)| {
        !text
            .as_bytes()
            .get(index + 1..index + 3)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    });
    if is_malformed {
        return None;
    }
    let decoded = percent_decode_str(text).decode_utf8().ok()?;
    Some(decoded.into_owned())
}

/// Resolves `.` and `..` after decoding, so a pattern with a path cannot be
/// bypassed with traversal. An empty or root path becomes an empty string.
fn normalize_path(path: &str) -> String {
    let decoded = decode_component(path).unwrap_or_else(|| path.to_owned());
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        match segment {
            ".." => {
                segments.pop();
            }
            "." | "" => {}
            segment => segments.push(segment),
        }
    }
    segments
        .iter()
        .map(|segment| format!("/{segment}"))
        .collect()
}

struct CustomSchemeOrigin {
    scheme: String,
    authority: String,
    path: String,
}

/// Splits an origin with a custom scheme, such as `myapp://host/path`.
///
/// This works on the text instead of [`Url`], which would reject wildcards in
/// a pattern. In a pattern, `?` is a wildcard and does not start a query.
fn parse_custom_scheme(value: &str, is_wildcard_pattern: bool) -> Option<CustomSchemeOrigin> {
    if value.contains(char::is_control) {
        return None;
    }
    let (scheme, rest) = value
        .split_once(':')
        .filter(|(scheme, _)| !scheme.is_empty())?;
    let ends_path = |c: char| c == '#' || (c == '?' && !is_wildcard_pattern);
    let (authority, rest) = match rest.strip_prefix("//") {
        Some(rest) => {
            let end = rest
                .find(|c: char| c == '/' || ends_path(c))
                .unwrap_or(rest.len());
            rest.split_at(end)
        }
        None => ("", rest),
    };
    let path = &rest[..rest.find(ends_path).unwrap_or(rest.len())];
    Some(CustomSchemeOrigin {
        scheme: scheme.to_lowercase(),
        authority: authority.to_lowercase(),
        path: normalize_path(path),
    })
}

/// Whether a path is relative to the root in every browser and router, which
/// disagree on backslashes, control characters, and encoded separators.
fn is_safe_relative_url(url: &str) -> bool {
    if !url.starts_with('/')
        || url.starts_with("//")
        || url.contains('\\')
        || url.contains(char::is_control)
    {
        return false;
    }
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let path = path.to_ascii_lowercase();
    if path.contains("%2f") || path.contains("%5c") {
        return false;
    }
    // Check the authority once more after normalization.
    let Ok(base) = Url::parse(RELATIVE_URL_BASE) else {
        return false;
    };
    base.join(url)
        .is_ok_and(|joined| joined.origin() == base.origin())
}

/// Whether a URL belongs to an origin.
///
/// A pattern is an origin such as `https://example.com`, an origin with
/// wildcards such as `https://*.example.com`, a host with wildcards such as
/// `*.example.com`, or a custom scheme such as `myapp://`, optionally with a
/// host and path. The path of an `http` or `https` URL does not matter.
///
/// Paths such as `/dashboard` only match with `allow_relative_paths`, and only
/// when no browser would read them as another origin.
pub fn matches_origin_pattern(url: &str, pattern: &str, allow_relative_paths: bool) -> bool {
    if url.starts_with('/') {
        return allow_relative_paths && is_safe_relative_url(url);
    }
    let has_wildcard = pattern.contains(['*', '?']);
    if has_wildcard && !pattern.contains("://") {
        return host_of(url).is_some_and(|host| {
            wildcard_match(pattern, &host) && is_allowed_ipv4_host(pattern, &host)
        });
    }
    let is_web = Url::parse(url).map_or(true, |url| matches!(url.scheme(), "http" | "https"));
    if is_web {
        // An invalid URL has no origin. It is never compared as text.
        let Some(origin) = origin_of(url) else {
            return false;
        };
        if !has_wildcard {
            return pattern == origin;
        }
        let authority = |origin: &str| {
            origin
                .split_once("://")
                .map_or_else(String::new, |(_, authority)| authority.to_owned())
        };
        return wildcard_match(pattern, &origin)
            && is_allowed_ipv4_host(&authority(pattern), &authority(&origin));
    }
    matches_custom_scheme(url, pattern, has_wildcard)
}

/// A pattern matches by scheme and, when it has a host, by the exact
/// authority. One without a host trusts every host, since the scheme an app
/// registered is the trust boundary.
fn matches_custom_scheme(url: &str, pattern: &str, has_wildcard: bool) -> bool {
    let (Some(url), Some(pattern)) = (
        parse_custom_scheme(url, false),
        parse_custom_scheme(pattern, has_wildcard),
    ) else {
        return false;
    };
    if url.scheme != pattern.scheme {
        return false;
    }
    if has_wildcard {
        // User information is never part of an app origin, and a wildcard must
        // not reach past it to match the real host.
        if url.authority.contains('@') {
            return false;
        }
        let authority_matches = pattern.authority.is_empty()
            || (wildcard_match(&pattern.authority, &url.authority)
                && is_allowed_ipv4_host(&pattern.authority, &url.authority));
        let path = if url.path.is_empty() { "/" } else { &url.path };
        return authority_matches
            && (pattern.path.is_empty() || wildcard_match(&pattern.path, path));
    }
    if !pattern.authority.is_empty() && url.authority != pattern.authority {
        return false;
    }
    pattern.path.is_empty()
        || url
            .path
            .strip_prefix(&pattern.path)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

#[cfg(test)]
#[path = "origin_tests.rs"]
mod tests;

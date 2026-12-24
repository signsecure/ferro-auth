use super::{CookieAttributes, HOST_COOKIE_PREFIX, SECURE_COOKIE_PREFIX};
use crate::{
    CryptoError::{Config, InvalidCookie},
    Result,
};
use chrono::{DateTime, NaiveDateTime, Utc};
use http::{
    HeaderMap, HeaderValue, Request,
    header::{COOKIE, SET_COOKIE},
};
use indexmap::IndexMap;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use std::{borrow::Cow, fmt::Write};

const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');
pub(super) fn encode(value: &str) -> String {
    utf8_percent_encode(value, URI_COMPONENT).to_string()
}

fn decode(value: &str) -> String {
    let value = value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(value);
    if value.split('%').skip(1).any(|s| {
        s.as_bytes()
            .get(..2)
            .is_none_or(|digits| !digits.iter().all(u8::is_ascii_hexdigit))
    }) {
        return value.into();
    }
    percent_decode_str(value)
        .decode_utf8()
        .map(|s| s.into_owned())
        .unwrap_or_else(|_| value.into())
}

pub fn strip_secure_cookie_prefix(name: &str) -> &str {
    name.strip_prefix(SECURE_COOKIE_PREFIX)
        .or_else(|| name.strip_prefix(HOST_COOKIE_PREFIX))
        .unwrap_or(name)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn cookie_pairs(header: &str) -> impl Iterator<Item = (&str, &str)> {
    header.split(';').filter_map(|part| {
        let (name, value) = part.split_once('=')?;
        let name = name.trim_matches([' ', '\t']);
        let value = value.trim_matches([' ', '\t']);
        let raw = value
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(value);
        (valid_name(name)
            && raw
                .bytes()
                .all(|b| matches!(b,0x20..=0x21|0x23..=0x3a|0x3c..=0x5b|0x5d..=0x7e)))
        .then_some((name, value))
    })
}

pub fn parse_cookies(header: &str) -> IndexMap<String, String> {
    cookie_pairs(header)
        .map(|(name, value)| (name.to_owned(), decode(value)))
        .collect()
}

/// Endpoint lookups use the first occurrence, unlike the last-wins bulk parser.
pub fn get_cookie(source: &(impl CookieSource + ?Sized), name: &str) -> Option<String> {
    cookie_pairs(&source.cookie_header())
        .find(|(key, _)| *key == name)
        .map(|(_, value)| decode(value))
}

pub fn get_signed_cookie(
    source: &(impl CookieSource + ?Sized),
    name: &str,
    key: &crate::SecretKey,
) -> Option<String> {
    let signed = get_cookie(source, name)?;
    super::verify_signed_cookie_value(&signed, key).map(str::to_owned)
}

pub fn split_set_cookie_header(header: &str) -> Vec<&str> {
    split_set_cookie_bytes(header.as_bytes())
        .into_iter()
        .map(|part| std::str::from_utf8(part).expect("split at ASCII delimiters"))
        .collect()
}

pub(super) fn split_set_cookie_bytes(header: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, _) in header.iter().enumerate().filter(|(_, b)| **b == b',') {
        if header[i + 1..]
            .iter()
            .copied()
            .find(|b| matches!(b, b'=' | b';' | b','))
            == Some(b'=')
        {
            let piece = header[start..i].trim_ascii();
            if !piece.is_empty() {
                parts.push(piece)
            }
            start = i + 1;
        }
    }
    let piece = header[start..].trim_ascii();
    if !piece.is_empty() {
        parts.push(piece)
    }
    parts
}

fn date(value: &str) -> Option<DateTime<Utc>> {
    // JavaScript's new Date("0") parses the start of January 2000.
    if value == "0" {
        return DateTime::from_timestamp(946684800, 0);
    }
    let raw = value.split_once(", ").map_or(value, |(_, s)| s);
    ["%d %b %Y %T GMT", "%d-%b-%y %T GMT", "%a %b %e %T %Y"]
        .iter()
        .find_map(|fmt| NaiveDateTime::parse_from_str(raw, fmt).ok())
        .map(|t| t.and_utc())
        .or_else(|| DateTime::parse_from_rfc2822(value).ok().map(|d| d.to_utc()))
}

pub fn parse_set_cookie_header(header: &str) -> IndexMap<String, CookieAttributes> {
    let mut out = IndexMap::new();
    for part in split_set_cookie_header(header) {
        let mut parts = part.split(';').map(str::trim);
        let pair = parts.next().unwrap_or_default();
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name.is_empty() {
            continue;
        }
        let mut attrs = CookieAttributes {
            value: decode(value),
            ..Default::default()
        };
        for attribute in parts {
            let (key, value) = attribute.split_once('=').unwrap_or((attribute, ""));
            let value = value.trim();
            let text = || (!value.is_empty()).then(|| value.to_owned());
            match key.trim().to_ascii_lowercase().as_str() {
                "max-age" => attrs.max_age = crate::secret::parse_decimal_prefix(value),
                "expires" => attrs.expires = date(value),
                "domain" => attrs.domain = text(),
                "path" => attrs.path = text(),
                "secure" => attrs.secure = Some(true),
                "httponly" => attrs.http_only = Some(true),
                "samesite" => attrs.same_site = text().map(|v| v.to_ascii_lowercase()),
                "partitioned" => attrs.partitioned = Some(true),
                other => {
                    attrs.extensions.insert(other.to_string(), text());
                }
            }
        }
        out.insert(name.to_owned(), attrs);
    }
    out
}

pub fn serialize_set_cookie(name: &str, value: &str, attrs: &CookieAttributes) -> Result<String> {
    if !valid_name(name) {
        return Err(InvalidCookie);
    }
    let mut s = format!("{name}={}", encode(value));
    let lower = name.to_ascii_lowercase();
    let host = lower.starts_with("__host-");
    let secure = host
        || lower.starts_with("__secure-")
        || attrs.secure == Some(true)
        || attrs.partitioned == Some(true)
        || attrs
            .same_site
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("none"));
    if let Some(age) = attrs.max_age.filter(|n| *n >= 0) {
        if age > 34560000 {
            return Err(Config("Cookies Max-Age SHOULD NOT be greater than 400 days (34560000 seconds) in duration.".into()));
        }
        write!(s, "; Max-Age={age}").unwrap();
    }
    let mut append = |name: &str, v: Option<&str>| -> Result<()> {
        if let Some(v) = v.filter(|s| !s.is_empty()) {
            if v.contains(';') || v.chars().any(char::is_control) {
                return Err(InvalidCookie);
            }
            write!(s, "; {name}={v}").unwrap();
        }
        Ok(())
    };
    if !host {
        append("Domain", attrs.domain.as_deref())?
    }
    append(
        "Path",
        if host {
            Some("/")
        } else {
            attrs.path.as_deref()
        },
    )?;
    if let Some(expires) = attrs.expires {
        if expires.signed_duration_since(Utc::now()) > chrono::Duration::days(400) {
            return Err(Config("Cookies Expires SHOULD NOT be greater than 400 days (34560000 seconds) in the future.".into()));
        }
        write!(s, "; Expires={}", expires.format("%a, %d %b %Y %T GMT")).unwrap();
    }
    if attrs.http_only == Some(true) {
        s.push_str("; HttpOnly")
    }
    if secure {
        s.push_str("; Secure")
    }
    if let Some(site) = &attrs.same_site {
        s.push_str(match site.to_ascii_lowercase().as_str() {
            "none" => "; SameSite=None",
            "lax" => "; SameSite=Lax",
            "strict" => "; SameSite=Strict",
            _ => return Err(InvalidCookie),
        });
    }
    if attrs.partitioned == Some(true) {
        s.push_str("; Partitioned")
    }
    Ok(s)
}

pub trait CookieSource {
    fn cookie_header(&self) -> Cow<'_, str>;
}
impl CookieSource for str {
    fn cookie_header(&self) -> Cow<'_, str> {
        Cow::Borrowed(self)
    }
}
impl CookieSource for String {
    fn cookie_header(&self) -> Cow<'_, str> {
        Cow::Borrowed(self)
    }
}
impl CookieSource for HeaderMap {
    fn cookie_header(&self) -> Cow<'_, str> {
        let mut fields = self
            .get_all(COOKIE)
            .iter()
            .map(|h| String::from_utf8_lossy(h.as_bytes()));
        let mut joined = fields.next().unwrap_or_default();
        for field in fields {
            joined.to_mut().push_str("; ");
            joined.to_mut().push_str(&field);
        }
        joined
    }
}
impl<T> CookieSource for Request<T> {
    fn cookie_header(&self) -> Cow<'_, str> {
        self.headers().cookie_header()
    }
}

fn write_header(headers: &mut HeaderMap, mut updates: IndexMap<String, Option<String>>) {
    // Keep untouched fields as bytes, including opaque values and duplicate names.
    let mut value = Vec::new();
    let mut append = |pair: &[u8]| {
        if !value.is_empty() {
            value.extend_from_slice(b"; ");
        }
        value.extend_from_slice(pair);
    };
    for field in headers.get_all(COOKIE) {
        for part in field
            .as_bytes()
            .split(|&b| b == b';')
            .map(<[u8]>::trim_ascii)
        {
            let Some(end) = part.iter().position(|&b| b == b'=') else {
                continue;
            };
            let Ok(name) = std::str::from_utf8(part[..end].trim_ascii()) else {
                continue;
            };
            if !valid_name(name) {
                continue;
            }
            if let Some(update) = updates.get_mut(name) {
                if let Some(v) = update.take() {
                    append(format!("{name}={}", encode(&v)).as_bytes());
                }
            } else {
                append(part);
            }
        }
    }
    for (name, v) in updates {
        if let Some(v) = v {
            append(format!("{name}={}", encode(&v)).as_bytes());
        }
    }
    headers.insert(
        COOKIE,
        HeaderValue::from_bytes(&value).expect("valid header fields and percent-encoded updates"),
    );
}

pub fn set_request_cookie(headers: &mut HeaderMap, name: &str, value: &str) {
    if valid_name(name) {
        write_header(headers, IndexMap::from([(name.into(), Some(value.into()))]));
    }
}

pub fn apply_set_cookies<'a>(headers: &mut HeaderMap, values: impl IntoIterator<Item = &'a str>) {
    let mut pairs = IndexMap::new();
    for value in values {
        for (name, attrs) in parse_set_cookie_header(value) {
            if valid_name(&name) {
                pairs.insert(name, Some(attrs.value));
            }
        }
    }
    write_header(headers, pairs);
}

pub fn set_cookie_to_header(target: &mut HeaderMap, response: &HeaderMap) {
    if response.contains_key(SET_COOKIE) {
        apply_set_cookies(
            target,
            response
                .get_all(SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok()),
        );
    }
}

pub fn get_session_cookie(
    source: &(impl CookieSource + ?Sized),
    prefix: Option<&str>,
    name: Option<&str>,
) -> Option<String> {
    let header = source.cookie_header();
    let prefix = prefix.unwrap_or("better-auth");
    let name = name.unwrap_or("session_token");
    [".", "-"].into_iter().find_map(|sep| {
        let key = format!("{prefix}{sep}{name}");
        get_cookie(header.as_ref(), &format!("{SECURE_COOKIE_PREFIX}{key}"))
            .or_else(|| get_cookie(header.as_ref(), &key))
            .filter(|s| !s.is_empty())
    })
}

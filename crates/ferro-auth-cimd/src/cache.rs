use crate::{CimdMetadata, CimdOptions};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};
pub type CacheHeaders = BTreeMap<String, String>;
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub metadata: CimdMetadata,
    pub validated: u64,
    pub expires: u64,
    pub headers: CacheHeaders,
}
impl Entry {
    pub fn validators(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (k, name) in [
            ("etag", "if-none-match"),
            ("last-modified", "if-modified-since"),
        ] {
            if let Some(v) = self
                .headers
                .get(k)
                .filter(|s| !s.is_empty())
                .and_then(|v| v.parse().ok())
            {
                headers.insert(name, v);
            }
        }
        headers
    }
}
pub fn update_cache_headers(headers: &mut CacheHeaders, http: &HeaderMap) {
    for k in [
        "date",
        "age",
        "expires",
        "vary",
        "cache-control",
        "etag",
        "last-modified",
    ] {
        let values: Vec<_> = http
            .get_all(k)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        if k == "expires" && http.contains_key(k) && values.is_empty() {
            headers.insert(k.into(), String::new());
        } else if !values.is_empty() {
            headers.insert(k.into(), values.join(","));
        }
    }
}
fn seconds(s: &str) -> Option<u64> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>()
        .ok()
        .filter(|v| *v <= 9_007_199_254_740_991)
        .map(|v| v.saturating_mul(1000))
}
pub(crate) fn directives(headers: &CacheHeaders) -> impl Iterator<Item = String> + '_ {
    headers
        .get("cache-control")
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
}
/// Remaining freshness in milliseconds. None forbids storage, zero requires validation.
pub fn cache_ttl(h: &CacheHeaders, o: &CimdOptions, now: u64) -> Option<u64> {
    if h.get("vary")
        .is_some_and(|v| v.split(',').any(|s| s.trim() == "*"))
    {
        return None;
    }
    let mut ages = [None, None];
    let mut force = false;
    for d in directives(h) {
        let (key, v) = d.split_once('=').unwrap_or((&d, ""));
        match key.trim() {
            "no-store" | "private" => return None,
            "no-cache" => force = true,
            "max-age" | "s-maxage" => {
                let slot = &mut ages[usize::from(key.trim() == "s-maxage")];
                *slot = Some(if slot.is_some() {
                    0
                } else {
                    seconds(v.trim().trim_matches('"')).unwrap_or(0)
                });
            }
            _ => {}
        }
    }
    if force {
        return Some(0);
    }
    let date = |k: &str| {
        httpdate::parse_http_date(h.get(k)?)
            .ok()
            .map(|t| t.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64)
    };
    let sent = date("date").unwrap_or(now);
    let age = now
        .saturating_sub(sent)
        .max(h.get("age").and_then(|s| seconds(s)).unwrap_or_default());
    let origin = ages[1].or(ages[0]).or_else(|| {
        h.get("expires")
            .map(|_| date("expires").unwrap_or_default().saturating_sub(sent))
    });
    let ttl = origin.map_or(o.default_ttl.as_millis() as u64, |v| v.saturating_sub(age));
    if ttl == 0 {
        return Some(0);
    }
    Some(
        ttl.max(o.min_ttl.as_millis() as u64)
            .min(o.max_ttl.as_millis() as u64),
    )
}

//! RFC 9110 `Accept-Language` parser and BCP 47 locale matching.

use std::cmp::Ordering;
use std::collections::HashSet;

/// Maximum accepted byte length of a locale tag (after trimming).
pub const MAX_LOCALE_TAG_LEN: usize = 64;

/// Maximum accepted number of `-`/`_`-delimited subtags in a locale tag.
pub const MAX_LOCALE_SUBTAGS: usize = 8;

/// A single parsed language range and its RFC 9110 quality factor.
#[derive(Debug, Clone, PartialEq)]
pub struct AcceptLanguageEntry {
    /// Normalized lowercase BCP 47 tag (e.g. `"en-us"`, `"fr"`).
    pub locale: String,
    /// Quality value in `(0.0, 1.0]`.
    pub quality: f32,
}

/// Normalizes a locale tag for case-insensitive comparison.
///
/// Trims whitespace, converts `_` separators to `-`, and lowercases ASCII
/// characters (e.g. `"en_US"` / `"EN-us"` -> `"en-us"`).
pub fn normalize_locale(locale: &str) -> String {
    locale.trim().replace('_', "-").to_ascii_lowercase()
}

/// Validates and normalizes a locale tag, enforcing [`MAX_LOCALE_TAG_LEN`] and
/// [`MAX_LOCALE_SUBTAGS`] before allocating.
///
/// Returns `None` for empty tags, wildcard `*`, oversized tags, or tags with
/// too many subtags.
pub fn try_normalize_locale(locale: &str) -> Option<String> {
    let trimmed = locale.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.len() > MAX_LOCALE_TAG_LEN {
        return None;
    }

    let subtag_count = trimmed.bytes().filter(|&b| b == b'-' || b == b'_').count() + 1;
    if subtag_count > MAX_LOCALE_SUBTAGS {
        return None;
    }

    Some(trimmed.replace('_', "-").to_ascii_lowercase())
}

/// Lazily iterates progressively truncated borrowed prefixes of an already
/// normalized locale tag without intermediate allocations.
///
/// For example, `"zh-hans-cn"` yields `"zh-hans-cn"`, `"zh-hans"`, `"zh"`.
/// In `strict` mode, yields only `"zh-hans-cn"`.
pub fn locale_prefixes(normalized: &str, strict: bool) -> impl Iterator<Item = &str> {
    LocalePrefixes {
        next: (!normalized.is_empty() && normalized != "*").then_some(normalized),
        strict,
    }
}

struct LocalePrefixes<'a> {
    next: Option<&'a str>,
    strict: bool,
}

impl<'a> Iterator for LocalePrefixes<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.next?;
        self.next = if self.strict {
            None
        } else {
            current
                .rsplit_once('-')
                .map(|(prefix, _)| prefix)
                .filter(|prefix| !prefix.is_empty())
        };
        Some(current)
    }
}

/// Returns a locale and its progressively truncated subtag fallbacks.
///
/// For example, `"zh-Hans-CN"` yields `["zh-hans-cn", "zh-hans", "zh"]`.
/// In strict mode, only `["zh-hans-cn"]` is returned.
///
/// Tags exceeding [`MAX_LOCALE_TAG_LEN`] bytes or [`MAX_LOCALE_SUBTAGS`]
/// subtags are rejected and return an empty vector.
pub fn locale_candidates(locale: &str, strict: bool) -> Vec<String> {
    let Some(normalized) = try_normalize_locale(locale) else {
        return Vec::new();
    };
    locale_prefixes(&normalized, strict)
        .map(str::to_owned)
        .collect()
}

/// Parses a strict RFC 9110 §12.4.2 quality value matching
/// `0(\.[0-9]{1,3})?` or `1(\.0{1,3})?`.
fn parse_strict_qvalue(raw: &str) -> Option<f32> {
    let bytes = raw.as_bytes();
    match bytes {
        [b'0'] => Some(0.0),
        [b'1'] => Some(1.0),
        [b'0', b'.', rest @ ..]
            if (1..=3).contains(&rest.len()) && rest.iter().all(u8::is_ascii_digit) =>
        {
            raw.parse::<f32>().ok()
        }
        [b'1', b'.', rest @ ..]
            if (1..=3).contains(&rest.len()) && rest.iter().all(|&b| b == b'0') =>
        {
            Some(1.0)
        }
        _ => None,
    }
}

/// Parses an RFC 9110 `Accept-Language` header into entries sorted by descending
/// quality factor (`q=`), preserving client order on ties.
///
/// Entries with `q=0` (explicitly unacceptable per RFC 9110 §12.4.2), wildcard
/// `*`, empty tags, oversized tags, or invalid `q` values are skipped.
pub fn parse_accept_language_entries(header: &str) -> Vec<AcceptLanguageEntry> {
    let mut parsed: Vec<(usize, AcceptLanguageEntry)> = Vec::new();

    for (index, part) in header.split(',').enumerate() {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }

        let mut segments = trimmed.split(';');
        let Some(raw_tag) = segments.next() else {
            continue;
        };

        let Some(locale) = try_normalize_locale(raw_tag) else {
            continue;
        };

        let mut quality: f32 = 1.0;
        let mut valid_q = true;
        let mut seen_q = false;

        for param in segments {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            if let Some((key, val)) = param.split_once('=') {
                if key.trim().eq_ignore_ascii_case("q") {
                    if seen_q {
                        valid_q = false;
                        break;
                    }
                    seen_q = true;
                    match parse_strict_qvalue(val.trim()) {
                        Some(q) => quality = q,
                        None => {
                            valid_q = false;
                            break;
                        }
                    }
                }
            } else if param.eq_ignore_ascii_case("q") {
                // Bare `;q` without `=value` is malformed per RFC 9110 §12.4.2.
                valid_q = false;
                break;
            }
        }

        if !valid_q || quality <= 0.0 {
            continue;
        }

        parsed.push((index, AcceptLanguageEntry { locale, quality }));
    }

    parsed.sort_by(|(idx_a, a), (idx_b, b)| {
        b.quality
            .partial_cmp(&a.quality)
            .unwrap_or(Ordering::Equal)
            .then_with(|| idx_a.cmp(idx_b))
    });

    parsed.into_iter().map(|(_, entry)| entry).collect()
}

/// Parses an `Accept-Language` header and returns deduplicated normalized locale
/// candidates sorted by descending RFC 9110 quality factor, including subtag
/// fallbacks (e.g. `"en-US"` -> `["en-us", "en"]`).
pub fn parse_accept_language(header: &str) -> Vec<String> {
    let entries = parse_accept_language_entries(header);
    let mut seen: HashSet<String> = HashSet::new();
    let mut result: Vec<String> = Vec::new();

    for entry in entries {
        for candidate in locale_prefixes(&entry.locale, false) {
            if !seen.contains(candidate) {
                let owned = candidate.to_owned();
                seen.insert(owned.clone());
                result.push(owned);
            }
        }
    }

    result
}

/// Compares a raw locale tag against an already-normalized lowercase tag
/// without heap allocation.
fn eq_normalized(raw: &str, normalized: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.len() != normalized.len() {
        return false;
    }
    trimmed.bytes().zip(normalized.bytes()).all(|(a, b)| {
        let na = if a == b'_' {
            b'-'
        } else {
            a.to_ascii_lowercase()
        };
        na == b
    })
}

/// Matches a requested locale against the keys in `available_locales` using
/// case-insensitive comparison and (when `strict` is `false`) subtag fallback.
///
/// Returns the matching key as stored in `available_locales` (preserving its
/// original casing).
pub fn match_available_locale<'a>(
    requested: &str,
    available_locales: impl IntoIterator<Item = &'a str> + Clone,
    strict: bool,
) -> Option<&'a str> {
    let normalized = try_normalize_locale(requested)?;
    for candidate in locale_prefixes(&normalized, strict) {
        for available in available_locales.clone() {
            if eq_normalized(available, candidate) {
                return Some(available);
            }
        }
    }
    None
}

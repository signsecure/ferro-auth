//! Glob/wildcard pattern matching ported from `packages/better-auth/src/utils/wildcard.ts`.

use regex::Regex;

use crate::error::UtilsError;

/// Separator behavior for wildcard matching.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum WildcardSeparator {
    /// Default: `/` in pattern matches both `/` and `\`, and `*`/`?` do not cross them.
    #[default]
    Default,
    /// No separator: `*` and `?` match any character.
    None,
    /// Custom separator string (must not be `"\\"`).
    Custom(String),
}

/// Options for [`wildcard_match_with_options`].
#[derive(Debug, Clone, Default)]
pub struct WildcardOptions {
    pub separator: WildcardSeparator,
    pub case_insensitive: bool,
}

#[derive(Debug, Clone)]
enum MultiSepToken {
    Literal(char),
    AnyNotSepStart,
    StarNotSep,
    RequiredSep,
    OptionalSep,
    Globstar { sep_required: bool },
}

#[derive(Debug, Clone)]
struct MultiSepMatcher {
    sep: Vec<char>,
    case_insensitive: bool,
    patterns: Vec<Vec<MultiSepToken>>,
}

impl MultiSepMatcher {
    fn is_match(&self, sample: &str) -> bool {
        let sample_chars: Vec<char> = if self.case_insensitive {
            sample.to_lowercase().chars().collect()
        } else {
            sample.chars().collect()
        };
        self.patterns
            .iter()
            .any(|tokens| match_multi_sep(tokens, &self.sep, &sample_chars))
    }
}

#[derive(Debug, Clone)]
enum MatcherImpl {
    Regex(Regex),
    MultiSep(MultiSepMatcher),
}

/// Compiled wildcard matcher.
#[derive(Debug, Clone)]
pub struct WildcardMatcher {
    inner: MatcherImpl,
}

impl WildcardMatcher {
    /// Returns `true` if `sample` matches the compiled wildcard pattern(s).
    pub fn is_match(&self, sample: &str) -> bool {
        match &self.inner {
            MatcherImpl::Regex(re) => re.is_match(sample),
            MatcherImpl::MultiSep(m) => m.is_match(sample),
        }
    }
}

fn starts_with_sep(sample: &[char], pos: usize, sep: &[char]) -> bool {
    sample
        .get(pos..pos + sep.len())
        .is_some_and(|slice| slice == sep)
}

fn match_multi_sep(tokens: &[MultiSepToken], sep: &[char], sample: &[char]) -> bool {
    let m = tokens.len();
    let n = sample.len();
    let sep_len = sep.len();

    // Bottom-up 2-row DP: O(m * n) time, O(n) memory, zero recursion.
    let mut next_row = vec![false; n + 1];
    next_row[n] = true;
    let mut curr_row = vec![false; n + 1];
    let mut opt_sep_next = vec![false; n + 1];
    let mut opt_sep_curr = vec![false; n + 1];

    for ti in (0..m).rev() {
        curr_row.fill(false);

        match tokens[ti] {
            MultiSepToken::Literal(ch) => {
                for si in 0..n {
                    curr_row[si] = sample[si] == ch && next_row[si + 1];
                }
            }
            MultiSepToken::AnyNotSepStart => {
                for si in 0..n {
                    curr_row[si] = !starts_with_sep(sample, si, sep) && next_row[si + 1];
                }
            }
            MultiSepToken::StarNotSep => {
                curr_row[n] = next_row[n];
                for si in (0..n).rev() {
                    curr_row[si] =
                        next_row[si] || (!starts_with_sep(sample, si, sep) && curr_row[si + 1]);
                }
            }
            MultiSepToken::RequiredSep => {
                opt_sep_next[n] = next_row[n];
                for si in (0..n).rev() {
                    opt_sep_next[si] = next_row[si]
                        || (starts_with_sep(sample, si, sep) && opt_sep_next[si + sep_len]);
                }
                for si in 0..n {
                    curr_row[si] = starts_with_sep(sample, si, sep) && opt_sep_next[si + sep_len];
                }
            }
            MultiSepToken::OptionalSep => {
                opt_sep_next[n] = next_row[n];
                for si in (0..n).rev() {
                    opt_sep_next[si] = next_row[si]
                        || (starts_with_sep(sample, si, sep) && opt_sep_next[si + sep_len]);
                }
                curr_row.copy_from_slice(&opt_sep_next);
            }
            MultiSepToken::Globstar {
                sep_required: false,
            } => {
                curr_row[n] = next_row[n];
                for si in (0..n).rev() {
                    curr_row[si] = next_row[si] || curr_row[si + 1];
                }
            }
            MultiSepToken::Globstar { sep_required: true } => {
                curr_row[n] = next_row[n];
                opt_sep_curr[n] = curr_row[n];
                let mut nearest_sep: Option<usize> = None;
                for si in (0..n).rev() {
                    if starts_with_sep(sample, si, sep) {
                        nearest_sep = Some(si);
                    }
                    curr_row[si] = if next_row[si] {
                        true
                    } else if let Some(end) = nearest_sep {
                        opt_sep_curr[end + sep_len]
                    } else {
                        false
                    };
                    opt_sep_curr[si] = curr_row[si]
                        || (starts_with_sep(sample, si, sep) && opt_sep_curr[si + sep_len]);
                }
            }
        }

        std::mem::swap(&mut next_row, &mut curr_row);
    }

    next_row[0]
}

fn compile_multi_sep_pattern(
    pattern: &str,
    sep: &str,
    case_insensitive: bool,
) -> Vec<MultiSepToken> {
    let owned_pat;
    let owned_sep;
    let (pat, sep_str) = if case_insensitive {
        owned_pat = pattern.to_lowercase();
        owned_sep = sep.to_lowercase();
        (owned_pat.as_str(), owned_sep.as_str())
    } else {
        (pattern, sep)
    };

    let segments: Vec<&str> = pat.split(sep_str).collect();
    let mut tokens = Vec::new();

    for s in 0..segments.len() {
        let segment = segments[s];
        let next_segment = segments.get(s + 1).copied();

        if segment.is_empty() && s > 0 {
            continue;
        }

        // None = no sep, Some(true) = RequiredSep, Some(false) = OptionalSep
        let current_sep = if s == segments.len() - 1 {
            Some(false)
        } else if next_segment != Some("**") {
            Some(true)
        } else {
            None
        };

        if segment == "**" {
            if let Some(sep_required) = current_sep {
                if s != 0 {
                    tokens.push(if sep_required {
                        MultiSepToken::RequiredSep
                    } else {
                        MultiSepToken::OptionalSep
                    });
                }
                tokens.push(MultiSepToken::Globstar { sep_required });
            }
            continue;
        }

        let chars: Vec<char> = segment.chars().collect();
        let mut c = 0;
        while c < chars.len() {
            let ch = chars[c];
            if ch == '\\' {
                if c + 1 < chars.len() {
                    tokens.push(MultiSepToken::Literal(chars[c + 1]));
                    c += 2;
                    continue;
                }
            } else if ch == '?' {
                tokens.push(MultiSepToken::AnyNotSepStart);
            } else if ch == '*' {
                tokens.push(MultiSepToken::StarNotSep);
            } else {
                tokens.push(MultiSepToken::Literal(ch));
            }
            c += 1;
        }

        if let Some(sep_required) = current_sep {
            tokens.push(if sep_required {
                MultiSepToken::RequiredSep
            } else {
                MultiSepToken::OptionalSep
            });
        }
    }

    tokens
}

fn escape_regexp_char(c: char) -> String {
    match c {
        '-' | '^' | '$' | '+' | '.' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '*' | '?'
        | '\\' => format!("\\{c}"),
        _ => c.to_string(),
    }
}

fn escape_regexp_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        out.push_str(&escape_regexp_char(c));
    }
    out
}

fn is_multi_char_sep(separator: &WildcardSeparator) -> Option<&str> {
    match separator {
        WildcardSeparator::Custom(sep) if sep.chars().count() > 1 => Some(sep.as_str()),
        _ => None,
    }
}

fn transform_single(pattern: &str, separator: &WildcardSeparator) -> Result<String, UtilsError> {
    let (has_sep, separator_splitter, separator_matcher, wildcard) = match separator {
        WildcardSeparator::Default => (
            true,
            "/".to_string(),
            "[/\\\\]".to_string(),
            "[^/\\\\]".to_string(),
        ),
        WildcardSeparator::None => (false, String::new(), String::new(), ".".to_string()),
        WildcardSeparator::Custom(sep) => {
            if sep == "\\" {
                return Err(UtilsError::InvalidWildcardSeparator(
                    "\\ is not a valid separator because it is used for escaping. Try setting the separator to `Default` instead".to_string(),
                ));
            }
            if sep.is_empty() {
                (false, String::new(), String::new(), ".".to_string())
            } else {
                let escaped = escape_regexp_string(sep);
                (true, sep.clone(), escaped.clone(), format!("[^{escaped}]"))
            }
        }
    };

    let required_separator = if has_sep {
        format!("{separator_matcher}+?")
    } else {
        String::new()
    };
    let optional_separator = if has_sep {
        format!("{separator_matcher}*?")
    } else {
        String::new()
    };

    let segments: Vec<&str> = if has_sep {
        pattern.split(&separator_splitter).collect()
    } else {
        vec![pattern]
    };

    let mut result = String::new();

    for s in 0..segments.len() {
        let segment = segments[s];
        let next_segment = segments.get(s + 1).copied();

        if segment.is_empty() && s > 0 {
            continue;
        }

        let current_separator = if has_sep {
            if s == segments.len() - 1 {
                optional_separator.as_str()
            } else if next_segment != Some("**") {
                required_separator.as_str()
            } else {
                ""
            }
        } else {
            ""
        };

        if has_sep && segment == "**" {
            if !current_separator.is_empty() {
                if s != 0 {
                    result.push_str(current_separator);
                }
                result.push_str(&format!("(?:{wildcard}*?{current_separator})*?"));
            }
            continue;
        }

        let chars: Vec<char> = segment.chars().collect();
        let mut c = 0;
        while c < chars.len() {
            let ch = chars[c];
            if ch == '\\' {
                if c + 1 < chars.len() {
                    result.push_str(&escape_regexp_char(chars[c + 1]));
                    c += 2;
                    continue;
                }
            } else if ch == '?' {
                result.push_str(&wildcard);
            } else if ch == '*' {
                result.push_str(&format!("{wildcard}*?"));
            } else {
                result.push_str(&escape_regexp_char(ch));
            }
            c += 1;
        }

        result.push_str(current_separator);
    }

    Ok(result)
}

/// Compiles a single wildcard pattern with default options (`separator = Default`).
pub fn wildcard_match(pattern: &str) -> WildcardMatcher {
    wildcard_match_with_options(pattern, &WildcardOptions::default())
        .expect("default wildcard options cannot fail")
}

/// Compiles a single wildcard pattern with explicit options.
pub fn wildcard_match_with_options(
    pattern: &str,
    options: &WildcardOptions,
) -> Result<WildcardMatcher, UtilsError> {
    if let Some(sep) = is_multi_char_sep(&options.separator) {
        let sep_chars: Vec<char> = if options.case_insensitive {
            sep.to_lowercase().chars().collect()
        } else {
            sep.chars().collect()
        };
        let compiled = compile_multi_sep_pattern(pattern, sep, options.case_insensitive);
        return Ok(WildcardMatcher {
            inner: MatcherImpl::MultiSep(MultiSepMatcher {
                sep: sep_chars,
                case_insensitive: options.case_insensitive,
                patterns: vec![compiled],
            }),
        });
    }

    let body = transform_single(pattern, &options.separator)?;
    let prefix = if options.case_insensitive { "(?i)" } else { "" };
    let full = format!("{prefix}^{body}$");
    let regex = Regex::new(&full)
        .map_err(|e| UtilsError::InvalidWildcardSeparator(format!("invalid regex: {e}")))?;
    Ok(WildcardMatcher {
        inner: MatcherImpl::Regex(regex),
    })
}

/// Compiles multiple wildcard patterns (matching if ANY pattern matches).
pub fn wildcard_match_any<S: AsRef<str>>(
    patterns: &[S],
    options: &WildcardOptions,
) -> Result<WildcardMatcher, UtilsError> {
    if let Some(sep) = is_multi_char_sep(&options.separator) {
        let sep_chars: Vec<char> = if options.case_insensitive {
            sep.to_lowercase().chars().collect()
        } else {
            sep.chars().collect()
        };
        let compiled = patterns
            .iter()
            .map(|p| compile_multi_sep_pattern(p.as_ref(), sep, options.case_insensitive))
            .collect();
        return Ok(WildcardMatcher {
            inner: MatcherImpl::MultiSep(MultiSepMatcher {
                sep: sep_chars,
                case_insensitive: options.case_insensitive,
                patterns: compiled,
            }),
        });
    }

    let mut parts = Vec::with_capacity(patterns.len());
    for p in patterns {
        let body = transform_single(p.as_ref(), &options.separator)?;
        parts.push(format!("^{body}$"));
    }
    let prefix = if options.case_insensitive { "(?i)" } else { "" };
    let full = format!("{prefix}(?:{})", parts.join("|"));
    let regex = Regex::new(&full)
        .map_err(|e| UtilsError::InvalidWildcardSeparator(format!("invalid regex: {e}")))?;
    Ok(WildcardMatcher {
        inner: MatcherImpl::Regex(regex),
    })
}

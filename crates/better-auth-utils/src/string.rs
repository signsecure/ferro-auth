//! String casing and constant-time comparison helpers.
//!
//! Ported from `packages/core/src/utils/string.ts`.

/// Uppercases the first Unicode scalar value of `s`, leaving the rest unchanged.
pub fn capitalize_first_letter(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = String::with_capacity(s.len());
            for c in first.to_uppercase() {
                out.push(c);
            }
            out.push_str(chars.as_str());
            out
        }
    }
}

fn is_lower_or_digit(c: char) -> bool {
    c.is_lowercase() || c.is_ascii_digit()
}

fn is_other_letter(c: char) -> bool {
    c.is_alphabetic() && !c.is_lowercase() && !c.is_uppercase()
}

/// Splits an input string into words following the exact Unicode rules of upstream
/// `packages/core/src/utils/string.ts`:
///
/// `WORD_PATTERN = /[\p{Ll}\d]+|\p{Lu}+(?!\p{Ll})|\p{Lu}[\p{Ll}\d]+|\p{Lo}+/gu`
/// after removing ASCII and curly apostrophes (`'` and `\u{2019}`).
fn split_words(input: &str) -> Vec<String> {
    let cleaned: Vec<char> = input
        .chars()
        .filter(|&c| c != '\'' && c != '\u{2019}')
        .collect();
    let n = cleaned.len();
    let mut words = Vec::new();
    let mut i = 0;

    while i < n {
        let c = cleaned[i];
        if is_lower_or_digit(c) {
            let start = i;
            i += 1;
            while i < n && is_lower_or_digit(cleaned[i]) {
                i += 1;
            }
            words.push(cleaned[start..i].iter().collect());
        } else if c.is_uppercase() {
            // Check how many consecutive uppercase letters we have.
            let start = i;
            let mut j = i + 1;
            while j < n && cleaned[j].is_uppercase() {
                j += 1;
            }
            let upper_count = j - start;
            if upper_count == 1 {
                if j < n && cleaned[j].is_lowercase() {
                    // \p{Lu}[\p{Ll}\d]+ (only when \p{Lu}+(?!\p{Ll}) fails because next char is \p{Ll})
                    j += 1;
                    while j < n && is_lower_or_digit(cleaned[j]) {
                        j += 1;
                    }
                    words.push(cleaned[start..j].iter().collect());
                    i = j;
                } else {
                    // Single \p{Lu} not followed by \p{Ll} (matches \p{Lu}+(?!\p{Ll}) first)
                    words.push(cleaned[start..j].iter().collect());
                    i = j;
                }
            } else {
                // Multiple consecutive uppercase letters.
                // Match \p{Lu}+(?!\p{Ll}): if followed by \p{Ll}, stop one char earlier
                // so the last uppercase letter begins the next \p{Lu}[\p{Ll}\d]+ word.
                if j < n && cleaned[j].is_lowercase() {
                    words.push(cleaned[start..j - 1].iter().collect());
                    i = j - 1;
                } else {
                    words.push(cleaned[start..j].iter().collect());
                    i = j;
                }
            }
        } else if is_other_letter(c) {
            let start = i;
            i += 1;
            while i < n && is_other_letter(cleaned[i]) {
                i += 1;
            }
            words.push(cleaned[start..i].iter().collect());
        } else {
            i += 1;
        }
    }

    words
}

/// Converts a string to `snake_case`.
pub fn to_snake_case(input: &str) -> String {
    split_words(input)
        .into_iter()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join("_")
}

/// Converts a string to `kebab-case`.
pub fn to_kebab_case(input: &str) -> String {
    split_words(input)
        .into_iter()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join("-")
}

/// Converts a string to `camelCase`.
pub fn to_camel_case(input: &str) -> String {
    split_words(input)
        .into_iter()
        .enumerate()
        .map(|(i, w)| {
            if i == 0 {
                w.to_lowercase()
            } else {
                capitalize_first_letter(&w)
            }
        })
        .collect()
}

/// Converts a string to `PascalCase`.
pub fn to_pascal_case(input: &str) -> String {
    split_words(input)
        .into_iter()
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => {
                    let mut out = String::new();
                    for c in first.to_uppercase() {
                        out.push(c);
                    }
                    out.push_str(&chars.as_str().to_lowercase());
                    out
                }
            }
        })
        .collect()
}

/// Constant-time equality comparison for byte slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

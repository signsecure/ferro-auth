use crate::{CryptoError, Result};
use rand::{Rng, rngs::OsRng};

#[derive(Clone, Debug, Default)]
pub enum Alphabet {
    #[default]
    UrlSafe,
    Lowercase,
    Uppercase,
    Digits,
    Symbols,
    Alphanumeric,
    Custom(String),
}

pub fn generate_random_string(length: usize, alphabet: Alphabet) -> Result<String> {
    if length == 0 {
        return Err(CryptoError::Config(
            "Length must be a positive integer.".into(),
        ));
    }
    let chars: Vec<char> = match &alphabet {
        Alphabet::Lowercase => "abcdefghijklmnopqrstuvwxyz",
        Alphabet::Uppercase => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        Alphabet::Digits => "0123456789",
        Alphabet::Symbols => "-_",
        Alphabet::Alphanumeric => "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        Alphabet::UrlSafe => "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-_",
        Alphabet::Custom(chars) => chars,
    }
    .chars()
    .collect();
    if chars.is_empty() {
        return Err(CryptoError::Config(
            "No valid characters provided for random string generation.".into(),
        ));
    }
    let mut rng = OsRng;
    Ok((0..length)
        .map(|_| chars[rng.gen_range(0..chars.len())])
        .collect())
}
pub fn generate_id(size: Option<usize>) -> String {
    generate_random_string(
        size.filter(|n| *n > 0).unwrap_or(32),
        Alphabet::Alphanumeric,
    )
    .expect("positive length and fixed alphabet")
}

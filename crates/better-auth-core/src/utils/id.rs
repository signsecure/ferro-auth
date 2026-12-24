use rand::Rng;
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;

/// Generates a random id of `size` letters and digits, 32 by default.
pub fn generate_id(size: Option<usize>) -> String {
    // A size of zero means the default, as it does upstream.
    let size = size.filter(|size| *size > 0).unwrap_or(32);
    OsRng
        .sample_iter(Alphanumeric)
        .take(size)
        .map(char::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_alphanumeric_ids() {
        let id = generate_id(None);
        assert_eq!(id.len(), 32);
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(generate_id(Some(8)).len(), 8);
        assert_ne!(generate_id(None), id);
    }
}

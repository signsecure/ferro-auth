//! Core types, errors, database abstractions, cryptography, cookies, OAuth2, and utilities
//! for Better Auth in Rust.

pub fn crate_ready() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test() {
        assert!(crate_ready());
    }
}

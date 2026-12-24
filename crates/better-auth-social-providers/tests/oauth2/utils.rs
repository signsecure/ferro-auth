//! `utils.test.ts`

use std::sync::Arc;

use better_auth_adapters::MemoryDb;
use better_auth_core::types::{AccountOptions, AuthContext, BetterAuthOptions};
use better_auth_crypto::symmetric_encrypt;
use better_auth_social_providers::oauth2::{decrypt_oauth_token, set_token_util};

fn context(encrypt_oauth_tokens: bool) -> AuthContext {
    let options = Arc::new(BetterAuthOptions {
        secret: Some("test-secret-key-for-encryption".into()),
        account: AccountOptions {
            encrypt_oauth_tokens: Some(encrypt_oauth_tokens),
            ..Default::default()
        },
        ..Default::default()
    });
    let adapter = MemoryDb::default().adapter(options.clone()).unwrap();
    AuthContext::new(options, adapter).unwrap()
}

/// Checks that a token stored before encryption was enabled can still be used.
fn returns_as_is(token: &str) {
    assert_eq!(decrypt_oauth_token(token, &context(true)).unwrap(), token);
}

fn decrypts_own_encryption(token: &str) {
    let context = context(true);
    let encrypted = set_token_util(Some(token), &context).unwrap().unwrap();
    assert_ne!(encrypted, token);
    assert_eq!(decrypt_oauth_token(&encrypted, &context).unwrap(), token);
}

mod decrypt_oauth_token {
    use super::*;

    #[test]
    fn should_return_empty_token_as_is() {
        returns_as_is("");
    }

    #[test]
    fn should_return_token_as_is_when_encryption_is_disabled() {
        let token = "ya29.a0ARW5m7hQ_some_oauth_token";
        assert_eq!(
            super::decrypt_oauth_token(token, &context(false)).unwrap(),
            token
        );
    }

    #[test]
    fn should_decrypt_encrypted_token_when_encryption_is_enabled() {
        let context = context(true);
        let key = context.secret.0.as_str().into();
        let encrypted = symmetric_encrypt(&key, "test-access-token").unwrap();
        let decrypted = super::decrypt_oauth_token(&encrypted, &context).unwrap();
        assert_eq!(decrypted, "test-access-token");
    }

    #[test]
    fn should_handle_migration_return_unencrypted_token_as_is_when_encryption_is_enabled() {
        returns_as_is("ya29.a0ARW5m7hQ_some_oauth_token_with-dashes");
    }

    #[test]
    fn should_handle_migration_jwt_style_tokens_should_be_returned_as_is() {
        returns_as_is("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature");
    }

    #[test]
    fn should_handle_migration_token_with_odd_length_should_be_returned_as_is() {
        returns_as_is("abc");
    }
}

/// See <https://github.com/better-auth/better-auth/issues/6018>.
mod migration_scenario {
    use super::*;

    #[test]
    fn should_handle_google_oauth_token_stored_before_encryption_was_enabled() {
        returns_as_is("ya29.a0ARW5m7hQ_test-token_with.dots-and_underscores");
    }

    #[test]
    fn should_handle_refresh_token_that_was_stored_unencrypted() {
        returns_as_is("1//0gxxxxxxxxxx-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
    }

    #[test]
    fn should_still_decrypt_properly_encrypted_tokens() {
        decrypts_own_encryption("ya29.newToken_after_encryption_enabled");
    }
}

mod set_token_util {
    use super::*;

    #[test]
    fn should_return_none_as_is() {
        assert_eq!(super::set_token_util(None, &context(true)).unwrap(), None);
    }

    #[test]
    fn should_return_token_as_is_when_encryption_is_disabled() {
        let token = super::set_token_util(Some("test-token"), &context(false));
        assert_eq!(token.unwrap().as_deref(), Some("test-token"));
    }

    #[test]
    fn should_encrypt_token_when_encryption_is_enabled() {
        let token = super::set_token_util(Some("test-token"), &context(true));
        let token = token.unwrap().unwrap();
        assert_ne!(token, "test-token");
        assert!(
            token.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "{token}"
        );
        assert_eq!(token.len() % 2, 0);
    }

    #[test]
    fn should_produce_tokens_that_can_be_decrypted() {
        decrypts_own_encryption("my-secret-access-token");
    }
}

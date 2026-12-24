//! Ported from `packages/core/src/db/test/get-default-model-name.test.ts`.

use super::SchemaNames;
use crate::db::get_auth_tables;
use crate::types::{AccountOptions, BetterAuthOptions, ModelOptions, UserOptions};

fn names(options: &BetterAuthOptions, use_plural: bool) -> SchemaNames {
    SchemaNames::new(get_auth_tables(options).unwrap(), use_plural)
}

fn model(name: &str) -> ModelOptions {
    ModelOptions {
        model_name: Some(name.into()),
        ..Default::default()
    }
}

#[test]
fn returns_the_schema_key_for_a_built_in_model() {
    let names = names(&BetterAuthOptions::default(), false);
    for key in ["user", "account", "session"] {
        assert_eq!(names.get_default_model_name(key).unwrap(), key);
    }
}

#[test]
fn resolves_a_custom_model_name_back_to_its_schema_key() {
    let names = names(
        &BetterAuthOptions {
            user: UserOptions {
                model: model("users_table"),
                ..Default::default()
            },
            ..Default::default()
        },
        false,
    );
    assert_eq!(names.get_default_model_name("users_table").unwrap(), "user");
    assert_eq!(names.get_default_model_name("user").unwrap(), "user");
}

#[test]
fn handles_use_plural_by_stripping_the_trailing_s_before_lookup() {
    let names = names(&BetterAuthOptions::default(), true);
    assert_eq!(names.get_default_model_name("users").unwrap(), "user");
    assert_eq!(names.get_default_model_name("accounts").unwrap(), "account");
    assert_eq!(names.get_model_name("user").unwrap(), "users");
}

#[test]
fn fails_when_the_model_cannot_be_resolved() {
    let error = names(&BetterAuthOptions::default(), false)
        .get_default_model_name("does_not_exist")
        .unwrap_err();
    assert!(
        error
            .message
            .contains("Model \"does_not_exist\" not found in schema")
    );
}

/// `user.model_name = "account"` equals the schema key of the account model.
///
/// See <https://github.com/better-auth/better-auth/issues/8111>.
mod with_a_model_name_that_equals_another_schema_key {
    use super::*;

    fn colliding_names() -> SchemaNames {
        names(
            &BetterAuthOptions {
                user: UserOptions {
                    model: model("account"),
                    ..Default::default()
                },
                account: AccountOptions {
                    model: model("identity"),
                    ..Default::default()
                },
                ..Default::default()
            },
            false,
        )
    }

    #[test]
    fn resolves_a_schema_key_to_itself() {
        let names = colliding_names();
        assert_eq!(names.get_default_model_name("account").unwrap(), "account");
    }

    #[test]
    fn resolves_the_model_name_of_the_account_to_the_account_key() {
        let names = colliding_names();
        assert_eq!(names.get_default_model_name("identity").unwrap(), "account");
    }

    #[test]
    fn still_resolves_schema_keys_without_a_collision() {
        let names = colliding_names();
        for key in ["user", "session", "verification"] {
            assert_eq!(names.get_default_model_name(key).unwrap(), key);
        }
    }
}

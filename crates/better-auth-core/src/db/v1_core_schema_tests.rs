//! Ported from `packages/core/src/db/test/v1-core-schema.test.ts`.
//!
//! A database created by one v1 release keeps working on every later v1
//! release. That holds only while the four core tables stay exactly as they
//! are, so this file freezes their whole declaration.
//!
//! Do not edit it for the lifetime of v1. A failure here is a breaking change
//! that belongs in the next major release, not a stale test.
//!
//! Declarations are compared by their debug output, so a property added to a
//! table or field turns up here on its own. Functions print as `<function>`,
//! like `expect.any(Function)` upstream.

use super::*;
use crate::db::schema::{FieldDefault, FieldReference};
use crate::types::Callback;

type Field = DBFieldAttribute;

fn function() -> Callback<dyn Fn() -> DbValue + Send + Sync> {
    Callback(std::sync::Arc::new(|| DbValue::Null))
}

fn table<const N: usize>(name: &str, order: i32, fields: [(&str, Field); N]) -> DBTableSchema {
    DBTableSchema {
        model_name: name.into(),
        indexes: None,
        fields: fields
            .into_iter()
            .map(|(name, field)| {
                let field_name = Some(name.to_owned());
                (
                    name.to_owned(),
                    Field {
                        field_name,
                        ..field
                    },
                )
            })
            .collect(),
        order: Some(order),
        disable_migrations: None,
    }
}

fn required(field: Field) -> Field {
    Field {
        required: Some(true),
        ..field
    }
}

fn optional(field: Field) -> Field {
    Field {
        required: Some(false),
        ..field
    }
}

fn hidden(field: Field) -> Field {
    Field {
        returned: Some(false),
        ..optional(field)
    }
}

fn with_default(field: Field) -> Field {
    Field {
        default_value: Some(FieldDefault::Function(function())),
        ..field
    }
}

fn with_on_update(field: Field) -> Field {
    Field {
        on_update: Some(function()),
        ..field
    }
}

fn user_id() -> Field {
    Field {
        references: Some(FieldReference {
            model: "user".into(),
            field: "id".into(),
            on_delete: Some(OnDelete::Cascade),
        }),
        index: Some(true),
        ..required(Field::string())
    }
}

fn v1_core_schema() -> BetterAuthDBSchema {
    let string = Field::string;
    let date = Field::date;
    let sortable = |field: Field| Field {
        sortable: Some(true),
        ..field
    };
    let unique = |field: Field| Field {
        unique: Some(true),
        ..field
    };
    BetterAuthDBSchema::from([
        (
            "user".into(),
            table(
                "user",
                1,
                [
                    ("name", sortable(required(string()))),
                    ("email", unique(sortable(required(string())))),
                    (
                        "emailVerified",
                        Field {
                            default_value: Some(FieldDefault::Value(false.into())),
                            input: Some(false),
                            ..required(Field::boolean())
                        },
                    ),
                    ("image", optional(string())),
                    ("createdAt", with_default(required(date()))),
                    ("updatedAt", with_on_update(with_default(required(date())))),
                ],
            ),
        ),
        (
            "session".into(),
            table(
                "session",
                2,
                [
                    ("expiresAt", required(date())),
                    ("token", unique(required(string()))),
                    ("createdAt", with_default(required(date()))),
                    ("updatedAt", with_on_update(required(date()))),
                    ("ipAddress", optional(string())),
                    ("userAgent", optional(string())),
                    ("userId", user_id()),
                ],
            ),
        ),
        (
            "account".into(),
            table(
                "account",
                3,
                [
                    ("accountId", required(string())),
                    ("providerId", required(string())),
                    ("userId", user_id()),
                    ("accessToken", hidden(string())),
                    ("refreshToken", hidden(string())),
                    ("idToken", hidden(string())),
                    ("accessTokenExpiresAt", hidden(date())),
                    ("refreshTokenExpiresAt", hidden(date())),
                    ("scope", optional(string())),
                    ("password", hidden(string())),
                    ("createdAt", with_default(required(date()))),
                    ("updatedAt", with_on_update(required(date()))),
                ],
            ),
        ),
        (
            "verification".into(),
            table(
                "verification",
                4,
                [
                    (
                        "identifier",
                        Field {
                            index: Some(true),
                            ..required(string())
                        },
                    ),
                    ("value", required(string())),
                    ("expiresAt", required(date())),
                    ("createdAt", with_default(required(date()))),
                    ("updatedAt", with_on_update(with_default(required(date())))),
                ],
            ),
        ),
    ])
}

#[test]
fn keeps_the_core_tables_as_v1_shipped_them() {
    let tables = get_auth_tables(&BetterAuthOptions::default()).unwrap();
    assert_eq!(
        format!("{tables:#?}"),
        format!("{:#?}", v1_core_schema()),
        "The v1 core schema is frozen. A change here sends every existing v1 deployment through a data migration, so ship it in the next major release instead of updating this expectation."
    );
}

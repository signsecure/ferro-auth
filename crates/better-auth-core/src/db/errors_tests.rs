//! Ported from `packages/core/src/db/errors.test.ts`.
//!
//! Upstream also passes values that are not errors, which the signature
//! rejects. [`reads_errors_wrapped_in_the_crate_error`] covers the nearest
//! behavior.

use super::*;
use crate::error::BetterAuthError;
use crate::test_utils::CyclicError;

/// Wraps an error the way Drizzle does: the SQL is the message.
fn wrap(cause: impl StdError + Send + Sync + 'static) -> DriverError {
    DriverError::new(
        "Failed query: insert into \"user\" (\"email\") values ($1)\nparams: a@example.com",
    )
    .with_cause(cause)
}

fn coded(message: &str, code: &str) -> DriverError {
    DriverError::new(message).with_code(code)
}

#[test]
fn recognizes_a_driver_code_on_the_error_itself() {
    assert!(is_unique_violation(&coded("x", "23505")));
    assert!(is_unique_violation(&DriverError {
        number: Some(2601),
        ..coded("x", "EREQUEST")
    }));
}

#[test]
fn recognizes_a_driver_code_on_the_error_cause() {
    assert!(is_unique_violation(&wrap(coded(
        "violates constraint",
        "23505"
    ))));
}

#[test]
fn follows_a_cause_chain_of_any_length() {
    let error = (0..8).fold(coded("violates constraint", "23505"), |cause, _| {
        DriverError::new("Failed query").with_cause(cause)
    });
    assert!(is_unique_violation(&error));
}

#[test]
fn reads_the_message_of_the_innermost_error_when_it_has_no_code() {
    let error = DriverError::new("D1_ERROR: query failed")
        .with_cause(DriverError::new("UNIQUE constraint failed: user.email"));
    assert!(is_unique_violation(&error));
}

#[test]
fn reads_the_unique_key_constraint_wording() {
    assert!(is_unique_violation(&DriverError::new(
        "Violation of UNIQUE KEY constraint 'UQ_user_email'."
    )));
}

#[test]
fn does_not_read_the_message_of_a_wrapper_which_can_carry_query_params() {
    let error = DriverError::new(
        "Failed query: insert into \"user\" (\"name\") values ($1)\nparams: Duplicate unique key constraint",
    )
    .with_cause(DriverError::new("Connection terminated unexpectedly"));
    assert!(!is_unique_violation(&error));
}

#[test]
fn stops_at_the_end_of_an_unrelated_chain() {
    let error = DriverError::new("Connection reset").with_cause(
        DriverError::new("Socket closed").with_cause(DriverError::new("Connection reset")),
    );
    assert!(!is_unique_violation(&error));
}

#[test]
fn stops_on_a_cause_chain_that_refers_back_to_itself() {
    // Not even a matching message counts, since no error is the innermost one.
    for message in ["Connection reset", "UNIQUE constraint failed: user.email"] {
        assert!(!is_unique_violation(&CyclicError::new(message)));
        assert!(!is_unique_violation(&wrap(CyclicError::new(message))));
        assert!(!is_unique_violation(&Error::other(CyclicError::new(
            message
        ))));
    }
}

#[test]
fn finds_a_code_before_a_cycle() {
    let error = coded("violates constraint", "23505").with_cause(CyclicError::new("reset"));
    assert!(is_unique_violation(&wrap(error)));
}

#[test]
fn gives_up_on_an_unreasonably_long_chain() {
    let error = (0..200).fold(DriverError::new("duplicate key"), |cause, _| {
        DriverError::new("Failed query").with_cause(cause)
    });
    assert!(!is_unique_violation(&error));
}

#[test]
fn reads_errors_wrapped_in_the_crate_error() {
    let driver_error = coded("violates constraint", "23505");
    assert!(is_unique_violation(&Error::other(driver_error.clone())));
    let nested = BetterAuthError::with_cause(
        "Could not create the user",
        Error::other(driver_error).into_shared(),
    );
    assert!(is_unique_violation(&Error::from(nested)));
    assert!(!is_unique_violation(&Error::msg("Connection reset")));
}

mod driver_error_shapes {
    use super::*;

    /// `@libsql/client` on a local file: the base code outside, the extended
    /// code on the native cause.
    fn libsql_local(message: &str, extended_code: &str) -> DriverError {
        coded(
            &format!("SQLITE_CONSTRAINT: {message}"),
            "SQLITE_CONSTRAINT",
        )
        .with_cause(coded(message, extended_code))
    }

    /// `@libsql/client` on a server: the base code only, the server message on
    /// the cause.
    fn libsql_remote(message: &str, code: &str) -> DriverError {
        coded(&format!("{code}: {message}"), code).with_cause(coded(message, code))
    }

    #[track_caller]
    fn assert_unique(error: DriverError) {
        assert!(is_unique_violation(&error));
        assert!(is_unique_violation(&wrap(error)));
    }

    #[test]
    fn recognizes_libsql_local_errors_through_the_native_cause() {
        assert_unique(libsql_local(
            "UNIQUE constraint failed: user.email",
            "SQLITE_CONSTRAINT_UNIQUE",
        ));
    }

    #[test]
    fn recognizes_libsql_remote_errors_by_the_sqlite_message() {
        assert_unique(libsql_remote(
            "SQLite error: UNIQUE constraint failed: user.email",
            "SQLITE_CONSTRAINT",
        ));
    }

    #[test]
    fn recognizes_libsql_remote_errors_for_a_write_forwarded_by_a_replica() {
        let proxied = |message: &str| {
            libsql_remote(
                &format!("error executing a request on the primary: {message}"),
                "PROXY_ERROR",
            )
        };
        assert!(is_unique_violation(&proxied(
            "UNIQUE constraint failed: user.email"
        )));
        assert!(!is_unique_violation(&proxied(
            "NOT NULL constraint failed: user.name"
        )));
    }

    #[test]
    fn does_not_treat_another_libsql_constraint_failure_as_unique() {
        let message = "NOT NULL constraint failed: user.name";
        assert!(!is_unique_violation(&libsql_local(
            message,
            "SQLITE_CONSTRAINT_NOTNULL"
        )));
        assert!(!is_unique_violation(&libsql_remote(
            message,
            "SQLITE_CONSTRAINT"
        )));
    }

    #[test]
    fn recognizes_bun_sqlite_errors() {
        assert_unique(DriverError {
            name: Some("SQLiteError".into()),
            errno: Some("2067".into()),
            ..coded(
                "UNIQUE constraint failed: user.email",
                "SQLITE_CONSTRAINT_UNIQUE",
            )
        });
    }

    #[test]
    fn recognizes_neon_serverless_errors() {
        assert_unique(DriverError {
            name: Some("NeonDbError".into()),
            ..coded(
                "duplicate key value violates unique constraint \"user_email_key\"",
                "23505",
            )
        });
    }
}

mod with_a_driver_code {
    use super::*;

    #[test]
    fn does_not_read_the_message_of_a_postgres_error_with_another_code() {
        let error = coded(
            "invalid input syntax for type uuid: \"duplicate key\"",
            "22P02",
        );
        assert!(!is_unique_violation(&error));
        assert!(!is_unique_violation(&wrap(error)));
    }

    #[test]
    fn does_not_read_the_message_of_a_mysql_error_with_another_code() {
        assert!(!is_unique_violation(&DriverError {
            errno: Some("1061".into()),
            ..coded("Duplicate key name 'idx'", "ER_DUP_KEYNAME")
        }));
        // Not the SQLite primary key code it shares a number with.
        assert!(!is_unique_violation(&DriverError {
            errno: Some("1555".into()),
            ..coded(
                "You can't use locks with log tables.",
                "ER_CANT_WRITE_LOCK_LOG_TABLE"
            )
        }));
    }

    #[test]
    fn does_not_read_the_message_of_a_mongodb_error_with_another_code() {
        assert!(!is_unique_violation(
            &DriverError::new("Document failed validation: \"duplicate key\"").with_code(121)
        ));
    }

    #[test]
    fn recognizes_unique_violations_by_code_alone() {
        let shapes = [
            ("23505", None, None),
            ("ER_DUP_ENTRY", Some("1062"), None),
            ("ER_DUP_ENTRY_WITH_KEY_NAME", Some("1586"), None),
            ("ER_DUP_UNIQUE", Some("1169"), None),
            ("EREQUEST", None, Some(2627)),
            ("EREQUEST", None, Some(2601)),
            ("11000", None, None),
            ("11001", None, None),
            ("P2002", None, None),
            ("ERR_POSTGRES_SERVER_ERROR", Some("23505"), None),
            ("ERR_MYSQL_SERVER_ERROR", Some("1062"), None),
            ("SQLITE_CONSTRAINT_UNIQUE", Some("2067"), None),
            ("SQLITE_CONSTRAINT_PRIMARYKEY", Some("1555"), None),
            ("SQLITE_CONSTRAINT_ROWID", Some("2579"), None),
        ];
        for (code, errno, number) in shapes {
            let error = DriverError {
                errno: errno.map(str::to_owned),
                number,
                ..coded("write failed", code)
            };
            assert!(is_unique_violation(&error), "{error:?}");
            assert!(is_unique_violation(&wrap(error)), "{code}");
        }
    }

    #[test]
    fn recognizes_node_sqlite_failures_by_errcode() {
        let node_sqlite = |message: &str, errcode| DriverError {
            errcode: Some(errcode),
            ..coded(message, "ERR_SQLITE_ERROR")
        };
        for errcode in [2067, 1555, 2579] {
            assert!(is_unique_violation(&node_sqlite("write failed", errcode)));
        }
        assert!(!is_unique_violation(&node_sqlite(
            "NOT NULL constraint failed: user.name",
            1299
        )));
    }

    #[test]
    fn does_not_read_the_message_of_another_sqlite_failure() {
        let check = "CHECK constraint failed: name != 'duplicate key'";
        assert!(!is_unique_violation(&DriverError {
            errcode: Some(1),
            ..coded("no such column: \"duplicate key\"", "ERR_SQLITE_ERROR")
        }));
        assert!(!is_unique_violation(&DriverError {
            errcode: Some(275),
            ..coded(check, "ERR_SQLITE_ERROR")
        }));
        for code in ["SQLITE_CONSTRAINT_CHECK", "SQLITE_CONSTRAINT"] {
            assert!(!is_unique_violation(&coded(check, code)));
        }
    }

    #[test]
    fn reads_the_sqlite_wording_when_only_the_base_constraint_code_is_reported() {
        assert!(is_unique_violation(&coded(
            "UNIQUE constraint failed: user.email",
            "SQLITE_CONSTRAINT"
        )));
        // The sqlite3 package prefixes the code and sets the base errno.
        assert!(is_unique_violation(&DriverError {
            errno: Some("19".into()),
            ..coded(
                "SQLITE_CONSTRAINT: UNIQUE constraint failed: user.id",
                "SQLITE_CONSTRAINT"
            )
        }));
    }

    #[test]
    fn reads_the_message_of_an_error_without_a_code_or_cause() {
        for message in [
            "D1_ERROR: UNIQUE constraint failed: user.email: SQLITE_CONSTRAINT",
            // PlanetScale keeps the MySQL errno in the message only.
            "target: db.-.primary: vttablet: Duplicate entry 'a' for key 'user.email' (errno 1062) (sqlstate 23000)",
        ] {
            assert!(is_unique_violation(&DriverError::new(message)));
        }
    }
}

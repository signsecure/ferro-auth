//! Ported from `packages/core/src/db/secondary-storage-errors.test.ts`.
//!
//! Many upstream cases cover JavaScript objects that hide a secret or cannot be
//! rewritten: class instances, maps, symbols, getters, `toJSON`, revoked
//! proxies, and frozen errors. Their counterpart is an error of a foreign type,
//! which only exposes its display and debug output. The cases about the wrapper
//! being a proxy (spies, property descriptors, freezing) have none.

use std::sync::Mutex;

use serde_json::json;

use super::*;
use crate::test_utils::{CyclicError, NullStorage};

const TOKEN: &str = "secret-session-token";

type Fail = dyn Fn(&[&str]) -> Error + Send + Sync;

/// A storage that fails every call.
struct Failing(Box<Fail>);

#[async_trait]
impl SecondaryStorage for Failing {
    async fn get(&self, key: &str) -> Result<Option<String>> {
        Err((self.0)(&[key]))
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<String>> {
        Err((self.0)(&[key]))
    }

    async fn increment(&self, key: &str, _ttl: u64) -> Result<u64> {
        Err((self.0)(&[key]))
    }

    async fn set(&self, key: &str, value: &str, _ttl: Option<u64>) -> Result<()> {
        Err((self.0)(&[key, value]))
    }

    async fn delete(&self, key: &str) -> Result<()> {
        Err((self.0)(&[key]))
    }
}

fn storage<E: Into<Error>>(
    fail: impl Fn(&[&str]) -> E + Send + Sync + 'static,
) -> Arc<dyn SecondaryStorage> {
    redact_secondary_storage_errors(Arc::new(Failing(Box::new(move |args| fail(args).into()))))
}

/// The error of reading [`TOKEN`] from a storage that fails with `error`.
async fn read_error(error: impl Into<Error>) -> Error {
    let error = Mutex::new(Some(error.into()));
    let storage = storage(move |_| error.lock().unwrap().take().unwrap());
    storage.get(TOKEN).await.unwrap_err()
}

fn storage_error(error: &Error) -> &SecondaryStorageError {
    match error {
        Error::SecondaryStorage(error) => error,
        _ => panic!("not a storage error: {error:?}"),
    }
}

fn address(error: &Error) -> *const SecondaryStorageError {
    storage_error(error)
}

/// Redis clients attach the failed command, including its key, to errors.
fn reply_error<'a>(name: &str, args: impl IntoIterator<Item = &'a str>) -> SecondaryStorageError {
    SecondaryStorageError::new("READONLY You can't write against a read only replica.")
        .with_name("ReplyError")
        .with_command(name, args)
}

fn args(error: &Error) -> &[CommandArg] {
    &storage_error(error).command.as_ref().unwrap().args
}

#[derive(Debug)]
struct Foreign {
    message: String,
    #[allow(dead_code)] // Read by its debug output.
    details: Vec<(String, String)>,
    source: Option<Box<Foreign>>,
}

impl fmt::Display for Foreign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Foreign {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_ref().map(|source| source as _)
    }
}

fn foreign(message: impl Into<String>) -> Foreign {
    Foreign {
        message: message.into(),
        details: Vec::new(),
        source: None,
    }
}

#[tokio::test]
async fn removes_the_key_from_every_operation_and_keeps_the_command_name() {
    let storage_for = |name: &'static str| {
        storage(move |args| {
            let key = format!("ferro-auth:{}", args[0]);
            reply_error(
                name,
                std::iter::once(key.as_str()).chain(args[1..].iter().copied()),
            )
        })
    };
    let value = format!(r#"{{"token":"{TOKEN}"}}"#);
    let errors = [
        ("get", storage_for("get").get(TOKEN).await.unwrap_err()),
        (
            "getAndDelete",
            storage_for("getAndDelete")
                .get_and_delete(TOKEN)
                .await
                .unwrap_err(),
        ),
        (
            "increment",
            storage_for("increment")
                .increment(TOKEN, 60)
                .await
                .unwrap_err(),
        ),
        (
            "set",
            storage_for("set")
                .set(TOKEN, &value, Some(60))
                .await
                .unwrap_err(),
        ),
        (
            "delete",
            storage_for("delete").delete(TOKEN).await.unwrap_err(),
        ),
    ];
    for (name, error) in errors {
        let details = storage_error(&error);
        assert_eq!(details.name, "ReplyError");
        assert_eq!(
            details.message,
            "READONLY You can't write against a read only replica."
        );
        assert_eq!(details.command.as_ref().unwrap().name, name);
        assert_eq!(args(&error)[0], "ferro-auth:[redacted]".into());
        assert!(!format!("{error:?}").contains(TOKEN), "{name}");
    }
}

#[tokio::test]
async fn returns_the_same_error_with_the_key_removed_from_nested_causes() {
    let original = Error::from(
        SecondaryStorageError::new("connection lost")
            .with_cause(reply_error("get", [format!("ferro-auth:{TOKEN}").as_str()])),
    );
    let original_address = address(&original);
    let error = read_error(original).await;
    assert!(std::ptr::eq(address(&error), original_address));
    assert!(!format!("{error:?}").contains(TOKEN));
    let cause = storage_error(&error).cause.as_ref().unwrap();
    assert_eq!(args(cause), ["ferro-auth:[redacted]".into()]);
}

/// Clients send keys as bytes when a key prefix is binary.
#[tokio::test]
async fn removes_a_key_carried_as_bytes() {
    let mut original = reply_error("get", []);
    original.command.as_mut().unwrap().args =
        vec![CommandArg::Bytes(format!("prefix:{TOKEN}").into_bytes())];
    let error = read_error(original).await;
    assert_eq!(args(&error), ["prefix:[redacted]".into()]);
}

#[tokio::test]
async fn removes_a_url_encoded_key_from_the_message() {
    let storage = storage(|args| {
        let path = utf8_percent_encode(args[0], URI_COMPONENT);
        SecondaryStorageError::new(format!("GET /get/{path} failed"))
    });
    let error = storage
        .get("verification:user@example.com")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "GET /get/[redacted] failed");
}

#[tokio::test]
async fn replaces_an_error_nested_deeper_than_it_inspects() {
    let mut nested = reply_error("get", [TOKEN]);
    for _ in 0..20 {
        nested = SecondaryStorageError::new("wrapped").with_cause(nested);
    }
    let original = Error::from(nested);
    let _keeps_the_address_taken = original.clone();
    let original_address = address(&original);
    let error = read_error(original).await;
    assert!(!std::ptr::eq(address(&error), original_address));
    assert_eq!(error.to_string(), "wrapped");
    assert!(!format!("{error:?}").contains(TOKEN));
}

/// The counterpart of a frozen error.
#[tokio::test]
async fn copies_an_error_the_storage_still_holds() {
    let original = Error::from(
        SecondaryStorageError::new(format!("ERR command was: {TOKEN}")).with_name("SharedError"),
    );
    let error = read_error(original.clone()).await;
    assert!(!error.ptr_eq(&original));
    assert_eq!(storage_error(&error).name, "SharedError");
    assert_eq!(error.to_string(), "ERR command was: [redacted]");
    assert!(original.to_string().contains(TOKEN));
}

#[tokio::test]
async fn keeps_results() {
    let storage = redact_secondary_storage_errors(Arc::new(NullStorage));
    assert_eq!(storage.get("key").await.unwrap(), None);
    assert_eq!(storage.get_and_delete("key").await.unwrap(), None);
    assert_eq!(storage.increment("key", 1).await.unwrap(), 1);
    storage.set("key", "value", None).await.unwrap();
    storage.delete("key").await.unwrap();
}

#[test]
fn wraps_a_storage_only_once() {
    let wrapped = redact_secondary_storage_errors(Arc::new(NullStorage));
    let again = redact_secondary_storage_errors(wrapped.clone());
    assert!(Arc::ptr_eq(&wrapped, &again));
}

#[test]
fn returns_the_same_wrapper_for_the_same_storage() {
    let storage: Arc<dyn SecondaryStorage> = Arc::new(NullStorage);
    let wrapped = redact_secondary_storage_errors(storage.clone());
    assert!(Arc::ptr_eq(
        &wrapped,
        &redact_secondary_storage_errors(storage)
    ));
    let other = redact_secondary_storage_errors(Arc::new(NullStorage));
    assert!(!Arc::ptr_eq(&wrapped, &other));
}

#[test]
fn shows_the_storage_in_debug_output() {
    let wrapped = redact_secondary_storage_errors(Arc::new(NullStorage));
    assert!(format!("{wrapped:?}").contains("NullStorage"));
}

mod errors_it_cannot_rewrite {
    use super::*;

    #[tokio::test]
    async fn replaces_a_foreign_error_that_displays_a_secret() {
        let error = read_error(Error::other(foreign(format!("GET {TOKEN} failed")))).await;
        assert_eq!(error.to_string(), "GET [redacted] failed");
        assert!(!format!("{error:?}").contains(TOKEN));
    }

    #[tokio::test]
    async fn replaces_a_foreign_error_that_holds_a_secret() {
        let error = read_error(Error::other(Foreign {
            details: vec![("key".into(), TOKEN.into())],
            ..foreign("ERR")
        }))
        .await;
        assert_eq!(error.to_string(), "ERR");
        assert!(!format!("{error:?}").contains(TOKEN));
    }

    #[tokio::test]
    async fn redacts_the_sources_of_a_foreign_error() {
        let error = read_error(Error::other(Foreign {
            source: Some(Box::new(foreign(format!("no reply for {TOKEN}")))),
            ..foreign("ERR")
        }))
        .await;
        let cause = std::error::Error::source(&error).unwrap();
        assert_eq!(cause.to_string(), "no reply for [redacted]");
        assert!(!format!("{error:?}").contains(TOKEN));
    }

    #[tokio::test]
    async fn redacts_a_foreign_cause() {
        let original = SecondaryStorageError::new("ERR")
            .with_property("code", "EFAIL")
            .with_cause(Error::other(foreign(format!("GET {TOKEN} failed"))));
        let error = read_error(original).await;
        let error = storage_error(&error);
        assert_eq!(error.properties["code"], "EFAIL");
        let cause = error.cause.as_ref().unwrap();
        assert_eq!(cause.to_string(), "GET [redacted] failed");
    }

    #[tokio::test]
    async fn returns_a_foreign_error_without_secrets_as_is() {
        let original = Error::other(foreign("READONLY You can't write"));
        assert!(read_error(original.clone()).await.ptr_eq(&original));
    }

    /// More values than the check reads.
    fn large_cache() -> Value {
        (0..50_000)
            .map(|index| (format!("key-{index}"), json!(format!("value-{index}"))))
            .collect::<serde_json::Map<_, _>>()
            .into()
    }

    #[tokio::test]
    async fn keeps_diagnostics_on_the_replacement_error() {
        let cause = Error::other(foreign("socket closed"));
        let original = SecondaryStorageError::new(format!("connect failed for {TOKEN}"))
            .with_name("ReplyError")
            .with_property("code", "ECONNRESET")
            .with_property("errno", -104)
            .with_property("client", json!({ "cache": large_cache() }))
            .with_command("get", [TOKEN])
            .with_cause(cause.clone());
        let error = read_error(original).await;
        let error = storage_error(&error);
        assert_eq!(error.name, "ReplyError");
        assert_eq!(error.message, "connect failed for [redacted]");
        assert_eq!(error.properties["code"], "ECONNRESET");
        assert_eq!(error.properties["errno"], -104);
        assert!(!error.properties.contains_key("client"));
        let command = error.command.as_ref().unwrap();
        assert_eq!((command.name.as_str(), &command.args[..]), ("get", &[][..]));
        assert!(error.cause.as_ref().unwrap().ptr_eq(&cause));
    }

    #[tokio::test]
    async fn redacts_the_name_of_an_error() {
        let original = SecondaryStorageError::new("ERR").with_name(format!("Error for {TOKEN}"));
        let error = read_error(original).await;
        assert_eq!(storage_error(&error).name, "Error for [redacted]");
    }

    #[tokio::test]
    async fn keeps_an_error_whose_only_deep_nesting_holds_no_secret() {
        let mut details = json!({ "reason": "validation failed" });
        for _ in 0..20 {
            details = json!({ "details": details });
        }
        let original = Error::from(
            SecondaryStorageError::new(format!("failed for {TOKEN}"))
                .with_property("code", "EVALIDATION")
                .with_property("response", details.clone()),
        );
        let original_address = address(&original);
        let error = read_error(original).await;
        assert!(std::ptr::eq(address(&error), original_address));
        assert_eq!(error.to_string(), "failed for [redacted]");
        assert_eq!(storage_error(&error).properties["response"], details);
    }

    #[tokio::test]
    async fn drops_a_secret_in_deeply_nested_details() {
        let mut details = json!({ "key": TOKEN });
        for _ in 0..20 {
            details = json!({ "details": details });
        }
        let original = SecondaryStorageError::new("ERR").with_property("response", details);
        let error = read_error(original).await;
        assert!(storage_error(&error).properties.is_empty());
    }

    #[tokio::test]
    async fn drops_a_property_named_after_a_secret() {
        let original = SecondaryStorageError::new("ERR")
            .with_property("code", "EFAIL")
            .with_property(TOKEN, "pending");
        let error = read_error(original).await;
        let properties = &storage_error(&error).properties;
        assert_eq!(properties.keys().collect::<Vec<_>>(), ["code"]);
    }

    #[tokio::test]
    async fn falls_back_to_a_generic_error_when_the_replacement_is_too_large() {
        let original =
            SecondaryStorageError::new("x".repeat(MAX_SCANNED_BYTES + 1)).with_name("ReplyError");
        let error = read_error(original).await;
        assert_eq!(storage_error(&error).name, "ReplyError");
        assert_eq!(error.to_string(), "Secondary storage operation failed");
    }

    /// What a badly behaved error does when it is read.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Misbehavior {
        Panic,
        Fail,
        /// Writes until it is stopped.
        Endless,
    }

    impl Misbehavior {
        fn write(self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Panic => panic!("formatter failed"),
                Self::Fail => Err(fmt::Error),
                Self::Endless => loop {
                    f.write_str("more and more text ")?;
                },
            }
        }
    }

    /// An error that misbehaves in one of its methods.
    #[derive(Default)]
    struct Misbehaving {
        display: Option<Misbehavior>,
        debug: Option<Misbehavior>,
        source_panics: bool,
    }

    impl fmt::Display for Misbehaving {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.display {
                Some(misbehavior) => misbehavior.write(f),
                None => write!(f, "GET {TOKEN} failed"),
            }
        }
    }

    impl fmt::Debug for Misbehaving {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self.debug {
                Some(misbehavior) => misbehavior.write(f),
                None => f.write_str("Misbehaving"),
            }
        }
    }

    impl std::error::Error for Misbehaving {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            assert!(!self.source_panics, "source failed");
            None
        }
    }

    #[tokio::test]
    async fn survives_an_error_whose_display_misbehaves() {
        use Misbehavior::{Endless, Fail, Panic};
        for misbehavior in [Panic, Fail, Endless] {
            let display = Misbehaving {
                display: Some(misbehavior),
                ..Default::default()
            };
            let error = read_error(Error::other(display)).await;
            assert_eq!(error.to_string(), FALLBACK_MESSAGE, "{misbehavior:?}");
            assert!(!format!("{error:?}").contains(TOKEN));
        }
    }

    #[tokio::test]
    async fn survives_an_error_whose_debug_output_misbehaves() {
        use Misbehavior::{Endless, Fail, Panic};
        for misbehavior in [Panic, Fail, Endless] {
            let debug = Misbehaving {
                debug: Some(misbehavior),
                ..Default::default()
            };
            let error = read_error(Error::other(debug)).await;
            assert_eq!(error.to_string(), "GET [redacted] failed");
            assert!(matches!(error, Error::SecondaryStorage(_)));
        }
    }

    #[tokio::test]
    async fn survives_an_error_whose_source_panics() {
        let source_panics = || Misbehaving {
            source_panics: true,
            ..Default::default()
        };
        let error = read_error(Error::other(source_panics())).await;
        assert_eq!(error.to_string(), "GET [redacted] failed");
        assert!(storage_error(&error).cause.is_none());

        // The details of the error around it are kept.
        let original = SecondaryStorageError::new("ERR")
            .with_property("code", "EFAIL")
            .with_cause(Error::other(source_panics()));
        let error = read_error(original).await;
        let error = storage_error(&error);
        assert_eq!(error.properties["code"], "EFAIL");
        let cause = error.cause.as_ref().unwrap();
        assert_eq!(cause.to_string(), "GET [redacted] failed");
    }

    #[tokio::test]
    async fn survives_an_error_that_is_its_own_source() {
        let error = read_error(Error::other(CyclicError::new(format!("GET {TOKEN}")))).await;
        assert_eq!(error.to_string(), "GET [redacted]");
        assert!(!format!("{error:?}").contains(TOKEN));

        let original = Error::other(CyclicError::new("socket closed"));
        assert!(read_error(original.clone()).await.ptr_eq(&original));
    }

    #[test]
    fn stops_before_queueing_more_values_than_it_reads() {
        let secrets = Secrets::new(&[TOKEN]);
        let check = |value: &Value| {
            let mut check = SecretCheck {
                secrets: &secrets,
                values: 0,
                bytes: 0,
            };
            // The number of strings that were read, next to the result.
            (check.value(value), check.bytes)
        };
        let list = |length| Value::from(vec!["x"; length]);
        let object = |length| -> Value {
            (0..length)
                .map(|index| (index.to_string(), json!("x")))
                .collect::<serde_json::Map<_, _>>()
                .into()
        };
        assert_eq!(check(&list(MAX_SCANNED_VALUES + 1)), (true, 0));
        assert_eq!(check(&object(MAX_SCANNED_VALUES + 1)), (true, 0));
        // The budget covers all containers together.
        let nested = Value::from(vec![list(MAX_SCANNED_VALUES / 2); 3]);
        assert!(check(&nested).0);
        assert_eq!(check(&list(100)), (false, 100));
        assert!(!check(&object(100)).0);
        // Keys count towards the size.
        let key = "k".repeat(MAX_SCANNED_BYTES);
        assert!(check(&json!({ key: "x" })).0);
    }

    #[test]
    fn does_not_rewrite_oversized_objects() {
        let secrets = Secrets::new(&[TOKEN]);
        let mut value = large_cache();
        value["token"] = TOKEN.into();
        let original = value.clone();
        secrets.rewrite_value(&mut value, 0);
        // The check that follows drops it.
        assert_eq!(value, original);
    }

    #[tokio::test]
    async fn bounds_the_check_by_the_number_of_values() {
        let original = SecondaryStorageError::new("ERR")
            .with_property("code", "EBUSY")
            .with_property("client", json!({ "cache": large_cache() }));
        let error = read_error(original).await;
        assert_eq!(error.to_string(), "ERR");
        let properties = &storage_error(&error).properties;
        assert_eq!(properties.keys().collect::<Vec<_>>(), ["code"]);
    }
}

mod short_arguments {
    use super::*;

    #[tokio::test]
    async fn leaves_unrelated_text_alone_while_redacting_a_short_value() {
        let storage = storage(|args| {
            SecondaryStorageError::new("connect ECONNREFUSED 127.0.0.1:6379")
                .with_property("address", "127.0.0.1")
                .with_command("set", args.iter().copied())
        });
        let error = storage.set("k", "1", None).await.unwrap_err();
        assert_eq!(error.to_string(), "connect ECONNREFUSED 127.0.0.1:6379");
        assert_eq!(storage_error(&error).properties["address"], "127.0.0.1");
        assert_eq!(args(&error), ["[redacted]".into(), "[redacted]".into()]);
    }

    #[tokio::test]
    async fn redacts_a_short_key_in_its_url_encoded_form() {
        let storage = storage(|args| {
            let path = utf8_percent_encode(args[0], URI_COMPONENT).to_string();
            SecondaryStorageError::new("ERR").with_property("path", path)
        });
        let error = storage.get("a b/c").await.unwrap_err();
        assert_eq!(storage_error(&error).properties["path"], "[redacted]");
    }

    #[tokio::test]
    async fn redacts_a_short_value_quoted_inside_a_json_encoded_command() {
        let storage = storage(|args| {
            let command = json!(["set", args[0], args[1]]);
            SecondaryStorageError::new(format!("ERR limit, command was: {command}"))
        });
        let error = storage
            .set("otp:user@example.com", "123456", None)
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            r#"ERR limit, command was: ["set","[redacted]",[redacted]]"#
        );
    }
}

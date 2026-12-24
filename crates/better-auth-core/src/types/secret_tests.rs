//! Ported from the secret tests of
//! `packages/better-auth/src/context/create-context.test.ts`.

use std::sync::{Arc, Mutex};

use super::*;
use crate::env::LoggerOptions;

const STRONG: &str = "Zq8vN2xK7mR4tW9yB3cF6hJ1pL5sD0gA";
const OTHER: &str = "Hu5kP9wE2rT7yI4oA1sD6fG3jL8zX0cV";

fn secret(version: u64, value: &str) -> VersionedSecret {
    VersionedSecret {
        version,
        value: value.into(),
    }
}

/// Resolves the secret and returns the logged warnings next to it.
fn resolve(
    options: &BetterAuthOptions,
    env: &[(&str, &str)],
) -> (Result<(String, Option<SecretConfig>)>, Vec<String>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let recorded = lines.clone();
    let logger = Logger::new(LoggerOptions {
        log: Some(Arc::new(move |_, message, _| {
            recorded.lock().unwrap().push(message.to_owned());
        })),
        ..Default::default()
    });
    let result = resolve_secret(options, &Env::from_vars(env.iter().copied()), &logger);
    let lines = lines.lock().unwrap().clone();
    (result, lines)
}

fn with_secret(secret: &str) -> BetterAuthOptions {
    BetterAuthOptions {
        secret: Some(secret.into()),
        ..Default::default()
    }
}

fn with_secrets(secrets: Vec<VersionedSecret>) -> BetterAuthOptions {
    BetterAuthOptions {
        secrets: Some(secrets),
        ..Default::default()
    }
}

#[track_caller]
fn assert_fails(options: &BetterAuthOptions, env: &[(&str, &str)], message: &str) {
    let error = resolve(options, env).0.unwrap_err().to_string();
    assert!(error.contains(message), "{error}");
}

#[test]
fn selects_the_current_secret_and_hides_all_of_them() {
    let config = SecretConfig::new(
        &[secret(2, "new-secret"), secret(1, "old-secret")],
        Some("legacy-secret".into()),
    )
    .unwrap();
    assert_eq!(config.current_secret(), Some("new-secret"));
    assert_eq!(config.current_version, 2);
    assert_eq!(config.keys[&1], "old-secret");
    assert_eq!(config.legacy_secret.as_deref(), Some("legacy-secret"));
    for debug in [format!("{config:?}"), format!("{config:#?}")] {
        assert!(!debug.contains("-secret"), "{debug}");
    }
}

#[test]
fn accepts_versions_up_to_the_largest_safe_integer() {
    for version in [
        0,
        i32::MAX as u64,
        i32::MAX as u64 + 1,
        9_007_199_254_740_991,
    ] {
        let config = SecretConfig::new(&[secret(version, STRONG)], None).unwrap();
        assert_eq!(config.current_version, version);
        assert_eq!(config.current_secret(), Some(STRONG));

        let parsed = parse_secrets_env(&format!("{version}:{STRONG}")).unwrap();
        assert_eq!(parsed, [secret(version, STRONG)]);
    }
}

#[test]
fn rejects_versions_above_the_largest_safe_integer() {
    for version in [9_007_199_254_740_992, u64::MAX] {
        let error = SecretConfig::new(&[secret(version, STRONG)], None).unwrap_err();
        let message = format!("Invalid version {version} in `secrets`.");
        assert!(error.to_string().starts_with(&message), "{error}");
        assert!(parse_secrets_env(&format!("{version}:{STRONG}")).is_err());
    }
    assert!(parse_secrets_env(&format!("99999999999999999999999:{STRONG}")).is_err());
}

#[test]
fn rejects_invalid_lists_of_secrets() {
    for (secrets, message) in [
        (vec![], "`secrets` array must contain at least one entry."),
        (
            vec![secret(1, STRONG), secret(1, OTHER)],
            "Duplicate version 1 in `secrets`. Each version must be unique.",
        ),
        (
            vec![secret(2, STRONG), secret(1, "")],
            "Empty secret value for version 1 in `secrets`.",
        ),
    ] {
        assert_fails(&with_secrets(secrets), &[("NODE_ENV", "test")], message);
    }
}

#[test]
fn parses_the_environment_variable() {
    assert_eq!(
        parse_secrets_env(" 2 : new:secret , 1:old ").unwrap(),
        [secret(2, "new:secret"), secret(1, "old")]
    );
    for (value, message) in [
        (
            "1:a,hunter2",
            "Invalid BETTER_AUTH_SECRETS entry at position 2",
        ),
        ("1:a,", "Invalid BETTER_AUTH_SECRETS entry at position 2"),
        (
            "x:hunter2",
            "Invalid version in BETTER_AUTH_SECRETS entry at position 1",
        ),
        (
            "-1:hunter2",
            "Invalid version in BETTER_AUTH_SECRETS entry at position 1",
        ),
        (
            "3: ",
            "Empty secret value for version 3 in BETTER_AUTH_SECRETS",
        ),
    ] {
        let error = parse_secrets_env(value).unwrap_err().to_string();
        assert!(error.starts_with(message), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
    }
}

#[test]
fn falls_back_to_the_environment() {
    let defaults = BetterAuthOptions::default();
    let resolve = |options: &BetterAuthOptions, env: &[_]| resolve(options, env).0.unwrap();

    let env = [("BETTER_AUTH_SECRET", STRONG), ("AUTH_SECRET", OTHER)];
    assert_eq!(resolve(&defaults, &env), (STRONG.into(), None));
    assert_eq!(resolve(&with_secret(OTHER), &env), (OTHER.into(), None));
    assert_eq!(resolve(&with_secret(""), &env), (STRONG.into(), None));
    let env = [("BETTER_AUTH_SECRET", ""), ("AUTH_SECRET", OTHER)];
    assert_eq!(resolve(&defaults, &env), (OTHER.into(), None));
}

#[test]
fn reads_versioned_secrets_from_the_environment() {
    let secrets = format!("2:{STRONG},1:{OTHER}");
    let env = [
        ("BETTER_AUTH_SECRETS", secrets.as_str()),
        ("BETTER_AUTH_SECRET", "legacy"),
    ];
    let (current, config) = resolve(&BetterAuthOptions::default(), &env).0.unwrap();
    let config = config.unwrap();
    assert_eq!(current, STRONG);
    assert_eq!(config.current_version, 2);
    assert_eq!(config.keys[&1], OTHER);
    assert_eq!(config.legacy_secret.as_deref(), Some("legacy"));

    // The option wins over the variable, which is not even read.
    let options = with_secrets(vec![secret(7, OTHER)]);
    let env = [("BETTER_AUTH_SECRETS", "invalid")];
    let (current, config) = resolve(&options, &env).0.unwrap();
    assert_eq!(current, OTHER);
    assert_eq!(config.unwrap().current_version, 7);
    assert_fails(
        &BetterAuthOptions::default(),
        &env,
        "Invalid BETTER_AUTH_SECRETS entry at position 1",
    );
}

#[test]
fn does_not_keep_the_default_secret_as_the_legacy_one() {
    for legacy in ["", DEFAULT_SECRET] {
        let config = SecretConfig::new(&[secret(1, STRONG)], Some(legacy.into())).unwrap();
        assert_eq!(config.legacy_secret, None);
    }
}

#[test]
fn requires_a_secret_in_production() {
    let production = [("NODE_ENV", "production")];
    let message = "You are using the default secret.";
    for options in [
        BetterAuthOptions::default(),
        with_secret(""),
        with_secret(DEFAULT_SECRET),
    ] {
        assert_fails(&options, &production, message);
    }
    assert_fails(
        &BetterAuthOptions::default(),
        &[("NODE_ENV", "production"), ("BETTER_AUTH_SECRET", "")],
        message,
    );
    let (result, warnings) = resolve(&with_secret(STRONG), &production);
    assert_eq!(result.unwrap().0, STRONG);
    assert!(warnings.is_empty());
}

#[test]
fn uses_the_default_secret_outside_of_production() {
    let (result, warnings) = resolve(&BetterAuthOptions::default(), &[]);
    assert_eq!(result.unwrap(), (DEFAULT_SECRET.into(), None));
    assert!(warnings.is_empty());
}

#[test]
fn warns_about_weak_secrets_without_showing_them() {
    let (result, warnings) = resolve(&with_secret("hunter2"), &[]);
    assert_eq!(result.unwrap().0, "hunter2");
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0].contains("at least 32 characters"));
    assert!(warnings[1].contains("low-entropy"));

    let (_, versioned) = resolve(&with_secrets(vec![secret(3, "hunter2")]), &[]);
    assert_eq!(versioned.len(), 2);
    assert!(versioned[0].contains("version 3"));

    for warning in warnings.iter().chain(&versioned) {
        assert!(!warning.contains("hunter2"), "{warning}");
    }
    let test = [("NODE_ENV", "test")];
    assert!(resolve(&with_secret("hunter2"), &test).1.is_empty());
}

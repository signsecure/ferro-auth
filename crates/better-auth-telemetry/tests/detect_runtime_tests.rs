//! Ported from `packages/telemetry/src/detectors/detect-runtime.test.ts`, plus
//! coverage for environment, CI, vendor, and package manager detectors.

use better_auth_core::env::{Env, RuntimeProbe};
use better_auth_telemetry::{
    DetectionInfo, detect_environment_with_env, detect_package_manager_with_env,
    detect_runtime_with_probe, get_vendor_with_probe, is_ci_with_env,
};

// =========================================================================
// Ported from `packages/telemetry/src/detectors/detect-runtime.test.ts`
// =========================================================================

/// @see https://developers.cloudflare.com/workers/runtime-apis/nodejs/
#[test]
fn reports_workers_with_nodejs_compat_as_workerd_not_node() {
    let probe = RuntimeProbe {
        user_agent: Some("Cloudflare-Workers"),
        node_version: Some("22.19.0"),
        ..Default::default()
    };

    assert_eq!(
        detect_runtime_with_probe(probe, None, None),
        DetectionInfo {
            name: "workerd".to_owned(),
            version: None,
        }
    );
}

#[test]
fn reports_an_undetected_runtime_as_edge() {
    let probe = RuntimeProbe::default();

    assert_eq!(
        detect_runtime_with_probe(probe, None, None),
        DetectionInfo {
            name: "edge".to_owned(),
            version: None,
        }
    );
}

// =========================================================================
// Additional Runtime, Environment, CI, Vendor & Package Manager Tests
// =========================================================================

#[test]
fn detects_deno_bun_and_node_versions() {
    assert_eq!(
        detect_runtime_with_probe(
            RuntimeProbe {
                has_deno_global: true,
                node_version: Some("22.0.0"),
                ..Default::default()
            },
            Some("2.1.0"),
            None,
        ),
        DetectionInfo {
            name: "deno".to_owned(),
            version: Some("2.1.0".to_owned()),
        }
    );

    assert_eq!(
        detect_runtime_with_probe(
            RuntimeProbe {
                has_bun_global: true,
                node_version: Some("22.0.0"),
                ..Default::default()
            },
            None,
            Some("1.2.0"),
        ),
        DetectionInfo {
            name: "bun".to_owned(),
            version: Some("1.2.0".to_owned()),
        }
    );

    assert_eq!(
        detect_runtime_with_probe(
            RuntimeProbe {
                node_version: Some("22.19.0"),
                ..Default::default()
            },
            None,
            None,
        ),
        DetectionInfo {
            name: "node".to_owned(),
            version: Some("22.19.0".to_owned()),
        }
    );
}

#[test]
fn detects_environment_and_ci_flags() {
    assert_eq!(
        detect_environment_with_env(&Env::from_vars([
            ("NODE_ENV", "production"),
            ("CI", "true")
        ])),
        "production"
    );
    assert_eq!(
        detect_environment_with_env(&Env::from_vars([("CI", "true")])),
        "ci"
    );
    assert_eq!(
        detect_environment_with_env(&Env::from_vars([("CI", "false"), ("NODE_ENV", "test")])),
        "test"
    );
    assert_eq!(
        detect_environment_with_env(&Env::from_vars::<&str, &str>([])),
        "development"
    );

    assert!(is_ci_with_env(&Env::from_vars([("BUILD_ID", "42")])));
    assert!(is_ci_with_env(&Env::from_vars([(
        "CONTINUOUS_INTEGRATION",
        "1"
    )])));
    assert!(!is_ci_with_env(&Env::from_vars([
        ("CI", "false"),
        ("BUILD_ID", "42")
    ])));
}

#[test]
fn detects_deployment_vendors() {
    assert_eq!(
        get_vendor_with_probe(
            &Env::from_vars::<&str, &str>([]),
            RuntimeProbe {
                user_agent: Some("Cloudflare-Workers"),
                ..Default::default()
            }
        ),
        Some("cloudflare")
    );
    assert_eq!(
        get_vendor_with_probe(
            &Env::from_vars([("VERCEL_ENV", "production")]),
            RuntimeProbe::default()
        ),
        Some("vercel")
    );
    assert_eq!(
        get_vendor_with_probe(
            &Env::from_vars([("AWS_LAMBDA_FUNCTION_NAME", "fn")]),
            RuntimeProbe::default()
        ),
        Some("aws")
    );
    assert_eq!(
        get_vendor_with_probe(
            &Env::from_vars([("K_SERVICE", "svc")]),
            RuntimeProbe::default()
        ),
        Some("gcp")
    );
    assert_eq!(
        get_vendor_with_probe(
            &Env::from_vars([("RAILWAY_ENVIRONMENT_NAME", "prod")]),
            RuntimeProbe::default()
        ),
        Some("railway")
    );
    assert_eq!(
        get_vendor_with_probe(&Env::from_vars::<&str, &str>([]), RuntimeProbe::default()),
        None
    );
}

#[test]
fn detects_package_manager_from_user_agent() {
    assert_eq!(
        detect_package_manager_with_env(&Env::from_vars([(
            "npm_config_user_agent",
            "pnpm/9.15.0 npm/? node/v22.12.0 linux x64"
        )])),
        Some(DetectionInfo {
            name: "pnpm".to_owned(),
            version: Some("9.15.0".to_owned()),
        })
    );
    assert_eq!(
        detect_package_manager_with_env(&Env::from_vars([(
            "npm_config_user_agent",
            "npminstall/7.0.0 npm/? node/v20.0.0"
        )])),
        Some(DetectionInfo {
            name: "cnpm".to_owned(),
            version: Some("7.0.0".to_owned()),
        })
    );
    assert_eq!(
        detect_package_manager_with_env(&Env::from_vars::<&str, &str>([])),
        None
    );

    // H4: reject credential URLs, paths, or query/fragment in npm_config_user_agent
    assert_eq!(
        detect_package_manager_with_env(&Env::from_vars([(
            "npm_config_user_agent",
            "pnpm/git+https://user:TOKEN@github.com/org/repo.git"
        )])),
        None
    );
    assert_eq!(
        detect_package_manager_with_env(&Env::from_vars([(
            "npm_config_user_agent",
            "pnpm/9.15.0?token=SECRET"
        )])),
        None
    );
    assert_eq!(
        detect_package_manager_with_env(&Env::from_vars([(
            "npm_config_user_agent",
            "https://user:TOKEN@evil.example/9.15.0"
        )])),
        None
    );
}

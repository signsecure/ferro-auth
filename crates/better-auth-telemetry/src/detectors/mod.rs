//! Telemetry environment, runtime, database, framework, system, and config
//! detectors.

pub mod detect_auth_config;
pub mod detect_database;
pub mod detect_framework;
pub mod detect_project_info;
pub mod detect_runtime;
pub mod detect_system_info;

pub use detect_auth_config::{detect_auth_config, get_telemetry_auth_config};
pub use detect_database::{DATABASES, detect_database, detect_database_in};
pub use detect_framework::{FRAMEWORKS, detect_framework, detect_framework_in};
pub use detect_project_info::{detect_package_manager, detect_package_manager_with_env};
pub use detect_runtime::{
    detect_environment, detect_environment_with_env, detect_runtime, detect_runtime_with_probe,
};
pub use detect_system_info::{
    SystemInfo, detect_system_info, detect_system_info_with_env, get_vendor, get_vendor_with_probe,
    is_ci, is_ci_with_env,
};

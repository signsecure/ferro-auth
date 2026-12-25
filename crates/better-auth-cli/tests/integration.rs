use better_auth_cli::*;
use clap::Parser;
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command as Process, Output},
};
use tempfile::tempdir;
fn cli(dir: &Path, args: &[&str]) -> Output {
    Process::new(env!("CARGO_BIN_EXE_better-auth-cli"))
        .current_dir(dir)
        .env("CI", "1")
        .args(args)
        .output()
        .unwrap()
}
fn success(dir: &Path, args: &[&str]) -> String {
    let r = cli(dir, args);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    String::from_utf8(r.stdout).unwrap()
}
fn config(dir: &Path, v: Value) {
    fs::write(dir.join("auth.json"), v.to_string()).unwrap()
}
fn render(v: Value) -> String {
    let c = parse_config(&v).unwrap();
    generate_schema(&c.auth, &c.generator, "").unwrap().code
}
#[path = "cases/ai.rs"]
mod ai;
#[path = "cases/auth_config.rs"]
mod auth_config;
#[path = "cases/check.rs"]
mod check;
#[path = "cases/check_package_managers.rs"]
mod check_package_managers;
#[path = "cases/command_check.rs"]
mod command_check;
#[path = "cases/create_admin.rs"]
mod create_admin;
#[path = "cases/database.rs"]
mod database;
#[path = "cases/env.rs"]
mod env;
#[path = "cases/exit_codes.rs"]
mod exit_codes;
#[path = "cases/framework.rs"]
mod framework;
#[path = "cases/generate.rs"]
mod generate;
#[path = "cases/generate_all_db.rs"]
mod generate_all_db;
#[path = "cases/get_config.rs"]
mod get_config;
#[path = "cases/imports.rs"]
mod imports;
#[path = "cases/info.rs"]
mod info;
#[path = "cases/init.rs"]
mod init;
#[path = "cases/install_dependencies.rs"]
mod install_dependencies;
#[path = "cases/interactive.rs"]
mod interactive;
#[path = "cases/login.rs"]
mod login;
#[path = "cases/mcp.rs"]
mod mcp;
#[path = "cases/migrate.rs"]
mod migrate;
#[path = "cases/migrate_cli.rs"]
mod migrate_cli;
#[path = "cases/package_info.rs"]
mod package_info;
#[path = "cases/plugin.rs"]
mod plugin;
#[path = "cases/schema_parity.rs"]
mod schema_parity;
#[path = "cases/secret.rs"]
mod secret;
#[path = "cases/upgrade.rs"]
mod upgrade;

//! The tests of `packages/better-auth/src/oauth2`, against a local server that
//! stands in for the providers.

#[path = "../common/mod.rs"]
mod common;

mod account_key;
mod app;
mod bridge;
mod link_account;
mod routes;
mod state;
mod state_write_error;
mod utils;

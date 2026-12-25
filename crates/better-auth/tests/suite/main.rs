//! The tests of Better Auth, one module for each of its test files.

mod common;

mod api {
    mod check_endpoint_conflicts;
    mod index;
    mod server_only_endpoints;
    mod to_auth_endpoints;

    mod middlewares {
        mod authorization;
        mod origin_check;
    }
    mod rate_limiter;
    mod routes {
        mod account;
        mod cookie_cache_fallback;
        mod email_verification;
        mod error;
        mod password;
        mod session_api;
        mod sign_in;
        mod sign_out;
        mod sign_up;
        mod update_user;
    }
}
mod auth {
    mod full;
    mod minimal;
    mod schema_check;
}
mod context {
    mod create_context;
    mod init;
    mod init_minimal;
}
mod axum_integration;
mod call;
mod hardening;
mod instrumentation_db;
mod instrumentation_endpoint;
mod social;
mod test_instance;

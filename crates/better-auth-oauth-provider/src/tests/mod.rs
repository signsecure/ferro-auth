//! Tests of functions that are private to the crate, one module per upstream
//! file. The rest of the suite is in `tests/suite`.

mod authorize;
mod claims;
mod client_assertion;
mod resources;
mod resources_e2e;
mod signed_query;
mod token;
mod validation_flow;

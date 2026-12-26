//! Table declarations and the core models.
//!
//! Every model serializes to camelCase JSON. Fields this crate does not know,
//! such as those plugins add, are kept in `additional_fields` and flattened
//! next to the others.

mod account;
mod fields;
mod rate_limit;
mod serde_helpers;
mod session;
mod user;
mod verification;

pub use account::{Account, AccountKey};
pub use fields::*;
pub use rate_limit::RateLimit;
pub use session::Session;
pub use user::User;
pub use verification::Verification;

#[cfg(test)]
mod tests;

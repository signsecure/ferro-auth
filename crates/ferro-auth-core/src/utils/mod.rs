//! Small helpers shared by the other modules.

mod id;
mod json;
mod origin;
pub(crate) mod redact;
mod weak_map;

pub use id::generate_id;
pub use json::{revive_dates, safe_json_parse, safe_json_parse_value};
pub use origin::{matches_origin_pattern, origin_of, wildcard_match};
pub(crate) use weak_map::WeakMap;

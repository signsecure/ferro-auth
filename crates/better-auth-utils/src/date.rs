//! Date offset helpers.
//!
//! Ported from `packages/better-auth/src/utils/date.ts`.

use chrono::{DateTime, Duration, Utc};

/// Unit for [`get_date`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateUnit {
    Sec,
    Ms,
}

/// Returns `Utc::now() + span` in the given [`DateUnit`].
pub fn get_date(span: i64, unit: DateUnit) -> DateTime<Utc> {
    let delta = match unit {
        DateUnit::Sec => Duration::seconds(span),
        DateUnit::Ms => Duration::milliseconds(span),
    };
    Utc::now() + delta
}

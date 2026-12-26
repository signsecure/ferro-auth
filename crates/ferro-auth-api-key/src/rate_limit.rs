//! Per-key rate-limit evaluation.

use chrono::{DateTime, Duration, Utc};

use crate::error_codes::API_KEY_ERROR_CODES;
use crate::types::{ApiKey, PredefinedApiKeyOptions};

/// Atomic rate-limit action derived from a single read of an [`ApiKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    /// Rate limiting does not apply; optionally stamp `lastRequest`.
    Skip { last_request: Option<DateTime<Utc>> },
    /// First request in a fresh window: set `requestCount` to 1.
    Start { now: DateTime<Utc> },
    /// Window elapsed: reset `requestCount` to 1, guarded on `lastRequest < window_start`.
    Reset {
        now: DateTime<Utc>,
        window_start: DateTime<Utc>,
    },
    /// Within the window and under `max`: increment `requestCount` by 1.
    Increment {
        now: DateTime<Utc>,
        max: i64,
        window_start: DateTime<Utc>,
    },
    /// Within the window and at or over `max`: reject.
    Deny { message: String, try_again_in: i64 },
}

fn checked_sub_millis(now: DateTime<Utc>, millis: i64) -> Option<DateTime<Utc>> {
    let delta = Duration::try_milliseconds(millis)?;
    now.checked_sub_signed(delta)
}

/// Safe lower bound (`0001-01-01T00:00:00Z`) used when a huge `time_window`
/// underflows `DateTime<Utc>` subtraction, keeping RFC 3339 / SQLite ordering valid.
fn min_safe_timestamp() -> DateTime<Utc> {
    DateTime::from_timestamp(-62_135_596_800, 0).expect("0001-01-01T00:00:00Z is valid")
}

/// Evaluates how the current request affects the per-key rate-limit counter.
///
/// Performs no writes; the caller applies the returned decision atomically.
pub fn evaluate_rate_limit(api_key: &ApiKey, opts: &PredefinedApiKeyOptions) -> RateLimitDecision {
    let now = opts.now();
    let last_request = api_key.last_request;
    let rate_limit_time_window = api_key.rate_limit_time_window;
    let rate_limit_max = api_key.rate_limit_max;

    if !opts.rate_limit.enabled {
        return RateLimitDecision::Skip {
            last_request: Some(now),
        };
    }

    if !api_key.rate_limit_enabled {
        return RateLimitDecision::Skip {
            last_request: Some(now),
        };
    }

    let (Some(time_window), Some(max)) = (rate_limit_time_window, rate_limit_max) else {
        return RateLimitDecision::Skip { last_request: None };
    };

    if time_window < 0 {
        return RateLimitDecision::Skip {
            last_request: Some(now),
        };
    }

    let Some(last) = last_request else {
        return RateLimitDecision::Start { now };
    };

    let time_since_last_request = now
        .timestamp_millis()
        .saturating_sub(last.timestamp_millis());
    let window_start = checked_sub_millis(now, time_window).unwrap_or_else(min_safe_timestamp);

    if time_since_last_request > time_window {
        return RateLimitDecision::Reset { now, window_start };
    }

    if api_key.request_count >= max {
        let try_again_in = time_window.saturating_sub(time_since_last_request).max(0);
        return RateLimitDecision::Deny {
            message: API_KEY_ERROR_CODES.RATE_LIMIT_EXCEEDED.message.to_owned(),
            try_again_in,
        };
    }

    RateLimitDecision::Increment {
        now,
        max,
        window_start,
    }
}

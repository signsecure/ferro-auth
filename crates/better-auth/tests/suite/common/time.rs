//! Lets time pass, by moving what was stored into the past.

use better_auth::cookies::{get_session_cookie, parse_cookies, secret_key, set_request_cookie};
use better_auth::test_utils::TestInstance;
use better_auth_core::db::adapter::{FindManyArgs, UpdateArgs, Where};
use better_auth_core::db::{DbRecord, DbValue};
use better_auth_core::types::CookieCacheStrategy;
use better_auth_crypto::cookies::{
    CacheOptions, CacheStrategy, decode_cookie_cache, encode_cookie_cache,
};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use http::HeaderMap;
use serde_json::{Value, json};

const MODELS: [&str; 4] = ["user", "session", "account", "verification"];

/// Moves every date in the database into the past.
pub async fn pass(test: &TestInstance, seconds: i64) {
    let database = test.db().await;
    for model in MODELS {
        let all = FindManyArgs {
            limit: Some(1000),
            ..FindManyArgs::new(model, vec![])
        };
        for row in database.find_many(all).await.unwrap() {
            let id = row["id"].clone();
            let dates: DbRecord = row
                .into_iter()
                .filter_map(|(column, value)| match value {
                    DbValue::Date(at) => {
                        Some((column, DbValue::Date(at - Duration::seconds(seconds))))
                    }
                    _ => None,
                })
                .collect();
            let update = UpdateArgs::new(model, vec![Where::eq("id", id)], dates);
            database.update(update).await.unwrap();
        }
    }
}

/// Moves every date in JSON into the past.
fn shift(value: &mut Value, seconds: i64) {
    match value {
        Value::String(text) => {
            if let Ok(date) = DateTime::parse_from_rfc3339(text) {
                let date = date.with_timezone(&Utc) - Duration::seconds(seconds);
                *text = date.to_rfc3339_opts(SecondsFormat::Millis, true);
            }
        }
        Value::Number(number) => {
            // Milliseconds since 2001 or later.
            if let Some(at) = number.as_i64().filter(|at| *at > 1_000_000_000_000) {
                *value = json!(at - seconds * 1000);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| shift(item, seconds)),
        Value::Object(fields) => fields.values_mut().for_each(|field| shift(field, seconds)),
        _ => {}
    }
}

/// Lets time pass for the session in the cookie cache that `headers` carry.
pub async fn pass_in_cookie_cache(test: &TestInstance, headers: &mut HeaderMap, seconds: i64) {
    let context = test.auth.context().await.unwrap();
    let name = &context.auth_cookies.session_data.name;
    let header = headers["cookie"].to_str().unwrap();
    assert!(!parse_cookies(header).contains_key(&format!("{name}.0")));
    let token = parse_cookies(header)[name].clone();
    let secret = secret_key(&context);
    let strategy = context.options.session.cookie_cache.strategy;
    let mut options = CacheOptions {
        strategy: match strategy.unwrap_or_default() {
            CookieCacheStrategy::Compact => CacheStrategy::Compact,
            CookieCacheStrategy::Jwt => CacheStrategy::Jwt,
            CookieCacheStrategy::Jwe => CacheStrategy::Jwe,
        },
        secret: Some(&secret),
        ..Default::default()
    };
    let cache = decode_cookie_cache(&token, &options).unwrap().unwrap();
    let mut payload = cache.payload;
    for claim in ["iat", "exp", "jti"] {
        payload.as_object_mut().unwrap().shift_remove(claim);
    }
    shift(&mut payload, seconds);
    let left = (cache.expires_at - Utc::now().timestamp_millis() + 999) / 1000 - seconds;
    options.max_age = Some(left);
    let token = encode_cookie_cache(&payload, &options).unwrap();
    set_request_cookie(headers, name, &token);
    assert!(get_session_cookie(headers, None, None).is_some());
}

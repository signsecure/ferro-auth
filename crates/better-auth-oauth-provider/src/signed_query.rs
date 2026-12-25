//! The signature that carries an authorization request through the login and
//! consent pages.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use crate::utils::params::SearchParams;

/// When the signed query was issued, in milliseconds.
pub const SIGNED_QUERY_ISSUED_AT_PARAM: &str = "ba_iat";
/// The session for which the post-login step is done.
pub const POST_LOGIN_CLEARED_PARAM: &str = "ba_pl";
const SIGNED_QUERY_PARAMETER_NAME_PARAM: &str = "ba_param";

pub(crate) fn to_base64_url(value: &str) -> String {
    value
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

pub(crate) fn canonicalize_oauth_query_params(params: &SearchParams) -> SearchParams {
    params.sorted()
}

/// Lists the names of the parameters the signature covers, so that a page can
/// add its own without breaking it.
pub(crate) fn set_signed_oauth_query_parameter_names(params: &mut SearchParams) {
    params.delete(SIGNED_QUERY_PARAMETER_NAME_PARAM);
    let mut names: BTreeSet<Vec<u16>> = params
        .iter()
        .map(|(key, _)| key.encode_utf16().collect())
        .collect();
    names.insert(SIGNED_QUERY_PARAMETER_NAME_PARAM.encode_utf16().collect());
    for name in names {
        params.append(
            SIGNED_QUERY_PARAMETER_NAME_PARAM,
            String::from_utf16_lossy(&name),
        );
    }
}

/// The signed part of a page's query, or `None` when it carries no signed
/// query.
pub fn build_signed_oauth_query(search: &str) -> Option<String> {
    let params = SearchParams::parse(search);
    if !params.has("sig") {
        return None;
    }
    let names = params.get_all(SIGNED_QUERY_PARAMETER_NAME_PARAM);
    if names.is_empty() {
        return None;
    }
    let signed: SearchParams = params
        .iter()
        .filter(|(key, _)| {
            *key == "sig" || *key == SIGNED_QUERY_PARAMETER_NAME_PARAM || names.contains(key)
        })
        .collect();
    Some(signed.to_string())
}

/// When the signed query was issued.
pub fn get_signed_query_issued_at(oauth_query: &str) -> Option<DateTime<Utc>> {
    let params = SearchParams::parse(oauth_query);
    let issued_at: f64 = params
        .get(SIGNED_QUERY_ISSUED_AT_PARAM)?
        .trim()
        .parse()
        .ok()?;
    if !issued_at.is_finite() || issued_at <= 0.0 {
        return None;
    }
    DateTime::from_timestamp_millis(issued_at as i64)
}

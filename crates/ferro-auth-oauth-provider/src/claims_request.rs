//! The OpenID Connect `claims` request parameter.

use std::sync::LazyLock;

use serde_json::{Map, Value};

use crate::validation::{Schema, array, boolean, object, record, record_of, string, union};

static CLAIMS_REQUEST: LazyLock<Schema> = LazyLock::new(|| {
    let member = || record().nullable();
    let acr = object(vec![
        ("essential", boolean().optional()),
        ("value", string().optional()),
        ("values", array(string()).optional()),
    ])
    .loose()
    .nullable();
    let id_token = object(vec![("acr", acr.optional())]).catchall(member());
    object(vec![
        ("userinfo", record_of(member()).optional()),
        ("id_token", id_token.optional()),
    ])
    .loose()
});

fn parse_claims_request(value: &Value) -> Option<Map<String, Value>> {
    let parsed = match value {
        Value::String(text) => serde_json::from_str(text).ok()?,
        value => value.clone(),
    };
    CLAIMS_REQUEST.parse_object(Some(&parsed)).ok()
}

/// Accepts text or an object. The authorization endpoint checks the content
/// after it knows whether the request is an OpenID one.
pub(crate) fn claims_request_input_schema() -> Schema {
    union(vec![string(), record()])
}

/// Accepts only a valid claims request object.
pub(crate) fn claims_request_parameter_schema() -> Schema {
    claims_request_input_schema().refine(
        |value| parse_claims_request(value).is_some(),
        "claims must be a valid Claims request object",
    )
}

/// Whether an optional `claims` parameter is valid.
pub fn is_valid_oidc_claims_request(value: Option<&Value>) -> bool {
    value.is_none_or(|value| parse_claims_request(value).is_some())
}

/// The requested UserInfo claims, limited to the supported ones if given.
pub fn get_requested_user_info_claims(
    value: Option<&Value>,
    supported: Option<&[String]>,
) -> Vec<String> {
    let Some(request) = value.and_then(parse_claims_request) else {
        return vec![];
    };
    let Some(claims) = request.get("userinfo").and_then(Value::as_object) else {
        return vec![];
    };
    claims
        .keys()
        .filter(|name| supported.is_none_or(|supported| supported.contains(name)))
        .cloned()
        .collect()
}

/// Whether an essential `acr` request can be met with this value.
pub fn can_satisfy_essential_acr_request(value: Option<&Value>, current_acr: &str) -> bool {
    let Some(value) = value else { return true };
    let Some(request) = parse_claims_request(value) else {
        return false;
    };
    let acr = &request.get("id_token").unwrap_or(&Value::Null)["acr"];
    if acr["essential"] != true {
        return true;
    }
    let value_matches = acr["value"].as_str().is_none_or(|acr| acr == current_acr);
    let values_match = acr["values"]
        .as_array()
        .is_none_or(|values| values.iter().any(|value| value == current_acr));
    value_matches && values_match
}

/// The request with only the allowed UserInfo claims, or `None` when nothing
/// is left.
pub fn filter_claims_request_user_info_claims(
    value: Option<&Value>,
    allowed: &[String],
) -> Option<Map<String, Value>> {
    let mut request = parse_claims_request(value?)?;
    if let Some(Value::Object(mut claims)) = request.remove("userinfo") {
        claims.retain(|name, _| allowed.contains(name));
        if !claims.is_empty() {
            request.insert("userinfo".into(), claims.into());
        }
    }
    (!request.is_empty()).then_some(request)
}

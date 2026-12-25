use better_auth_utils::{
    host::{is_loopback_host, is_public_routable_host},
    redirect_uri::{
        is_native_private_use_redirect_uri, is_reverse_domain_private_use_redirect_uri,
        validate_redirect_uri_syntax,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

pub fn is_cimd_client_id_url_candidate(id: &str) -> bool {
    Url::parse(id).is_ok_and(|u| u.scheme() == "https")
}
pub fn is_cimd_client_id(id: &str) -> bool {
    validate_client_id_url(id).is_ok()
}
pub fn validate_client_id_url(id: &str) -> Result<Url, String> {
    parse_id(id, &[])
}
pub(crate) fn parse_id(id: &str, allowed: &[String]) -> Result<Url, String> {
    let u = Url::parse(id).map_err(|_| "client_id is not a valid URL")?;
    if u.scheme() != "https" {
        return Err("client_id URL must use HTTPS".into());
    }
    if !id
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        || id.contains('\\')
        || id[8..].starts_with(['/', '?', '#'])
        || id.chars().any(|c| c.is_ascii_control() || c == ' ')
    {
        return Err("client_id URL MUST use an explicit HTTPS authority form".into());
    }
    if id.contains('#') {
        return Err("client_id URL MUST NOT contain a fragment".into());
    }
    let path = id[8..].split('?').next().unwrap();
    let (authority, path) = path
        .split_once('/')
        .ok_or("client_id URL MUST contain an explicit path component")?;
    if authority.contains('@') {
        return Err("client_id URL MUST NOT contain credentials".into());
    }
    if path.split('/').any(|p| {
        matches!(
            p.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    }) {
        return Err("client_id URL MUST NOT contain dot segments".into());
    }
    let host = u.host_str().unwrap_or_default();
    if !is_public_routable_host(host) && !allowed.iter().any(|h| h == host) {
        return Err("client_id URL must not target a private or reserved address".into());
    }
    Ok(u)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CimdMetadata {
    pub client_id: String,
    pub token_endpoint_auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tos_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software_statement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contacts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpop_bound_access_tokens: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Value>,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdMetadataProfile {
    #[default]
    Generic,
    Mcp20260728,
}
#[derive(Debug, Clone)]
pub struct CimdMetadataValidationOptions {
    pub metadata_profile: CimdMetadataProfile,
    pub origin_bound_fields: Vec<String>,
}
impl Default for CimdMetadataValidationOptions {
    fn default() -> Self {
        Self {
            metadata_profile: Default::default(),
            origin_bound_fields: vec!["post_logout_redirect_uris".into()],
        }
    }
}
#[derive(Debug, Clone)]
pub struct CimdMetadataValidationResult {
    pub metadata: CimdMetadata,
    pub warnings: Vec<String>,
}

const FORBIDDEN: &[&str] = &[
    "disabled",
    "client_secret",
    "client_secret_expires_at",
    "client_id_issued_at",
    "skip_consent",
    "enable_end_session",
    "require_pkce",
    "reference_id",
    "user_id",
    "resources",
    "clientSecret",
    "clientDiscoveryId",
    "skipConsent",
    "enableEndSession",
    "requirePKCE",
    "referenceId",
    "userId",
    "clientId",
    "applicationType",
    "tokenEndpointAuthMethod",
    "redirectUris",
    "postLogoutRedirectUris",
    "grantTypes",
    "responseTypes",
    "scopes",
    "expiresAt",
    "createdAt",
    "updatedAt",
    "softwareId",
    "softwareVersion",
    "softwareStatement",
    "backchannelLogoutUri",
    "backchannelLogoutSessionRequired",
    "jwksUri",
    "dpopBoundAccessTokens",
    "subjectType",
    "backchannel_logout_uri",
    "backchannel_logout_session_required",
];

pub fn valid_public_jwks(set: &Value) -> bool {
    set["keys"].as_array().is_some_and(|keys| {
        !keys.is_empty()
            && keys.iter().all(|k| {
                if ["k", "d", "p", "q", "dp", "dq", "qi", "oth", "priv"]
                    .iter()
                    .any(|f| k.get(*f).is_some())
                {
                    return false;
                }
                let present = |f: &str| k[f].as_str().is_some_and(|v| !v.is_empty());
                let alg = |a: &str| k.get("alg").is_none_or(|v| v == a);
                match k["kty"].as_str() {
                    Some("RSA") => {
                        present("n")
                            && present("e")
                            && ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"]
                                .into_iter()
                                .any(alg)
                    }
                    Some("EC") => {
                        present("x")
                            && present("y")
                            && match k["crv"].as_str() {
                                Some("P-256") => alg("ES256"),
                                Some("P-384") => alg("ES384"),
                                Some("P-521") => alg("ES512"),
                                _ => false,
                            }
                    }
                    Some("OKP") => present("x") && k["crv"] == "Ed25519" && alg("EdDSA"),
                    _ => false,
                }
            })
    })
}
fn web_url(field: &str, s: &str) -> Result<Url, String> {
    let url = Url::parse(s).map_err(|_| format!("{field} is not a valid URL"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{field} must use HTTP(S)"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{field} must not contain credentials"));
    }
    if !is_public_routable_host(url.host_str().unwrap_or_default()) {
        return Err(format!(
            "{field} must not point to a private or reserved address"
        ));
    }
    Ok(url)
}

fn validate_redirect(value: &str, web: bool, logout: bool) -> Result<(), String> {
    let url = validate_redirect_uri_syntax(value)?;
    let authority = value
        .get(url.scheme().len()..)
        .and_then(|rest| rest.strip_prefix("://"))
        .map(|rest| rest.split(['/', '?']).next().unwrap_or_default());
    if !url.username().is_empty()
        || url.password().is_some()
        || authority.is_some_and(|v| v.contains('@'))
        || value.contains('\\')
        || value.chars().any(|c| c.is_ascii_control() || c == ' ')
    {
        return Err("invalid redirect URI or credentials".into());
    }
    let host = url.host_str().unwrap_or_default();
    if web && (url.scheme() != "https" || is_loopback_host(host)) {
        return Err("web application_type requires non-loopback HTTPS redirect_uris".into());
    }
    match url.scheme() {
        "https"
            if authority.is_some_and(|s| !s.is_empty()) && (logout || !is_loopback_host(host)) =>
        {
            Ok(())
        }
        "http" => {
            // URL parsing normalizes aliases like 127.1 and integer IPv4. Compare the original authority too.
            let raw = authority.unwrap_or_default();
            let raw_host = raw
                .rsplit_once(':')
                .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
                .map_or(raw, |(h, _)| h);
            if matches!(host, "localhost" | "127.0.0.1" | "[::1]")
                && raw_host.eq_ignore_ascii_case(host)
            {
                Ok(())
            } else {
                Err("HTTP requires an exact loopback host".into())
            }
        }
        _ if is_native_private_use_redirect_uri(&url) => Ok(()),
        _ => Err("expected non-loopback HTTPS, exact loopback HTTP or a private-use scheme".into()),
    }
}
pub(crate) fn validate_redirects(doc: &CimdMetadata) -> Result<(), String> {
    for (key, uris, logout) in [
        ("redirect_uris", &doc.redirect_uris, false),
        (
            "post_logout_redirect_uris",
            &doc.post_logout_redirect_uris,
            true,
        ),
    ] {
        if let Some(uris) = uris {
            if uris.is_empty() {
                return Err(format!("{key} cannot be empty"));
            }
            for val in uris {
                validate_redirect(
                    val,
                    !logout && doc.application_type.as_deref() == Some("web"),
                    logout,
                )
                .map_err(|e| format!("{key}: {e}"))?;
            }
        }
    }
    Ok(())
}

pub fn validate_cimd_metadata(
    id: &str,
    mut raw: Value,
    options: &CimdMetadataValidationOptions,
) -> Result<CimdMetadataValidationResult, String> {
    let obj = raw
        .as_object_mut()
        .ok_or("metadata document is not a JSON object")?;
    for (key, value) in obj.iter() {
        if FORBIDDEN.contains(&key.as_str()) {
            return Err(format!("metadata document MUST NOT contain \"{key}\""));
        }
        if value.is_null()
            && [
                "client_name",
                "client_uri",
                "logo_uri",
                "tos_uri",
                "policy_uri",
                "scope",
                "software_id",
                "software_version",
                "software_statement",
                "application_type",
                "subject_type",
                "jwks_uri",
                "redirect_uris",
                "post_logout_redirect_uris",
                "contacts",
                "grant_types",
                "response_types",
                "dpop_bound_access_tokens",
                "jwks",
                "client_id",
                "token_endpoint_auth_method",
            ]
            .contains(&key.as_str())
        {
            return Err(format!("{key} must not be null"));
        }
    }
    obj.entry("token_endpoint_auth_method")
        .or_insert(Value::from("none"));
    let mut doc: CimdMetadata = serde_path_to_error::deserialize(raw).map_err(|e| e.to_string())?;
    if doc.client_id != id {
        return Err("client_id does not match the metadata document URL".into());
    }
    let url = Url::parse(id).map_err(|_| "client_id is not a valid URL")?;
    let mcp = options.metadata_profile == CimdMetadataProfile::Mcp20260728;
    if doc
        .client_name
        .as_deref()
        .map_or(mcp, |s| s.trim().is_empty())
    {
        return Err("client_name must be a non-empty string".into());
    }
    if mcp && doc.redirect_uris.is_none() {
        return Err("redirect_uris required".into());
    }
    if doc
        .application_type
        .as_deref()
        .is_some_and(|s| !matches!(s, "web" | "native"))
    {
        return Err("invalid application_type".into());
    }
    if doc
        .subject_type
        .as_deref()
        .is_some_and(|s| !matches!(s, "public" | "pairwise"))
    {
        return Err("invalid subject_type".into());
    }
    if let Some(gs) = &mut doc.grant_types {
        for g in gs.iter_mut() {
            *g = g.trim().to_owned()
        }
        if gs.is_empty() || gs.iter().any(String::is_empty) {
            return Err("invalid grant_types".into());
        }
    }
    if doc
        .response_types
        .as_ref()
        .is_some_and(|r| r.iter().any(|s| s != "code"))
    {
        return Err("invalid response_types".into());
    }
    if doc
        .contacts
        .as_ref()
        .is_some_and(|r| r.is_empty() || r.iter().any(String::is_empty))
    {
        return Err("invalid contacts".into());
    }
    doc.token_endpoint_auth_method = doc.token_endpoint_auth_method.trim().to_owned();
    match doc.token_endpoint_auth_method.as_str() {
        "client_secret_basic" | "client_secret_post" | "client_secret_jwt" => {
            return Err("symmetric auth method is prohibited".into());
        }
        "private_key_jwt" if doc.jwks.is_none() && doc.jwks_uri.is_none() => {
            return Err("private_key_jwt requires either jwks or jwks_uri".into());
        }
        "none" | "private_key_jwt" => {}
        _ => {
            return Err(
                "token_endpoint_auth_method must be \"none\" or \"private_key_jwt\"".into(),
            );
        }
    }
    if let Some(set) = &doc.jwks {
        if !valid_public_jwks(set) {
            return Err("jwks must contain only structurally valid public keys".into());
        }
        doc.jwks = Some(serde_json::json!({"keys":set["keys"]}));
    }
    if let Some(s) = &doc.jwks_uri {
        if doc.jwks.is_some() {
            return Err("cannot specify both jwks and jwks_uri".into());
        }
        let u = web_url("jwks_uri", s)?;
        if u.scheme() != "https" || u.fragment().is_some() {
            return Err("jwks_uri must use HTTPS without a fragment".into());
        }
    }
    validate_redirects(&doc)?;
    for (key, val) in [
        ("client_uri", &doc.client_uri),
        ("logo_uri", &doc.logo_uri),
        ("tos_uri", &doc.tos_uri),
        ("policy_uri", &doc.policy_uri),
    ] {
        if let Some(s) = val {
            web_url(key, s)?;
        }
    }
    let values = serde_json::to_value(&doc).unwrap();
    for key in &options.origin_bound_fields {
        let Some(v) = values.get(key) else { continue };
        let vals = v.as_array().map_or(std::slice::from_ref(v), Vec::as_slice);
        for val in vals {
            let uri = val
                .as_str()
                .and_then(|s| Url::parse(s).ok())
                .ok_or_else(|| format!("{key} contains an invalid URL"))?;
            let redirect = matches!(key.as_str(), "redirect_uris" | "post_logout_redirect_uris");
            if redirect
                && ((matches!(uri.scheme(), "http" | "https")
                    && is_loopback_host(uri.host_str().unwrap_or_default()))
                    || is_reverse_domain_private_use_redirect_uri(&uri)
                    || (key == "redirect_uris" && is_native_private_use_redirect_uri(&uri)))
            {
                continue;
            }
            if uri.origin() != url.origin() {
                return Err(format!("{key} must have the same origin as client_id"));
            }
        }
    }
    let mut warnings = vec![];
    if url.path() == "/" {
        warnings.push("client_id URL path / is NOT RECOMMENDED (§3)".into())
    }
    if url.query().is_some_and(|q| !q.is_empty()) {
        warnings.push("client_id URL SHOULD NOT contain a query string (§3)".into())
    }
    Ok(CimdMetadataValidationResult {
        metadata: doc,
        warnings,
    })
}

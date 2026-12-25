//! Which names custom client metadata may not use.

use crate::types::Claims;

const RECORD_FIELDS: [&str; 36] = [
    "clientId",
    "clientSecret",
    "clientDiscoveryId",
    "disabled",
    "scopes",
    "clientCredentialsScopes",
    "userId",
    "createdAt",
    "updatedAt",
    "expiresAt",
    "name",
    "uri",
    "icon",
    "contacts",
    "tos",
    "policy",
    "softwareId",
    "softwareVersion",
    "softwareStatement",
    "redirectUris",
    "postLogoutRedirectUris",
    "backchannelLogoutUri",
    "backchannelLogoutSessionRequired",
    "tokenEndpointAuthMethod",
    "grantTypes",
    "responseTypes",
    "applicationType",
    "jwks",
    "jwksUri",
    "requirePKCE",
    "dpopBoundAccessTokens",
    "skipConsent",
    "enableEndSession",
    "subjectType",
    "referenceId",
    "metadata",
];

const WIRE_FIELDS: [&str; 36] = [
    "client_id",
    "client_secret",
    "client_secret_expires_at",
    "scope",
    "user_id",
    "client_id_issued_at",
    "client_name",
    "client_uri",
    "logo_uri",
    "contacts",
    "tos_uri",
    "policy_uri",
    "jwks",
    "jwks_uri",
    "software_id",
    "software_version",
    "software_statement",
    "redirect_uris",
    "post_logout_redirect_uris",
    "backchannel_logout_uri",
    "backchannel_logout_session_required",
    "token_endpoint_auth_method",
    "grant_types",
    "response_types",
    "application_type",
    "disabled",
    "skip_consent",
    "enable_end_session",
    "require_pkce",
    "dpop_bound_access_tokens",
    "subject_type",
    "reference_id",
    "public",
    "type",
    "resources",
    "client_credentials_scopes",
];

const FORBIDDEN_DOCUMENT_FIELDS: [&str; 36] = [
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
];

/// Whether a client metadata document may not set a field, because only this
/// server decides its value.
pub fn is_forbidden_cimd_client_metadata_field(field: &str) -> bool {
    FORBIDDEN_DOCUMENT_FIELDS.contains(&field)
}

/// Removes the members of custom metadata that have a meaning of their own.
pub(crate) fn strip_reserved_client_metadata(mut metadata: Claims) -> Claims {
    metadata.retain(|field, _| {
        !RECORD_FIELDS.contains(&field.as_str()) && !WIRE_FIELDS.contains(&field.as_str())
    });
    metadata
}

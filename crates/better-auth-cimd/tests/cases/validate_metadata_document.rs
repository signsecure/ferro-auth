use super::*;
const ID: &str = "https://example.com/client-metadata.json";
fn validate(mut raw: Value) -> std::result::Result<CimdMetadataValidationResult, String> {
    if raw.is_object() && raw.get("client_id").is_none() {
        raw["client_id"] = json!(ID)
    }
    validate_cimd_metadata(ID, raw, &Default::default())
}
#[test]
fn accepts_https_urls() {
    assert!(is_cimd_client_id_url_candidate("https://example.com/meta"));
}
#[test]
fn matches_mixed_case_url_schemes_schemes_are_case_insensitive() {
    assert!(is_cimd_client_id_url_candidate("HTTPS://example.com/meta"));
    assert!(is_cimd_client_id_url_candidate("HtTpS://example.com/meta"));
}
#[test]
fn routes_https_loopback_shaped_ids_to_validation() {
    assert!(is_cimd_client_id_url_candidate("https://127.0.0.1/meta"));
    assert!(is_cimd_client_id_url_candidate("https://localhost/meta"));
}
#[test]
fn does_not_match_http_loopback() {
    assert!(!is_cimd_client_id_url_candidate("http://localhost/meta"));
    assert!(!is_cimd_client_id_url_candidate("http://[::1]/meta"));
    assert!(!is_cimd_client_id_url_candidate(
        "http://app.localhost/meta"
    ));
}
#[test]
fn rejects_http_non_loopback() {
    assert!(!is_cimd_client_id_url_candidate("http://example.com/meta"));
}
#[test]
fn rejects_non_url_strings() {
    assert!(!is_cimd_client_id_url_candidate("my-client-id"));
    assert!(!is_cimd_client_id_url_candidate("ftp://example.com/meta"));
}
#[test]
fn rejects_empty_string() {
    assert!(!is_cimd_client_id_url_candidate(""));
}
#[test]
fn accepts_valid_https_url_with_path() {
    assert!(is_cimd_client_id(
        "https://example.com/client-metadata.json"
    ));
}
#[test]
fn requires_an_explicit_root_path_for_draft_02_validation() {
    assert!(!is_cimd_client_id("https://example.com"));
    assert!(is_cimd_client_id("https://example.com/"));
}
#[test]
fn accepts_case_insensitive_https_scheme_syntax() {
    assert!(is_cimd_client_id("HTTPS://example.com/client.json"));
}
#[test]
fn rejects_url_with_dot_segments() {
    assert!(!is_cimd_client_id("https://example.com/../meta.json"));
    assert!(!is_cimd_client_id("https://example.com/./meta.json"));
}
#[test]
fn rejects_url_with_credentials() {
    assert!(!is_cimd_client_id("https://user:pass@example.com/meta"));
}
#[test]
fn rejects_http_localhost() {
    assert!(!is_cimd_client_id("http://localhost/meta"));
    assert!(!is_cimd_client_id("http://localhost:8080/meta"));
}
#[test]
fn rejects_private_ip_10_0_0_1() {
    assert!(!is_cimd_client_id("https://10.0.0.1/meta"));
}
#[test]
fn rejects_private_ip_172_16_0_1() {
    assert!(!is_cimd_client_id("https://172.16.0.1/meta"));
}
#[test]
fn rejects_private_ip_192_168_1_1() {
    assert!(!is_cimd_client_id("https://192.168.1.1/meta"));
}
#[test]
fn rejects_link_local_169_254_169_254_aws_metadata() {
    assert!(!is_cimd_client_id("https://169.254.169.254/meta"));
}
#[test]
fn rejects_loopback_ip_127_0_0_1_via_https() {
    assert!(!is_cimd_client_id("https://127.0.0.1/meta"));
    assert!(!is_cimd_client_id("https://127.0.0.1:8080/meta"));
}
#[test]
fn accepts_public_ip_like_8_8_8_8() {
    assert!(is_cimd_client_id("https://8.8.8.8/meta"));
}
#[test]
fn rejects_6to4_anycast_relay_192_88_99_1_rfc_7526_deprecated() {
    assert!(!is_cimd_client_id("https://192.88.99.1/meta"));
}
#[test]
fn rejects_multicast_addresses_rfc_5771_224_0_0_0_4() {
    assert!(!is_cimd_client_id("https://224.0.0.1/meta"));
    assert!(!is_cimd_client_id("https://239.255.255.250/meta"));
}
#[test]
fn rejects_reserved_future_use_and_broadcast_addresses_240_0_0_0_4() {
    assert!(!is_cimd_client_id("https://240.0.0.1/meta"));
    assert!(!is_cimd_client_id("https://255.255.255.255/meta"));
}
#[test]
fn rejects_ipv4_mapped_ipv6_targeting_private_link_local_ips() {
    assert!(!is_cimd_client_id("https://[::ffff:169.254.169.254]/meta"));
    assert!(!is_cimd_client_id("https://[::ffff:10.0.0.1]/meta"));
    assert!(!is_cimd_client_id("https://[::ffff:127.0.0.1]/meta"));
}
#[test]
fn rejects_cloud_metadata_hostname() {
    assert!(!is_cimd_client_id("https://metadata.google.internal/meta"));
}
#[test]
fn rejects_subdomain_of_localhost() {
    assert!(!is_cimd_client_id("http://app.localhost/meta"));
    assert!(!is_cimd_client_id("https://app.localhost/meta"));
}
#[test]
fn rejects_ipv6_unspecified_0_0_0_0_day_class() {
    assert!(!is_cimd_client_id("https://[::]/meta"));
}
#[test]
fn rejects_trailing_dot_cloud_metadata_fqdn() {
    assert!(!is_cimd_client_id("https://metadata.google.internal./meta"));
}
#[test]
fn rejects_additional_cloud_metadata_fqdns() {
    assert!(!is_cimd_client_id("https://metadata.goog/meta"));
    assert!(!is_cimd_client_id("https://metadata/meta"));
    assert!(!is_cimd_client_id("https://instance-data/meta"));
    assert!(!is_cimd_client_id(
        "https://instance-data.ec2.internal/meta"
    ));
}
#[test]
fn rejects_ipv6_tunnel_forms_embedding_private_imds_ipv4_6to4_nat64_teredo() {
    assert!(!is_cimd_client_id("https://[2002:7f00:1::]/meta"));
    assert!(!is_cimd_client_id("https://[64:ff9b::7f00:1]/meta"));
    assert!(!is_cimd_client_id("https://[2001:0:0:0:0:0:7f00:1]/meta"));
}
#[test]
fn rejects_deprecated_ipv4_compatible_ipv6_embedding_loopback_imds_private() {
    assert!(!is_cimd_client_id("https://[::127.0.0.1]/meta"));
    assert!(!is_cimd_client_id("https://[::169.254.169.254]/meta"));
    assert!(!is_cimd_client_id("https://[::10.0.0.1]/meta"));
}
#[test]
fn rejects_percent_encoded_dot_segments() {
    assert!(!is_cimd_client_id("https://example.com/%2e%2e/meta"));
    assert!(!is_cimd_client_id("https://example.com/%2e/meta"));
}
#[test]
fn invalid_authority_or_path_0() {
    assert!(!is_cimd_client_id("https:example.com/client.json"));
}
#[test]
fn invalid_authority_or_path_1() {
    assert!(!is_cimd_client_id("https:/example.com/client.json"));
}
#[test]
fn invalid_authority_or_path_2() {
    assert!(!is_cimd_client_id("https:///example.com/client.json"));
}
#[test]
fn invalid_authority_or_path_3() {
    assert!(!is_cimd_client_id("https:////example.com/client.json"));
}
#[test]
fn invalid_authority_or_path_4() {
    assert!(!is_cimd_client_id("https:\\\\example.com\\client.json"));
}
#[test]
fn invalid_authority_or_path_5() {
    assert!(!is_cimd_client_id("https://example.com\\client.json"));
}
#[test]
fn invalid_authority_or_path_6() {
    assert!(!is_cimd_client_id("https://example.com?version=1"));
}
#[test]
fn invalid_authority_or_path_7() {
    assert!(!is_cimd_client_id("https://@example.org/client"));
}
#[test]
fn invalid_authority_or_path_8() {
    assert!(!is_cimd_client_id("https://example.org/path/.%2e/meta"));
}
#[test]
fn invalid_authority_or_path_9() {
    assert!(!is_cimd_client_id("https://example.org/path/%2E./meta"));
}
#[test]
fn server_field_disabled() {
    assert!(
        validate(json!({"disabled":true}))
            .unwrap_err()
            .contains("disabled")
    );
}
#[test]
fn server_field_skip_consent() {
    assert!(
        validate(json!({"skip_consent":true}))
            .unwrap_err()
            .contains("skip_consent")
    );
}
#[test]
fn server_field_enable_end_session() {
    assert!(
        validate(json!({"enable_end_session":true}))
            .unwrap_err()
            .contains("enable_end_session")
    );
}
#[test]
fn server_field_require_pkce() {
    assert!(
        validate(json!({"require_pkce":true}))
            .unwrap_err()
            .contains("require_pkce")
    );
}
#[test]
fn server_field_reference_id() {
    assert!(
        validate(json!({"reference_id":true}))
            .unwrap_err()
            .contains("reference_id")
    );
}
#[test]
fn server_field_user_id() {
    assert!(
        validate(json!({"user_id":true}))
            .unwrap_err()
            .contains("user_id")
    );
}
#[test]
fn server_field_client_id_issued_at() {
    assert!(
        validate(json!({"client_id_issued_at":true}))
            .unwrap_err()
            .contains("client_id_issued_at")
    );
}
#[test]
fn server_field_resources() {
    assert!(
        validate(json!({"resources":true}))
            .unwrap_err()
            .contains("resources")
    );
}
#[test]
fn server_field_skip_consent_alias() {
    assert!(
        validate(json!({"skipConsent":true}))
            .unwrap_err()
            .contains("skipConsent")
    );
}
#[test]
fn server_field_enable_end_session_alias() {
    assert!(
        validate(json!({"enableEndSession":true}))
            .unwrap_err()
            .contains("enableEndSession")
    );
}
#[test]
fn server_field_require_p_k_c_e_alias() {
    assert!(
        validate(json!({"requirePKCE":true}))
            .unwrap_err()
            .contains("requirePKCE")
    );
}
#[test]
fn server_field_client_secret_alias() {
    assert!(
        validate(json!({"clientSecret":true}))
            .unwrap_err()
            .contains("clientSecret")
    );
}
#[test]
fn server_field_reference_id_alias() {
    assert!(
        validate(json!({"referenceId":true}))
            .unwrap_err()
            .contains("referenceId")
    );
}
#[test]
fn server_field_user_id_alias() {
    assert!(
        validate(json!({"userId":true}))
            .unwrap_err()
            .contains("userId")
    );
}
#[test]
fn server_field_client_id_alias() {
    assert!(
        validate(json!({"clientId":true}))
            .unwrap_err()
            .contains("clientId")
    );
}
#[test]
fn server_field_application_type_alias() {
    assert!(
        validate(json!({"applicationType":true}))
            .unwrap_err()
            .contains("applicationType")
    );
}
#[test]
fn server_field_token_endpoint_auth_method_alias() {
    assert!(
        validate(json!({"tokenEndpointAuthMethod":true}))
            .unwrap_err()
            .contains("tokenEndpointAuthMethod")
    );
}
#[test]
fn server_field_redirect_uris_alias() {
    assert!(
        validate(json!({"redirectUris":true}))
            .unwrap_err()
            .contains("redirectUris")
    );
}
#[test]
fn server_field_post_logout_redirect_uris_alias() {
    assert!(
        validate(json!({"postLogoutRedirectUris":true}))
            .unwrap_err()
            .contains("postLogoutRedirectUris")
    );
}
#[test]
fn server_field_grant_types_alias() {
    assert!(
        validate(json!({"grantTypes":true}))
            .unwrap_err()
            .contains("grantTypes")
    );
}
#[test]
fn server_field_response_types_alias() {
    assert!(
        validate(json!({"responseTypes":true}))
            .unwrap_err()
            .contains("responseTypes")
    );
}
#[test]
fn server_field_scopes() {
    assert!(
        validate(json!({"scopes":true}))
            .unwrap_err()
            .contains("scopes")
    );
}
#[test]
fn server_field_expires_at_alias() {
    assert!(
        validate(json!({"expiresAt":true}))
            .unwrap_err()
            .contains("expiresAt")
    );
}
#[test]
fn server_field_created_at_alias() {
    assert!(
        validate(json!({"createdAt":true}))
            .unwrap_err()
            .contains("createdAt")
    );
}
#[test]
fn server_field_updated_at_alias() {
    assert!(
        validate(json!({"updatedAt":true}))
            .unwrap_err()
            .contains("updatedAt")
    );
}
#[test]
fn server_field_software_id_alias() {
    assert!(
        validate(json!({"softwareId":true}))
            .unwrap_err()
            .contains("softwareId")
    );
}
#[test]
fn server_field_software_version_alias() {
    assert!(
        validate(json!({"softwareVersion":true}))
            .unwrap_err()
            .contains("softwareVersion")
    );
}
#[test]
fn server_field_software_statement_alias() {
    assert!(
        validate(json!({"softwareStatement":true}))
            .unwrap_err()
            .contains("softwareStatement")
    );
}
#[test]
fn server_field_backchannel_logout_uri_alias() {
    assert!(
        validate(json!({"backchannelLogoutUri":true}))
            .unwrap_err()
            .contains("backchannelLogoutUri")
    );
}
#[test]
fn server_field_backchannel_logout_session_required_alias() {
    assert!(
        validate(json!({"backchannelLogoutSessionRequired":true}))
            .unwrap_err()
            .contains("backchannelLogoutSessionRequired")
    );
}
#[test]
fn server_field_jwks_uri_alias() {
    assert!(
        validate(json!({"jwksUri":true}))
            .unwrap_err()
            .contains("jwksUri")
    );
}
#[test]
fn server_field_dpop_bound_access_tokens_alias() {
    assert!(
        validate(json!({"dpopBoundAccessTokens":true}))
            .unwrap_err()
            .contains("dpopBoundAccessTokens")
    );
}
#[test]
fn server_field_subject_type_alias() {
    assert!(
        validate(json!({"subjectType":true}))
            .unwrap_err()
            .contains("subjectType")
    );
}
#[test]
fn server_field_client_secret() {
    assert!(
        validate(json!({"client_secret":true}))
            .unwrap_err()
            .contains("client_secret")
    );
}
#[test]
fn server_field_client_secret_expires_at() {
    assert!(
        validate(json!({"client_secret_expires_at":true}))
            .unwrap_err()
            .contains("client_secret_expires_at")
    );
}
#[test]
fn server_field_backchannel_logout_uri() {
    assert!(
        validate(json!({"backchannel_logout_uri":true}))
            .unwrap_err()
            .contains("backchannel_logout_uri")
    );
}
#[test]
fn server_field_backchannel_logout_session_required() {
    assert!(
        validate(json!({"backchannel_logout_session_required":true}))
            .unwrap_err()
            .contains("backchannel_logout_session_required")
    );
}
#[test]
fn server_field_client_discovery_id_alias() {
    assert!(
        validate(json!({"clientDiscoveryId":true}))
            .unwrap_err()
            .contains("clientDiscoveryId")
    );
}
#[test]
fn invalid_client_name_0() {
    assert!(
        validate(json!({"client_name":""}))
            .unwrap_err()
            .contains("client_name")
    );
}
#[test]
fn invalid_client_name_1() {
    assert!(
        validate(json!({"client_name":" "}))
            .unwrap_err()
            .contains("client_name")
    );
}
#[test]
fn invalid_client_name_2() {
    assert!(
        validate(json!({"client_name":null}))
            .unwrap_err()
            .contains("client_name")
    );
}
#[test]
fn invalid_client_name_3() {
    assert!(
        validate(json!({"client_name":123}))
            .unwrap_err()
            .contains("client_name")
    );
}
#[test]
fn invalid_application_type_0() {
    assert!(
        validate(json!({"application_type":"desktop"}))
            .unwrap_err()
            .contains("application_type")
    );
}
#[test]
fn invalid_subject_type_0() {
    assert!(
        validate(json!({"subject_type":"a"}))
            .unwrap_err()
            .contains("subject_type")
    );
}
#[test]
fn invalid_contacts_0() {
    assert!(
        validate(json!({"contacts":[]}))
            .unwrap_err()
            .contains("contacts")
    );
}
#[test]
fn invalid_contacts_1() {
    assert!(
        validate(json!({"contacts":[""]}))
            .unwrap_err()
            .contains("contacts")
    );
}
#[test]
fn invalid_contacts_2() {
    assert!(
        validate(json!({"contacts":"security@example.com"}))
            .unwrap_err()
            .contains("contacts")
    );
}
#[test]
fn invalid_dpop_bound_access_tokens_0() {
    assert!(
        validate(json!({"dpop_bound_access_tokens":"true"}))
            .unwrap_err()
            .contains("dpop_bound_access_tokens")
    );
}
#[test]
fn invalid_scope_0() {
    assert!(
        validate(json!({"scope":["openid"]}))
            .unwrap_err()
            .contains("scope")
    );
}
#[test]
fn invalid_client_id_0() {
    assert!(
        validate(json!({"client_id":"https://evil.example.com/meta"}))
            .unwrap_err()
            .contains("client_id")
    );
}
#[test]
fn invalid_client_id_1() {
    assert!(
        validate(json!({"client_id":" https://example.com/client-metadata.json"}))
            .unwrap_err()
            .contains("client_id")
    );
}
#[test]
fn invalid_client_id_2() {
    assert!(
        validate(json!({"client_id":"https://example.com/client-metadata.json "}))
            .unwrap_err()
            .contains("client_id")
    );
}
#[test]
fn invalid_client_id_3() {
    assert!(
        validate(json!({"client_id":"https://example.com:443/client-metadata.json"}))
            .unwrap_err()
            .contains("client_id")
    );
}
#[test]
fn invalid_token_endpoint_auth_method_0() {
    assert!(
        validate(json!({"token_endpoint_auth_method":"client_secret_basic"}))
            .unwrap_err()
            .contains("symmetric")
    );
}
#[test]
fn invalid_token_endpoint_auth_method_1() {
    assert!(
        validate(json!({"token_endpoint_auth_method":"client_secret_jwt"}))
            .unwrap_err()
            .contains("symmetric")
    );
}
#[test]
fn invalid_token_endpoint_auth_method_2() {
    assert!(
        validate(json!({"token_endpoint_auth_method":"client_secret_post"}))
            .unwrap_err()
            .contains("symmetric")
    );
}
#[test]
fn invalid_token_endpoint_auth_method_3() {
    assert!(
        validate(json!({"token_endpoint_auth_method":"private_key_jwt"}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_token_endpoint_auth_method_4() {
    assert!(
        validate(json!({"token_endpoint_auth_method":"custom_method"}))
            .unwrap_err()
            .contains("token_endpoint_auth_method")
    );
}
#[test]
fn invalid_token_endpoint_auth_method_5() {
    assert!(
        validate(json!({"token_endpoint_auth_method":""}))
            .unwrap_err()
            .contains("token_endpoint_auth_method")
    );
}
#[test]
fn invalid_redirect_uris_0() {
    assert!(
        validate(json!({"redirect_uris":[]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_1() {
    assert!(
        validate(json!({"redirect_uris":["ftp://example.com/callback"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_2() {
    assert!(
        validate(json!({"redirect_uris":["com.example.app:callback"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_3() {
    assert!(
        validate(json!({"redirect_uris":["com.example.app:///callback"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_4() {
    assert!(
        validate(json!({"redirect_uris":["com..example:/callback"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_5() {
    assert!(
        validate(json!({"redirect_uris":["com.-example:/callback"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_6() {
    assert!(
        validate(json!({"redirect_uris":["com.example-:/callback"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_7() {
    assert!(
        validate(json!({"redirect_uris":["https://example.com/cb#fragment"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_redirect_uris_8() {
    assert!(
        validate(json!({"redirect_uris":["javascript:bad"]}))
            .unwrap_err()
            .contains("redirect_uris")
    );
}
#[test]
fn invalid_post_logout_redirect_uris_0() {
    assert!(
        validate(json!({"post_logout_redirect_uris":["cursor://localhost/logout"]}))
            .unwrap_err()
            .contains("post_logout_redirect_uris")
    );
}
#[test]
fn invalid_post_logout_redirect_uris_1() {
    assert!(
        validate(
            json!({"post_logout_redirect_uris":["cursor://anysphere.cursor-mcp/oauth/callback"]})
        )
        .unwrap_err()
        .contains("post_logout_redirect_uris")
    );
}
#[test]
fn invalid_post_logout_redirect_uris_2() {
    assert!(
        validate(json!({"post_logout_redirect_uris":["https://evil.com/logout"]}))
            .unwrap_err()
            .contains("post_logout_redirect_uris")
    );
}
#[test]
fn invalid_response_types_0() {
    assert!(
        validate(json!({"response_types":["token"]}))
            .unwrap_err()
            .contains("response_types")
    );
}
#[test]
fn invalid_grant_types_0() {
    assert!(
        validate(json!({"grant_types":[]}))
            .unwrap_err()
            .contains("grant_types")
    );
}
#[test]
fn invalid_grant_types_1() {
    assert!(
        validate(json!({"grant_types":[" "]}))
            .unwrap_err()
            .contains("grant_types")
    );
}
#[test]
fn invalid_jwks_uri_0() {
    assert!(
        validate(json!({"jwks_uri":"https://user:password@example.com/.well-known/jwks.json"}))
            .unwrap_err()
            .contains("jwks_uri")
    );
}
#[test]
fn invalid_jwks_uri_1() {
    assert!(
        validate(json!({"jwks_uri":"https://example.com/.well-known/jwks.json#keys"}))
            .unwrap_err()
            .contains("jwks_uri")
    );
}
#[test]
fn invalid_jwks_uri_2() {
    assert!(
        validate(json!({"jwks_uri":"https://127.0.0.1/keys"}))
            .unwrap_err()
            .contains("jwks_uri")
    );
}
#[test]
fn invalid_jwks_uri_3() {
    assert!(
        validate(json!({"jwks_uri":"http://example.com/jwks"}))
            .unwrap_err()
            .contains("jwks_uri")
    );
}
#[test]
fn invalid_jwks_0() {
    assert!(
        validate(json!({"jwks":[{"kty":"RSA","n":"modulus","e":"AQAB"}]}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_jwks_1() {
    assert!(
        validate(json!({"jwks":{"keys":[]}}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_jwks_2() {
    assert!(
        validate(json!({"jwks":{"keys":[{"kty":"oct","k":"secret"}]}}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_jwks_3() {
    assert!(
        validate(json!({"jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","d":"d"}]}}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_jwks_4() {
    assert!(
        validate(json!({"jwks":{"keys":[{"kty":"OKP","crv":"Ed25519","x":"x","d":"private"}]}}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_jwks_5() {
    assert!(
        validate(json!({"jwks":{"keys":[{"kty":"EC"}]}}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_jwks_6() {
    assert!(
        validate(json!({"jwks":{"keys":[{"kty":"RSA","n":"n","e":"AQAB","alg":"HS256"}]}}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_jwks_7() {
    assert!(
        validate(
            json!({"jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","alg":"RS256"}]}})
        )
        .unwrap_err()
        .contains("jwks")
    );
}
#[test]
fn invalid_jwks_8() {
    assert!(
        validate(
            json!({"jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"x","y":"y","alg":"ES384"}]}})
        )
        .unwrap_err()
        .contains("jwks")
    );
}
#[test]
fn invalid_jwks_9() {
    assert!(
        validate(json!({"jwks":{"keys":[{"kty":"OKP","crv":"Ed448","x":"x","alg":"EdDSA"}]}}))
            .unwrap_err()
            .contains("jwks")
    );
}
#[test]
fn invalid_client_uri_0() {
    assert!(
        validate(json!({"client_uri":"https://user:password@example.com/resource"}))
            .unwrap_err()
            .contains("client_uri")
    );
}
#[test]
fn invalid_client_uri_1() {
    assert!(
        validate(json!({"client_uri":"javascript:alert(1)"}))
            .unwrap_err()
            .contains("client_uri")
    );
}
#[test]
fn invalid_client_uri_2() {
    assert!(
        validate(json!({"client_uri":"https://127.0.0.1/resource"}))
            .unwrap_err()
            .contains("client_uri")
    );
}
#[test]
fn invalid_client_uri_3() {
    assert!(
        validate(json!({"client_uri":"http://169.254.169.254/latest/meta-data/"}))
            .unwrap_err()
            .contains("client_uri")
    );
}
#[test]
fn invalid_client_uri_4() {
    assert!(
        validate(json!({"client_uri":"https://[::169.254.169.254]/logo.png"}))
            .unwrap_err()
            .contains("client_uri")
    );
}
#[test]
fn invalid_client_uri_5() {
    assert!(
        validate(json!({"client_uri":"ftp://example.com/about"}))
            .unwrap_err()
            .contains("client_uri")
    );
}
#[test]
fn invalid_client_uri_6() {
    assert!(
        validate(json!({"client_uri":"not a url"}))
            .unwrap_err()
            .contains("client_uri")
    );
}
#[test]
fn invalid_logo_uri_0() {
    assert!(
        validate(json!({"logo_uri":"https://user:password@example.com/resource"}))
            .unwrap_err()
            .contains("logo_uri")
    );
}
#[test]
fn invalid_logo_uri_1() {
    assert!(
        validate(json!({"logo_uri":"javascript:alert(1)"}))
            .unwrap_err()
            .contains("logo_uri")
    );
}
#[test]
fn invalid_logo_uri_2() {
    assert!(
        validate(json!({"logo_uri":"https://127.0.0.1/resource"}))
            .unwrap_err()
            .contains("logo_uri")
    );
}
#[test]
fn invalid_logo_uri_3() {
    assert!(
        validate(json!({"logo_uri":"http://169.254.169.254/latest/meta-data/"}))
            .unwrap_err()
            .contains("logo_uri")
    );
}
#[test]
fn invalid_logo_uri_4() {
    assert!(
        validate(json!({"logo_uri":"https://[::169.254.169.254]/logo.png"}))
            .unwrap_err()
            .contains("logo_uri")
    );
}
#[test]
fn invalid_logo_uri_5() {
    assert!(
        validate(json!({"logo_uri":"ftp://example.com/about"}))
            .unwrap_err()
            .contains("logo_uri")
    );
}
#[test]
fn invalid_logo_uri_6() {
    assert!(
        validate(json!({"logo_uri":"not a url"}))
            .unwrap_err()
            .contains("logo_uri")
    );
}
#[test]
fn invalid_tos_uri_0() {
    assert!(
        validate(json!({"tos_uri":"https://user:password@example.com/resource"}))
            .unwrap_err()
            .contains("tos_uri")
    );
}
#[test]
fn invalid_tos_uri_1() {
    assert!(
        validate(json!({"tos_uri":"javascript:alert(1)"}))
            .unwrap_err()
            .contains("tos_uri")
    );
}
#[test]
fn invalid_tos_uri_2() {
    assert!(
        validate(json!({"tos_uri":"https://127.0.0.1/resource"}))
            .unwrap_err()
            .contains("tos_uri")
    );
}
#[test]
fn invalid_tos_uri_3() {
    assert!(
        validate(json!({"tos_uri":"http://169.254.169.254/latest/meta-data/"}))
            .unwrap_err()
            .contains("tos_uri")
    );
}
#[test]
fn invalid_tos_uri_4() {
    assert!(
        validate(json!({"tos_uri":"https://[::169.254.169.254]/logo.png"}))
            .unwrap_err()
            .contains("tos_uri")
    );
}
#[test]
fn invalid_tos_uri_5() {
    assert!(
        validate(json!({"tos_uri":"ftp://example.com/about"}))
            .unwrap_err()
            .contains("tos_uri")
    );
}
#[test]
fn invalid_tos_uri_6() {
    assert!(
        validate(json!({"tos_uri":"not a url"}))
            .unwrap_err()
            .contains("tos_uri")
    );
}
#[test]
fn invalid_policy_uri_0() {
    assert!(
        validate(json!({"policy_uri":"https://user:password@example.com/resource"}))
            .unwrap_err()
            .contains("policy_uri")
    );
}
#[test]
fn invalid_policy_uri_1() {
    assert!(
        validate(json!({"policy_uri":"javascript:alert(1)"}))
            .unwrap_err()
            .contains("policy_uri")
    );
}
#[test]
fn invalid_policy_uri_2() {
    assert!(
        validate(json!({"policy_uri":"https://127.0.0.1/resource"}))
            .unwrap_err()
            .contains("policy_uri")
    );
}
#[test]
fn invalid_policy_uri_3() {
    assert!(
        validate(json!({"policy_uri":"http://169.254.169.254/latest/meta-data/"}))
            .unwrap_err()
            .contains("policy_uri")
    );
}
#[test]
fn invalid_policy_uri_4() {
    assert!(
        validate(json!({"policy_uri":"https://[::169.254.169.254]/logo.png"}))
            .unwrap_err()
            .contains("policy_uri")
    );
}
#[test]
fn invalid_policy_uri_5() {
    assert!(
        validate(json!({"policy_uri":"ftp://example.com/about"}))
            .unwrap_err()
            .contains("policy_uri")
    );
}
#[test]
fn invalid_policy_uri_6() {
    assert!(
        validate(json!({"policy_uri":"not a url"}))
            .unwrap_err()
            .contains("policy_uri")
    );
}
#[test]
fn valid_redirect_uris_0() {
    validate(json!({"redirect_uris":["com.example.app:/callback"]})).unwrap();
}
#[test]
fn valid_redirect_uris_1() {
    validate(json!({"redirect_uris":["com.example.app://host/callback"]})).unwrap();
}
#[test]
fn valid_redirect_uris_2() {
    validate(json!({"redirect_uris":["cursor://anysphere.cursor-mcp/oauth/callback"]})).unwrap();
}
#[test]
fn valid_redirect_uris_3() {
    validate(json!({"redirect_uris":["http://localhost:8888/callback"]})).unwrap();
}
#[test]
fn valid_redirect_uris_4() {
    validate(json!({"redirect_uris":["https://othersite.com/callback"]})).unwrap();
}
#[test]
fn valid_post_logout_redirect_uris_0() {
    validate(json!({"post_logout_redirect_uris":["http://localhost/logout"]})).unwrap();
}
#[test]
fn valid_post_logout_redirect_uris_1() {
    validate(json!({"post_logout_redirect_uris":["com.example.app:/logout"]})).unwrap();
}
#[test]
fn valid_post_logout_redirect_uris_2() {
    validate(json!({"post_logout_redirect_uris":["https://example.com/logout"]})).unwrap();
}
#[test]
fn valid_grant_types_0() {
    validate(json!({"grant_types":["client_credentials"]})).unwrap();
}
#[test]
fn valid_grant_types_1() {
    validate(json!({"grant_types":["authorization_code"]})).unwrap();
}
#[test]
fn valid_grant_types_2() {
    validate(json!({"grant_types":["refresh_token"]})).unwrap();
}
#[test]
fn valid_response_types_0() {
    validate(json!({"response_types":["code"]})).unwrap();
}

#[test]
fn default_and_stripping() {
    let meta=validate(json!({"name":"ignored","uri":"ignored","metadata":{"privileged":true},"client_credentials_scopes":["admin"],"clientCredentialsScopes":["admin"],"icon":"x","public":true,"type":"web","https://example.com/custom":true})).unwrap().metadata;
    assert_eq!(
        serde_json::to_value(meta).unwrap(),
        json!({"client_id":ID,"token_endpoint_auth_method":"none"})
    );
}
#[test]
fn name_preserved() {
    let meta=validate(json!({"client_name":"  Display Name  ","client_uri":"https://example.com","logo_uri":"https://cdn.example.com/logo","grant_types":["authorization_code","refresh_token"]})).unwrap().metadata;
    assert_eq!(meta.client_name.unwrap(), "  Display Name  ");
}
#[test]
fn non_object() {
    for v in [json!(null), json!("string"), json!(42), json!([])] {
        assert!(validate(v).is_err())
    }
}
#[test]
fn warnings() {
    for (id, warning) in [
        ("https://example.com/", "NOT RECOMMENDED"),
        ("https://example.com/client.json?v=1", "query string"),
    ] {
        let v = validate_cimd_metadata(id, json!({"client_id":id}), &Default::default()).unwrap();
        assert!(v.warnings[0].contains(warning))
    }
}
#[test]
fn origin_bound_override() {
    for (key, v) in [
        ("redirect_uris", json!(["https://other.com/cb"])),
        ("client_uri", json!("https://other.com/")),
    ] {
        let doc = json!({"client_id":ID,key:v});
        validate(doc.clone()).unwrap();
        assert!(
            validate_cimd_metadata(
                ID,
                doc,
                &CimdMetadataValidationOptions {
                    origin_bound_fields: vec![key.into()],
                    ..Default::default()
                }
            )
            .unwrap_err()
            .contains("same origin")
        );
    }
}
#[test]
fn valid_public_credentials() {
    for key in [
        json!({"kty":"EC","crv":"P-256","x":"x","y":"y"}),
        json!({"kty":"OKP","crv":"Ed25519","x":"x","alg":"EdDSA"}),
        json!({"kty":"RSA","n":"n","e":"AQAB"}),
    ] {
        let doc=validate(json!({"token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[key]},"grant_types":["client_credentials"]})).unwrap().metadata;
        assert!(doc.client_name.is_none() && doc.redirect_uris.is_none())
    }
}

#[test]
fn fragment() {
    assert!(
        validate_client_id_url("https://example.com/meta#frag")
            .unwrap_err()
            .contains("fragment")
    );
}
#[test]
fn requires_https() {
    assert!(
        validate_client_id_url("http://example.com/meta")
            .unwrap_err()
            .contains("HTTPS")
    );
}

#[test]
fn redirect_transport() {
    for uri in [
        "http://example.org/cb",
        "http://localhost./cb",
        "http://foo.localhost/cb",
        "https://localhost/cb",
        "https://127.0.0.2/cb",
        "https://foo.localhost/cb",
        "http://127.1/cb",
        "http://127.0.0.2/cb",
        "http://2130706433/cb",
        "https://user@example.org/cb",
        "https://example.org/cb#",
        "cursor://user@host/path",
        "ftp://host/path",
    ] {
        assert!(validate(json!({"redirect_uris":[uri]})).is_err(), "{uri}");
        assert!(
            validate(json!({"application_type":"native","redirect_uris":[uri]})).is_err(),
            "{uri}"
        );
    }
    for uri in [
        "http://localhost:9090/cb",
        "http://127.0.0.1/cb",
        "http://[::1]:4000/cb",
        "com.example.app:/cb",
        "cursor://app/cb",
    ] {
        assert!(validate(json!({"redirect_uris":[uri]})).is_ok(), "{uri}");
        assert!(validate(json!({"application_type":"web","redirect_uris":[uri]})).is_err());
    }
}
#[test]
fn logout_transport_even_when_origin_binding_disabled() {
    let id = "https://example.org/meta";
    let o = CimdMetadataValidationOptions {
        origin_bound_fields: vec![],
        ..Default::default()
    };
    for uri in [
        "http://example.org/out",
        "https://name@example.org/out",
        "http://foo.localhost/out",
    ] {
        assert!(
            validate_cimd_metadata(
                id,
                json!({"client_id":id,"post_logout_redirect_uris":[uri]}),
                &o
            )
            .is_err()
        );
    }
}
#[tokio::test]
async fn store_refuses_unvalidated_redirects() {
    let mut doc = validate(json!({})).unwrap().metadata;
    doc.redirect_uris = Some(vec!["http://attacker.example/cb".into()]);
    assert!(MemoryClientStore::default().save(doc, 1).await.is_err());
}

use super::*;

#[tokio::test]
async fn discover_cache_refresh() {
    let m = mock(|_, id| reply(id, "max-age=100")).await;
    let mut o = options();
    o.validation.metadata_profile = CimdMetadataProfile::Mcp20260728;
    let plugin = cimd(o.clone()).unwrap();
    let store = MemoryClientStore::default();
    for _ in 0..2 {
        let client = plugin
            .service
            .discover(&m.id, &store)
            .await
            .unwrap()
            .unwrap();
        assert!(client.allows_redirect("https://example.org/cb"))
    }
    assert_eq!(m.count(), 1);
    cimd(o)
        .unwrap()
        .service
        .discover(&m.id, &store)
        .await
        .unwrap();
    assert_eq!(m.count(), 2)
}
#[test]
fn profile_required_fields() {
    let id = "https://example.com/meta";
    for raw in [
        json!({"client_id":id,"client_name":"MCP"}),
        json!({"client_id":id,"redirect_uris":["https://example.com/cb"]}),
    ] {
        assert!(
            validate_cimd_metadata(
                id,
                raw,
                &CimdMetadataValidationOptions {
                    metadata_profile: CimdMetadataProfile::Mcp20260728,
                    ..Default::default()
                }
            )
            .is_err()
        )
    }
}

// The upstream SDK bridge lives in the test harness. Only map claims
// that the resource server has already verified.
fn scopes(claim: &Value) -> Vec<&str> {
    claim
        .as_str()
        .unwrap_or_default()
        .split(' ')
        .filter(|s| !s.is_empty())
        .collect::<indexmap::IndexSet<_>>()
        .into_iter()
        .collect()
}
fn auth_info(header: Option<&str>, claims: &Value, resource: &str) -> Option<Value> {
    use better_auth_oauth2::{AccessTokenAuthorizationScheme, parse_access_token_authorization};
    let auth = parse_access_token_authorization(header)?;
    if !matches!(
        auth.scheme,
        AccessTokenAuthorizationScheme::Bearer | AccessTokenAuthorizationScheme::DPoP
    ) || auth.token.contains(char::is_whitespace)
    {
        return None;
    }
    let client = claims["client_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())?;
    Some(
        json!({"clientId":client,"token":auth.token,"scopes":scopes(&claims["scope"]),"resource":resource,"expiresAt":claims["exp"],"extra":{"accessTokenClaims":claims}}),
    )
}
#[test]
fn requires_nonempty_client_claim() {
    for claim in [
        Value::Null,
        json!(true),
        json!([]),
        json!(123),
        json!(""),
        json!("   "),
    ] {
        assert!(
            auth_info(
                Some("Bearer token"),
                &json!({"client_id":claim}),
                "https://example.org"
            )
            .is_none()
        )
    }
}
#[test]
fn malformed_authorization() {
    for header in [
        None,
        Some("Bearer"),
        Some("Basic token"),
        Some("DPoP "),
        Some("Bearer token trailing"),
        Some("Bearer   "),
    ] {
        assert!(
            auth_info(
                header,
                &json!({"client_id":"client"}),
                "https://example.org"
            )
            .is_none()
        )
    }
}
#[test]
fn scope_claim_must_be_string() {
    assert_eq!(
        scopes(&json!("mcp:base  greeting mcp:base")),
        ["mcp:base", "greeting"]
    );
    assert!(scopes(&Value::Null).is_empty());
    assert!(scopes(&json!(["mcp:base"])).is_empty());
}
#[test]
fn verified_auth_info() {
    for scheme in ["DPoP", "Bearer"] {
        let claims = json!({"client_id":"mcp-client","scope":"mcp:base mcp:base","exp":1800000000});
        let info = auth_info(
            Some(&format!("{scheme} actual-token")),
            &claims,
            "https://resource.example.org/mcp",
        )
        .unwrap();
        assert_eq!(
            info,
            json!({"clientId":"mcp-client","scopes":["mcp:base"],"token":"actual-token","expiresAt":1800000000,"resource":"https://resource.example.org/mcp","extra":{"accessTokenClaims":claims}})
        );
    }
}

//! `resource-challenge.test.ts`

use ::http::{HeaderMap, StatusCode};
use better_auth_core::error::{ApiError, Error};
use better_auth_oauth_provider::{
    ResourceServerChallengeOptions, create_resource_server_challenge,
};
use better_auth_oauth2::{
    AccessTokenJwtVerifyOptions, VerifyAccessTokenOptions, VerifyAccessTokenRequestOptions,
    create_insufficient_scope_error, request_to_resource_input, verify_access_token_request,
};
use indexmap::IndexMap;
use serde_json::{Value, json};

use super::common::*;

const API: &str = "https://api.example.com";
const AT_API: &str =
    r#"resource_metadata="https://api.example.com/.well-known/oauth-protected-resource""#;

type Options<'a> = ResourceServerChallengeOptions<'a>;

fn denied(status: StatusCode, body: Value) -> Error {
    ApiError::from_status(status, Some(body)).into()
}

fn unauthorized(body: Value) -> Error {
    denied(StatusCode::UNAUTHORIZED, body)
}

fn missing_token() -> Error {
    unauthorized(json!({ "message": "missing bearer token" }))
}

fn missing_scopes(scopes: &[&str]) -> Error {
    Error::other(create_insufficient_scope_error(&strings(scopes), None).unwrap())
}

fn described(status: StatusCode, error: &str, description: &str) -> Error {
    let body = json!({
        "message": description,
        "error": error,
        "error_description": description,
    });
    denied(status, body)
}

fn invalid_proof(description: &str) -> Error {
    described(StatusCode::UNAUTHORIZED, "invalid_dpop_proof", description)
}

fn expired() -> Error {
    described(StatusCode::UNAUTHORIZED, "invalid_token", "token expired")
}

struct Challenge {
    status: u16,
    header: String,
    body: Value,
}

fn challenge_all(error: &Error, resources: &[&str], options: &Options) -> Challenge {
    let answer = create_resource_server_challenge(error, &strings(resources), options);
    let answer = answer.unwrap().expect("the error is challenged");
    let answer = answer.as_api_error().unwrap();
    let headers = &answer.headers;
    assert_eq!(headers["access-control-expose-headers"], "WWW-Authenticate");
    Challenge {
        status: answer.status.as_u16(),
        header: headers["www-authenticate"].to_str().unwrap().to_owned(),
        body: answer.body.clone().unwrap_or_default(),
    }
}

fn challenge(error: &Error, resource: &str, options: &Options) -> Challenge {
    challenge_all(error, &[resource], options)
}

/// The options of a server for ES256 proofs that saw this `Authorization`
/// header.
fn es256<'a>(algorithms: &'a [String], authorization: Option<&'a str>) -> Options<'a> {
    Options {
        dpop_signing_algorithms: Some(algorithms),
        authorization: authorization.map(Some),
        ..Default::default()
    }
}

#[test]
fn exposes_every_kind_of_challenge() {
    let proof = json!({ "message": "invalid DPoP proof", "error": "invalid_dpop_proof" });
    for error in [
        missing_token(),
        missing_scopes(&["files:write"]),
        unauthorized(proof),
    ] {
        // Checks the exposed headers.
        assert_ne!(challenge(&error, API, &Options::default()).header, "");
    }
}

#[test]
fn derives_the_metadata_url_from_the_resource() {
    for (resource, path) in [
        (
            "https://api.example.com/mcp/tools?tenant=a",
            "/mcp/tools?tenant=a",
        ),
        ("https://api.example.com/api/", "/api"),
        ("https://api.example.com/api", "/api"),
    ] {
        let answer = challenge(&missing_token(), resource, &Options::default());
        assert_eq!(answer.status, 401);
        let url = format!("{API}/.well-known/oauth-protected-resource{path}");
        assert_eq!(answer.header, format!("Bearer resource_metadata=\"{url}\""));
    }
}

#[test]
fn challenges_once_per_resource() {
    let resources = [
        "https://api.example.com/calendar/",
        "https://files.example.com",
    ];
    let answer = challenge_all(&missing_token(), &resources, &Options::default());
    assert_eq!(
        answer.header,
        r#"Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/calendar", Bearer resource_metadata="https://files.example.com/.well-known/oauth-protected-resource""#
    );
}

#[test]
fn names_the_scopes_a_token_lacks() {
    let error = missing_scopes(&["files:write", "files:delete"]);
    let answer = challenge(
        &error,
        "https://api.example.com/mcp/tools",
        &Options::default(),
    );
    assert_eq!(answer.status, 403);
    assert_eq!(
        answer.header,
        r#"Bearer error="insufficient_scope", scope="files:write files:delete", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp/tools", error_description="access token is missing required scope: files:write files:delete""#
    );

    // They win over the configured ones.
    let hint = strings(&["files:read"]);
    let options = Options {
        challenge_scopes: Some(&hint),
        ..Default::default()
    };
    let answer = challenge(&missing_scopes(&["files:write"]), API, &options);
    assert!(answer.header.contains(r#"scope="files:write""#));
}

#[test]
fn leaves_other_refusals_alone() {
    let message = "user is not a member of this organization";
    let error = denied(StatusCode::FORBIDDEN, json!({ "message": message }));
    let answer = create_resource_server_challenge(&error, &strings(&[API]), &Options::default());
    assert!(answer.unwrap().is_none());
}

#[test]
fn finds_the_metadata_of_a_resource_that_is_not_a_url() {
    let url = "https://api.example.com/.well-known/oauth-protected-resource";
    let mappings = IndexMap::from([("urn:example:mcp".to_owned(), url.to_owned())]);
    let options = Options {
        resource_metadata_mappings: Some(&mappings),
        ..Default::default()
    };
    let answer = challenge(&missing_scopes(&["mcp:tools"]), "urn:example:mcp", &options);
    assert_eq!(answer.status, 403);
    assert_eq!(
        answer.header,
        format!(
            r#"Bearer error="insufficient_scope", scope="mcp:tools", {AT_API}, error_description="access token is missing required scope: mcp:tools""#
        )
    );
}

#[test]
fn cleans_the_description_of_missing_scopes() {
    let with = |description: Value| {
        let body = json!({
            "message": "access token is missing required scope: files:write",
            "error": "insufficient_scope",
            "scope": "files:write",
            "error_description": description,
        });
        challenge(
            &denied(StatusCode::FORBIDDEN, body),
            API,
            &Options::default(),
        )
    };
    let prefix = format!(r#"Bearer error="insufficient_scope", scope="files:write", {AT_API}"#);
    let injected = "bad \"scope\"\r\nSet-Cookie: x=y";
    let answer = with(injected.into());
    assert_eq!(answer.status, 403);
    let expected = format!(r#"{prefix}, error_description="bad 'scope' Set-Cookie: x=y""#);
    assert_eq!(answer.header, expected);
    assert_eq!(answer.body["error"], "insufficient_scope");
    assert_eq!(answer.body["error_description"], injected);

    for description in [json!(42), Value::Null, json!("\u{e9}\u{e8}")] {
        let answer = with(description);
        assert_eq!(answer.status, 403);
        assert_eq!(answer.header, prefix);
    }
}

#[test]
fn refuses_malformed_challenge_scopes() {
    let scopes = strings(&["files:read injected"]);
    let options = Options {
        challenge_scopes: Some(&scopes),
        ..Default::default()
    };
    let failed = create_resource_server_challenge(&missing_token(), &strings(&[API]), &options);
    let error = failed.unwrap_err().to_string();
    assert!(error.contains("invalid challenge scope"), "{error}");
}

#[test]
fn answers_an_invalid_proof_with_a_dpop_challenge() {
    let algorithms = strings(&["ES256"]);
    let options = es256(&algorithms, None);
    for (description, cleaned) in [
        (
            "DPoP proof header is required",
            "DPoP proof header is required",
        ),
        (
            "DPoP proof typ must be \"dpop+jwt\"",
            "DPoP proof typ must be 'dpop+jwt'",
        ),
        ("bad\\slash", "bad slash"),
        ("caf\u{e9} au lait", "caf au lait"),
        ("bad\r\ninjected", "bad injected"),
        ("  tab\tand\u{7f}del  ", "tab and del"),
    ] {
        let answer = challenge(&invalid_proof(description), API, &options);
        assert_eq!(answer.status, 401);
        let expected = format!(
            r#"DPoP error="invalid_dpop_proof", error_description="{cleaned}", algs="ES256""#
        );
        assert_eq!(answer.header, expected);
        assert_eq!(answer.body["error"], "invalid_dpop_proof");
        assert_eq!(answer.body["error_description"], description);
    }
    let answer = challenge(&invalid_proof("\r\n"), API, &options);
    assert_eq!(
        answer.header,
        r#"DPoP error="invalid_dpop_proof", algs="ES256""#
    );
}

#[test]
fn answers_dpop_requests_with_dpop_challenges() {
    let algorithms = strings(&["ES256"]);
    let read = strings(&["files:read"]);
    let answer = |error: &Error, header| challenge(error, API, &es256(&algorithms, Some(header)));
    let expected = r#"DPoP error="invalid_token", error_description="token expired", algs="ES256""#;
    for header in ["DPoP access-token", "dpop access-token"] {
        let answer = answer(&expired(), header);
        assert_eq!(answer.status, 401);
        assert_eq!(answer.header, expected);
    }

    let error = unauthorized(json!({ "message": "invalid access token" }));
    assert_eq!(
        answer(&error, "DPoP access-token").header,
        r#"DPoP error="invalid_token", error_description="invalid access token", algs="ES256""#
    );
    let without_message = answer(&unauthorized(json!({ "message": "" })), "DPoP access-token");
    assert_eq!(
        without_message.header,
        r#"DPoP error="invalid_token", algs="ES256""#
    );
    assert_eq!(without_message.body["error"], "invalid_token");

    let options = Options {
        challenge_scopes: Some(&read),
        ..es256(&algorithms, Some("DPoP access-token"))
    };
    let answer = challenge(&missing_scopes(&["files:write"]), API, &options);
    assert_eq!(answer.status, 403);
    assert_eq!(
        answer.header,
        r#"DPoP error="insufficient_scope", scope="files:write", error_description="access token is missing required scope: files:write", algs="ES256""#
    );
    assert_eq!(answer.body["error"], "insufficient_scope");
}

#[test]
fn answers_bearer_requests_with_dpop_challenges_only_when_a_proof_is_needed() {
    let algorithms = strings(&["ES256"]);
    let options = es256(&algorithms, Some("Bearer access-token"));
    let bound = json!({
        "message": "DPoP proof required",
        "error": "invalid_token",
        "error_description": "DPoP proof required for DPoP-bound token",
    });
    for (error, expected) in [
        (
            invalid_proof("DPoP proof header is required"),
            r#"DPoP error="invalid_dpop_proof", error_description="DPoP proof header is required", algs="ES256""#,
        ),
        (
            unauthorized(bound),
            r#"DPoP error="invalid_token", error_description="DPoP proof required for DPoP-bound token", algs="ES256""#,
        ),
    ] {
        let answer = challenge(&error, API, &options);
        assert_eq!(answer.status, 401);
        assert_eq!(answer.header, expected);
    }

    let answer = challenge(&missing_scopes(&["files:write"]), API, &options);
    let expected = r#"Bearer error="insufficient_scope", scope="files:write", resource_metadata="#;
    assert!(answer.header.starts_with(expected));

    let expected =
        format!(r#"Bearer error="invalid_token", error_description="token expired", {AT_API}"#);
    for authorization in [
        Some("Bearer access-token"),
        None,
        Some("Basic dXNlcjpwYXNz"),
    ] {
        let options = Options {
            authorization: Some(authorization),
            ..Default::default()
        };
        assert_eq!(challenge(&expired(), API, &options).header, expected);
    }
}

#[test]
fn reports_what_is_wrong_with_a_token() {
    let scopes = strings(&["mcp:read"]);
    let options = Options {
        challenge_scopes: Some(&scopes),
        ..Default::default()
    };
    let answer = challenge(&expired(), "https://api.example.com/mcp", &options);
    assert_eq!(answer.status, 401);
    assert_eq!(
        answer.header,
        r#"Bearer error="invalid_token", error_description="token expired", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", scope="mcp:read""#
    );
    assert_eq!(
        answer.body,
        json!({
            "message": "token expired",
            "error": "invalid_token",
            "error_description": "token expired",
        })
    );

    let error =
        unauthorized(json!({ "message": "invalid access token", "error": "invalid_token" }));
    let expected = format!(
        r#"Bearer error="invalid_token", error_description="invalid access token", {AT_API}"#
    );
    assert_eq!(challenge(&error, API, &Options::default()).header, expected);

    let answer = challenge(&missing_token(), API, &Options::default());
    assert_eq!(answer.header, format!("Bearer {AT_API}"));
    assert_eq!(answer.body, json!({ "message": "missing bearer token" }));
}

#[tokio::test]
async fn answers_unsupported_schemes_with_a_bearer_challenge() {
    let resource = "https://api.example.com/mcp";
    let proof =
        json!({ "message": "DPoP proof header is required", "error": "invalid_dpop_proof" });
    for authorization in [None, Some("Basic dXNlcjpwYXNz")] {
        let options = Options {
            authorization: Some(authorization),
            ..Default::default()
        };
        let answer = challenge(&unauthorized(proof.clone()), resource, &options);
        assert!(answer.header.starts_with("Bearer "), "{}", answer.header);
    }

    for authorization in ["Basic dXNlcjpwYXNz", "access-token"] {
        let headers: HeaderMap = headers(&[("authorization", authorization)]);
        let request = request_to_resource_input("POST", resource, &headers);
        let options = VerifyAccessTokenRequestOptions {
            base: VerifyAccessTokenOptions {
                jwks_url: Some("https://auth.example.com/jwks".into()),
                verify_options: AccessTokenJwtVerifyOptions::new(
                    strings(&["https://auth.example.com"]),
                    strings(&[resource]),
                ),
                required_scopes: None,
                is_scope_satisfied: None,
                jwks_fetch: None,
                jwks_cache_key: None,
                remote_verify: None,
                cache: None,
            },
            dpop: None,
        };
        let error = verify_access_token_request(&request, &options)
            .await
            .unwrap_err();
        let options = Options {
            authorization: Some(Some(authorization)),
            ..Default::default()
        };
        let answer = challenge(&Error::other(error), resource, &options);
        assert_eq!(answer.status, 401);
        assert_eq!(
            answer.header,
            r#"Bearer error="invalid_token", error_description="authorization scheme must be Bearer or DPoP", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp""#
        );
    }
}

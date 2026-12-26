# SSO test map

The 44 Rust tests in [tests.rs](src/tests.rs), [regressions.rs](src/regressions.rs) and [providers.rs](src/providers.rs) exercise selected scenarios from 20 upstream suites. Each Rust test is counted once under its main subject. A row does not imply that all the TypeScript cases in that suite have been ported.

Run `cargo test -p ferro-auth-sso` from the workspace. The integration tests use in-memory SQLite, mock DNS resolvers and local OIDC endpoints.

| Upstream suite under `packages/sso/src` | Upstream declarations | Rust tests | Test names |
| --- | ---: | ---: | --- |
| `domain-verification-concurrency.test.ts` | 6 | 2 | `domain_verification_concurrency`, `domain_verification_concurrency_rejects_stale_proof` |
| `domain-verification.test.ts` | 31 | 1 | `domain_verification` |
| `oauth-provider.test.ts` | 2 | 1 | `oauth_provider` |
| `oidc-user-resolution-http-e2e.test.ts` | 11 | 1 | `oidc_user_resolution_http_e2e` |
| `oidc.test.ts` | 49 | 1 | `oidc_rejects_redirect` |
| `provider-lock.test.ts` | 3 | 1 | `provider_lock` |
| `provider-reference.test.ts` | 4 | 2 | `provider_reference_secret_rotation`, `provider_reference_record_replacement` |
| `providers.test.ts` | 97 | 2 | `providers`, `providers_client` |
| `saml-clock-skew.test.ts` | 4 | 1 | `saml_clock_skew` |
| `saml.test.ts` | 160 | 5 | `saml_bindings`, `saml_replay`, `saml_signed_requests`, `saml_metadata_authority`, `saml_metadata_policy` |
| `user-resolution.test.ts` | 5 | 1 | `user_resolution` |
| `utils.test.ts` | 25 | 1 | `utils` |
| `linking/org-assignment.security.test.ts` | 5 | 1 | `org_assignment_security` |
| `linking/org-assignment.test.ts` | 19 | 1 | `org_assignment` |
| `oidc/discovery.test.ts` | 88 | 2 | `oidc_discovery`, `oidc_discovery_relative_endpoints` |
| `oidc/id-token.test.ts` | 5 | 1 | `oidc_id_token` |
| `routes/helpers.test.ts` | 15 | 1 | `routes_helpers` |
| `saml/algorithms.test.ts` | 38 | 1 | `saml_algorithms` |
| `saml/assertions.test.ts` | 24 | 3 | `saml_assertions_xml_guards`, `saml_exclusive_c14n`, `saml_signed_assertion` |
| `saml/response-binding.test.ts` | 17 | 2 | `saml_response_binding`, `saml_response_binding_request_id` |

The upstream column counts 608 source lines beginning with an `it` or `test` call, including parameterized declarations. It is a source inventory, so the counts can differ from a test runner’s totals.

## Security and parity regressions

| Finding | Tests | Coverage |
| --- | --- | --- |
| H1 | `trusted_name_cannot_link` | A pre-existing unverified provider cannot link a verified user via a trusted name. |
| H2 | `tenant_selection`, `exact_domain_wins` | Defaults, verified domains, subdomains and exact matches under competing registrations |
| H3, H4 | `linked_provider_lifecycle` | Signed login, rollover, replacement, mapping, identity conflict and account cleanup |
| H7 | `inclusive_namespaces`, `xsw_1_to_8`, `nameid_markup_and_keyinfo` | Independently canonicalized signed fixtures, multiple prefixes, default namespace, wrapping variants, comments, PI, CDATA and untrusted embedded certificates |
| M1, M2, M7 | `mapped_saml_identity` | Mapped verification, stable subject across email changes, outside-domain signup, name parts, additional fields and multiple email values |
| M3, M4 | `organization_invitation_expiry` | Case-insensitive pending invitations, expiry and assignment with verification off |
| M5 | `callback_error_state` | Trusted state, single use, encoded IdP errors and local callback failures |
| M6, M8 | `public_endpoints_and_issuer_change` | Public HTTPS, private host rejection, explicit loopback and refreshed endpoints |
| LOW | `rsa_id_token_algorithms`, `registration_database_error` | RS384, RS512, PS384, PS512 and ES512 ID token verification and propagation of database failures |

Existing cases also check redirect refusal (`oidc_rejects_redirect`), duplicate registration (`linked_provider_lifecycle`), metadata comments (`saml_metadata_authority`), SP signing certificates (`saml_metadata_policy`) and UTC issue instants (`saml_bindings`).

## Implementation differences

- The XML verifier accepts a restricted exclusive canonicalization and signature profile (RSA-SHA256/384/512 and ECDSA-SHA256/384 verification; RSA-only outbound `AuthnRequest` signing). Encrypted assertions and SAML single logout are unsupported.
- OIDC supports public HTTPS endpoints with address pinning for non-trusted hosts and explicit trusted origins, and verifies ID tokens signed with RS256/384/512, PS256/384/512, ES256/384/512 and EdDSA.

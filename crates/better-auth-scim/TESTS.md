# SCIM test map

The 50 Rust tests in [tests.rs](src/tests.rs) and [regressions.rs](src/regressions.rs) exercise selected scenarios from 35 upstream suites. Each Rust test is counted once under its main subject. A row does not imply that all the TypeScript cases in that suite have been ported.

Run `cargo test -p better-auth-scim` from the workspace. The integration tests use in-memory SQLite and local HTTP endpoints.

| Upstream suite under `packages/scim/src` | Upstream declarations | Rust tests | Test names |
| --- | ---: | ---: | --- |
| `collection-query.test.ts` | 17 | 1 | `collection_query` |
| `discovery.test.ts` | 3 | 1 | `discovery` |
| `resource-attribute-projection.test.ts` | 9 | 1 | `resource_attribute_projection` |
| `resource-key.test.ts` | 3 | 1 | `resource_key` |
| `schema-conformance.test.ts` | 8 | 1 | `schema_conformance` |
| `scim-active-normalization.test.ts` | 22 | 1 | `active_normalization` |
| `scim-attribute-names.test.ts` | 8 | 1 | `attribute_names` |
| `scim-attribute-projection.test.ts` | 6 | 1 | `attribute_projection` |
| `scim-connections.test.ts` | 10 | 1 | `connections` |
| `scim-create-uniqueness.test.ts` | 12 | 1 | `create_uniqueness` |
| `scim-dynamic-authentication.test.ts` | 15 | 1 | `dynamic_authentication` |
| `scim-enterprise-user.test.ts` | 14 | 2 | `enterprise_user`, `enterprise_schema_required` |
| `scim-entra-conformance.test.ts` | 7 | 1 | `entra_conformance` |
| `scim-filter-interoperability.test.ts` | 4 | 1 | `filter_interoperability` |
| `scim-google-conformance.test.ts` | 5 | 1 | `google_conformance` |
| `scim-group-cardinality.test.ts` | 6 | 1 | `group_cardinality` |
| `scim-group-list-query.test.ts` | 2 | 1 | `group_list_query` |
| `scim-group-patch-delta.test.ts` | 5 | 1 | `group_patch_delta` |
| `scim-groups-v2.test.ts` | 13 | 1 | `groups_v2` |
| `scim-http-contract.test.ts` | 18 | 2 | `http_contract`, `http_contract_errors` |
| `scim-http-e2e.test.ts` | 2 | 2 | `http_e2e`, `http_e2e_axum_listener` |
| `scim-identity-resolution.test.ts` | 21 | 1 | `identity_resolution` |
| `scim-managed-connections.test.ts` | 16 | 1 | `managed_connections` |
| `scim-null-attributes.test.ts` | 17 | 1 | `null_attributes` |
| `scim-okta-conformance.test.ts` | 15 | 1 | `okta_conformance` |
| `scim-profile.test.ts` | 1 | 1 | `profile` |
| `scim-projection.test.ts` | 12 | 2 | `projection`, `projection_organization_group_grant` |
| `scim-provisioning-domain.test.ts` | 2 | 1 | `provisioning_domain` |
| `scim-read-limits.test.ts` | 15 | 1 | `read_limits` |
| `scim-sqlite.test.ts` | 3 | 1 | `sqlite` |
| `scim-sso-http-e2e.test.ts` | 1 | 2 | `sso_active_link`, `sso_http_e2e_session_revocation` |
| `scim-sso-registration.test.ts` | 1 | 1 | `sso_registration` |
| `scim-user-concurrency.test.ts` | 8 | 1 | `user_concurrency` |
| `scim-user-fencing.test.ts` | 1 | 1 | `user_fencing` |
| `scim-user-patch.test.ts` | 17 | 2 | `user_patch`, `user_patch_invalid_intermediate_shape` |

The upstream column counts 319 source lines beginning with an `it` or `test` call, including parameterized declarations. It is a source inventory, so the counts can differ from a test runner’s totals.

## Security and parity regressions

| Finding | Tests | Coverage |
| --- | --- | --- |
| H5 | `reused_external_id_delete` | Reassigned external ID, tombstone replacement, session revocation and restoration |
| H6 | `remove_members_value` | Objects, strings and null fail without mutation. Arrays remove selected members and an omitted value clears the group. |
| M9 | `shared_user_sessions` | Deactivation and deletion across two connections, including removal of the final active source |
| M10 | `deleted_auth_users` | Tombstone and linked user deletion, cascade or repair, recreation and removal |
| M11, M13 | `credential_expiration_and_retirement` | Rotation at the active limit after expiry, managed credential revocation and retirement |
| M12 | `patch_schema_parity` | Name merging, plain manager ID, singleton boolean array and removal of active |
| M13 | `resume_static_decommission` | Interrupted second batch, durable first 100 users, immediate access denial, resume and idempotent completion |
| LOW | `read_only_and_stable_version`, `transient_identity_retry` | Read without creating a binding, stable no-op ETag, resource Location headers and retry after rollback |

## Implementation differences

- The adapter stores resource attributes and group membership as JSON with additional lookup keys and revisions. Query execution and group updates differ from the normalized upstream implementation.
- Session revocation considers active sources across connections. Organization grants remain scoped to individual connections. Decommissioning uses a transaction-scoped revision lock and a durable progress count.

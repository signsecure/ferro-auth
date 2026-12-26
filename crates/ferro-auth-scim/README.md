![FerroAuth by SignSecure — Authentication for Rust](https://raw.githubusercontent.com/signsecure/ferro-auth/main/assets/ferro-auth.png)

# SCIM directory provisioning

Add `scim(ScimOptions { .. })?` to the server plugins, configuring at least one of `connections`, `authentication` or `managed_secret`. Apply the schema and use a database adapter with native transactions. Discovery is available under `/scim/v2` relative to the FerroAuth base URL. Requests to Users and Groups need a bearer credential with the corresponding read or write scope (`scim.users.read`, `scim.users.write`, `scim.groups.read`, `scim.groups.write`, exported as `SCOPES`).

## Connections and credentials

- Add `Connection::new(id, token)?` entries to `ScimOptions.connections` for preconfigured connections with all four scopes (or build `Credential::new(id, token)?` entries for custom scopes or expiry). Supply a high-entropy token through application secret storage. The constructor retains a digest. The provisioning domain defaults to the connection ID.
- Set `ScimOptions.authentication` to a `BearerVerifier` for external verification. The returned `Principal` must identify a stable `connection_id`, `provisioning_domain_id`, `credential_id`, granted `scopes` and optional `expires_at` (Unix timestamp in seconds). Reusing a connection ID for a different provisioning domain fails the database check.
- Set `managed_secret` to a persistent secret of at least 32 bytes to enable server-only management operations. Authorize the caller and derive the actor and provisioning domain in trusted application code. Store the returned token securely at issuance. Credential rotation adds a credential (up to 5 active credentials per connection), so revoke the previous one explicitly with `revokeSCIMManagedCredential` when the client has switched.

Use the server-only `decommissionSCIMConnection` for static or dynamic connections and `decommissionSCIMManagedConnection` for managed connections. Access stops before the first batch. If processing fails, repeat the same call to resume after the last committed batch. Apply the updated connection progress fields and user foreign keys before upgrading an existing database. `IdentityHooks` (configured via `ScimOptions.identity`) may run again after a transaction conflict.

## SSO and organizations

For a single directory-backed SSO provider, pass a `ScimSsoLink` as the SSO plugin's `hooks`. Pin the reference from `ferro_auth_sso::provider_reference` using the effective provider configuration, including resolved endpoints, verification status and any persisted record ID. The IdP subject must match an active user's SCIM external ID in the configured connection and provisioning domain. The link rejects unrelated providers. Use an application hook to dispatch multiple links explicitly.

To project membership, install the organization plugin and configure `ScimOptions.organizations` with an `OrganizationProjection` per connection ID. Set an optional `default_role` and map group external IDs to roles in `group_roles` (only configured group external IDs map to roles, never provider-supplied role names). The projection tracks its own grants so it can preserve manually assigned roles.

The [test map](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-scim/TESTS.md) lists the scenarios covered and the remaining differences from upstream. The integration tests in [tests.rs](https://github.com/signsecure/ferro-auth/blob/main/crates/ferro-auth-scim/src/tests.rs) include credential issuance and revocation, directory-backed sign-in, session revocation and organization grants.

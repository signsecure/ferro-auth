# SCIM directory provisioning

Add `scim(ScimOptions { .. })?` to the server plugins. Apply the schema and use a database adapter with native transactions. Discovery is available under `/scim/v2` relative to the Better Auth base URL. Requests to Users and Groups need a bearer credential with the corresponding read or write scope.

## Connections and credentials

- Use `Connection::new(id, token)` for a preconfigured connection with all four scopes. Supply a high-entropy token through application secret storage. The constructor retains a digest. The provisioning domain defaults to the connection ID.
- Implement `BearerVerifier` for external verification. The principal must identify a stable connection, provisioning domain, credential, granted scopes and optional expiry. Reusing a connection ID for a different provisioning domain fails the database check.
- Set `managed_secret` to a persistent secret of at least 32 bytes to enable server-only management operations. Authorize the caller and derive the actor and provisioning domain in trusted application code. Store the returned token securely at issuance. Credential rotation adds a credential, so revoke the previous one explicitly when the client has switched.

Use the server-only `decommissionSCIMConnection` for static or dynamic connections and `decommissionSCIMManagedConnection` for managed connections. Access stops before the first batch. If processing fails, repeat the same call to resume after the last committed batch. Apply the updated connection progress fields and user foreign keys before upgrading an existing database. Identity hooks may run again after a transaction conflict.

## SSO and organizations

For a single directory-backed SSO provider, pass a `ScimSsoLink` as the SSO plugin's `hooks`. Pin the reference from `better_auth_sso::provider_reference` using the effective provider configuration, including resolved endpoints, verification status and any persisted record ID. The IdP subject must match an active user's SCIM external ID in the configured connection and provisioning domain. The link rejects unrelated providers. Use an application hook to dispatch multiple links explicitly.

To project membership, install the organization plugin and configure `ScimOptions.organizations` by connection ID. Only configured group external IDs map to roles. The projection tracks its own grants so it can preserve manually assigned roles.

The [test map](TESTS.md) lists the scenarios covered and the remaining differences from upstream. The integration tests in [tests.rs](src/tests.rs) include credential issuance and revocation, directory-backed sign-in, session revocation and organization grants.

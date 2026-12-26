# CIMD implementation and test coverage

## Modules

- [lib](src/lib.rs) defines the plugin, service options, error mapping, URL policy and discovery metadata. Plugin initialization places a separate service in each auth context.
- [validation](src/validation.rs) checks client identifiers, metadata, redirect URIs, origin rules and public key structure. The generic and MCP profiles have different required fields.
- [transport](src/transport.rs) resolves and checks all addresses, pins the approved DNS answers, disables proxies and redirects, and bounds the HTTP response.
- [cache](src/cache.rs) stores validators and calculates remaining freshness from HTTP headers.
- [resolver](src/resolver.rs) handles in-memory and secondary storage, conditional requests, shared in-flight work, request limits and stale responses.
- [client_store](src/client_store.rs) defines the provider persistence interface, a memory implementation and creation and refresh events.
- [jwks](src/jwks.rs) resolves public signing keys from an inline key set or an approved URI for the provider to use with private key JWT authentication.

## Integration boundaries

An OAuth provider must call the discovery service, implement persistent client storage, expose the discovery metadata and enforce grant, consent and assertion policies. The tests use a local Axum token endpoint and the Rust OAuth client for code exchange, user info and refresh. The official TypeScript MCP SDK, a complete provider consent flow and the Node-specific TLS and DNS harness are outside this test setup. Some upstream scheduling scenarios are untested, particularly late transport completions and concurrent writes from independent storage implementations.

Metadata responses default to a 5,120-byte limit. Remote JWKS responses default to 65,536 bytes. Key sets stay fresh for five minutes regardless of HTTP cache directives. A failed fetch can reuse keys up to ten minutes old. Only transient failures can extend this window through `metadata_stale_if_error`. Use `client_jwks_refresh` after a key miss. A second forced fetch within 30 seconds returns a cooldown error.

The HTTP test exception requires both an explicitly allowed loopback address and `allow_http_loopback`. Neither is enabled by default.

## Test file mapping

The [integration harness](tests/integration.rs) registers 298 Rust tests. A separate unit test covers transient DNS errors. Some tests cover several inputs. The counts describe Rust test functions and do not imply one-to-one parity with upstream assertions.

| Upstream file under `packages/cimd` | Rust module | Tests |
|---|---|---:|
| `src/cache.test.ts` | [cache.rs](tests/cases/cache.rs) | 19 |
| `src/cimd.test.ts` | [cimd.rs](tests/cases/cimd.rs) | 7 |
| `src/client-store.test.ts` | [client_store.rs](tests/cases/client_store.rs) | 4 |
| `src/coalescing.test.ts` | [coalescing.rs](tests/cases/coalescing.rs) | 11 |
| `src/cross-origin-jwks-uri.test.ts` | [cross_origin_jwks_uri.rs](tests/cases/cross_origin_jwks_uri.rs) | 14 |
| `src/fetch-governor.test.ts` | [fetch_governor.rs](tests/cases/fetch_governor.rs) | 7 |
| `src/flows.test.ts` | [flows.rs](tests/cases/flows.rs) | 5 |
| `src/mcp-e2e.test.ts` | [mcp_e2e.rs](tests/cases/mcp_e2e.rs) | 6 |
| `src/metadata-refresh.test.ts` | [metadata_refresh.rs](tests/cases/metadata_refresh.rs) | 3 |
| `src/node.test.ts` | [node.rs](tests/cases/node.rs) | 17 |
| `src/node.tls.test.ts` | [node_tls.rs](tests/cases/node_tls.rs) | 2 |
| `src/public-types.test.ts` | [public_types.rs](tests/cases/public_types.rs) | 2 |
| `src/stale-if-error.test.ts` | [stale_if_error.rs](tests/cases/stale_if_error.rs) | 19 |
| `src/stale-if-error.node.test.ts` | [stale_if_error_node.rs](tests/cases/stale_if_error_node.rs) | 2 |
| `src/validate-metadata-document.test.ts` | [validate_metadata_document.rs](tests/cases/validate_metadata_document.rs) | 180 |

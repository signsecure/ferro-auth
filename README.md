<img src="assets/icon.svg" width="64" height="64" alt="">

# betterauth-rust

[![CI](https://github.com/signsecure/betterauth-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/signsecure/betterauth-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A complete, pure-Rust port of [Better Auth](https://github.com/better-auth/better-auth) (ported from upstream commit `7c1e9f9e669d0637004d2711d5866a10ab3d9916`), spanning **24 workspace crates** and a live **TypeScript/Bun HTTP wire-conformance suite** (`compat-tests/`).

## Highlights

- **Pure-Rust Cryptography & Protocols:** scrypt password hashing, AES-256-GCM / XChaCha20-Poly1305 / JWE (`A256CBC-HS512`, RFC 7518 Appendix B.3), JWS/JWKS (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`, `HS256/384/512`), DPoP (RFC 9449), `private_key_jwt` (RFC 7523), WebAuthn/Passkeys CBOR & COSE (all 10 algorithms), SAML 2.0 XML-DSig with Exclusive C14N + `InclusiveNamespaces` + XSW 1–8 defenses, EIP-191/EIP-4361 SIWE, and Stripe HMAC-SHA256 webhooks.
- **Full Feature Surface:** Core engine, cookies & cookie caching, CSRF/origin checks, peer-aware IP rate limiting, all 36 built-in social OAuth providers, all 26 built-in plugins, all 7 standalone ecosystem plugins (`oauth-provider`, `mcp`, `sso`, `scim`, `api-key`, `passkey`, `stripe`), CIMD, i18n (all 23 locale packs), telemetry, reactive client, CLI (`generate`, `migrate`, `info`, `secret`, `create-admin`), and a unified Axum server binary (`better-auth-server`).
- **Verified Wire Compatibility:** **5,165 Rust tests** across all 24 crates + **45 live TypeScript/Bun HTTP & Web Crypto conformance tests** (191 assertions) verifying cookies, headers, error codes, JS↔Rust JWT/JWKS verification, live RFC 6238 TOTP, OAuth 2.1/MCP, SCIM 2.0, and Stripe webhooks against `better-auth-server`.

## Workspace Crates (24 Crates — 5,165 Passing Tests)

| Crate | Scope | Tests |
|---|---|---:|
| [`better-auth-core`](crates/better-auth-core) | Error codes, schema/models, adapter factory, transactions, `AsyncLocalStorage`, request state, instrumentation | 427 |
| [`better-auth-crypto`](crates/better-auth-crypto) | scrypt passwords, key rotation, purpose isolation, signed cookies, cookie cache (`compact`/`jwt`/`jwe`), JWS/JWE | 232 |
| [`better-auth-utils`](crates/better-auth-utils) | URL/host/IP/CIDR & peer-aware IP resolution, wildcards, redirect-URI validation, Fetch Metadata, async utilities | 78 |
| [`better-auth-oauth2`](crates/better-auth-oauth2) | OAuth 2.0/OIDC helpers, JWS/JWKS caching & verification (`ES512` incl.), DPoP, `private_key_jwt`, redirect refusal | 74 |
| [`better-auth-adapters`](crates/better-auth-adapters) | `MemoryAdapter`, bundled `SqliteAdapter`, DDL migrations (SQLite/Postgres/MySQL), `InternalAdapter`, secondary storage | 312 |
| [`better-auth-social-providers`](crates/better-auth-social-providers) | All 36 built-in OAuth/OIDC social providers, registry/bridge, state & account-linking helpers | 302 |
| [`better-auth`](crates/better-auth) | Core auth engine, Axum handler, middlewares (origin check, rate limiter), core email/session/user/account/social routes | 924 |
| [`better-auth-access`](crates/better-auth-access) | RBAC access-control statements, roles, and multi-role permission authorization | 25 |
| [`better-auth-client`](crates/better-auth-client) | HTTP/in-process client, RFC 6265 scoped cookie jar, SSR helpers, reactive query atoms, session refresh | 124 |
| [`better-auth-i18n`](crates/better-auth-i18n) | `Accept-Language` RFC 9110 parser, locale detection, and all 23 upstream locale packs | 28 |
| [`better-auth-telemetry`](crates/better-auth-telemetry) | Runtime/framework/database/CI detectors and sanitized opt-out telemetry client | 33 |
| [`better-auth-cimd`](crates/better-auth-cimd) | OAuth Client ID Metadata Documents (CIMD) resolution, DNS/IP-pinning transport, caching, and JWKS | 299 |
| [`better-auth-cli`](crates/better-auth-cli) | `generate` (Prisma/Drizzle/Kysely/SeaORM; 30/30 upstream snapshots), `migrate`, `info`, `secret`, `create-admin` | 283 |
| [`better-auth-plugins-auth`](crates/better-auth-plugins-auth) | `two-factor`, `jwt`, `bearer`, `multi-session`, `email-otp`, `magic-link`, `one-time-token`, `username`, `phone-number` | 493 |
| [`better-auth-plugins-org`](crates/better-auth-plugins-org) | `organization` (teams, invitations, dynamic AC), `admin`, `additional-fields`, `custom-session`, `test-utils` | 482 |
| [`better-auth-plugins-web`](crates/better-auth-plugins-web) | `anonymous`, `captcha`, `device-authorization`, `generic-oauth`, `haveibeenpwned`, `last-login-method`, `oauth-popup`, `oauth-proxy`, `one-tap`, `open-api`, `siwe` | 86 |
| [`better-auth-oauth-provider`](crates/better-auth-oauth-provider) | Full OAuth 2.1 / OIDC Provider (authorize, PKCE, DCR, token, refresh rotation, DPoP, `private_key_jwt`, pairwise, RFC 8707 resources, introspect, revoke, userinfo, back-channel logout) | 685 |
| [`better-auth-mcp`](crates/better-auth-mcp) | Model Context Protocol (MCP) OAuth integration (`mcp`, `require_mcp_auth`, protected resource metadata & challenges) | 40 |
| [`better-auth-sso`](crates/better-auth-sso) | Enterprise SSO (SAML 2.0 XML-DSig/Exc-C14N/`InclusiveNamespaces` + OIDC SSO, DNS TXT domain verification, org linking) | 44 |
| [`better-auth-scim`](crates/better-auth-scim) | SCIM 2.0 Directory Provisioning (Users, Groups, RFC 7644 filters & PATCH, Okta/Entra/Google conformance, SSO sync) | 50 |
| [`better-auth-api-key`](crates/better-auth-api-key) | API key hashing, rate limiting, quotas/refills, org permissions, secondary storage, session emulation | 43 |
| [`better-auth-passkey`](crates/better-auth-passkey) | Pure-Rust WebAuthn Passkeys (CBOR/COSE registration & authentication across ES256/384/512, EdDSA, RS/PS256/384/512) | 40 |
| [`better-auth-stripe`](crates/better-auth-stripe) | Stripe customers, subscriptions, checkout, seat-based org billing, durable deduplicated HMAC-SHA256 webhooks | 51 |
| [`better-auth-server`](crates/better-auth-server) | Unified Axum HTTP server binary wiring all 24 plugins together + cross-plugin integration tests | 10 |
| **Total Rust** | **24 crates (0 failed, 0 ignored)** | **5,165** |
| [`compat-tests/`](compat-tests) | Live TypeScript/Bun wire-conformance suite against `better-auth-server` (0 failed, 191 assertions) | **45** |

## Running Locally

### Rust Workspace Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Live Wire-Conformance Server & Bun Suite

```bash
cargo build -p better-auth-server --bin better-auth-server
cd compat-tests
bun test
```

See [`crates/better-auth-server/README.md`](crates/better-auth-server/README.md) and [`compat-tests/README.md`](compat-tests/README.md) for server environment variables and test-mode endpoints.

## Known Scope & Upstream Differences

- **Database Runtime Adapters:** `better-auth-adapters` provides bundled `SqliteAdapter` (`rusqlite`) and `MemoryAdapter` at runtime, plus SQL DDL migration generation for SQLite, PostgreSQL, and MySQL and ORM schema generation (Prisma/Drizzle/Kysely/SeaORM) in `better-auth-cli`. Native PostgreSQL, MySQL, and MongoDB runtime drivers are not bundled yet.
- **Redis Secondary Storage:** `RedisSecondaryStorage` in `better-auth-adapters` is generic over a `RedisClient` trait (bring your own Redis driver).
- **Enterprise SAML SSO:** Encrypted SAML assertions and SAML Single Logout (`/sso/saml2/sp/slo/:providerId`, `/sso/saml2/logout/:providerId`) are not yet implemented (encrypted assertions fail closed).
- **Mobile/Desktop Bridges:** The JS-ecosystem server plugins for Expo (`@better-auth/expo`) and Electron (`@better-auth/electron`) are not ported.
- **Rust Security Hardening Beyond Upstream:** Several crates enforce stricter invariants than upstream where noted (for example: `twoFactor.lastTotpStep` atomic TOTP replay claiming, unique `passkey.credentialID`, `oauthClient.expiresAt` secret expiration enforcement, peer-aware session `ipAddress` resolution, DNS/IP-pinning SSRF protection on outbound OAuth fetches, and durable atomic Stripe webhook deduplication).

## License

MIT — see [LICENSE](LICENSE).

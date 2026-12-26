<img src="https://raw.githubusercontent.com/signsecure/ferro-auth/main/assets/icon.svg" width="64" height="64" alt="FerroAuth">

# FerroAuth

[![CI](https://github.com/signsecure/ferro-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/signsecure/ferro-auth/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/ferro-auth.svg)](https://crates.io/crates/ferro-auth)
[![Docs.rs](https://docs.rs/ferro-auth/badge.svg)](https://docs.rs/ferro-auth)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**FerroAuth** is a complete, pure-Rust authentication and authorization framework inspired by and ported from [Better Auth](https://github.com/better-auth/better-auth) (upstream commit `7c1e9f9e669d0637004d2711d5866a10ab3d9916`), spanning **24 modular crates** and a live **TypeScript/Bun HTTP wire-conformance suite** (`compat-tests/`).

## Highlights

- **Pure-Rust Cryptography & Protocols:** scrypt password hashing, AES-256-GCM / XChaCha20-Poly1305 / JWE (`A256CBC-HS512`, RFC 7518 Appendix B.3), JWS/JWKS (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`, `HS256/384/512`), DPoP (RFC 9449), `private_key_jwt` (RFC 7523), WebAuthn/Passkeys CBOR & COSE (all 10 algorithms), SAML 2.0 XML-DSig with Exclusive C14N + `InclusiveNamespaces` + XSW 1–8 defenses, EIP-191/EIP-4361 SIWE, and Stripe HMAC-SHA256 webhooks.
- **Full Feature Surface:** Core engine, `ferro-auth.*` cookies & cookie caching, CSRF/origin checks, peer-aware IP rate limiting, all 36 built-in social OAuth providers, all 26 built-in plugins, all 7 standalone ecosystem plugins (`oauth-provider`, `mcp`, `sso`, `scim`, `api-key`, `passkey`, `stripe`), CIMD, i18n (all 23 locale packs), telemetry, reactive client, CLI (`ferro-auth-cli`), and a unified Axum server binary (`ferro-auth-server`).
- **Verified Wire Compatibility:** **5,165 Rust tests** across all 24 crates + **45 live TypeScript/Bun HTTP & Web Crypto conformance tests** (191 assertions) verifying cookies, headers, error codes, JS↔Rust JWT/JWKS verification, live RFC 6238 TOTP, OAuth 2.1/MCP, SCIM 2.0, and Stripe webhooks against `ferro-auth-server`.

## Quick Start

Add the main engine (and any adapters/plugins you need) to your `Cargo.toml`:

```bash
cargo add ferro-auth ferro-auth-adapters
```

Or install the standalone CLI or unified Axum server:

```bash
cargo install ferro-auth-cli
cargo install ferro-auth-server
```

Default runtime conventions use the `ferro-auth` prefix (`ferro-auth.session_token` cookies, `FERRO_AUTH_SECRET` / `FERRO_AUTH_URL` / `FERRO_AUTH_TRUSTED_ORIGINS` environment variables, and `FerroAuth` / `FerroAuthOptions` Rust types). All prefixes and cookie names remain configurable through `FerroAuthOptions`.

## Workspace Crates (24 Crates — 5,165 Passing Tests)

| Crate | Scope | Tests |
|---|---|---:|
| [`ferro-auth-core`](crates/ferro-auth-core) | Error codes, schema/models, adapter factory, transactions, `AsyncLocalStorage`, request state, instrumentation | 427 |
| [`ferro-auth-crypto`](crates/ferro-auth-crypto) | scrypt passwords, key rotation, purpose isolation, signed cookies, cookie cache (`compact`/`jwt`/`jwe`), JWS/JWE | 232 |
| [`ferro-auth-utils`](crates/ferro-auth-utils) | URL/host/IP/CIDR & peer-aware IP resolution, wildcards, redirect-URI validation, Fetch Metadata, async utilities | 78 |
| [`ferro-auth-oauth2`](crates/ferro-auth-oauth2) | OAuth 2.0/OIDC helpers, JWS/JWKS caching & verification (`ES512` incl.), DPoP, `private_key_jwt`, redirect refusal | 74 |
| [`ferro-auth-adapters`](crates/ferro-auth-adapters) | `MemoryAdapter`, bundled `SqliteAdapter`, DDL migrations (SQLite/Postgres/MySQL), `InternalAdapter`, secondary storage | 312 |
| [`ferro-auth-social-providers`](crates/ferro-auth-social-providers) | All 36 built-in OAuth/OIDC social providers, registry/bridge, state & account-linking helpers | 302 |
| [`ferro-auth`](crates/ferro-auth) | Core auth engine, Axum handler, middlewares (origin check, rate limiter), core email/session/user/account/social routes | 924 |
| [`ferro-auth-access`](crates/ferro-auth-access) | RBAC access-control statements, roles, and multi-role permission authorization | 25 |
| [`ferro-auth-client`](crates/ferro-auth-client) | HTTP/in-process client, RFC 6265 scoped cookie jar, SSR helpers, reactive query atoms, session refresh | 124 |
| [`ferro-auth-i18n`](crates/ferro-auth-i18n) | `Accept-Language` RFC 9110 parser, locale detection, and all 23 locale packs | 28 |
| [`ferro-auth-telemetry`](crates/ferro-auth-telemetry) | Runtime/framework/database/CI detectors and sanitized opt-out telemetry client | 33 |
| [`ferro-auth-cimd`](crates/ferro-auth-cimd) | OAuth Client ID Metadata Documents (CIMD) resolution, DNS/IP-pinning transport, caching, and JWKS | 299 |
| [`ferro-auth-cli`](crates/ferro-auth-cli) | `generate` (Prisma/Drizzle/Kysely/SeaORM; 30/30 snapshots), `migrate`, `info`, `secret`, `create-admin` | 283 |
| [`ferro-auth-plugins-auth`](crates/ferro-auth-plugins-auth) | `two-factor`, `jwt`, `bearer`, `multi-session`, `email-otp`, `magic-link`, `one-time-token`, `username`, `phone-number` | 493 |
| [`ferro-auth-plugins-org`](crates/ferro-auth-plugins-org) | `organization` (teams, invitations, dynamic AC), `admin`, `additional-fields`, `custom-session`, `test-utils` | 482 |
| [`ferro-auth-plugins-web`](crates/ferro-auth-plugins-web) | `anonymous`, `captcha`, `device-authorization`, `generic-oauth`, `haveibeenpwned`, `last-login-method`, `oauth-popup`, `oauth-proxy`, `one-tap`, `open-api`, `siwe` | 86 |
| [`ferro-auth-oauth-provider`](crates/ferro-auth-oauth-provider) | Full OAuth 2.1 / OIDC Provider (authorize, PKCE, DCR, token, refresh rotation, DPoP, `private_key_jwt`, pairwise, RFC 8707 resources, introspect, revoke, userinfo, back-channel logout) | 685 |
| [`ferro-auth-mcp`](crates/ferro-auth-mcp) | Model Context Protocol (MCP) OAuth integration (`mcp`, `require_mcp_auth`, protected resource metadata & challenges) | 40 |
| [`ferro-auth-sso`](crates/ferro-auth-sso) | Enterprise SSO (SAML 2.0 XML-DSig/Exc-C14N/`InclusiveNamespaces` + OIDC SSO, DNS TXT domain verification, org linking) | 44 |
| [`ferro-auth-scim`](crates/ferro-auth-scim) | SCIM 2.0 Directory Provisioning (Users, Groups, RFC 7644 filters & PATCH, Okta/Entra/Google conformance, SSO sync) | 50 |
| [`ferro-auth-api-key`](crates/ferro-auth-api-key) | API key hashing, rate limiting, quotas/refills, org permissions, secondary storage, session emulation | 43 |
| [`ferro-auth-passkey`](crates/ferro-auth-passkey) | Pure-Rust WebAuthn Passkeys (CBOR/COSE registration & authentication across ES256/384/512, EdDSA, RS/PS256/384/512) | 40 |
| [`ferro-auth-stripe`](crates/ferro-auth-stripe) | Stripe customers, subscriptions, checkout, seat-based org billing, durable deduplicated HMAC-SHA256 webhooks | 51 |
| [`ferro-auth-server`](crates/ferro-auth-server) | Unified Axum HTTP server binary wiring all 24 plugins together + cross-plugin integration tests | 10 |
| **Total Rust** | **24 crates (0 failed, 0 ignored)** | **5,165** |
| [`compat-tests/`](compat-tests) | Live TypeScript/Bun wire-conformance suite against `ferro-auth-server` (0 failed, 191 assertions) | **45** |

## Running Locally

### Rust Workspace Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Live Wire-Conformance Server & Bun Suite

```bash
cargo build -p ferro-auth-server --bin ferro-auth-server
cd compat-tests
bun test
```

See [`crates/ferro-auth-server/README.md`](crates/ferro-auth-server/README.md) and [`compat-tests/README.md`](compat-tests/README.md) for server environment variables and test-mode endpoints.

## Publishing to crates.io

All 24 crates form a strictly acyclic 7-layer dependency graph (including `dev-dependencies`). Paced, resumable publish scripts with automatic HTTP 429 rate-limit backoff and already-published detection are provided in [`scripts/publish-crates.ps1`](scripts/publish-crates.ps1) (Windows PowerShell) and [`scripts/publish-crates.sh`](scripts/publish-crates.sh) (Linux/macOS):

```powershell
# Authenticate once using Windows Credential Manager (never commit or paste tokens)
cargo login --config net.git-fetch-with-cli=true
# Preview order and verify leaves
powershell -ExecutionPolicy Bypass -File .\scripts\publish-crates.ps1 -DryRun
# Publish all 24 crates in topological order (automatically skips published versions and respects crates.io rate limits)
powershell -ExecutionPolicy Bypass -File .\scripts\publish-crates.ps1
```

## Known Scope & Differences

- **Database Runtime Adapters:** `ferro-auth-adapters` provides bundled `SqliteAdapter` (`rusqlite`) and `MemoryAdapter` at runtime, plus SQL DDL migration generation for SQLite, PostgreSQL, and MySQL and ORM schema generation (Prisma/Drizzle/Kysely/SeaORM) in `ferro-auth-cli`. Native PostgreSQL, MySQL, and MongoDB runtime drivers are not bundled yet.
- **Redis Secondary Storage:** `RedisSecondaryStorage` in `ferro-auth-adapters` is generic over a `RedisClient` trait (bring your own Redis driver).
- **Enterprise SAML SSO:** Encrypted SAML assertions and SAML Single Logout (`/sso/saml2/sp/slo/:providerId`, `/sso/saml2/logout/:providerId`) are not yet implemented (encrypted assertions fail closed).
- **Mobile/Desktop Bridges:** JS-ecosystem mobile/desktop bridge plugins (Expo, Electron) are not included.
- **Security Hardening:** Includes atomic TOTP step replay claiming (`twoFactor.lastTotpStep`), unique `passkey.credentialID`, `oauthClient.expiresAt` secret expiration enforcement, peer-aware session `ipAddress` resolution, DNS/IP-pinning SSRF protection on outbound OAuth fetches, and durable atomic Stripe webhook deduplication.

## Attribution & License

MIT — see [LICENSE](LICENSE).
Portions derived from [Better Auth](https://github.com/better-auth/better-auth), Copyright (c) 2024–2026 Better Auth Contributors (MIT License).

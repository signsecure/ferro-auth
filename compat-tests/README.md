# FerroAuth HTTP Conformance Tests

Live HTTP and Web Crypto wire-conformance suite targeting `ferro-auth-server`.

These tests use Bun's built-in test runner, `fetch`, Web Crypto, and subprocess APIs with **zero runtime package dependencies** (no `bun install` required). Once the Rust server binary is built, the entire suite runs offline against loopback.

## Prerequisites

- Rust toolchain (`cargo`) to build `ferro-auth-server`
- [Bun](https://bun.sh) to run the test suite

## Run the Suite

From the repository root, build the server binary and run Bun tests:

```sh
cargo build -p ferro-auth-server
cd compat-tests
bun test
```

You can also use the `package.json` scripts (`bun run test` and `bun run test:helpers`) from `compat-tests/`.

### Choosing a Different Server Binary

By default, the harness resolves `../target/debug/ferro-auth-server` (`ferro-auth-server.exe` on Windows) relative to `compat-tests/`. Set `FERRO_AUTH_SERVER_BIN` to point at another build (such as a release binary):

POSIX (`bash`/`zsh`):

```sh
cargo build -p ferro-auth-server --release
cd compat-tests
FERRO_AUTH_SERVER_BIN=../target/release/ferro-auth-server bun test tests/01-core-auth.test.ts
```

PowerShell:

```powershell
cargo build -p ferro-auth-server --release
cd compat-tests
$env:FERRO_AUTH_SERVER_BIN = (Resolve-Path ..\target\release\ferro-auth-server.exe).Path
bun test tests/01-core-auth.test.ts
```

## Test-Mode Isolation & Harness Behavior

Each numbered suite (`tests/01-*.test.ts` through `tests/05-*.test.ts`) spawns its own `ferro-auth-server` subprocess on an ephemeral loopback port (`127.0.0.1:0`), waits for `READY http://127.0.0.1:<port>` on stdout, verifies `GET /__test/health`, and terminates the process when the suite finishes.

- **Environment scrubbing**: Before spawning the server, `src/harness.ts` strips all inherited `FERRO_AUTH_*` and `STRIPE_*` environment variables (case-insensitively) so local database paths, URL overrides, or live service credentials never leak into test runs.
- **Test-mode-only configuration**: The harness passes fixed test-only values (`FERRO_AUTH_TEST_MODE=1`, `FERRO_AUTH_DB_PATH=:memory:`, `FERRO_AUTH_TRUSTED_ORIGINS=http://127.0.0.1:*,http://localhost:*`, and hardcoded test signing/Stripe webhook secrets). Because `FERRO_AUTH_TEST_MODE=1` is enabled, the server mounts `/__test/*`, uses `InMemoryStripeClient`, disables rate limiting, and allows unauthenticated OAuth dynamic client registration.
- **Control endpoints required**: The harness relies on test-mode-only routes (`GET /__test/health`, `POST /__test/reset`, `GET`/`DELETE /__test/outbox`, `POST /__test/promote-admin`, and `POST /__test/verify-api-key`), which return `404` when `FERRO_AUTH_TEST_MODE` is not enabled.
- **Serial execution within a suite**: Tests inside each file run serially and call `POST /__test/reset` in `beforeEach` to swap in a clean in-memory SQLite database and clear the outbox. Do not pass `--concurrent` to `bun test`, because tests in a file share one server instance and reset endpoint.
- **Offline loopback boundary**: `CookieJarClient` rejects requests to any origin other than the spawned loopback server and disables automatic redirect following (`redirect: "manual"`), so OAuth redirects are inspected locally without contacting external callbacks.

## Coverage

- `tests/01-core-auth.test.ts` — `/api/auth/ok`, registration, HMAC-signed `ferro-auth.session_token` cookies, `Cache-Control: no-store`, logout, structured auth errors, `Origin` validation, password changes, session listing/revocation, email verification, and password reset via the local outbox.
- `tests/02-auth-plugins.test.ts` — Rust-signed JWT verification against `/api/auth/jwks`, bearer sessions (`set-auth-token`), usernames, phone and email OTPs, magic links, single-use one-time tokens, live RFC 6238 TOTP enrollment and backup codes, and multi-session device switching.
- `tests/03-org-admin-i18n.test.ts` — organization creation, teams, outbox invitations, member roles/permissions, removal and deletion, admin promotion/user management/banning/impersonation, and `Accept-Language` localization across four upstream locales (`es`, `fr`, `ja`, `de`).
- `tests/04-web-and-api-key.test.ts` — anonymous sign-in and account upgrade/cleanup, API key server-only verification boundary and `x-api-key` lifecycle, RFC 8628 device authorization, OpenAPI 3.1 schema and Scalar HTML reference, and the `last-login-method` cookie.
- `tests/05-oauth-mcp-scim-stripe.test.ts` — OIDC and OAuth AS discovery, dynamic client registration, S256 PKCE and consent, OIDC ID token verification against JWKS, UserInfo, RFC 7009 revocation, MCP protected-resource metadata, `401` challenges and access JWT verification at `/mcp`, SCIM 2.0 discovery (`application/scim+json`), and signed Stripe webhook acceptance/rejection.

### API Key Verification Boundary

`tests/04-web-and-api-key.test.ts` enforces that `verifyApiKey` is **server-only**:

1. It asserts that public HTTP `POST /api/auth/api-key/verify` returns **`404`**.
2. It verifies the newly created key server-side through the test-mode-only bridge `POST /__test/verify-api-key`, expecting `200` with `{ "valid": true, "key": { "id": "..." } }`.

A separate lifecycle test in the same file exercises public API key authentication via the `x-api-key` request header (session emulation, update, list, delete, and revocation).

## Check Helpers Without a Rust Build

```sh
cd compat-tests
bun test tests/helpers.test.ts
```

This runs offline unit checks for the harness helpers without spawning `ferro-auth-server`: RFC 6238 TOTP and RFC 7636 PKCE vectors, Stripe webhook and session-cookie HMAC-SHA256 verification, positive and negative JWS/JWKS signature checks for RS256, ES256, and EdDSA/Ed25519, and `CookieJar` path ordering, domain/secure matching, expiry precedence, and deletion.

The numbered suites require a working binary and include captured server stdout/stderr if startup fails. Editors can use locally installed TypeScript and `@types/bun` with `tsconfig.json` for static checking.

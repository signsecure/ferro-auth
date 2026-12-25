# Better Auth HTTP conformance tests

These tests use Bun's test runner, fetch, Web Crypto and subprocess APIs. They have no runtime package dependencies. Once the Rust binary is built, the tests run offline.

## Run the suite

From the repository root, run

```sh
cargo build -p better-auth-server
cd compat-tests
bun test
```

The harness resolves the debug executable relative to this directory. It uses `better-auth-server.exe` on Windows and `better-auth-server` elsewhere. Set `BETTER_AUTH_SERVER_BIN` to an executable path to use another build. For example, in PowerShell you can run

```powershell
$env:BETTER_AUTH_SERVER_BIN = (Resolve-Path ..\target\release\better-auth-server.exe).Path
bun test tests/01-core-auth.test.ts
```

Each numbered suite starts a server on an ephemeral loopback port, checks its readiness and test health endpoint, then stops it after the suite. Tests within a suite run serially and reset the in-memory SQLite state before each case. Avoid `--concurrent` because the reset endpoint is shared within a suite. The harness sends test-only secrets, uses the in-memory Stripe client and reads delivery tokens from the local outbox. OAuth redirects are inspected without following the external callback.

## Coverage

- `01-core-auth` checks registration, cookies, sessions, origin validation, profile and credential changes, verification and reset.
- `02-auth-plugins` verifies Rust JWT signatures against JWKS, exercises bearer sessions and covers usernames, phone and email OTPs, magic links, one-time tokens, TOTP enrollment, backup codes and device sessions.
- `03-org-admin-i18n` checks membership, teams, invitations, permissions, admin actions, impersonation and four upstream translations.
- `04-web-and-api-key` covers anonymous account linking, API keys, RFC 8628 device authorization, OpenAPI, Scalar and the last-login cookie.
- `05-oauth-mcp-scim-stripe` exercises discovery, dynamic client registration, PKCE and consent, OIDC ID token verification, UserInfo, revocation, MCP challenges and access JWTs, SCIM discovery and signed Stripe events.

The direct API key verification case expects `POST /api/auth/api-key/verify` to return `{ "valid": true, "key": { "id": "..." } }`. Builds that expose `verifyApiKey` only as a server function will report a missing route for this case. The separate key lifecycle test uses the public `x-api-key` interface.

## Check helpers without a Rust build

```sh
bun test tests/helpers.test.ts
```

This runs RFC 6238 and RFC 7636 vectors, a fixed HMAC-SHA256 fixture, cookie storage and expiry checks, and positive and negative signature checks for RS256, ES256 and Ed25519. The numbered suites require a working binary and report startup failures with server output. Editors can use locally installed TypeScript and `@types/bun` for static checking.

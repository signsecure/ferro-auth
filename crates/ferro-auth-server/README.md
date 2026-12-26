![FerroAuth by SignSecure — Authentication for Rust](https://raw.githubusercontent.com/signsecure/ferro-auth/main/assets/ferro-auth.png)

# `ferro-auth-server`

The `ferro-auth-server` binary serves authentication routes and plugins with Axum. It runs SQLite migrations at startup. The library exposes the same router for embedding.

## Quick Start

### Standard Mode

From the repository root, run one of the following examples. If you installed the binary with `cargo install ferro-auth-server`, replace `cargo run -p ferro-auth-server` with `ferro-auth-server`.

The commands generate a temporary secret for a local run. Standard mode requires `FERRO_AUTH_SECRET`. For a persistent deployment, load the same randomly generated value from a secret store on every start and set `FERRO_AUTH_DB_PATH` to a persistent SQLite file.

POSIX (`bash`/`zsh`):

```sh
export FERRO_AUTH_SECRET="$(openssl rand -base64 32)"
cargo run -p ferro-auth-server
```

PowerShell:

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$env:FERRO_AUTH_SECRET = [Convert]::ToBase64String($bytes)
cargo run -p ferro-auth-server
```

### Local Test Mode

**Run only on an isolated local machine.** Test mode exposes unauthenticated [control routes](#test-mode-boundaries). Start in a fresh shell with no inherited server settings. The following examples choose a free port.

```sh
# POSIX
FERRO_AUTH_TEST_MODE=1 FERRO_AUTH_PORT=0 cargo run -p ferro-auth-server
```

```powershell
# PowerShell
try {
    $env:FERRO_AUTH_TEST_MODE = "1"
    $env:FERRO_AUTH_PORT = "0"
    cargo run -p ferro-auth-server
} finally {
    Remove-Item Env:FERRO_AUTH_TEST_MODE, Env:FERRO_AUTH_PORT
}
```

### Verify startup

On startup, after binding the TCP listener, running SQLite migrations, and completing plugin initialization, the binary writes a single flushed line to stdout:

```text
READY <base_url>
```

Verify the server is responding with `GET <base_url>/api/auth/ok` (returns `{ "ok": true }`). Stop it gracefully with `Ctrl+C`.

> The default database lives in memory and disappears on shutdown. The binary also captures verification emails, password resets, one-time codes, magic links and invitations in an in-memory `Outbox`. Standard mode hides `/__test/outbox`. Both `build_app` and `bind_server` use this outbox. It has no size limit or automatic eviction. For real email or SMS delivery, configure the delivery callbacks in your own `FerroAuthOptions` and plugin options with [ferro-auth](https://docs.rs/ferro-auth).

## Environment Variables

Boolean environment variables treat `1` and `true` (case-insensitive, trimmed) as true and any other non-empty value as false.

| Variable | Default | Description |
| --- | --- | --- |
| `FERRO_AUTH_HOST` | `127.0.0.1` | Bind interface address. |
| `FERRO_AUTH_PORT` / `PORT` | `3000` | Bind port (`u16`; `FERRO_AUTH_PORT` takes precedence over `PORT`). Set to `0` for an OS-assigned ephemeral port. |
| `FERRO_AUTH_URL` | `http://<bound-addr>` | Public base URL (without `/api/auth`; trailing `/` trimmed). Defaults to the actual bound listener address. Setting an `https://` URL enables `Secure` cookies; the SIWE domain and MCP resource URL (`<base_url>/mcp`) are derived from this value. |
| `FERRO_AUTH_SECRET` | Required (standard) / `ferro-auth-rust-test-secret-32-bytes-min` (test mode) | Signing & encryption secret (at least 32 characters recommended; also used to derive the SCIM managed secret via HMAC). Startup fails if unset outside test mode. |
| `FERRO_AUTH_DB_PATH` | `:memory:` | SQLite database file path or `:memory:`. |
| `FERRO_AUTH_TRUSTED_ORIGINS` | _(none)_ | Optional comma-separated trusted origin patterns (trailing `/` trimmed; the resolved base URL is always included). |
| `FERRO_AUTH_STRIPE_WEBHOOK_SECRET` | `""` (standard) / `whsec_ferro_auth_rust_test` (test mode) | HMAC-SHA256 webhook verification secret for Stripe. If left unset in standard mode, `POST /api/auth/stripe/webhook` returns `500` (`STRIPE_WEBHOOK_SECRET_NOT_FOUND`). |
| `FERRO_AUTH_STRIPE_SECRET_KEY` / `STRIPE_SECRET_KEY` | _(none)_ | Optional live Stripe API key (`FERRO_AUTH_STRIPE_SECRET_KEY` takes precedence). Uses `ReqwestStripeClient` in standard mode when set; falls back to `InMemoryStripeClient` (pre-seeded with monthly `price_starter` and `price_pro` prices) when unset or in test mode. |
| `FERRO_AUTH_TEST_MODE` | `false` | Set to `1` or `true` to enable test mode (see [Test-Mode Boundaries](#test-mode-boundaries)). |
| `FERRO_AUTH_RATE_LIMIT` | `true` (standard) / `false` (test mode) | Explicitly toggles rate limiting (`1`/`true` to enable; `0`/`false` to disable in standard mode). |

## Test-Mode Boundaries

**Never enable `FERRO_AUTH_TEST_MODE` in production or publicly reachable environments.**

Setting `FERRO_AUTH_TEST_MODE=1` (or `true`) makes the following changes compared to standard mode:

- **Mounts `/__test/*` control routes** (unauthenticated health inspection, outbox message/token disclosure, arbitrary admin promotion, server-only API key verification bridge, and database reset). Outside test mode, none of these routes are registered and all return `404`.
- **Uses hardcoded fallback secrets** if `FERRO_AUTH_SECRET` or `FERRO_AUTH_STRIPE_WEBHOOK_SECRET` are unset.
- **Disables rate limiting by default** unless `FERRO_AUTH_RATE_LIMIT` is explicitly set to `1`/`true`.
- **Allows unauthenticated OAuth Dynamic Client Registration** (`allow_unauthenticated_client_registration = true`); in standard mode, DCR requires authentication.
- **Forces `InMemoryStripeClient`** even if `FERRO_AUTH_STRIPE_SECRET_KEY` or `STRIPE_SECRET_KEY` is set.

## HTTP Endpoints

- **FerroAuth Core & Plugins**: `ANY /api/auth` and `ANY /api/auth/{*path}`
- **Well-Known Discovery Aliases**:
  - `GET /.well-known/openid-configuration` -> `/api/auth/.well-known/openid-configuration`
  - `GET /.well-known/oauth-authorization-server` and `GET /.well-known/oauth-authorization-server/{*path}` -> `/api/auth/.well-known/oauth-authorization-server`
  - `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource/{*path}` (e.g. `/.well-known/oauth-protected-resource/mcp`), plus `GET /api/auth/.well-known/oauth-protected-resource`
- **MCP Protected Resource**: `ANY /mcp` — returns `401` with `WWW-Authenticate` when unauthenticated, or `200 { "ok": true, "subject": ..., "clientId": ..., "scope": ... }` when authorized with a valid OAuth/MCP access token.
- **Test-Mode Only (`FERRO_AUTH_TEST_MODE=1` or `true`; `404` otherwise)**:
  - `GET /__test/health` — returns `{ "ok": true, "baseUrl": "...", "plugins": [...] }`
  - `GET /__test/outbox` / `DELETE /__test/outbox` — inspect (`{ "messages": [...] }`) or clear (`{ "ok": true }`) captured outbox messages (`verification`, `reset-password`, `two-factor-otp`, `email-otp`, `magic-link`, `phone-otp`, `phone-reset-otp`, `org-invitation`)
  - `POST /__test/promote-admin` — promote a user by `{ "userId": "..." }` or `{ "email": "..." }` to `role = "admin"` (re-sign-in or pass `?disableCookieCache=true` to bypass cached session cookies)
  - `POST /__test/verify-api-key` — test-mode bridge to the server-only `verifyApiKey` API (`POST /api/auth/api-key/verify` itself is intentionally blocked as `404` over public HTTP)
  - `POST /__test/reset` — clears the outbox and atomically swaps in a pristine migrated **in-memory** SQLite instance (even if `FERRO_AUTH_DB_PATH` pointed to a file on startup)

## Mounted Plugins

All 24 plugins below are registered in the server runtime (plus core auth configuration):

- **Core**: `emailAndPassword` (`requireEmailVerification: false`), `emailVerification` (`sendOnSignUp: false`, `autoSignInAfterVerification: true`), Compact session cookie cache (`ferro-auth` cookie prefix, origin check enabled)
- **Auth & Sessions**: `two-factor`, `jwt` (`/api/auth/jwks`, `/api/auth/token`), `bearer`, `multi-session`, `email-otp`, `magic-link`, `one-time-token`, `username`, `phone-number`
- **Organizations & Admin**: `organization` (teams + dynamic access control + invitations), `admin`
- **Web & Discovery**: `anonymous`, `device-authorization`, `last-login-method` (`store_in_database: true`), `open-api` (`/api/auth/reference`, `/api/auth/open-api/generate-schema`), `siwe`, `i18n` (all 23 built-in locale packs, default `en`, `Header` -> `Cookie` -> `Session` detection), `cimd`
- **Ecosystem**: `api-key` (`default` user config with session emulation + `organization` config), `passkey`, `oauth-provider` (wrapped via `ferro_auth_mcp::mcp`, providing OAuth 2.1 / OIDC + MCP protected resource metadata for `<base_url>/mcp`), `sso`, `scim`, `stripe` (`create_customer_on_sign_up: true`, org billing, `starter` + `pro` plans with 14-day free trial on `pro`)

## Library Usage

Downstream Rust crates can embed the router programmatically via `ServerConfig`, `build_app`, and `bind_server`, and import core or plugin crates through the top-level re-exports and `ferro_auth_server::plugins`.

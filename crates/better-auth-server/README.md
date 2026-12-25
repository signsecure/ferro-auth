# `better-auth-server`

Full Better Auth Rust HTTP server (library + `better-auth-server` binary) wiring core authentication, built-in plugins, and standalone ecosystem plugins onto Axum with a migrated SQLite backend.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `BETTER_AUTH_HOST` | `127.0.0.1` | Bind interface address. |
| `BETTER_AUTH_PORT` / `PORT` | `3000` | Bind port. Set to `0` for an OS-assigned ephemeral port. |
| `BETTER_AUTH_URL` | `http://<bound-addr>` | Public base URL (without `/api/auth`). Defaults to the actual bound listener address. |
| `BETTER_AUTH_SECRET` | Required (test default in test mode) | Signing & encryption secret (at least 32 bytes). Defaults to `better-auth-rust-test-secret-32-bytes-min` when `BETTER_AUTH_TEST_MODE` is `1`/`true`. |
| `BETTER_AUTH_DB_PATH` | `:memory:` | SQLite database file path or `:memory:`. |
| `BETTER_AUTH_TRUSTED_ORIGINS` | _(none)_ | Optional comma-separated trusted origin patterns (always includes the resolved base URL). |
| `BETTER_AUTH_STRIPE_WEBHOOK_SECRET` | `whsec_better_auth_rust_test` (test mode) | HMAC-SHA256 webhook verification secret for Stripe. |
| `BETTER_AUTH_STRIPE_SECRET_KEY` / `STRIPE_SECRET_KEY` | _(none)_ | Optional live Stripe API key (non-test mode). Falls back to `InMemoryStripeClient` when unset or in test mode. |
| `BETTER_AUTH_TEST_MODE` | `false` | Set to `1` or `true` to mount `/__test/*` endpoints, use `InMemoryStripeClient`, enable unauthenticated OAuth DCR, and disable rate limiting unless `BETTER_AUTH_RATE_LIMIT=1`. |
| `BETTER_AUTH_RATE_LIMIT` | `false` (test) / `true` (prod) | Explicitly toggles rate limiting. |

On startup, once the TCP listener is bound and SQLite migrations and plugin initialization complete, the binary writes a single flushed line to stdout:

```text
READY <base_url>
```

## HTTP Endpoints

- **Better Auth Core & Plugins**: `/api/auth` and `/api/auth/{*path}`
- **Well-Known Discovery Aliases**:
  - `GET /.well-known/openid-configuration` -> `/api/auth/.well-known/openid-configuration`
  - `GET /.well-known/oauth-authorization-server` -> `/api/auth/.well-known/oauth-authorization-server`
  - `GET /.well-known/oauth-protected-resource` (and `/api/auth/.well-known/oauth-protected-resource`)
- **MCP Protected Resource**: `ANY /mcp` (returns `401` with `WWW-Authenticate` when unauthenticated; `200 { "ok": true, "subject": ... }` when authorized with a valid OAuth/MCP access token).
- **Test-Mode Only (`BETTER_AUTH_TEST_MODE=1`, returns `404` otherwise)**:
  - `GET /__test/health` — server status, resolved `baseUrl`, and mounted plugin IDs
  - `GET /__test/outbox` / `DELETE /__test/outbox` — inspect or clear captured emails, OTPs, magic links, password resets, and organization invitations
  - `POST /__test/promote-admin` — promote a user by `{ "email": "..." }` or `{ "userId": "..." }` to `role = "admin"`
  - `POST /__test/reset` — atomically swap in a pristine migrated in-memory SQLite instance and clear the outbox

## Mounted Plugins

- **Core**: `emailAndPassword`, `emailVerification`, Compact session cookie cache (`better-auth` cookie prefix)
- **Auth & Sessions**: `two-factor`, `jwt` (`/api/auth/jwks`, `/api/auth/token`), `bearer`, `multi-session`, `email-otp`, `magic-link`, `one-time-token`, `username`, `phone-number`
- **Organizations & Admin**: `organization` (teams + dynamic access control + invitations), `admin`
- **Web & Discovery**: `anonymous`, `device-authorization`, `last-login-method`, `open-api` (`/api/auth/reference`, `/api/auth/open-api/generate-schema`), `siwe`, `i18n` (all 23 locale packs), `cimd`
- **Ecosystem**: `api-key` (user session emulation + org keys), `passkey`, `oauth-provider` + `mcp` (shared OAuth 2.1 / OIDC provider + MCP protected resource metadata), `sso`, `scim`, `stripe` (`starter` + `pro` with 14-day free trial)

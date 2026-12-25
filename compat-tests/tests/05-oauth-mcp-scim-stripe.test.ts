import { describe, expect, test } from "bun:test";
import { email, required, useServer } from "../src/harness";
import { pkce, stripeSignature, verifyJwt } from "../src/crypto";

describe("OAuth, MCP, SCIM and Stripe", () => {
  const server = useServer();

  test("OIDC and authorization server metadata agree on endpoints and PKCE", async () => {
    const client = server().client();
    const issuer = client.origin + "/api/auth";
    for (const name of ["openid-configuration", "oauth-authorization-server"]) {
      const response = await client.request("/.well-known/" + name);
      const metadata = await response.json();
      expect(metadata).toMatchObject({
        issuer, jwks_uri: issuer + "/jwks",
        registration_endpoint: issuer + "/oauth2/register",
        authorization_endpoint: issuer + "/oauth2/authorize",
        token_endpoint: issuer + "/oauth2/token",
        revocation_endpoint: issuer + "/oauth2/revoke",
        code_challenge_methods_supported: ["S256"],
      });
    }
  });

  async function authorize(resource?: string) {
    const browser = server().client();
    const client = server().client();
    const { user } = await browser.signUp();
    const redirect_uri = "https://client.example.com/callback";
    const scope = "openid profile email";
    const registration = await browser.post("/oauth2/register", {
      client_name: "Offline wire client", redirect_uris: [redirect_uri], scope,
      token_endpoint_auth_method: "none", response_types: ["code"], grant_types: ["authorization_code"],
    }, 201);
    const client_id = required(registration.client_id, "client_id");
    expect(registration.token_endpoint_auth_method).toBe("none");

    const { code_verifier, code_challenge } = await pkce();
    const state = crypto.randomUUID();
    const nonce = crypto.randomUUID();
    const query = new URLSearchParams({
      client_id, redirect_uri, response_type: "code", scope, state, nonce,
      code_challenge, code_challenge_method: "S256",
    });
    if (resource) query.set("resource", resource);
    const authorize = await browser.request("/api/auth/oauth2/authorize?" + query, {}, 302);
    let location = new URL(required(authorize.headers.get("location"), "authorize redirect"), browser.origin);
    if (location.pathname === "/consent") {
      const result = await browser.post("/oauth2/consent", {
        accept: true, oauth_query: location.search.slice(1),
      });
      location = new URL(required(result.url, "consent redirect"), browser.origin);
    }
    // Inspect the callback locally. Never follow it or contact a relying party.
    expect(location.origin + location.pathname).toBe(redirect_uri);
    expect(location.searchParams.get("error")).toBeNull();
    expect(location.searchParams.get("state")).toBe(state);
    const code = required(location.searchParams.get("code"), "authorization code");
    const form = new URLSearchParams({
      grant_type: "authorization_code", code, code_verifier, client_id, redirect_uri,
    });
    if (resource) form.set("resource", resource);
    const tokens = await client.post("/oauth2/token", form);
    expect(client.lastHeaders.get("cache-control")).toContain("no-store");
    const token = required(tokens.access_token, "access_token");
    const headers = { Authorization: "Bearer " + token };
    return { client, client_id, nonce, token, tokens, headers, user };
  }

  test("register, authorize with S256, verify OIDC identity and revoke access", async () => {
    const { client, client_id, nonce, token, tokens, headers, user } = await authorize();
    const info = await client.get("/oauth2/userinfo", headers);
    expect(info).toMatchObject({ sub: user.id, email });
    const idToken = required(tokens.id_token, "OIDC id_token");
    const claims = await verifyJwt(idToken, await client.get("/jwks"));
    expect(claims).toMatchObject({ sub: info.sub, aud: client_id, iss: client.origin + "/api/auth", nonce });
    expect(claims.exp).toBeGreaterThan(Date.now() / 1000);

    // The provider can return a successful empty response to RFC 7009 revocation.
    await client.request("/api/auth/oauth2/revoke", {
      method: "POST", body: new URLSearchParams({ client_id, token, token_type_hint: "access_token" }),
    });
    await client.request("/api/auth/oauth2/userinfo", { headers }, 401);
  });

  test("verify an MCP access JWT and use it at its resource", async () => {
    const resource = server().origin + "/mcp";
    const { client, token, headers, user } = await authorize(resource);
    const claims = await verifyJwt(token, await client.get("/jwks"));
    expect(claims.sub).toBe(user.id);
    expect([claims.aud].flat()).toContain(resource);
    const response = await client.request("/mcp", { headers });
    expect(await response.json()).toMatchObject({ ok: true, subject: user.id });
  });

  test("MCP advertises protected-resource metadata and challenges anonymous requests", async () => {
    const client = server().client();
    const response = await client.request("/.well-known/oauth-protected-resource");
    expect(await response.json()).toMatchObject({ resource: client.origin + "/mcp" });
    const challenge = await client.request("/mcp", {}, 401);
    expect(challenge.headers.get("www-authenticate")).toMatch(/^Bearer\b.*resource_metadata=/i);
  });

  for (const name of ["ServiceProviderConfig", "Schemas", "ResourceTypes"]) {
    test("SCIM discovery " + name + " uses the SCIM media type and schema", async () => {
      const client = server().client();
      const document = await client.get("/scim/v2/" + name);
      expect(client.lastHeaders.get("content-type")).toMatch(/^application\/scim\+json\b/i);
      if (name === "ServiceProviderConfig") {
        expect(document.schemas).toEqual(["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"]);
        expect(document.authenticationSchemes.length).toBeGreaterThan(0);
      } else {
        expect(document.schemas).toEqual(["urn:ietf:params:scim:api:messages:2.0:ListResponse"]);
        expect(document.Resources.length).toBeGreaterThan(0);
        expect(document.totalResults).toBe(document.Resources.length);
        expect(document.Resources).toContainEqual(expect.objectContaining({
          id: name === "Schemas" ? "urn:ietf:params:scim:schemas:core:2.0:User" : "User",
        }));
      }
    });
  }

  const webhook = (body: string, signature: string, status: number) =>
    server().client().request("/api/auth/stripe/webhook", {
      method: "POST", body, headers: { "Content-Type": "application/json", "Stripe-Signature": signature },
    }, status);

  for (const [type, object] of Object.entries({
    "checkout.session.completed": { id: "cs_test", object: "checkout.session", mode: "payment", metadata: {} },
    "customer.subscription.updated": {
      id: "sub_test", object: "subscription", customer: "cus_test", status: "active", metadata: {},
      items: { has_more: false, data: [
        { id: "si_test", price: { id: "price_starter", recurring: { interval: "month" } }, quantity: 1 },
      ] },
    },
  })) {
    test("Stripe accepts Web Crypto signature for " + type, async () => {
      const body = JSON.stringify({ id: "evt_" + object.id, object: "event", type, data: { object } });
      await webhook(body, await stripeSignature(body), 200);
    });
  }

  test("Stripe rejects an incorrect MAC and a correctly signed stale timestamp", async () => {
    const body = JSON.stringify({
      id: "evt_invalid", object: "event", type: "checkout.session.completed",
      data: { object: { id: "cs_invalid", mode: "payment", metadata: {} } },
    });
    const signature = await stripeSignature(body);
    const tampered = signature.slice(0, -1) + (signature.endsWith("0") ? "1" : "0");
    await webhook(body, tampered, 400);
    await webhook(body, await stripeSignature(body, Math.floor(Date.now() / 1000) - 3600), 400);
  });
});

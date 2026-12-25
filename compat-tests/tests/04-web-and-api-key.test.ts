import { describe, expect, test } from "bun:test";
import { email, required, useServer } from "../src/harness";

function checkSchemaTypes(node: unknown) {
  if (!node || typeof node !== "object") return;
  if ("type" in node && node.type === "json") throw new Error("Invalid OpenAPI type 'json' in " + JSON.stringify(node));
  for (const child of Object.values(node)) checkSchemaTypes(child);
}

describe("web plugins and API keys", () => {
  const server = useServer();

  test("anonymous sign-up replaces the anonymous account and clears its session", async () => {
    const browser = server().client();
    const guest = await browser.post("/sign-in/anonymous");
    expect(guest.user.isAnonymous).toBe(true);
    expect((await browser.session()).user.id).toBe(guest.user.id);
    const registered = await browser.signUp();
    const current = await browser.session();
    expect(current.user).toMatchObject({ email, id: registered.user.id });
    expect(current.user.isAnonymous).not.toBe(true);
    expect(current.session.token).not.toBe(guest.token);

    // Check actual account cleanup through admin APIs, independently of browser cookies.
    await server().promoteAdmin({ userId: registered.user.id });
    const admin = server().client();
    await admin.signIn();
    const { users } = await admin.get("/admin/list-users");
    expect(users.map((u: { id: string }) => u.id)).toEqual([registered.user.id]);
  });

  test("API key verification is server-only over HTTP and verifies valid keys server-side", async () => {
    const owner = server().client();
    await owner.signUp();
    const key = await owner.post("/api-key/create", { name: "Verification" });
    // Public HTTP access to /api-key/verify must be blocked (SERVER_ONLY).
    await owner.post("/api-key/verify", { key: key.key }, 404);
    // Server-side verifyApiKey bridge returns { valid: true, key: { id } }.
    const resp = await fetch(new URL("/__test/verify-api-key", server().origin), {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key: key.key }),
    });
    expect(resp.status).toBe(200);
    const verified = await resp.json();
    expect(verified).toMatchObject({ valid: true, key: { id: key.id } });
  });

  test("API key session emulation, update, list, deletion and revocation", async () => {
    const owner = server().client();
    const { user } = await owner.signUp();
    const created = await owner.post("/api-key/create", { name: "Integration" });
    const keyId = required(created.id, "API key ID");
    const headers = { "x-api-key": required(created.key, "API key") };
    expect((await server().client().session(headers)).user.id).toBe(user.id);
    const updated = await owner.post("/api-key/update", { keyId, name: "Renamed" });
    expect(updated.name).toBe("Renamed");
    const { apiKeys } = await owner.get("/api-key/list");
    expect(apiKeys).toContainEqual(expect.objectContaining({ id: keyId, name: "Renamed" }));
    expect((await owner.post("/api-key/delete", { keyId })).success).toBe(true);
    const rejected = await server().client().get("/get-session", headers, 401);
    expect(rejected.code).toBe("INVALID_API_KEY");
  });

  test("device code requires approval and can only be redeemed once", async () => {
    const device = server().client();
    const browser = server().client();
    const { user } = await browser.signUp();
    const client_id = "wire-device";
    const code = await device.post("/device/code", { client_id });
    const poll = (status: number) => device.post("/device/token", {
      client_id, device_code: code.device_code, grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    }, status);
    expect((await poll(400)).error).toBe("authorization_pending");
    const start = Date.now();
    // Looking up the user code claims it for the approving browser.
    const info = await browser.get("/device?" + new URLSearchParams({ user_code: code.user_code }));
    expect(info.client_id).toBe(client_id);
    await browser.post("/device/approve", { userCode: code.user_code });
    expect(code.interval).toBeGreaterThanOrEqual(0);
    await Bun.sleep(Math.max(0, start + code.interval * 1000 + 50 - Date.now()));
    const redeemed = await poll(200);
    expect(redeemed.token_type).toBe("Bearer");
    const bearer = required(redeemed.access_token, "device session token");
    expect((await server().client().session({ Authorization: "Bearer " + bearer })).user.id).toBe(user.id);
    expect((await poll(400)).error).toBe("invalid_grant");
  });

  test("OpenAPI 3.1 schema and Scalar HTML reference", async () => {
    const browser = server().client();
    const schema = await browser.get("/open-api/generate-schema");
    expect(schema.openapi).toMatch(/^3\.1\.\d+$/);
    expect(schema.paths["/sign-in/email"].post).toBeDefined();
    checkSchemaTypes(schema);
    const reference = await browser.request("/api/auth/reference");
    expect(reference.headers.get("content-type")).toContain("text/html");
    expect(await reference.text()).toContain("@scalar/api-reference");
  });

  test("email sign-in records the last used method", async () => {
    await server().client().signUp();
    const browser = server().client();
    await browser.signIn();
    const method = browser.lastCookies.find(c => c.name === "better-auth.last_used_login_method");
    expect(method).toMatchObject({ value: "email", httpOnly: false });
  });
});

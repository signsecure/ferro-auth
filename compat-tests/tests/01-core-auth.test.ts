import { describe, expect, test } from "bun:test";
import { verifySessionCookie } from "../src/crypto";
import { email, password, required, sessionCookie, useServer } from "../src/harness";

describe("core auth", () => {
  const server = useServer();

  test("health, registration, signed session, cache policy and logout", async () => {
    const browser = server().client();
    expect(await browser.get("/ok")).toEqual({ ok: true });
    const { user, token } = await browser.signUp();
    expect(user).toMatchObject({ email, name: "Alice", emailVerified: false });
    const cookie = browser.lastCookies.find(c => c.name === sessionCookie);
    expect(cookie).toMatchObject({ httpOnly: true, sameSite: "lax", path: "/" });
    expect(cookie!.maxAge).toBeGreaterThan(0);
    expect(await verifySessionCookie(cookie!.value, token)).toBe(true);

    expect(await browser.session()).toMatchObject({ user: { id: user.id }, session: { token, userId: user.id } });
    expect(browser.lastHeaders.get("cache-control")).toContain("no-store");
    expect((await browser.post("/sign-out")).success).toBe(true);
    expect(browser.lastCookies.find(c => c.name === sessionCookie)).toMatchObject({ maxAge: 0 });
    expect(browser.jar.header(new URL("/api/auth/get-session", browser.origin))).not.toContain(sessionCookie + "=");
    expect(await browser.session()).toBeNull();
  });

  test("duplicate registration and wrong password return structured errors", async () => {
    await server().client().signUp();
    const browser = server().client();
    const duplicate = await browser.post("/sign-up/email", { name: "Other", email, password }, [422, 400]);
    expect(duplicate.code).toMatch(/USER_ALREADY_EXISTS/);
    expect(duplicate.message).toMatch(/\S/);
    const failed = await browser.signIn(email, "wrong-password", 401);
    expect(failed.code).toBe("INVALID_EMAIL_OR_PASSWORD");
    expect(failed.message).toMatch(/\S/);
    expect(await browser.session()).toBeNull();
    expect((await browser.signIn()).user.email).toBe(email);
  });

  test("untrusted Origin cannot change the profile", async () => {
    const browser = server().client();
    await browser.signUp();
    await browser.post("/update-user", { name: "Untrusted" }, 403, { Origin: "https://untrusted.invalid" });
    expect((await browser.session()).user.name).toBe("Alice");
    await browser.post("/update-user", { name: "Alicia" });
    expect((await browser.session()).user.name).toBe("Alicia");
  });

  test("password change replaces the credential", async () => {
    const browser = server().client();
    await browser.signUp();
    const newPassword = "ChangedPassword-234!";
    await browser.post("/change-password", { currentPassword: password, newPassword });
    await browser.post("/sign-out");
    await browser.signIn(email, password, 401);
    expect((await browser.signIn(email, newPassword)).user.email).toBe(email);
  });

  test("list and revoke a second session without ending the first", async () => {
    const first = server().client();
    const second = server().client();
    const { token } = await first.signUp();
    const other = await second.signIn();
    const list = await first.get("/list-sessions");
    expect(list.map((s: { token: string }) => s.token).sort()).toEqual([token, other.token].sort());
    expect((await first.post("/revoke-session", { token: other.token })).status).toBe(true);
    // The second browser may still have a cached user snapshot.
    expect(await second.get("/get-session?disableCookieCache=true")).toBeNull();
    expect((await first.session()).session.token).toBe(token);
  });

  test("verify the outbox link and persist emailVerified", async () => {
    const browser = server().client();
    await browser.signUp();
    await server().clearOutbox();
    expect((await browser.post("/send-verification-email", { email })).status).toBe(true);
    const token = required((await server().message("verification", email)).token, "verification token");
    expect((await browser.get("/verify-email?" + new URLSearchParams({ token }))).status).toBe(true);
    expect((await browser.session()).user.emailVerified).toBe(true);
  });

  test("reset password using the outbox token and sign in again", async () => {
    await server().client().signUp();
    const browser = server().client();
    await browser.post("/request-password-reset", { email, redirectTo: browser.origin + "/reset" });
    const token = required((await server().message("reset-password", email)).token, "reset token");
    const newPassword = "ResetPassword-345!";
    expect((await browser.post("/reset-password", { token, newPassword })).status).toBe(true);
    await browser.signIn(email, password, 401);
    expect((await browser.signIn(email, newPassword)).user.email).toBe(email);
  });
});

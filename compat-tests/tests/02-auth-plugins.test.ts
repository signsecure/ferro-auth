import { describe, expect, test } from "bun:test";
import { email, password, required, useServer } from "../src/harness";
import { totp, verifyJwt } from "../src/crypto";

describe("auth plugins", () => {
  const server = useServer();

  test("verify the signed JWT with published JWKS and use a bearer session without cookies", async () => {
    const { user } = await server().client().signUp();
    const browser = server().client();
    await browser.signIn();
    const bearer = required(browser.lastHeaders.get("set-auth-token"), "set-auth-token");
    const { token } = await browser.get("/token");
    const claims = await verifyJwt(token, await server().client().get("/jwks"));
    expect(claims.sub).toBe(user.id);
    expect(claims.exp).toBeGreaterThan(Date.now() / 1000);
    const session = await server().client().session({ Authorization: "Bearer " + bearer });
    expect(session.user.id).toBe(user.id);
  });

  test("register and sign in by username", async () => {
    const username = "alice_wire";
    const { user } = await server().client().signUp(email, { username });
    expect(user.username).toBe(username);
    const login = await server().client().post("/sign-in/username", { username, password });
    expect(login.user.id).toBe(user.id);
  });

  test("verify an existing user's phone with the delivered OTP", async () => {
    const browser = server().client();
    const { user } = await browser.signUp();
    const phoneNumber = "+12025550123";
    await browser.post("/phone-number/send-otp", { phoneNumber });
    const code = required((await server().message("phone-otp", phoneNumber)).otp, "phone OTP");
    const verified = await browser.post("/phone-number/verify", { phoneNumber, code, updatePhoneNumber: true });
    expect(verified.user).toMatchObject({ id: user.id, phoneNumber, phoneNumberVerified: true });
  });

  test("email OTP establishes a session", async () => {
    const { user } = await server().client().signUp();
    const browser = server().client();
    await browser.post("/email-otp/send-verification-otp", { email, type: "sign-in" });
    const otp = required((await server().message("email-otp", email)).otp, "email OTP");
    const login = await browser.post("/sign-in/email-otp", { email, otp });
    expect(login.user.id).toBe(user.id);
    expect((await browser.session()).user.emailVerified).toBe(true);
  });

  test("magic link verifies email and establishes a session", async () => {
    const browser = server().client();
    await browser.post("/sign-in/magic-link", { email, name: "Alice" });
    const token = required((await server().message("magic-link", email)).token, "magic-link token");
    const login = await browser.get("/magic-link/verify?" + new URLSearchParams({ token }));
    expect(login.user).toMatchObject({ email, emailVerified: true });
    expect((await browser.session()).user.id).toBe(login.user.id);
  });

  test("one-time tokens can be redeemed once", async () => {
    const browser = server().client();
    const login = await browser.signUp();
    const { token } = await browser.get("/one-time-token/generate");
    const verified = await server().client().post("/one-time-token/verify", { token });
    expect(verified.session.token).toBe(login.token);
    await server().client().post("/one-time-token/verify", { token }, 400);
  });

  test("enroll with a live TOTP and finish a fresh sign-in with a backup code", async () => {
    const browser = server().client();
    const { user } = await browser.signUp();
    const setup = await browser.post("/two-factor/enable", { password });
    const uri = new URL(setup.totpURI);
    expect(uri.protocol).toBe("otpauth:");
    const secret = required(uri.searchParams.get("secret"), "TOTP secret");
    const enrolled = await browser.post("/two-factor/verify-totp", { code: await totp(secret) });
    expect(enrolled.user.twoFactorEnabled).toBe(true);
    await browser.post("/sign-out");
    const fresh = server().client();
    expect((await fresh.signIn()).twoFactorRedirect).toBe(true);
    expect(await fresh.session()).toBeNull();
    const code = required(setup.backupCodes[0], "backup code");
    await fresh.post("/two-factor/verify-backup-code", { code });
    expect((await fresh.session()).user.id).toBe(user.id);
  });

  test("switch between two device sessions in one cookie jar", async () => {
    const bob = "bob@example.com";
    await server().client().signUp();
    await server().client().signUp(bob);
    const device = server().client();
    const alice = await device.signIn();
    await device.signIn(bob);
    expect((await device.session()).user.email).toBe(bob);
    const sessions = await device.get("/multi-session/list-device-sessions");
    expect(sessions.map((s: { user: { email: string } }) => s.user.email).sort()).toEqual([email, bob]);
    await device.post("/multi-session/set-active", { sessionToken: alice.token });
    expect((await device.session()).user.email).toBe(email);
  });
});

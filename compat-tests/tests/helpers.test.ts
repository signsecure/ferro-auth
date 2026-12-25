import { expect, test } from "bun:test";
import { CookieJar } from "../src/cookies";
import { pkce, pkceChallenge, stripeSignature, totp, verifyJwt, verifySessionCookie } from "../src/crypto";

test("RFC 6238 Appendix B, SHA-1 with six and eight digits", async () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  expect(await totp(secret, 59, 8)).toBe("94287082");
  expect(await totp(secret, 59)).toBe("287082");
  expect(await totp(secret, 1111111109, 8)).toBe("07081804");
  expect(await totp(secret, 20000000000, 8)).toBe("65353130");
});

test("RFC 7636 Appendix B and random PKCE verifier", async () => {
  expect(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"))
    .toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  const pair = await pkce();
  expect(pair.code_verifier).toMatch(/^[\w-]{43}$/);
  expect(pair.code_challenge).toBe(await pkceChallenge(pair.code_verifier));
});

test("Stripe signs the exact timestamp and raw body", async () => {
  expect(await stripeSignature("{}", 1700000000)).toBe(
    "t=1700000000,v1=eba22582d75fb4614a3d0496d2bd93852453e1b908ecf206497b126851484c83",
  );
});

test("session cookie uses a percent-encoded Base64 HMAC over its raw token", async () => {
  const value = "example.TNRD%2F8JqFViKsFCxYIjJpGUr99ZUNBzgZNtlzPz30zw%3D";
  expect(await verifySessionCookie(value, "example")).toBe(true);
  expect(await verifySessionCookie(value, "other")).toBe(false);
  expect(await verifySessionCookie(value.replace("TNRD", "ANRD"), "example")).toBe(false);
});

const algorithms = [
  { alg: "RS256", key: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]) } },
  { alg: "ES256", key: { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } },
  { alg: "EdDSA", key: { name: "Ed25519" } },
];

for (const { alg, key } of algorithms) {
  test("verify " + alg + " JWS against JWKS", async () => {
    const pair = await crypto.subtle.generateKey(key, true, ["sign", "verify"]) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const jwks = { keys: [{ ...jwk, kid: "test" }] };
    const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const input = encode({ alg, kid: "test" }) + "." + encode({ sub: "alice" });
    const signature = await crypto.subtle.sign(key, pair.privateKey, new TextEncoder().encode(input));
    const jwt = input + "." + Buffer.from(signature).toString("base64url");
    expect(await verifyJwt(jwt, jwks)).toEqual({ sub: "alice" });
    const changed = jwt.replace(encode({ sub: "alice" }), encode({ sub: "bob" }));
    await expect(verifyJwt(changed, jwks)).rejects.toThrow("Invalid JWT signature");
  });
}

test("cookie path ordering, domain and secure selection, expiry precedence, and deletion", () => {
  const jar = new CookieJar();
  const url = new URL("https://auth.example.com/api/login");
  const headers = new Headers();
  headers.append("Set-Cookie", "sid=a=b; HttpOnly; SameSite=Lax; Max-Age=3; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
  headers.append("Set-Cookie", "sid=wide; Domain=.example.com; Path=/; Secure");
  headers.append("Set-Cookie", "ignored=x; Domain=other.example.com");
  const [sid] = jar.receive(url, headers, 1000);
  expect(sid).toMatchObject({ path: "/api", httpOnly: true, sameSite: "lax", maxAge: 3 });
  expect(jar.header(url, 2000)).toBe("sid=a=b; sid=wide");
  expect(jar.header(new URL("/apix", url), 2000)).toBe("sid=wide");
  expect(jar.header(new URL("https://app.example.com/api"), 2000)).toBe("sid=wide");
  expect(jar.header(new URL("http://app.example.com/api"), 2000)).toBe("");
  expect(jar.header(url, 4000)).toBe("sid=wide");
  jar.receive(url, new Headers({ "Set-Cookie": "sid=; Domain=example.com; Path=/; Max-Age=0" }), 5000);
  expect(jar.header(url, 5000)).toBe("");
});

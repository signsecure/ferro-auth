const utf8 = new TextEncoder();
const base64url = (bytes: ArrayBuffer | Uint8Array) => Buffer.from(new Uint8Array(bytes)).toString("base64url");

export async function pkceChallenge(verifier: string) {
  return base64url(await crypto.subtle.digest("SHA-256", utf8.encode(verifier)));
}

export async function pkce() {
  const code_verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  return { code_verifier, code_challenge: await pkceChallenge(code_verifier) };
}

async function hmac(hash: string, secret: Uint8Array<ArrayBuffer>, bytes: Uint8Array<ArrayBuffer>) {
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes));
}

export const stripeSecret = "whsec_better_auth_rust_test";
export const authSecret = "better-auth-rust-test-secret-32-bytes-min";

export async function verifySessionCookie(value: string, token: string) {
  const [raw, signature, extra] = decodeURIComponent(value).split(".");
  if (raw !== token || extra !== undefined || !/^[A-Za-z0-9+/]{43}=$/.test(signature)) return false;
  const key = await crypto.subtle.importKey(
    "raw", utf8.encode(authSecret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"],
  );
  return crypto.subtle.verify("HMAC", key, Buffer.from(signature, "base64"), utf8.encode(raw));
}

export async function stripeSignature(payload: string, timestamp = Math.floor(Date.now() / 1000)) {
  const mac = await hmac("SHA-256", utf8.encode(stripeSecret), utf8.encode(timestamp + "." + payload));
  return "t=" + timestamp + ",v1=" + Buffer.from(mac).toString("hex");
}

function decodeBase32(secret: string) {
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const char of secret.toUpperCase().replace(/=+$/, "")) {
    const digit = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(char);
    if (digit === -1) throw new Error("Invalid Base32 TOTP secret");
    buffer = (buffer << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 255);
    }
  }
  if (!bytes.length || bits >= 5 || (buffer & ((1 << bits) - 1))) throw new Error("Invalid Base32 padding");
  return new Uint8Array(bytes);
}

// RFC 6238, using Better Auth's six digits and 30-second SHA-1 time step.
export async function totp(secret: string, seconds = Date.now() / 1000, digits = 6) {
  const counter = new Uint8Array(8);
  new DataView(counter.buffer).setBigUint64(0, BigInt(Math.floor(seconds / 30)));
  const mac = await hmac("SHA-1", decodeBase32(secret), counter);
  const value = new DataView(mac.buffer).getUint32(mac[19] & 15) & 0x7fffffff;
  return (value % 10 ** digits).toString().padStart(digits, "0");
}

type Jwks = { keys: (JsonWebKey & { kid?: string })[] };

export async function verifyJwt(jwt: string, jwks: Jwks) {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts.every(p => /^[\w-]+$/.test(p))) throw new Error("Invalid compact JWS");
  const [header, payload, signature] = parts;
  const { alg, kid } = JSON.parse(Buffer.from(header, "base64url").toString());
  // Bun exports Ed25519 as the JWK alg, while JOSE issuers also use EdDSA.
  const canonical = (name: string) => name === "EdDSA" ? "Ed25519" : name;
  const jwk = jwks.keys.find(k => k.kid === kid && (!k.alg || canonical(k.alg) === canonical(alg)));
  if (!kid || !jwk) throw new Error("No matching public key in JWKS");

  let keyAlgorithm: Algorithm | RsaHashedImportParams | EcKeyImportParams;
  let verifyAlgorithm: Algorithm | EcdsaParams;
  switch (alg) {
    case "RS256":
      keyAlgorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
      verifyAlgorithm = { name: keyAlgorithm.name };
      break;
    case "ES256":
      keyAlgorithm = { name: "ECDSA", namedCurve: "P-256" };
      verifyAlgorithm = { name: "ECDSA", hash: "SHA-256" };
      break;
    case "EdDSA":
    case "Ed25519":
      keyAlgorithm = verifyAlgorithm = { name: "Ed25519" };
      break;
    default:
      throw new Error("Unsupported JWT algorithm " + alg);
  }
  const key = await crypto.subtle.importKey("jwk", jwk, keyAlgorithm, false, ["verify"]);
  const valid = await crypto.subtle.verify(
    verifyAlgorithm, key, Buffer.from(signature, "base64url"), utf8.encode(header + "." + payload),
  );
  if (!valid) throw new Error("Invalid JWT signature");
  return JSON.parse(Buffer.from(payload, "base64url").toString());
}

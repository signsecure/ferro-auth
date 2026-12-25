import { afterAll, beforeAll, beforeEach, expect, setDefaultTimeout } from "bun:test";
import { resolve } from "node:path";
import { CookieJar, type Cookie } from "./cookies";
import { authSecret, stripeSecret } from "./crypto";

export const password = "WirePassword-123!";
export const email = "alice@example.com";
export const sessionCookie = "better-auth.session_token";

type Status = number | number[];
type Message = {
  kind: "verification" | "reset-password" | "email-otp" | "magic-link" | "two-factor-otp" | "phone-otp" | "org-invitation";
  to: string;
  token?: string;
  url?: string;
  otp?: string;
  extra?: Record<string, unknown>;
};

export function required(value: unknown, field: string): string {
  if (typeof value !== "string" || !value) throw new Error("Missing or empty " + field);
  return value;
}

export class CookieJarClient {
  readonly jar = new CookieJar();
  lastCookies: Cookie[] = [];
  lastHeaders = new Headers();

  constructor(readonly origin: string) {}

  async request(path: string, init: RequestInit = {}, expected: Status = 200) {
    const url = new URL(path, this.origin);
    if (url.origin !== this.origin) throw new Error("Unexpected external origin");
    const headers = new Headers(init.headers);
    if (!headers.has("origin")) headers.set("origin", this.origin);
    const cookies = this.jar.header(url);
    if (cookies) headers.set("cookie", cookies);
    const response = await fetch(url, {
      redirect: "manual", signal: AbortSignal.timeout(15_000), ...init, headers,
    });
    this.lastHeaders = response.headers;
    this.lastCookies = this.jar.receive(url, response.headers);
    const statuses = Array.isArray(expected) ? expected : [expected];
    if (!statuses.includes(response.status)) {
      throw new Error([init.method ?? "GET", url.pathname, "expected", statuses.join("/"),
        "received", response.status, (await response.text()).slice(0, 500)].join(" "));
    }
    return response;
  }

  async get(path: string, headers?: HeadersInit, status: Status = 200) {
    return (await this.request("/api/auth" + path, { headers }, status)).json() as Promise<any>;
  }

  async post(path: string, body: object = {}, status: Status = 200, headers?: HeadersInit) {
    const form = body instanceof URLSearchParams;
    const outgoing = new Headers(headers);
    if (!form) outgoing.set("content-type", "application/json");
    const response = await this.request("/api/auth" + path, {
      method: "POST", headers: outgoing, body: form ? body : JSON.stringify(body),
    }, status);
    return response.json() as Promise<any>;
  }

  signUp(address = email, extra: object = {}) {
    return this.post("/sign-up/email", { name: "Alice", email: address, password, ...extra });
  }

  signIn(address = email, secret = password, status: Status = 200) {
    return this.post("/sign-in/email", { email: address, password: secret }, status);
  }

  session(headers?: HeadersInit) {
    return this.get("/get-session", headers);
  }
}

async function readLines(stream: ReadableStream<Uint8Array>, handle: (line: string) => void) {
  const decoder = new TextDecoder();
  let pending = "";
  for await (const chunk of stream) {
    const lines = (pending + decoder.decode(chunk, { stream: true })).split(/\r?\n/);
    pending = lines.pop()!;
    for (const line of lines) handle(line);
  }
  if (pending) handle(pending + decoder.decode());
}

export class ServerHandle {
  private constructor(readonly origin: string, private child: Bun.Subprocess) {}

  static async start() {
    const exe = "better-auth-server" + (process.platform === "win32" ? ".exe" : "");
    const bin = process.env.BETTER_AUTH_SERVER_BIN ?? resolve(import.meta.dir, "../../target/debug", exe);
    // Keep local database paths, URL overrides and service credentials out of the test process.
    const env = Object.fromEntries(Object.entries(process.env).filter(([name]) =>
      !/^(BETTER_AUTH_|STRIPE_)/i.test(name)));
    const child = Bun.spawn([bin], {
      stdin: "ignore", stdout: "pipe", stderr: "pipe",
      env: {
        ...env,
        BETTER_AUTH_HOST: "127.0.0.1",
        BETTER_AUTH_PORT: "0",
        BETTER_AUTH_SECRET: authSecret,
        BETTER_AUTH_STRIPE_WEBHOOK_SECRET: stripeSecret,
        BETTER_AUTH_TEST_MODE: "1",
        BETTER_AUTH_DB_PATH: ":memory:",
        BETTER_AUTH_TRUSTED_ORIGINS: "http://127.0.0.1:*,http://localhost:*",
      },
    });
    let logs = "";
    const capture = (line: string) => { logs = (logs + line + "\n").slice(-8000); };
    const ready = Promise.withResolvers<string>();
    const stdout = readLines(child.stdout, line => {
      capture(line);
      const match = /^READY (http:\/\/127\.0\.0\.1:\d+)\/?$/.exec(line.trim());
      if (match) ready.resolve(match[1]);
    });
    const stderr = readLines(child.stderr, capture);
    const drained = Promise.allSettled([stdout, stderr]);
    const timer = setTimeout(() => ready.reject(new Error("READY timeout")), 20_000);
    void child.exited.then(code => ready.reject(new Error("Server exited with " + code)));
    try {
      const origin = await ready.promise;
      const server = new ServerHandle(origin, child);
      const health = await server.control("health");
      expect(health.ok).toBe(true);
      expect(new URL(health.baseUrl).origin).toBe(origin);
      expect(health.plugins).toBeArray();
      return server;
    } catch (error) {
      if (child.exitCode === null) child.kill("SIGKILL");
      await Promise.all([child.exited, drained]);
      throw new Error("Could not start " + bin + ": " + error + "\n" + logs, { cause: error });
    } finally {
      clearTimeout(timer);
    }
  }

  async stop() {
    if (this.child.exitCode === null) this.child.kill();
    const timer = setTimeout(() => this.child.kill("SIGKILL"), 2000);
    try { await this.child.exited; } finally { clearTimeout(timer); }
  }

  client() { return new CookieJarClient(this.origin); }

  private async control(name: string, method = "GET", body?: object) {
    const response = await this.client().request("/__test/" + name, {
      method, headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    return response.json() as Promise<any>;
  }

  async reset() { expect((await this.control("reset", "POST")).ok).toBe(true); }
  async clearOutbox() { expect((await this.control("outbox", "DELETE")).ok).toBe(true); }
  async outbox(): Promise<Message[]> { return (await this.control("outbox")).messages; }

  async message(kind: Message["kind"], to: string) {
    const found = (await this.outbox()).findLast(m => m.kind === kind && m.to === to);
    if (!found) throw new Error("Missing " + kind + " message to " + to);
    return found;
  }

  async promoteAdmin(target: { email: string } | { userId: string }) {
    const result = await this.control("promote-admin", "POST", target);
    expect(result).toMatchObject({ ok: true, role: "admin" });
    return required(result.userId, "promoted user ID");
  }
}

// Call in each describe block. Each file owns one process and resets state between tests.
export function useServer() {
  setDefaultTimeout(45_000);
  let server: ServerHandle;
  // On Windows the first launch of a large debug binary can block inside spawn.
  beforeAll(async () => { server = await ServerHandle.start(); }, 100_000);
  beforeEach(async () => { await server.reset(); });
  afterAll(async () => { await server?.stop(); });
  return () => server;
}

/**
 * Browser-facing protections on POST /ohttp/{target_id} (relay.md, browser
 * clients; approved by David 2026-12-15): exact-origin CORS on that route
 * only, a streamed body cap, and a per-client token-bucket rate limit with
 * X-Forwarded-For honoured only from trusted proxies.
 *
 * No Redis needed: the OHTTP route is stateless, and the "other routes
 * unaffected" checks use routes that answer before touching storage.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach } from "vitest";
import http from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { router } from "../../src/router.js";
import { loadObliviousTargets } from "../../src/utils/oblivious_targets.js";
import {
  DEFAULT_OHTTP_MAX_BODY_BYTES,
  DEFAULT_OHTTP_RATE_LIMIT_PER_MINUTE,
  TokenBucketLimiter,
  initOhttpGuard,
  loadOhttpGuardConfig,
  parseCorsOrigins,
  parseTrustedProxies,
  resolveClientIp,
} from "../../src/utils/ohttp_guard.js";
import { startStubHttpsServer, type StubHttpsServerHandle } from "../integration/stub-https-server.js";

const ALLOWED = "https://my.membershipcard.io";
const ALLOWED_DEV = "https://my-dev.membershipcard.io";
const EVIL = "https://evil.example";

let server: http.Server;
let baseUrl: string;
let gateway: StubHttpsServerHandle;
let tmpDir: string;
let origReject: string | undefined;

function guardEnv(overrides: Record<string, string> = {}): NodeJS.ProcessEnv {
  return {
    OHTTP_CORS_ORIGINS: `${ALLOWED},${ALLOWED_DEV}`,
    OHTTP_RATE_LIMIT_PER_MINUTE: "1000",
    ...overrides,
  };
}

beforeAll(async () => {
  origReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // self-signed stub gateway only
  tmpDir = mkdtempSync(join(tmpdir(), "relay-ohttp-guard-"));
  gateway = await startStubHttpsServer();
  const targets = join(tmpDir, "targets.json");
  writeFileSync(targets, JSON.stringify({ targets: [{ target_id: "wallet-service", ohttp_gateway_url: gateway.baseUrl }] }));
  loadObliviousTargets(targets);
  server = http.createServer((req, res) => router(req, res));
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
});

afterAll(async () => {
  if (origReject === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  else process.env.NODE_TLS_REJECT_UNAUTHORIZED = origReject;
  await new Promise<void>((r) => server.close(() => r()));
  await gateway.close();
  rmSync(tmpDir, { recursive: true, force: true });
  initOhttpGuard({});
});

beforeEach(() => {
  gateway.requests.splice(0);
  initOhttpGuard(guardEnv());
});

interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

function send(method: string, path: string, headers: Record<string, string> = {}, body?: Buffer | string): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const buf = body === undefined ? undefined : Buffer.from(body);
    const req = http.request(`${baseUrl}${path}`, {
      method,
      headers: { ...(buf ? { "content-length": String(buf.length) } : {}), ...headers },
    }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    if (buf) req.write(buf);
    req.end();
  });
}

const post = (headers: Record<string, string> = {}, body = '{"enc":"x","ciphertext":"y"}') =>
  send("POST", "/ohttp/wallet-service", { "content-type": "application/json", ...headers }, body);

function corsHeaders(h: http.IncomingHttpHeaders): string[] {
  return Object.keys(h).filter((k) => k.startsWith("access-control-"));
}

describe("CORS on POST /ohttp/{target_id}", () => {
  it("reflects an allowlisted origin exactly, with Vary: Origin and no credentials", async () => {
    for (const origin of [ALLOWED, ALLOWED_DEV]) {
      const r = await post({ origin });
      expect(r.status).toBe(200);
      expect(r.headers["access-control-allow-origin"]).toBe(origin);
      expect(r.headers["vary"]).toBe("Origin");
      expect(r.headers["access-control-allow-credentials"]).toBeUndefined();
      expect(r.headers["access-control-expose-headers"]).toBeUndefined();
    }
  });

  it("sends no CORS headers for a non-allowlisted origin (Vary still set), but still forwards", async () => {
    for (const origin of [EVIL, `${ALLOWED}.evil.example`, "http://my.membershipcard.io", "null"]) {
      const r = await post({ origin });
      expect(r.status).toBe(200);
      expect(corsHeaders(r.headers)).toEqual([]);
      expect(r.headers["vary"]).toBe("Origin");
    }
  });

  it("native clients (no Origin header) are unaffected", async () => {
    const r = await post();
    expect(r.status).toBe(200);
    expect(corsHeaders(r.headers)).toEqual([]);
    expect(JSON.parse(r.body.toString()).echoed).toBe(true);
  });

  it("an empty allowlist means no CORS headers at all, even for the would-be origin", async () => {
    initOhttpGuard(guardEnv({ OHTTP_CORS_ORIGINS: "" }));
    const r = await post({ origin: ALLOWED });
    expect(r.status).toBe(200);
    expect(corsHeaders(r.headers)).toEqual([]);
    const pre = await send("OPTIONS", "/ohttp/wallet-service", { origin: ALLOWED, "access-control-request-method": "POST" });
    expect(pre.status).toBe(403);
    expect(corsHeaders(pre.headers)).toEqual([]);
  });

  it("error responses on the route carry the CORS headers too (the page can read the status)", async () => {
    const r = await send("POST", "/ohttp/unknown-target", { origin: ALLOWED }, "{}");
    expect(r.status).toBe(404);
    expect(r.headers["access-control-allow-origin"]).toBe(ALLOWED);
  });

  it("preflight from an allowlisted origin: 204 with POST, content-type, max-age 600, no credentials", async () => {
    const r = await send("OPTIONS", "/ohttp/wallet-service", {
      origin: ALLOWED,
      "access-control-request-method": "POST",
      "access-control-request-headers": "content-type",
    });
    expect(r.status).toBe(204);
    expect(r.headers["access-control-allow-origin"]).toBe(ALLOWED);
    expect(r.headers["access-control-allow-methods"]).toBe("POST");
    expect(r.headers["access-control-allow-headers"]).toBe("content-type");
    expect(r.headers["access-control-max-age"]).toBe("600");
    expect(r.headers["access-control-allow-credentials"]).toBeUndefined();
    expect(r.headers["vary"]).toBe("Origin");
    expect(gateway.requests).toHaveLength(0); // a preflight is never forwarded
  });

  it("preflight from a non-allowlisted origin (or none, or for another method): 403 with no CORS headers", async () => {
    for (const headers of [
      { origin: EVIL, "access-control-request-method": "POST" },
      { "access-control-request-method": "POST" },
      { origin: ALLOWED, "access-control-request-method": "PUT" },
    ]) {
      const r = await send("OPTIONS", "/ohttp/wallet-service", headers);
      expect(r.status).toBe(403);
      expect(corsHeaders(r.headers)).toEqual([]);
    }
  });

  it("no other relay route gains CORS headers or an OPTIONS handler", async () => {
    const health = await send("OPTIONS", "/health", { origin: ALLOWED, "access-control-request-method": "GET" });
    expect(health.status).toBe(404);
    expect(corsHeaders(health.headers)).toEqual([]);
    const deliverPre = await send("OPTIONS", "/deliver/x", { origin: ALLOWED, "access-control-request-method": "POST" });
    expect(deliverPre.status).toBe(404);
    expect(corsHeaders(deliverPre.headers)).toEqual([]);
    const notify = await send("POST", "/notify/abc", { origin: ALLOWED }, "{}");
    expect(notify.status).toBe(410);
    expect(corsHeaders(notify.headers)).toEqual([]);
    expect(notify.headers["vary"]).toBeUndefined();
  });

  it("rejects wildcard, 'null' and non-origin allowlist entries at load", () => {
    expect(() => parseCorsOrigins("*")).toThrow();
    expect(() => parseCorsOrigins("null")).toThrow();
    expect(() => parseCorsOrigins("https://a.example/path")).toThrow();
    expect(() => parseCorsOrigins("a.example")).toThrow();
    expect([...parseCorsOrigins(` ${ALLOWED}, ,${ALLOWED_DEV} `)]).toEqual([ALLOWED, ALLOWED_DEV]);
    expect(parseCorsOrigins(undefined).size).toBe(0);
  });
});

describe("body size cap on POST /ohttp/{target_id}", () => {
  it("defaults to 2.5 MiB and 120 requests/minute", () => {
    const cfg = loadOhttpGuardConfig({});
    expect(cfg.maxBodyBytes).toBe(DEFAULT_OHTTP_MAX_BODY_BYTES);
    expect(DEFAULT_OHTTP_MAX_BODY_BYTES).toBe(2_621_440);
    expect(cfg.rateLimitPerMinute).toBe(DEFAULT_OHTTP_RATE_LIMIT_PER_MINUTE);
    expect(cfg.rateLimitPerMinute).toBe(120);
    expect(cfg.corsOrigins.size).toBe(0);
    expect(() => loadOhttpGuardConfig({ OHTTP_MAX_BODY_BYTES: "0" })).toThrow();
    expect(() => loadOhttpGuardConfig({ OHTTP_RATE_LIMIT_PER_MINUTE: "-1" })).toThrow();
    expect(loadOhttpGuardConfig({ OHTTP_RATE_LIMIT_PER_MINUTE: "0" }).rateLimitPerMinute).toBe(0);
  });

  it("forwards a body exactly at the cap", async () => {
    initOhttpGuard(guardEnv({ OHTTP_MAX_BODY_BYTES: "4096" }));
    const r = await post({ origin: ALLOWED }, "a".repeat(4096));
    expect(r.status).not.toBe(413);
    expect(gateway.requests).toHaveLength(1);
    expect(gateway.requests[0]?.body.length).toBe(4096);
    // (The stub's base64 echo of 4096 bytes is itself over the 4096-byte response cap, hence 502 here.)
    expect(r.status).toBe(502);
  });

  it("413 from Content-Length alone, before reading, with CORS headers; nothing forwarded", async () => {
    initOhttpGuard(guardEnv({ OHTTP_MAX_BODY_BYTES: "4096" }));
    const r = await post({ origin: ALLOWED }, "a".repeat(4097));
    expect(r.status).toBe(413);
    expect(r.headers["access-control-allow-origin"]).toBe(ALLOWED);
    expect(r.headers["connection"]).toBe("close");
    expect(gateway.requests).toHaveLength(0);
  });

  it("413 mid-stream for a chunked body: the response arrives while the client is still sending", async () => {
    initOhttpGuard(guardEnv({ OHTTP_MAX_BODY_BYTES: "65536" }));
    const result = await new Promise<{ status: number; sentBytes: number }>((resolve, reject) => {
      let sentBytes = 0;
      let done = false;
      const req = http.request(`${baseUrl}/ohttp/wallet-service`, {
        method: "POST",
        headers: { "content-type": "application/json", "transfer-encoding": "chunked" },
      }, (res) => {
        done = true;
        res.resume();
        resolve({ status: res.statusCode!, sentBytes });
      });
      req.on("error", (err) => { if (!done) reject(err); });
      const chunk = Buffer.alloc(16 * 1024, 0x61);
      // Keep sending until the server answers; never end the request.
      const pump = () => {
        if (done || sentBytes > 50 * 1024 * 1024) return;
        sentBytes += chunk.length;
        if (req.write(chunk)) setImmediate(pump);
        else req.once("drain", pump);
      };
      pump();
    });
    expect(result.status).toBe(413);
    // The relay stopped reading long before the 50 MiB the client was willing to send.
    expect(result.sentBytes).toBeLessThan(10 * 1024 * 1024);
    expect(gateway.requests).toHaveLength(0);
  });

  it("an oversized gateway response is not forwarded (502)", async () => {
    // The stub echoes the request base64-encoded, so its response is ~4/3 the request.
    initOhttpGuard(guardEnv({ OHTTP_MAX_BODY_BYTES: "1000" }));
    const r = await post({ origin: ALLOWED }, "a".repeat(900));
    expect(r.status).toBe(502);
    expect(JSON.parse(r.body.toString()).error).toBe("GATEWAY_RESPONSE_TOO_LARGE");
    expect(r.headers["access-control-allow-origin"]).toBe(ALLOWED);
  });
});

describe("per-client rate limit on POST /ohttp/{target_id}", () => {
  it("429 with Retry-After once the bucket is empty; other clients unaffected", async () => {
    initOhttpGuard(guardEnv({ OHTTP_RATE_LIMIT_PER_MINUTE: "3" }));
    for (let i = 0; i < 3; i++) expect((await post({ origin: ALLOWED })).status).toBe(200);
    const limited = await post({ origin: ALLOWED });
    expect(limited.status).toBe(429);
    expect(Number(limited.headers["retry-after"])).toBeGreaterThanOrEqual(1);
    expect(Number(limited.headers["retry-after"])).toBeLessThanOrEqual(20);
    expect(limited.headers["access-control-allow-origin"]).toBe(ALLOWED);
    expect(gateway.requests).toHaveLength(3);
  });

  it("the limit covers only the OHTTP route", async () => {
    initOhttpGuard(guardEnv({ OHTTP_RATE_LIMIT_PER_MINUTE: "1" }));
    expect((await post()).status).toBe(200);
    expect((await post()).status).toBe(429);
    expect((await send("POST", "/notify/abc", {}, "{}")).status).toBe(410);
    expect((await send("POST", "/notify/abc", {}, "{}")).status).toBe(410);
  });

  it("0 disables the limit", async () => {
    initOhttpGuard(guardEnv({ OHTTP_RATE_LIMIT_PER_MINUTE: "0" }));
    for (let i = 0; i < 5; i++) expect((await post()).status).toBe(200);
  });

  it("X-Forwarded-For from an untrusted peer is ignored: spoofed addresses share the peer's bucket", async () => {
    initOhttpGuard(guardEnv({ OHTTP_RATE_LIMIT_PER_MINUTE: "2" }));
    expect((await post({ "x-forwarded-for": "198.51.100.1" })).status).toBe(200);
    expect((await post({ "x-forwarded-for": "198.51.100.2" })).status).toBe(200);
    expect((await post({ "x-forwarded-for": "198.51.100.3" })).status).toBe(429);
  });

  it("from a trusted proxy the rightmost X-Forwarded-For entry is the client", async () => {
    initOhttpGuard(guardEnv({ OHTTP_RATE_LIMIT_PER_MINUTE: "1", TRUSTED_PROXY_IPS: "127.0.0.0/8" }));
    expect((await post({ "x-forwarded-for": "203.0.113.9, 198.51.100.1" })).status).toBe(200);
    // Same rightmost entry, different (client-written) leftmost entry: same client.
    expect((await post({ "x-forwarded-for": "203.0.113.10, 198.51.100.1" })).status).toBe(429);
    // A different rightmost entry is a different client.
    expect((await post({ "x-forwarded-for": "198.51.100.2" })).status).toBe(200);
  });
});

describe("TokenBucketLimiter", () => {
  it("refills over time and recovers after a 429", () => {
    let now = 0;
    const l = new TokenBucketLimiter(60, { now: () => now }); // 1 token/second
    for (let i = 0; i < 60; i++) expect(l.take("a")).toBe(0);
    expect(l.take("a")).toBe(1);
    now += 999;
    expect(l.take("a")).toBe(1);
    now += 1;
    expect(l.take("a")).toBe(0);
    expect(l.take("a")).toBeGreaterThan(0);
    now += 60_000;
    for (let i = 0; i < 60; i++) expect(l.take("a")).toBe(0); // fully refilled, capped at capacity
    expect(l.take("a")).toBeGreaterThan(0);
  });

  it("memory is bounded: the least recently used bucket is evicted", () => {
    let now = 0;
    const l = new TokenBucketLimiter(1, { maxBuckets: 3, now: () => now });
    l.take("a");
    l.take("b");
    l.take("c");
    expect(l.take("a")).toBeGreaterThan(0); // touches a; b is now the oldest
    l.take("d"); // evicts b
    expect(l.size).toBe(3);
    expect(l.take("b")).toBe(0); // b starts again full (evicts c)
    expect(l.take("a")).toBeGreaterThan(0); // a was kept
    for (let i = 0; i < 50_000; i++) l.take(`k${i}`);
    expect(l.size).toBe(3);
  });
});

describe("resolveClientIp", () => {
  const trusted = parseTrustedProxies("10.0.0.5, 172.16.0.0/12, fd00::/8");

  it("uses the socket address when the peer is not a trusted proxy", () => {
    expect(resolveClientIp("192.0.2.1", "203.0.113.1", trusted)).toBe("192.0.2.1");
    expect(resolveClientIp("::ffff:192.0.2.1", undefined, trusted)).toBe("192.0.2.1");
    expect(resolveClientIp(undefined, "203.0.113.1", trusted)).toBe("unknown");
  });

  it("uses the rightmost valid X-Forwarded-For entry from a trusted proxy (exact, CIDR, v4-mapped, v6)", () => {
    expect(resolveClientIp("10.0.0.5", "1.1.1.1, 203.0.113.1", trusted)).toBe("203.0.113.1");
    expect(resolveClientIp("::ffff:172.18.0.3", "203.0.113.2", trusted)).toBe("203.0.113.2");
    expect(resolveClientIp("fd12::1", ["1.1.1.1", "2001:db8::7"], trusted)).toBe("2001:db8::7");
  });

  it("falls back to the proxy address when the header is missing or its last entry is not an IP", () => {
    expect(resolveClientIp("10.0.0.5", undefined, trusted)).toBe("10.0.0.5");
    expect(resolveClientIp("10.0.0.5", "203.0.113.1, garbage", trusted)).toBe("10.0.0.5");
  });

  it("an empty TRUSTED_PROXY_IPS trusts nobody; bad entries are rejected", () => {
    expect(resolveClientIp("127.0.0.1", "203.0.113.1", parseTrustedProxies(""))).toBe("127.0.0.1");
    expect(() => parseTrustedProxies("caddy")).toThrow();
    expect(() => parseTrustedProxies("10.0.0.0/33")).toThrow();
  });
});

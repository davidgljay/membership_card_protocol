import type { IncomingMessage, ServerResponse } from "node:http";
import { BlockList, isIP } from "node:net";

/**
 * Browser-facing protections for `POST /ohttp/{target_id}` (approved by
 * David, 2026-12-15; specs/object_specs/relay.md §OHTTP forwarding, browser
 * clients). They apply to that route only; no other relay route gains CORS.
 *
 * - CORS: an exact-origin allowlist (`OHTTP_CORS_ORIGINS`). The request's
 *   `Origin` is reflected only on an exact match; never `*`, never
 *   `Access-Control-Allow-Credentials`. `Vary: Origin` is always set on the
 *   route so a shared cache never serves one origin's answer to another.
 * - Size cap: `OHTTP_MAX_BODY_BYTES` on the request body (streamed: reading
 *   stops and 413 is returned once the cap is passed) and on the gateway's
 *   response (502 if larger).
 * - Rate limit: `OHTTP_RATE_LIMIT_PER_MINUTE` per client IP, an in-memory
 *   token bucket. The client IP is the TCP peer, or, when the peer is a
 *   configured proxy (`TRUSTED_PROXY_IPS`, e.g. Caddy), the rightmost
 *   `X-Forwarded-For` entry: the address that proxy itself appended. IPs are
 *   held only as bucket keys in memory and are never logged.
 */

/**
 * Default body cap: 2.5 MiB. The largest legitimate request through the
 * relay is a holder-details upload at the wallet service's own limit
 * (`MAX_DETAILS_CIPHERTEXT_BYTES` = 1 MiB of ciphertext): base64url in the
 * route's JSON body (x4/3), base64url again inside the sealed envelope
 * (x4/3), HPKE-sealed (+16), and base64url once more in the relay body
 * (x4/3) -- about 2.49 MB including the envelope's headers. A keyring PUT
 * (blob capped at 1 MiB of base64url) and a photo (256 KiB) are smaller.
 * The same cap bounds the gateway's response (a details GET is the same
 * size on the way back).
 */
export const DEFAULT_OHTTP_MAX_BODY_BYTES = 2.5 * 1024 * 1024;
export const DEFAULT_OHTTP_RATE_LIMIT_PER_MINUTE = 120;
/** Upper bound on remembered client buckets; the least recently used is evicted beyond it. */
export const MAX_RATE_LIMIT_BUCKETS = 10_000;

export interface OhttpGuardConfig {
  corsOrigins: ReadonlySet<string>;
  maxBodyBytes: number;
  /** 0 disables the rate limit. */
  rateLimitPerMinute: number;
  trustedProxies: BlockList;
}

function normalizeIp(ip: string): string {
  const t = ip.trim();
  return t.toLowerCase().startsWith("::ffff:") && isIP(t.slice(7)) === 4 ? t.slice(7) : t;
}

export function parseCorsOrigins(raw: string | undefined): Set<string> {
  const origins = new Set<string>();
  for (const entry of (raw ?? "").split(",")) {
    const o = entry.trim();
    if (!o) continue;
    if (o === "*" || o === "null") throw new Error(`OHTTP_CORS_ORIGINS must list exact origins, got '${o}'`);
    let url: URL;
    try {
      url = new URL(o);
    } catch {
      throw new Error(`OHTTP_CORS_ORIGINS entry is not an origin: '${o}'`);
    }
    if (url.origin !== o) throw new Error(`OHTTP_CORS_ORIGINS entry must be a bare origin (scheme://host[:port]), got '${o}'`);
    origins.add(o);
  }
  return origins;
}

function parseNonNegativeInt(name: string, raw: string | undefined, dflt: number, min: number): number {
  if (raw === undefined || raw.trim() === "") return dflt;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min) throw new Error(`${name} must be an integer >= ${min}, got '${raw}'`);
  return n;
}

/** Exact IPs and CIDR ranges (IPv4 or IPv6), comma-separated. */
export function parseTrustedProxies(raw: string | undefined): BlockList {
  const list = new BlockList();
  for (const entry of (raw ?? "").split(",")) {
    const e = entry.trim();
    if (!e) continue;
    const [addr, prefix] = e.split("/");
    const ip = normalizeIp(addr ?? "");
    const family = isIP(ip);
    if (family === 0) throw new Error(`TRUSTED_PROXY_IPS entry is not an IP or CIDR: '${e}'`);
    const type = family === 4 ? "ipv4" : "ipv6";
    if (prefix === undefined) {
      list.addAddress(ip, type);
    } else {
      const bits = Number(prefix);
      if (!Number.isInteger(bits) || bits < 0 || bits > (family === 4 ? 32 : 128)) {
        throw new Error(`TRUSTED_PROXY_IPS entry has a bad prefix length: '${e}'`);
      }
      list.addSubnet(ip, bits, type);
    }
  }
  return list;
}

export function loadOhttpGuardConfig(env: NodeJS.ProcessEnv = process.env): OhttpGuardConfig {
  return {
    corsOrigins: parseCorsOrigins(env.OHTTP_CORS_ORIGINS),
    maxBodyBytes: parseNonNegativeInt("OHTTP_MAX_BODY_BYTES", env.OHTTP_MAX_BODY_BYTES, DEFAULT_OHTTP_MAX_BODY_BYTES, 1),
    rateLimitPerMinute: parseNonNegativeInt(
      "OHTTP_RATE_LIMIT_PER_MINUTE",
      env.OHTTP_RATE_LIMIT_PER_MINUTE,
      DEFAULT_OHTTP_RATE_LIMIT_PER_MINUTE,
      0
    ),
    trustedProxies: parseTrustedProxies(env.TRUSTED_PROXY_IPS),
  };
}

function isTrusted(list: BlockList, ip: string): boolean {
  const family = isIP(ip);
  if (family === 0) return false;
  return list.check(ip, family === 4 ? "ipv4" : "ipv6");
}

/**
 * The client IP for rate limiting. `X-Forwarded-For` is honoured only when
 * the TCP peer is a configured trusted proxy, and then only its rightmost
 * entry (the one that proxy appended); from anyone else it is ignored, since
 * any client can write that header. Same rule as wallet-service's
 * `resolveClientIp` (TRUSTED_RELAY_IPS).
 */
export function resolveClientIp(
  socketIp: string | undefined,
  forwardedFor: string | string[] | undefined,
  trustedProxies: BlockList
): string {
  const peer = socketIp ? normalizeIp(socketIp) : undefined;
  if (!peer) return "unknown";
  if (!isTrusted(trustedProxies, peer)) return peer;
  const header = Array.isArray(forwardedFor) ? forwardedFor.join(",") : forwardedFor;
  const last = header
    ?.split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .at(-1);
  return last && isIP(normalizeIp(last)) ? normalizeIp(last) : peer;
}

interface Bucket {
  tokens: number;
  updatedAt: number;
}

/**
 * Per-key token bucket: capacity = `perMinute`, refilled continuously at
 * `perMinute` per 60 s. Memory is bounded: at most `maxBuckets` keys, least
 * recently used evicted first (an evicted key simply starts again full).
 */
export class TokenBucketLimiter {
  readonly #buckets = new Map<string, Bucket>();
  readonly #capacity: number;
  readonly #refillPerMs: number;
  readonly #maxBuckets: number;
  readonly #now: () => number;

  constructor(perMinute: number, opts: { maxBuckets?: number; now?: () => number } = {}) {
    this.#capacity = perMinute;
    this.#refillPerMs = perMinute / 60_000;
    this.#maxBuckets = opts.maxBuckets ?? MAX_RATE_LIMIT_BUCKETS;
    this.#now = opts.now ?? Date.now;
  }

  get size(): number {
    return this.#buckets.size;
  }

  /** Takes one token. Returns 0 when allowed, else the seconds until a token is available. */
  take(key: string): number {
    const now = this.#now();
    let b = this.#buckets.get(key);
    if (b) {
      this.#buckets.delete(key); // re-inserted below: Map order is recency order
      b.tokens = Math.min(this.#capacity, b.tokens + (now - b.updatedAt) * this.#refillPerMs);
      b.updatedAt = now;
    } else {
      b = { tokens: this.#capacity, updatedAt: now };
      while (this.#buckets.size >= this.#maxBuckets) {
        const oldest = this.#buckets.keys().next().value as string;
        this.#buckets.delete(oldest);
      }
    }
    this.#buckets.set(key, b);
    if (b.tokens >= 1) {
      b.tokens -= 1;
      return 0;
    }
    return Math.max(1, Math.ceil((1 - b.tokens) / this.#refillPerMs / 1000));
  }
}

let config: OhttpGuardConfig | null = null;
let limiter: TokenBucketLimiter | null = null;

/** Reads the OHTTP_* / TRUSTED_PROXY_IPS environment (throws on a bad value). Called at startup and by tests. */
export function initOhttpGuard(env: NodeJS.ProcessEnv = process.env): OhttpGuardConfig {
  config = loadOhttpGuardConfig(env);
  limiter = config.rateLimitPerMinute > 0 ? new TokenBucketLimiter(config.rateLimitPerMinute) : null;
  return config;
}

export function getOhttpGuardConfig(): OhttpGuardConfig {
  return config ?? initOhttpGuard();
}

function allowedOrigin(req: IncomingMessage, cfg: OhttpGuardConfig): string | null {
  const origin = req.headers.origin;
  return typeof origin === "string" && cfg.corsOrigins.has(origin) ? origin : null;
}

/**
 * Sets the route's CORS response headers on a `POST`: `Vary: Origin` always,
 * `Access-Control-Allow-Origin` only for an allowlisted origin. Nothing else
 * is exposed (`content-type` is a CORS-safelisted response header).
 */
export function applyOhttpCors(req: IncomingMessage, res: ServerResponse): void {
  const cfg = getOhttpGuardConfig();
  res.setHeader("Vary", "Origin");
  const origin = allowedOrigin(req, cfg);
  if (origin) res.setHeader("Access-Control-Allow-Origin", origin);
}

/** `OPTIONS /ohttp/{target_id}`: 204 with CORS headers for an allowlisted origin, else 403 with none. */
export function handleOhttpPreflight(req: IncomingMessage, res: ServerResponse): void {
  const cfg = getOhttpGuardConfig();
  const origin = allowedOrigin(req, cfg);
  const requested = req.headers["access-control-request-method"];
  if (!origin || (requested !== undefined && requested !== "POST")) {
    res.writeHead(403, { Vary: "Origin", "Content-Length": "0" });
    res.end();
    return;
  }
  res.writeHead(204, {
    Vary: "Origin",
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST",
    "Access-Control-Allow-Headers": "content-type",
    "Access-Control-Max-Age": "600",
    "Content-Length": "0",
  });
  res.end();
}

/** Takes a rate-limit token for this request's client. Returns 0, or the Retry-After seconds. */
export function takeOhttpRateLimitToken(req: IncomingMessage): number {
  const cfg = getOhttpGuardConfig();
  if (!limiter) return 0;
  const ip = resolveClientIp(req.socket.remoteAddress, req.headers["x-forwarded-for"], cfg.trustedProxies);
  return limiter.take(ip);
}

export class BodyTooLargeError extends Error {
  constructor(readonly limit: number) {
    super(`Body exceeds ${limit} bytes`);
  }
}

/**
 * Reads the request body, rejecting with `BodyTooLargeError` as soon as more
 * than `maxBytes` have arrived (or up front, from `Content-Length`). On
 * rejection the stream is paused and its listeners removed: nothing more is
 * buffered.
 */
export function readCappedBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"]);
    if (Number.isFinite(declared) && declared > maxBytes) {
      req.pause();
      reject(new BodyTooLargeError(maxBytes));
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    const onData = (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        cleanup();
        req.pause();
        chunks.length = 0;
        reject(new BodyTooLargeError(maxBytes));
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => {
      cleanup();
      resolve(Buffer.concat(chunks));
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
    };
    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
  });
}

/** Reads a fetch response body, returning null (and cancelling the stream) once it passes `maxBytes`. */
export async function readCappedResponse(response: Response, maxBytes: number): Promise<Buffer | null> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => {});
    return null;
  }
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

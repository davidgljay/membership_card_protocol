/**
 * The gateway's oblivious fetcher (wallet.md §7.9 `GET /fetch`,
 * oblivious_transport.md §Oblivious Fetch; approved by David 2026-12-15 in
 * plans/wallet-site/spec-change-oblivious-fetch.md). A wallet asks the gateway,
 * through the relay, to GET a login site's `request_uri` or
 * `/.well-known/membership-login`, so the site never sees the holder's IP and
 * the relay never sees the site.
 *
 * Protections, all here:
 * - Only `https:`, port 443, no userinfo, a DNS name (no IP literal), URL at
 *   most 2,048 bytes.
 * - The name is resolved here; if ANY resolved address is refused
 *   (address-policy.ts) the fetch is refused. The connection goes to the
 *   address that was checked (the transport is handed that address and never
 *   resolves again), so DNS rebinding cannot switch targets; TLS is verified
 *   against the hostname.
 * - No redirects, no cookies, fixed request headers, nothing from the client
 *   forwarded. 5 s total, 256 KiB streamed cap, JSON content types only.
 * - A per-destination-host limit and a global limit, in memory (nothing is
 *   stored; per instance).
 * - Never logs the URL or the host: a `request_uri` is a capability. Only
 *   counts and refusal codes.
 *
 * The network side is injected (FetcherDeps) so every rule is unit-tested
 * without a network; node-transport.ts is the real one. On workerd (the
 * Cloudflare preset) there is no way to connect to a pinned address with TLS
 * verified against the hostname, so the fetcher fails closed there
 * (FETCH_UNAVAILABLE): see runtime.ts.
 */

import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { isIpLiteralHost, isRefusedAddress, parseIPv4 } from './address-policy.js';

export const FETCH_MAX_URL_BYTES = 2048;
export const FETCH_MAX_BODY_BYTES = 256 * 1024;
export const FETCH_TIMEOUT_MS = 5000;
export const FETCH_USER_AGENT = 'membership-card-fetch/1';
/** The only request headers ever sent (plus Host, which the transport sets from the hostname). */
export const FETCH_REQUEST_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  accept: 'application/json',
  'user-agent': FETCH_USER_AGENT,
});

export type FetchErrorCode =
  | 'FETCH_BAD_REQUEST'
  | 'FETCH_REFUSED_SCHEME'
  | 'FETCH_REFUSED_URL'
  | 'FETCH_REFUSED_ADDRESS'
  | 'FETCH_RATE_LIMITED'
  | 'FETCH_TIMEOUT'
  | 'FETCH_TOO_LARGE'
  | 'FETCH_REFUSED_CONTENT_TYPE'
  | 'FETCH_UPSTREAM_STATUS'
  | 'FETCH_UPSTREAM_ERROR'
  | 'FETCH_UNAVAILABLE';

/** HTTP status of the gateway's sealed answer for each code. */
export const FETCH_ERROR_STATUS: Readonly<Record<FetchErrorCode, number>> = {
  FETCH_BAD_REQUEST: 400,
  FETCH_REFUSED_SCHEME: 400,
  FETCH_REFUSED_URL: 400,
  FETCH_REFUSED_ADDRESS: 403,
  FETCH_RATE_LIMITED: 429,
  FETCH_TIMEOUT: 504,
  FETCH_TOO_LARGE: 502,
  FETCH_REFUSED_CONTENT_TYPE: 502,
  FETCH_UPSTREAM_STATUS: 502,
  FETCH_UPSTREAM_ERROR: 502,
  FETCH_UNAVAILABLE: 503,
};

export interface FetchSuccess {
  ok: true;
  status: number;
  content_type: string;
  body: Uint8Array;
}

export interface FetchFailure {
  ok: false;
  code: FetchErrorCode;
  httpStatus: number;
  retryAfterSeconds?: number;
  /** For FETCH_UPSTREAM_STATUS: the site's status. */
  upstreamStatus?: number;
}

export type FetchOutcome = FetchSuccess | FetchFailure;

/** What the transport is asked to do: one GET to one already-checked address. */
export interface PinnedRequest {
  hostname: string;
  address: string;
  family: 4 | 6;
  port: 443;
  path: string;
  headers: Readonly<Record<string, string>>;
  signal: AbortSignal;
}

export interface UpstreamResponse {
  status: number;
  /** Lower-case names. */
  headers: Record<string, string | undefined>;
  body: AsyncIterable<Uint8Array>;
  destroy(): void;
}

export interface FetcherDeps {
  /** Every A and AAAA address for the name. */
  resolve(hostname: string): Promise<string[]>;
  /** Connect to `address` (never re-resolving), TLS verified against `hostname`; no redirects. */
  request(req: PinnedRequest): Promise<UpstreamResponse>;
  /** False where the pinned connection can't be guaranteed (workerd): the fetcher then fails closed. */
  runtimeSupported(): boolean;
  /** Only ever given counts and codes. */
  log(line: string): void;
  now(): number;
}

export interface FetcherOptions {
  perHostPerMinute: number;
  globalPerMinute: number;
  /** Test-only (FETCH_ALLOW_PRIVATE_FOR_TESTS): skip the address policy so a local test site can be reached. */
  allowPrivateForTests?: boolean;
  timeoutMs?: number;
  maxBodyBytes?: number;
}

export interface ObliviousFetcher {
  fetch(url: unknown): Promise<FetchOutcome>;
  stats(): { ok: number; refused: Partial<Record<FetchErrorCode, number>> };
}

const WINDOW_MS = 60_000;

/** In-memory sliding log. Keys are HMACs of the host under a per-process random key, never the host itself. */
class SlidingLimiter {
  readonly #hits = new Map<string, number[]>();
  check(key: string, limit: number, now: number): { allowed: boolean; retryAfterSeconds: number } {
    const list = (this.#hits.get(key) ?? []).filter((t) => now - t < WINDOW_MS);
    if (list.length >= limit) {
      this.#hits.set(key, list);
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((list[0]! + WINDOW_MS - now) / 1000)),
      };
    }
    list.push(now);
    this.#hits.set(key, list);
    return { allowed: true, retryAfterSeconds: 0 };
  }
}

function isJsonContentType(raw: string | undefined): boolean {
  if (!raw) return false;
  const media = raw.split(';')[0]!.trim().toLowerCase();
  return media === 'application/json' || /^application\/[a-z0-9!#$&^_.+-]+\+json$/.test(media);
}

type Validated = { ok: true; hostname: string; path: string } | { ok: false; code: FetchErrorCode };

function validateUrl(raw: unknown): Validated {
  if (typeof raw !== 'string' || raw.length === 0) return { ok: false, code: 'FETCH_BAD_REQUEST' };
  if (new TextEncoder().encode(raw).length > FETCH_MAX_URL_BYTES)
    return { ok: false, code: 'FETCH_REFUSED_URL' };
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, code: 'FETCH_BAD_REQUEST' };
  }
  if (u.protocol !== 'https:') return { ok: false, code: 'FETCH_REFUSED_SCHEME' };
  // `port` is '' for the default 443 (the parser drops an explicit :443).
  if (u.port !== '') return { ok: false, code: 'FETCH_REFUSED_URL' };
  if (u.username !== '' || u.password !== '') return { ok: false, code: 'FETCH_REFUSED_URL' };
  const hostname = u.hostname.toLowerCase().replace(/\.$/, '');
  if (hostname === '' || isIpLiteralHost(hostname)) return { ok: false, code: 'FETCH_REFUSED_URL' };
  // A DNS name with at least two labels; single-label names would go to search domains.
  if (!hostname.includes('.')) return { ok: false, code: 'FETCH_REFUSED_URL' };
  return { ok: true, hostname, path: `${u.pathname}${u.search}` };
}

class Timeout extends Error {}

export function createObliviousFetcher(
  options: FetcherOptions,
  deps: FetcherDeps
): ObliviousFetcher {
  const timeoutMs = options.timeoutMs ?? FETCH_TIMEOUT_MS;
  const maxBodyBytes = options.maxBodyBytes ?? FETCH_MAX_BODY_BYTES;
  const limiter = new SlidingLimiter();
  const hostKey = crypto.getRandomValues(new Uint8Array(32));
  const counts = { ok: 0, refused: {} as Partial<Record<FetchErrorCode, number>> };

  const hostBucket = (hostname: string): string => {
    const mac = hmac(sha256, hostKey, new TextEncoder().encode(hostname));
    return `host:${Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('')}`;
  };

  const refuse = (code: FetchErrorCode, extra: Partial<FetchFailure> = {}): FetchFailure => {
    counts.refused[code] = (counts.refused[code] ?? 0) + 1;
    deps.log(`[oblivious-fetch] refused ${code}`);
    return { ok: false, code, httpStatus: FETCH_ERROR_STATUS[code], ...extra };
  };

  async function run(url: unknown): Promise<FetchOutcome> {
    if (!deps.runtimeSupported()) return refuse('FETCH_UNAVAILABLE');

    const v = validateUrl(url);
    if (!v.ok) return refuse(v.code);

    const now = deps.now();
    const global = limiter.check('global', options.globalPerMinute, now);
    if (!global.allowed)
      return refuse('FETCH_RATE_LIMITED', { retryAfterSeconds: global.retryAfterSeconds });
    const perHost = limiter.check(hostBucket(v.hostname), options.perHostPerMinute, now);
    if (!perHost.allowed)
      return refuse('FETCH_RATE_LIMITED', { retryAfterSeconds: perHost.retryAfterSeconds });

    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Timeout());
      }, timeoutMs);
    });
    deadline.catch(() => undefined);
    // A late rejection of a promise that lost the race to the deadline is ignored.
    const within = <T>(p: Promise<T>): Promise<T> => {
      p.catch(() => undefined);
      return Promise.race([p, deadline]);
    };
    let upstream: UpstreamResponse | undefined;

    try {
      let addresses: string[];
      try {
        addresses = await within(deps.resolve(v.hostname));
      } catch (e) {
        if (e instanceof Timeout) throw e;
        return refuse('FETCH_UPSTREAM_ERROR');
      }
      if (addresses.length === 0) return refuse('FETCH_UPSTREAM_ERROR');
      if (!options.allowPrivateForTests && addresses.some(isRefusedAddress))
        return refuse('FETCH_REFUSED_ADDRESS');

      // Pin: the first checked address is the one connected to; nothing resolves again.
      const address = addresses[0]!;
      const family: 4 | 6 = parseIPv4(address) !== null ? 4 : 6;
      try {
        upstream = await within(
          deps.request({
            hostname: v.hostname,
            address,
            family,
            port: 443,
            path: v.path,
            headers: FETCH_REQUEST_HEADERS,
            signal: controller.signal,
          })
        );
      } catch (e) {
        if (e instanceof Timeout || controller.signal.aborted) throw new Timeout();
        return refuse('FETCH_UPSTREAM_ERROR');
      }

      if (upstream.status < 200 || upstream.status > 299) {
        // 3xx included: redirects are never followed.
        return refuse('FETCH_UPSTREAM_STATUS', { upstreamStatus: upstream.status });
      }
      const contentType = upstream.headers['content-type'];
      if (!isJsonContentType(contentType)) return refuse('FETCH_REFUSED_CONTENT_TYPE');
      const declared = Number(upstream.headers['content-length']);
      if (Number.isFinite(declared) && declared > maxBodyBytes) return refuse('FETCH_TOO_LARGE');

      const chunks: Uint8Array[] = [];
      let total = 0;
      const reader = (async () => {
        for await (const chunk of upstream!.body) {
          total += chunk.byteLength;
          if (total > maxBodyBytes) return false;
          chunks.push(chunk);
        }
        return true;
      })();
      let complete: boolean;
      try {
        complete = await within(reader);
      } catch (e) {
        if (e instanceof Timeout || controller.signal.aborted) throw new Timeout();
        return refuse('FETCH_UPSTREAM_ERROR');
      }
      if (!complete) return refuse('FETCH_TOO_LARGE');

      const body = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        body.set(c, off);
        off += c.byteLength;
      }
      counts.ok += 1;
      deps.log('[oblivious-fetch] ok');
      return { ok: true, status: upstream.status, content_type: contentType!, body };
    } catch (e) {
      if (e instanceof Timeout) return refuse('FETCH_TIMEOUT');
      return refuse('FETCH_UPSTREAM_ERROR');
    } finally {
      clearTimeout(timer);
      controller.abort();
      upstream?.destroy();
    }
  }

  return {
    fetch: run,
    stats: () => ({ ok: counts.ok, refused: { ...counts.refused } }),
  };
}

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
 * - The name is resolved here (A and AAAA, cancelled at the deadline); if ANY
 *   resolved address is refused (address-policy.ts) the fetch is refused. The
 *   connection goes to an address that was checked (the transport is handed
 *   that address and never resolves again), so DNS rebinding cannot switch
 *   targets; TLS is verified against the hostname. If a connection fails, the
 *   next checked address is tried (at most FETCH_MAX_CONNECT_ATTEMPTS), within
 *   the same deadline.
 * - No redirects, no cookies, fixed request headers, nothing from the client
 *   forwarded. 5 s total, 256 KiB streamed cap, JSON content types only.
 * - At most `maxConcurrent` fetches in flight (FETCH_BUSY above it).
 * - A per-destination-host limit and a global limit, in memory (nothing is
 *   stored; per instance). The per-host limit is checked first and a hit is
 *   recorded only if both allow. A fetch refused before any outbound connect
 *   (a refused address, a DNS failure or DNS timeout) is moved from the
 *   global budget to a separate failure budget, so junk can't use up the
 *   budget that holders' real fetches need (security review, 2026-12-15).
 * - Never logs the URL or the host: a `request_uri` is a capability. Only
 *   counts and refusal codes.
 *
 * The network side is injected (FetcherDeps) so every rule is unit-tested
 * without a network. node-transport.ts is the pinned transport (plain Node).
 * workers-transport.ts is the Cloudflare Workers one (2026-12-15, approved by
 * David: Workers deployment): workerd can't connect to a checked address, so
 * there the address check is best-effort (resolved over DNS-over-HTTPS before
 * the fetch, not pinned; `pinned: false`, one attempt), and the deployment's
 * own domains are refused (`blockedDomains`, FETCH_REFUSED_HOST). Every other
 * rule here is the same on both. A runtime that is neither fails closed
 * (FETCH_UNAVAILABLE): see index.ts.
 */

import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { isIpLiteralHost, isRefusedAddress, parseIPv4 } from './address-policy.js';

export const FETCH_MAX_URL_BYTES = 2048;
export const FETCH_MAX_BODY_BYTES = 256 * 1024;
export const FETCH_TIMEOUT_MS = 5000;
/** Default cap on fetches in flight per instance (FETCH_MAX_CONCURRENT). */
export const FETCH_MAX_CONCURRENT_DEFAULT = 32;
/** At most this many checked addresses are tried when connections fail. */
export const FETCH_MAX_CONNECT_ATTEMPTS = 3;
/** Hard cap on per-host limiter entries (least recently used dropped first). */
export const FETCH_MAX_HOST_KEYS = 10_000;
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
  | 'FETCH_REFUSED_HOST'
  | 'FETCH_RATE_LIMITED'
  | 'FETCH_BUSY'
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
  FETCH_REFUSED_HOST: 403,
  FETCH_RATE_LIMITED: 429,
  FETCH_BUSY: 503,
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

/**
 * What the transport is asked to do: one GET to one already-checked address.
 * A pinned transport (node-transport.ts) connects to `address` only; a
 * best-effort one (workers-transport.ts, `pinned: false`) can't, and fetches
 * by `hostname` (the runtime resolves the name again itself).
 */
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
  /**
   * Every A and AAAA address for the name. `signal` is aborted at the
   * deadline: the resolver must then cancel its queries (node-transport.ts
   * uses a c-ares Resolver and `cancel()`), so a name whose servers never
   * answer can't hold resources past the deadline.
   */
  resolve(hostname: string, signal: AbortSignal): Promise<string[]>;
  /** Connect to `address` (never re-resolving), TLS verified against `hostname`; no redirects. */
  request(req: PinnedRequest): Promise<UpstreamResponse>;
  /** False on a runtime with no transport (neither Node nor workerd): the fetcher then fails closed. */
  runtimeSupported(): boolean;
  /**
   * Whether `request` connects only to the checked address. Default true.
   * False for the Workers transport: the address check is then a best-effort
   * pre-check and only one request is made (trying "the next checked address"
   * means nothing when the runtime picks the address).
   */
  pinned?: boolean;
  /** Only ever given counts and codes. */
  log(line: string): void;
  now(): number;
}

export interface FetcherOptions {
  perHostPerMinute: number;
  globalPerMinute: number;
  /**
   * Fetches refused before any outbound connect (refused address, DNS failure
   * or timeout) per minute. They count here instead of against
   * `globalPerMinute`; once this is used up they count against the global
   * budget again. Default: `globalPerMinute`.
   */
  failuresPerMinute?: number;
  /** Fetches in flight at once; more are refused at once with FETCH_BUSY. Default 32. */
  maxConcurrent?: number;
  /** Hard cap on per-host limiter entries. Default FETCH_MAX_HOST_KEYS. */
  maxHostKeys?: number;
  /**
   * Hosts refused before anything is resolved or fetched (FETCH_REFUSED_HOST):
   * a host equal to or under any entry. Entries are lower-case, without a
   * trailing dot (normaliseBlockedDomain in workers-transport.ts). Set on
   * Workers only (FETCH_BLOCKED_DOMAINS plus the service's own hostnames).
   */
  blockedDomains?: readonly string[];
  /** Test-only (FETCH_ALLOW_PRIVATE_FOR_TESTS): skip the address policy so a local test site can be reached. */
  allowPrivateForTests?: boolean;
  timeoutMs?: number;
  maxBodyBytes?: number;
}

export interface ObliviousFetcher {
  fetch(url: unknown): Promise<FetchOutcome>;
  stats(): { ok: number; refused: Partial<Record<FetchErrorCode, number>> };
  /** Test-only: entries in the per-host limiter. */
  _hostLimiterSize(): number;
}

const WINDOW_MS = 60_000;

/**
 * In-memory sliding log. Keys are HMACs of the host under a per-process random
 * key, never the host itself. Bounded (security review, 2026-12-15): a key is
 * deleted as soon as it has no hit in the window, every key is swept once a
 * window, and past `maxKeys` the least recently used key is dropped (Map order
 * is kept as recency order). The cap is far above the keys one window can add
 * (each new key needs an admitted fetch, and admissions are capped by the
 * global and failure budgets), so in practice only expired keys go.
 */
export class SlidingLimiter {
  readonly #hits = new Map<string, number[]>();
  #lastSweep = 0;
  constructor(readonly maxKeys: number = Number.POSITIVE_INFINITY) {}

  get size(): number {
    return this.#hits.size;
  }

  #live(key: string, now: number): number[] {
    const raw = this.#hits.get(key);
    if (!raw) return [];
    const list = raw.filter((t) => now - t < WINDOW_MS);
    if (list.length === 0) this.#hits.delete(key);
    else if (list.length !== raw.length) this.#hits.set(key, list);
    return list;
  }

  /** Would a hit be allowed now? Records nothing. */
  peek(key: string, limit: number, now: number): { allowed: boolean; retryAfterSeconds: number } {
    const list = this.#live(key, now);
    if (list.length >= limit) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((list[0]! + WINDOW_MS - now) / 1000)),
      };
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }

  hit(key: string, now: number): void {
    if (now - this.#lastSweep >= WINDOW_MS) {
      this.#lastSweep = now;
      for (const k of [...this.#hits.keys()]) this.#live(k, now);
    }
    const list = this.#live(key, now);
    list.push(now);
    // Re-insert so the Map's order is least-recently-used first.
    this.#hits.delete(key);
    this.#hits.set(key, list);
    while (this.#hits.size > this.maxKeys) {
      const oldest = this.#hits.keys().next().value as string;
      this.#hits.delete(oldest);
    }
  }

  /** Takes back one hit recorded at `at`. */
  refund(key: string, at: number): void {
    const list = this.#hits.get(key);
    if (!list) return;
    const i = list.indexOf(at);
    if (i >= 0) list.splice(i, 1);
    if (list.length === 0) this.#hits.delete(key);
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
  // One trailing dot (the fully qualified form) is dropped, so `a.example.` and
  // `a.example` share a limiter key and send the same SNI. Any empty label
  // (`a..example`, a trailing `..`) is refused.
  const hostname = u.hostname.toLowerCase().replace(/\.$/, '');
  if (hostname === '' || isIpLiteralHost(hostname)) return { ok: false, code: 'FETCH_REFUSED_URL' };
  if (hostname.split('.').some((label) => label === '')) return { ok: false, code: 'FETCH_REFUSED_URL' };
  // A DNS name with at least two labels; single-label names would go to search domains.
  if (!hostname.includes('.')) return { ok: false, code: 'FETCH_REFUSED_URL' };
  return { ok: true, hostname, path: `${u.pathname}${u.search}` };
}

class Timeout extends Error {}

/** True if `hostname` (already lower-case, no trailing dot) is equal to or under one of `domains`. */
export function isBlockedHost(hostname: string, domains: readonly string[]): boolean {
  return domains.some((d) => hostname === d || hostname.endsWith(`.${d}`));
}

export function createObliviousFetcher(
  options: FetcherOptions,
  deps: FetcherDeps
): ObliviousFetcher {
  const timeoutMs = options.timeoutMs ?? FETCH_TIMEOUT_MS;
  const maxBodyBytes = options.maxBodyBytes ?? FETCH_MAX_BODY_BYTES;
  const maxConcurrent = options.maxConcurrent ?? FETCH_MAX_CONCURRENT_DEFAULT;
  const failuresPerMinute = options.failuresPerMinute ?? options.globalPerMinute;
  const blockedDomains = options.blockedDomains ?? [];
  const maxAttempts = deps.pinned === false ? 1 : FETCH_MAX_CONNECT_ATTEMPTS;
  const hostLimiter = new SlidingLimiter(options.maxHostKeys ?? FETCH_MAX_HOST_KEYS);
  // Fixed keys only ('global', 'failure'): never evicted.
  const budgets = new SlidingLimiter();
  const hostKey = crypto.getRandomValues(new Uint8Array(32));
  const counts = { ok: 0, refused: {} as Partial<Record<FetchErrorCode, number>> };
  let inFlight = 0;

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
    // The deployment's own domains (Workers): refused like a bad URL, before any limiter, DNS or fetch.
    if (isBlockedHost(v.hostname, blockedDomains)) return refuse('FETCH_REFUSED_HOST');

    // Refused at once, before any limiter is touched or anything is resolved.
    if (inFlight >= maxConcurrent) return refuse('FETCH_BUSY', { retryAfterSeconds: 1 });

    const now = deps.now();
    const bucket = hostBucket(v.hostname);
    // Per host first; a hit is recorded only if both limits allow it.
    const perHost = hostLimiter.peek(bucket, options.perHostPerMinute, now);
    if (!perHost.allowed)
      return refuse('FETCH_RATE_LIMITED', { retryAfterSeconds: perHost.retryAfterSeconds });
    const global = budgets.peek('global', options.globalPerMinute, now);
    if (!global.allowed)
      return refuse('FETCH_RATE_LIMITED', { retryAfterSeconds: global.retryAfterSeconds });
    hostLimiter.hit(bucket, now);
    budgets.hit('global', now);

    /**
     * Refused before any outbound connect: move the hit from the global budget
     * to the failure budget while that has room (once it is used up, junk
     * counts against the global budget as before).
     */
    const refusePreConnect = (code: FetchErrorCode): FetchFailure => {
      const t = deps.now();
      if (budgets.peek('failure', failuresPerMinute, t).allowed) {
        budgets.refund('global', now);
        budgets.hit('failure', t);
      }
      return refuse(code);
    };

    inFlight += 1;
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
        addresses = await within(deps.resolve(v.hostname, controller.signal));
      } catch (e) {
        // The deadline aborted `signal`, which cancels the resolver's queries.
        if (e instanceof Timeout) return refusePreConnect('FETCH_TIMEOUT');
        return refusePreConnect('FETCH_UPSTREAM_ERROR');
      }
      if (addresses.length === 0) return refusePreConnect('FETCH_UPSTREAM_ERROR');
      if (!options.allowPrivateForTests && addresses.some(isRefusedAddress))
        return refusePreConnect('FETCH_REFUSED_ADDRESS');

      // Pin: only checked addresses are connected to; nothing resolves again.
      // On a connection failure the next checked address is tried, within the
      // same deadline, at most FETCH_MAX_CONNECT_ATTEMPTS of them. A
      // best-effort transport (Workers) gets one attempt: it fetches by name.
      for (const address of addresses.slice(0, maxAttempts)) {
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
          break;
        } catch (e) {
          if (e instanceof Timeout || controller.signal.aborted) throw new Timeout();
        }
      }
      if (!upstream) return refuse('FETCH_UPSTREAM_ERROR');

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
      const body = upstream.body;
      const reader = (async () => {
        for await (const chunk of body) {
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

      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.byteLength;
      }
      counts.ok += 1;
      deps.log('[oblivious-fetch] ok');
      return { ok: true, status: upstream.status, content_type: contentType!, body: out };
    } catch (e) {
      if (e instanceof Timeout) return refuse('FETCH_TIMEOUT');
      return refuse('FETCH_UPSTREAM_ERROR');
    } finally {
      inFlight -= 1;
      clearTimeout(timer);
      controller.abort();
      upstream?.destroy();
    }
  }

  return {
    fetch: run,
    stats: () => ({ ok: counts.ok, refused: { ...counts.refused } }),
    _hostLimiterSize: () => hostLimiter.size,
  };
}

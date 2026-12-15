import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  createObliviousFetcher,
  FETCH_MAX_BODY_BYTES,
  FETCH_REQUEST_HEADERS,
  type FetcherDeps,
  type FetcherOptions,
  type PinnedRequest,
  type UpstreamResponse,
} from '../src/oblivious-fetch/fetcher.js';
import { parseFetchAllowPrivate, parsePositiveIntEnv } from '../src/config.js';
import { isPinnedFetchRuntime } from '../src/oblivious-fetch/index.js';

// wallet.md §7.9 GET /fetch (2026-12-15, plans/wallet-site/spec-change-oblivious-fetch.md).
// Every rule of the fetcher, with the network replaced by fakes.

const HOST = 'login.example.org';
const URL_OK = `https://${HOST}/r/abc123?x=1`;
const PUBLIC = '93.184.216.34';

function response(opts: { status?: number; headers?: Record<string, string>; chunks?: Uint8Array[]; hang?: boolean } = {}): UpstreamResponse {
  const chunks = opts.chunks ?? [new TextEncoder().encode('{"ok":true}')];
  let destroyed = false;
  return {
    status: opts.status ?? 200,
    headers: { 'content-type': 'application/json', ...opts.headers },
    body: (async function* () {
      for (const c of chunks) {
        if (destroyed) throw new Error('destroyed');
        yield c;
      }
      if (opts.hang) await new Promise(() => undefined);
    })(),
    destroy: () => {
      destroyed = true;
    },
  };
}

interface Harness {
  deps: FetcherDeps;
  logs: string[];
  requests: PinnedRequest[];
  resolveCalls: string[];
}

function harness(over: Partial<FetcherDeps> = {}, addresses: string[] | (() => string[]) = [PUBLIC]): Harness {
  const logs: string[] = [];
  const requests: PinnedRequest[] = [];
  const resolveCalls: string[] = [];
  const deps: FetcherDeps = {
    resolve: async (h) => {
      resolveCalls.push(h);
      return typeof addresses === 'function' ? addresses() : addresses;
    },
    request: async (req) => {
      requests.push(req);
      return response();
    },
    runtimeSupported: () => true,
    log: (l) => logs.push(l),
    now: () => 1_000_000,
    ...over,
  };
  return { deps, logs, requests, resolveCalls };
}

const OPTS: FetcherOptions = { perHostPerMinute: 60, globalPerMinute: 600 };

afterEach(() => {
  vi.useRealTimers();
});

describe('oblivious fetcher: URL rules', () => {
  it('fetches a good https URL and returns { status, content_type, body }', async () => {
    const h = harness();
    const f = createObliviousFetcher(OPTS, h.deps);
    const o = await f.fetch(URL_OK);
    expect(o).toEqual({ ok: true, status: 200, content_type: 'application/json', body: new TextEncoder().encode('{"ok":true}') });
    expect(h.requests[0]).toMatchObject({ hostname: HOST, address: PUBLIC, family: 4, port: 443, path: '/r/abc123?x=1' });
  });

  it.each([
    ['http://login.example.org/r', 'FETCH_REFUSED_SCHEME'],
    ['ftp://login.example.org/r', 'FETCH_REFUSED_SCHEME'],
    ['file:///etc/passwd', 'FETCH_REFUSED_SCHEME'],
    ['data:application/json,{}', 'FETCH_REFUSED_SCHEME'],
    ['https://login.example.org:8443/r', 'FETCH_REFUSED_URL'],
    ['https://login.example.org:80/r', 'FETCH_REFUSED_URL'],
    ['https://user@login.example.org/r', 'FETCH_REFUSED_URL'],
    ['https://user:pw@login.example.org/r', 'FETCH_REFUSED_URL'],
    ['https://127.0.0.1/r', 'FETCH_REFUSED_URL'],
    ['https://8.8.8.8/r', 'FETCH_REFUSED_URL'],
    ['https://[::1]/r', 'FETCH_REFUSED_URL'],
    ['https://[2606:4700:4700::1111]/r', 'FETCH_REFUSED_URL'],
    ['https://2130706433/r', 'FETCH_REFUSED_URL'],
    ['https://0x7f.1/r', 'FETCH_REFUSED_URL'],
    ['https://localhost/r', 'FETCH_REFUSED_URL'],
    ['https://intranet/r', 'FETCH_REFUSED_URL'],
    [`https://${HOST}/${'a'.repeat(2048)}`, 'FETCH_REFUSED_URL'],
    ['not a url', 'FETCH_BAD_REQUEST'],
    ['', 'FETCH_BAD_REQUEST'],
    [42, 'FETCH_BAD_REQUEST'],
    [undefined, 'FETCH_BAD_REQUEST'],
  ])('refuses %s with %s and never resolves or connects', async (url, code) => {
    const h = harness();
    const o = await createObliviousFetcher(OPTS, h.deps).fetch(url);
    expect(o).toMatchObject({ ok: false, code });
    expect(h.resolveCalls).toEqual([]);
    expect(h.requests).toEqual([]);
  });

  it('accepts an explicit :443 (the parser drops the default port) and a URL of exactly 2048 bytes', async () => {
    const h = harness();
    const f = createObliviousFetcher(OPTS, h.deps);
    expect((await f.fetch(`https://${HOST}:443/r`)).ok).toBe(true);
    const base = `https://${HOST}/`;
    expect((await f.fetch(base + 'a'.repeat(2048 - base.length))).ok).toBe(true);
  });
});

describe('oblivious fetcher: addresses', () => {
  it.each([
    [['127.0.0.1']],
    [['10.1.2.3']],
    [['169.254.169.254']],
    [['100.64.0.1']],
    [['::1']],
    [['::ffff:127.0.0.1']],
    [['fd00::1']],
    [['fe80::1']],
    [['64:ff9b::a00:1']],
    [['2002:a00:1::1']],
    [[PUBLIC, '10.0.0.1']], // one bad answer is enough
    [['2606:4700:4700::1111', '::ffff:192.168.0.1']],
  ])('refuses when the name resolves to %j (FETCH_REFUSED_ADDRESS), without connecting', async (addrs) => {
    const h = harness({}, addrs);
    const o = await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    expect(o).toMatchObject({ ok: false, code: 'FETCH_REFUSED_ADDRESS', httpStatus: 403 });
    expect(h.requests).toEqual([]);
  });

  it('uses an IPv6 address with family 6', async () => {
    const h = harness({}, ['2606:4700:4700::1111']);
    await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    expect(h.requests[0]).toMatchObject({ address: '2606:4700:4700::1111', family: 6 });
  });

  it('DNS rebinding: the first lookup is public, a second would be private; the fetcher resolves once and connects to the checked address', async () => {
    const answers = [[PUBLIC], ['127.0.0.1']];
    let i = 0;
    const h = harness({}, () => answers[Math.min(i++, 1)]!);
    const o = await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    expect(o.ok).toBe(true);
    expect(h.resolveCalls).toEqual([HOST]);
    expect(h.requests).toHaveLength(1);
    expect(h.requests[0]!.address).toBe(PUBLIC);
    // And the hostname is still what TLS is verified against.
    expect(h.requests[0]!.hostname).toBe(HOST);
  });

  it('a DNS failure or an empty answer is FETCH_UPSTREAM_ERROR', async () => {
    const h1 = harness({ resolve: async () => Promise.reject(new Error(`getaddrinfo ENOTFOUND ${HOST}`)) });
    expect(await createObliviousFetcher(OPTS, h1.deps).fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
    const h2 = harness({}, []);
    expect(await createObliviousFetcher(OPTS, h2.deps).fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
  });

  it('allowPrivateForTests lets a loopback test site through (and only that rule)', async () => {
    const h = harness({}, ['127.0.0.1']);
    const f = createObliviousFetcher({ ...OPTS, allowPrivateForTests: true }, h.deps);
    expect((await f.fetch(URL_OK)).ok).toBe(true);
    expect(await f.fetch('http://login.example.org/')).toMatchObject({ code: 'FETCH_REFUSED_SCHEME' });
    expect(await f.fetch('https://127.0.0.1/')).toMatchObject({ code: 'FETCH_REFUSED_URL' });
  });
});

describe('oblivious fetcher: response rules', () => {
  it.each([301, 302, 303, 307, 308])('does not follow a %i redirect (FETCH_UPSTREAM_STATUS)', async (status) => {
    const h = harness({ request: async (r) => (h.requests.push(r), response({ status, headers: { location: 'https://169.254.169.254/' } })) });
    const o = await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    expect(o).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_STATUS', upstreamStatus: status });
    expect(h.requests).toHaveLength(1);
    expect(h.resolveCalls).toHaveLength(1);
  });

  it.each([404, 410, 500])('a %i is FETCH_UPSTREAM_STATUS with the status', async (status) => {
    const h = harness({ request: async () => response({ status }) });
    expect(await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_STATUS', httpStatus: 502, upstreamStatus: status });
  });

  it.each(['text/html', 'text/plain', 'application/javascript', 'application/octet-stream', 'application/jsonp', 'text/json', ''])(
    'refuses content type %j (FETCH_REFUSED_CONTENT_TYPE)',
    async (ct) => {
      const h = harness({ request: async () => response({ headers: { 'content-type': ct } }) });
      expect(await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_REFUSED_CONTENT_TYPE' });
    }
  );

  it.each(['application/json', 'application/json; charset=utf-8', 'Application/JSON', 'application/oauth-authz-req+json', 'application/ld+json'])('accepts %j', async (ct) => {
    const h = harness({ request: async () => response({ headers: { 'content-type': ct } }) });
    expect((await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).ok).toBe(true);
  });

  it('streams the body and stops at 256 KiB without a content-length (FETCH_TOO_LARGE)', async () => {
    let pulled = 0;
    let destroyed = false;
    const chunk = new Uint8Array(64 * 1024);
    const h = harness({
      request: async () => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: (async function* () {
          for (;;) {
            pulled++;
            yield chunk;
          }
        })(),
        destroy: () => {
          destroyed = true;
        },
      }),
    });
    const o = await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    expect(o).toMatchObject({ ok: false, code: 'FETCH_TOO_LARGE' });
    expect(pulled).toBe(FETCH_MAX_BODY_BYTES / chunk.length + 1);
    expect(destroyed).toBe(true);
  });

  it('accepts exactly 256 KiB', async () => {
    const h = harness({ request: async () => response({ chunks: [new Uint8Array(FETCH_MAX_BODY_BYTES)] }) });
    const o = await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    expect(o.ok && o.body.length).toBe(FETCH_MAX_BODY_BYTES);
  });

  it('refuses a declared content-length over the cap before reading', async () => {
    let pulled = false;
    const h = harness({
      request: async () => ({
        status: 200,
        headers: { 'content-type': 'application/json', 'content-length': String(FETCH_MAX_BODY_BYTES + 1) },
        body: (async function* () {
          pulled = true;
          yield new Uint8Array(1);
        })(),
        destroy: () => undefined,
      }),
    });
    expect(await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).toMatchObject({ code: 'FETCH_TOO_LARGE' });
    expect(pulled).toBe(false);
  });

  it('times out after 5 s total: a slow body (FETCH_TIMEOUT) and the request is aborted', async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | undefined;
    const h = harness({
      request: async (r) => {
        signal = r.signal;
        return response({ hang: true });
      },
    });
    const p = createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(4999);
    expect(signal!.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2);
    expect(await p).toMatchObject({ ok: false, code: 'FETCH_TIMEOUT', httpStatus: 504 });
    expect(signal!.aborted).toBe(true);
  });

  it('times out a hanging DNS lookup and a hanging connect', async () => {
    vi.useFakeTimers();
    const h1 = harness({ resolve: () => new Promise(() => undefined) });
    const p1 = createObliviousFetcher(OPTS, h1.deps).fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(5001);
    expect(await p1).toMatchObject({ code: 'FETCH_TIMEOUT' });
    const h2 = harness({ request: () => new Promise(() => undefined) });
    const p2 = createObliviousFetcher(OPTS, h2.deps).fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(5001);
    expect(await p2).toMatchObject({ code: 'FETCH_TIMEOUT' });
  });

  it('a connect or TLS failure is FETCH_UPSTREAM_ERROR', async () => {
    const h = harness({ request: async () => Promise.reject(new Error(`Hostname/IP does not match certificate's altnames: Host: ${HOST}`)) });
    expect(await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).toMatchObject({ code: 'FETCH_UPSTREAM_ERROR' });
  });
});

describe('oblivious fetcher: headers', () => {
  it('sends only the fixed headers, whatever the caller had', async () => {
    const h = harness();
    await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    expect(h.requests[0]!.headers).toEqual({ accept: 'application/json', 'user-agent': 'membership-card-fetch/1' });
    expect(h.requests[0]!.headers).toBe(FETCH_REQUEST_HEADERS);
    expect(Object.isFrozen(FETCH_REQUEST_HEADERS)).toBe(true);
    const names = Object.keys(h.requests[0]!.headers);
    for (const n of ['cookie', 'authorization', 'x-forwarded-for', 'forwarded', 'origin', 'referer']) expect(names).not.toContain(n);
  });
});

describe('oblivious fetcher: limits', () => {
  it('limits each destination host (60 a minute by default), independently of other hosts', async () => {
    let now = 1_000_000;
    const h = harness({ now: () => now });
    const f = createObliviousFetcher({ perHostPerMinute: 3, globalPerMinute: 100 }, h.deps);
    for (let i = 0; i < 3; i++) expect((await f.fetch(URL_OK)).ok).toBe(true);
    const limited = await f.fetch(URL_OK);
    expect(limited).toMatchObject({ ok: false, code: 'FETCH_RATE_LIMITED', httpStatus: 429 });
    expect((limited as { retryAfterSeconds: number }).retryAfterSeconds).toBeGreaterThan(0);
    // The same host with a trailing dot or different case is the same bucket.
    expect(await f.fetch(`https://LOGIN.example.org./r`)).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
    expect((await f.fetch('https://other.example.org/r')).ok).toBe(true);
    expect(h.requests).toHaveLength(4);
    now += 60_001;
    expect((await f.fetch(URL_OK)).ok).toBe(true);
  });

  it('has a global limit across hosts', async () => {
    const h = harness();
    const f = createObliviousFetcher({ perHostPerMinute: 100, globalPerMinute: 2 }, h.deps);
    expect((await f.fetch('https://a.example.org/')).ok).toBe(true);
    expect((await f.fetch('https://b.example.org/')).ok).toBe(true);
    expect(await f.fetch('https://c.example.org/')).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
    expect(h.resolveCalls).toHaveLength(2);
  });

  it('config: limits default to 60 per host and 600 global; bad values stop startup', () => {
    expect(parsePositiveIntEnv('X', undefined, 60)).toBe(60);
    expect(parsePositiveIntEnv('X', '5', 60)).toBe(5);
    expect(() => parsePositiveIntEnv('X', '0', 60)).toThrow();
    expect(() => parsePositiveIntEnv('X', 'many', 60)).toThrow();
  });
});

describe('oblivious fetcher: logging', () => {
  it('never logs the URL or the host, in any outcome', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));
    const all: string[] = [];
    const run = async (over: Partial<FetcherDeps>, addrs: string[], url: string, opts = OPTS) => {
      const h = harness(over, addrs);
      await createObliviousFetcher(opts, h.deps).fetch(url);
      all.push(...h.logs);
    };
    const secretPath = '/r/SECRET-capability-token';
    const u = `https://${HOST}${secretPath}`;
    await run({}, [PUBLIC], u);
    await run({}, ['10.0.0.1'], u);
    await run({ request: async () => response({ status: 302 }) }, [PUBLIC], u);
    await run({ request: async () => response({ headers: { 'content-type': 'text/html' } }) }, [PUBLIC], u);
    await run({ request: async () => Promise.reject(new Error(`connect ECONNREFUSED ${HOST}${secretPath}`)) }, [PUBLIC], u);
    await run({ resolve: async () => Promise.reject(new Error(`getaddrinfo ENOTFOUND ${HOST}`)) }, [PUBLIC], u);
    await run({}, [PUBLIC], `http://${HOST}${secretPath}`);
    await run({}, [PUBLIC], `https://${HOST}:8443${secretPath}`);
    const lim = harness();
    const f = createObliviousFetcher({ perHostPerMinute: 1, globalPerMinute: 10 }, lim.deps);
    await f.fetch(u);
    await f.fetch(u);
    all.push(...lim.logs);

    const consoleText = spies.flatMap((s) => s.mock.calls.flat().map(String));
    for (const line of [...all, ...consoleText]) {
      expect(line).not.toContain(HOST);
      expect(line).not.toContain('SECRET');
      expect(line).not.toContain('example');
    }
    expect(all.some((l) => l.includes('FETCH_REFUSED_ADDRESS'))).toBe(true);
    expect(all.some((l) => l.includes('FETCH_RATE_LIMITED'))).toBe(true);
    expect(f.stats()).toEqual({ ok: 1, refused: { FETCH_RATE_LIMITED: 1 } });
    spies.forEach((s) => s.mockRestore());
  });
});

describe('oblivious fetcher: runtime and test override', () => {
  it('fails closed with FETCH_UNAVAILABLE where the runtime has no transport (neither Node nor workerd)', async () => {
    const h = harness({ runtimeSupported: () => false });
    expect(await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UNAVAILABLE', httpStatus: 503 });
    expect(h.resolveCalls).toEqual([]);
  });

  it('detects workerd by its navigator.userAgent, and plain Node as supported', () => {
    expect(isPinnedFetchRuntime()).toBe(true);
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    try {
      expect(isPinnedFetchRuntime()).toBe(false);
    } finally {
      vi.unstubAllGlobals();
    }
    // workerd's nodejs_compat reports process.release.name 'node'; its WebSocketPair global still gives it away.
    vi.stubGlobal('WebSocketPair', class {});
    try {
      expect(isPinnedFetchRuntime()).toBe(false);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('FETCH_ALLOW_PRIVATE_FOR_TESTS is refused unless NODE_ENV=test or WALLET_SERVICE_INSECURE_DEV=1', () => {
    expect(parseFetchAllowPrivate({})).toBe(false);
    expect(parseFetchAllowPrivate({ FETCH_ALLOW_PRIVATE_FOR_TESTS: '0' })).toBe(false);
    expect(() => parseFetchAllowPrivate({ FETCH_ALLOW_PRIVATE_FOR_TESTS: '1' })).toThrow(/refused/);
    expect(() => parseFetchAllowPrivate({ FETCH_ALLOW_PRIVATE_FOR_TESTS: '1', NODE_ENV: 'production' })).toThrow(/refused/);
    expect(() => parseFetchAllowPrivate({ FETCH_ALLOW_PRIVATE_FOR_TESTS: 'yes', NODE_ENV: 'test' })).toThrow();
    expect(parseFetchAllowPrivate({ FETCH_ALLOW_PRIVATE_FOR_TESTS: '1', NODE_ENV: 'test' })).toBe(true);
    expect(parseFetchAllowPrivate({ FETCH_ALLOW_PRIVATE_FOR_TESTS: '1', WALLET_SERVICE_INSECURE_DEV: '1' })).toBe(true);
  });
});

// Security review fixes (2026-12-15): H1, M1, M2 and the nits.
describe('oblivious fetcher: security review fixes', () => {
  it('H1: the resolver is handed a signal that is aborted at the deadline (a never-answering resolver is cancelled)', async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | undefined;
    let cancelledAt: number | undefined;
    const start = Date.now();
    const h = harness({
      resolve: (_h, s) => {
        signal = s;
        s.addEventListener('abort', () => {
          cancelledAt = Date.now() - start;
        });
        return new Promise(() => undefined);
      },
    });
    const p = createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(4999);
    expect(signal!.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2);
    expect(await p).toMatchObject({ ok: false, code: 'FETCH_TIMEOUT' });
    expect(signal!.aborted).toBe(true);
    expect(cancelledAt).toBeGreaterThanOrEqual(5000);
    expect(cancelledAt).toBeLessThan(5002);
    expect(h.requests).toEqual([]);
  });

  it('H1: at most 32 fetches in flight by default; the 33rd is refused at once with FETCH_BUSY (503), and a slot frees when one ends', async () => {
    const pending: Array<(a: string[]) => void> = [];
    const h = harness({ resolve: () => new Promise<string[]>((r) => pending.push(r)) });
    const f = createObliviousFetcher({ perHostPerMinute: 1000, globalPerMinute: 1000 }, h.deps);
    const inflight = Array.from({ length: 32 }, (_, i) => f.fetch(`https://h${i}.example.org/`));
    await Promise.resolve();
    expect(pending).toHaveLength(32);
    const busy = await f.fetch('https://h32.example.org/');
    expect(busy).toMatchObject({ ok: false, code: 'FETCH_BUSY', httpStatus: 503, retryAfterSeconds: 1 });
    expect(pending).toHaveLength(32); // the 33rd never reached the resolver
    pending[0]!([PUBLIC]);
    expect((await inflight[0]!).ok).toBe(true);
    const next = f.fetch('https://h33.example.org/');
    await Promise.resolve();
    expect(pending).toHaveLength(33);
    for (const r of pending.slice(1)) r([PUBLIC]);
    expect((await next).ok).toBe(true);
    await Promise.all(inflight);
  });

  it('H1: maxConcurrent is configurable, and a busy refusal uses no rate-limit budget', async () => {
    let release: ((a: string[]) => void) | undefined;
    const h = harness({ resolve: () => new Promise<string[]>((r) => (release = r)) });
    const f = createObliviousFetcher({ perHostPerMinute: 1, globalPerMinute: 1, maxConcurrent: 1 }, h.deps);
    const first = f.fetch('https://a.example.org/');
    expect(await f.fetch('https://b.example.org/')).toMatchObject({ code: 'FETCH_BUSY' });
    release!([PUBLIC]);
    expect((await first).ok).toBe(true);
  });

  it('M1: the per-host limiter stays bounded under many distinct hosts (expired keys deleted, hard cap)', async () => {
    let now = 1_000_000;
    const h = harness({ now: () => now });
    const f = createObliviousFetcher({ perHostPerMinute: 10, globalPerMinute: 1_000_000, maxHostKeys: 100 }, h.deps);
    for (let i = 0; i < 1000; i++) await f.fetch(`https://h${i}.example.org/`);
    expect(f._hostLimiterSize()).toBeLessThanOrEqual(100);
    // After a window, the next insert sweeps every expired key.
    now += 60_001;
    await f.fetch('https://fresh.example.org/');
    expect(f._hostLimiterSize()).toBe(1);
  });

  it('M1: a key with no hit left in the window is deleted', async () => {
    let now = 1_000_000;
    const h = harness({ now: () => now });
    const f = createObliviousFetcher(OPTS, h.deps);
    await f.fetch(URL_OK);
    expect(f._hostLimiterSize()).toBe(1);
    now += 30_000;
    await f.fetch('https://other.example.org/');
    expect(f._hostLimiterSize()).toBe(2);
    now += 30_001; // URL_OK's hit is now out of the window; other's is not
    await f.fetch(URL_OK);
    expect(f._hostLimiterSize()).toBe(2);
  });

  it('M2: the per-host limit is checked first: a per-host refusal does not use the global budget', async () => {
    const h = harness();
    const f = createObliviousFetcher({ perHostPerMinute: 1, globalPerMinute: 3 }, h.deps);
    expect((await f.fetch(URL_OK)).ok).toBe(true);
    for (let i = 0; i < 10; i++) expect(await f.fetch(URL_OK)).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
    expect((await f.fetch('https://b.example.org/')).ok).toBe(true);
    expect((await f.fetch('https://c.example.org/')).ok).toBe(true);
    expect(await f.fetch('https://d.example.org/')).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
  });

  it('M2: a global refusal records no per-host hit', async () => {
    let now = 1_000_000;
    const h = harness({ now: () => now });
    const f = createObliviousFetcher({ perHostPerMinute: 1, globalPerMinute: 1 }, h.deps);
    expect((await f.fetch('https://a.example.org/')).ok).toBe(true);
    expect(await f.fetch(URL_OK)).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
    now += 60_001;
    expect((await f.fetch(URL_OK)).ok).toBe(true);
  });

  it('M2: fetches refused before any connect (refused address, DNS failure, DNS timeout) use the failure budget, not the global one', async () => {
    vi.useFakeTimers();
    let mode: 'private' | 'nxdomain' | 'hang' | 'ok' = 'private';
    const h = harness({
      resolve: () => {
        if (mode === 'private') return Promise.resolve(['10.0.0.1']);
        if (mode === 'nxdomain') return Promise.reject(Object.assign(new Error('nx'), { code: 'ENOTFOUND' }));
        if (mode === 'hang') return new Promise(() => undefined);
        return Promise.resolve([PUBLIC]);
      },
    });
    const f = createObliviousFetcher({ perHostPerMinute: 100, globalPerMinute: 2, failuresPerMinute: 50 }, h.deps);
    for (let i = 0; i < 20; i++) expect(await f.fetch(`https://junk${i}.example.org/`)).toMatchObject({ code: 'FETCH_REFUSED_ADDRESS' });
    mode = 'nxdomain';
    for (let i = 0; i < 20; i++) expect(await f.fetch(`https://nx${i}.example.org/`)).toMatchObject({ code: 'FETCH_UPSTREAM_ERROR' });
    mode = 'hang';
    const p = f.fetch('https://slow.example.org/');
    await vi.advanceTimersByTimeAsync(5001);
    expect(await p).toMatchObject({ code: 'FETCH_TIMEOUT' });
    expect(h.requests).toEqual([]);
    // 41 junk fetches, and holders still have the whole global budget.
    mode = 'ok';
    expect((await f.fetch('https://a.example.org/')).ok).toBe(true);
    expect((await f.fetch('https://b.example.org/')).ok).toBe(true);
    expect(await f.fetch('https://c.example.org/')).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
  });

  it('M2: once the failure budget is used up, further junk counts against the global budget again', async () => {
    let addrs = ['10.0.0.1'];
    const h = harness({}, () => addrs);
    const f = createObliviousFetcher({ perHostPerMinute: 100, globalPerMinute: 3, failuresPerMinute: 2 }, h.deps);
    for (let i = 0; i < 3; i++) await f.fetch(`https://junk${i}.example.org/`);
    // 2 went to the failure budget, the 3rd stayed on the global one.
    addrs = [PUBLIC];
    expect((await f.fetch('https://a.example.org/')).ok).toBe(true);
    expect((await f.fetch('https://b.example.org/')).ok).toBe(true);
    expect(await f.fetch('https://c.example.org/')).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
  });

  it('M2: a fetch that reached a connect (even a failed one) stays on the global budget', async () => {
    const h = harness({ request: async () => Promise.reject(new Error('ECONNREFUSED')) });
    const f = createObliviousFetcher({ perHostPerMinute: 100, globalPerMinute: 2 }, h.deps);
    expect(await f.fetch('https://a.example.org/')).toMatchObject({ code: 'FETCH_UPSTREAM_ERROR' });
    expect(await f.fetch('https://b.example.org/')).toMatchObject({ code: 'FETCH_UPSTREAM_ERROR' });
    expect(await f.fetch('https://c.example.org/')).toMatchObject({ code: 'FETCH_RATE_LIMITED' });
  });

  it('nit: a connect failure tries the next checked address (still pinned, at most 3), and stops at the first that answers', async () => {
    const A = ['93.184.216.34', '93.184.216.35', '2606:2800:220:1::1', '93.184.216.36'];
    const h = harness({
      request: async (r) => {
        h.requests.push(r);
        if (r.address !== A[2]) throw new Error('ECONNREFUSED');
        return response();
      },
    }, A);
    expect((await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).ok).toBe(true);
    expect(h.requests.map((r) => [r.address, r.family])).toEqual([[A[0], 4], [A[1], 4], [A[2], 6]]);
    expect(h.resolveCalls).toHaveLength(1);

    const h2 = harness({ request: async (r) => (h2.requests.push(r), Promise.reject(new Error('ECONNREFUSED'))) }, A);
    expect(await createObliviousFetcher(OPTS, h2.deps).fetch(URL_OK)).toMatchObject({ code: 'FETCH_UPSTREAM_ERROR' });
    expect(h2.requests.map((r) => r.address)).toEqual(A.slice(0, 3));
  });

  it('nit: no address of a mixed answer is tried when any is refused', async () => {
    const h = harness({ request: async (r) => (h.requests.push(r), Promise.reject(new Error('x'))) }, [PUBLIC, '93.184.216.35', '127.0.0.1']);
    expect(await createObliviousFetcher(OPTS, h.deps).fetch(URL_OK)).toMatchObject({ code: 'FETCH_REFUSED_ADDRESS' });
    expect(h.requests).toEqual([]);
  });

  it('nit: a connect that hangs past the deadline is a timeout; no further address is tried', async () => {
    vi.useFakeTimers();
    const h = harness({ request: (r) => (h.requests.push(r), new Promise(() => undefined)) }, [PUBLIC, '93.184.216.35']);
    const p = createObliviousFetcher(OPTS, h.deps).fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(5001);
    expect(await p).toMatchObject({ code: 'FETCH_TIMEOUT' });
    expect(h.requests).toHaveLength(1);
  });

  it.each(['https://login.example.org../r', 'https://login..example.org/r', 'https://.login.example.org/r'])(
    'nit: refuses a host with an empty label (%s), without resolving',
    async (url) => {
      const h = harness();
      expect(await createObliviousFetcher(OPTS, h.deps).fetch(url)).toMatchObject({ code: 'FETCH_REFUSED_URL' });
      expect(h.resolveCalls).toEqual([]);
    }
  );

  it('nit: one trailing dot is dropped for the limiter key, the resolver and SNI alike', async () => {
    const h = harness();
    const f = createObliviousFetcher(OPTS, h.deps);
    expect((await f.fetch(`https://${HOST}./r`)).ok).toBe(true);
    expect(h.resolveCalls).toEqual([HOST]);
    expect(h.requests[0]!.hostname).toBe(HOST);
  });
});

import { describe, it, expect, vi, afterEach } from 'vitest';
import {
  createObliviousFetcher,
  FETCH_MAX_BODY_BYTES,
  type FetcherDeps,
  type FetcherOptions,
} from '../src/oblivious-fetch/fetcher.js';
import {
  createDohResolver,
  DOH_MAX_RESPONSE_BYTES,
  FETCH_DOH_URL_DEFAULT,
  normaliseBlockedDomain,
  ownHostnames,
  parseBlockedDomains,
  parseDohUrl,
  type FetchLike,
} from '../src/oblivious-fetch/workers-transport.js';
import {
  _resetObliviousFetcherForTests,
  detectFetchRuntime,
  getObliviousFetcher,
  isPinnedFetchRuntime,
  isWorkerdRuntime,
  selectFetchTransport,
  type TransportConfig,
} from '../src/oblivious-fetch/index.js';
import { resetConfigCache } from '../src/config.js';

// wallet.md §7.9 GET /fetch on Cloudflare Workers (2026-12-15, approved by
// David: Workers deployment). The Workers transport with a fake global fetch
// that answers both the DoH queries and the site.

const HOST = 'login.example.org';
const URL_OK = `https://${HOST}/r/abc123?x=1`;
const PUBLIC_V4 = '93.184.216.34';
const PUBLIC_V6 = '2606:2800:220:1:248:1893:25c8:1946';
const DOH = 'https://doh.test/dns-query';

type Rr = { name?: string; type: number; data: unknown };
interface DohAnswer {
  Status: number;
  Answer?: Rr[] | undefined;
}

const A = (data: string, name = HOST): Rr => ({ name, type: 1, data });
const AAAA = (data: string, name = HOST): Rr => ({ name, type: 28, data });
const CNAME = (data: string, name = HOST): Rr => ({ name, type: 5, data });

interface Call {
  url: string;
  init: RequestInit;
}

interface FakeNet {
  fetch: FetchLike;
  dohCalls: Call[];
  siteCalls: Call[];
  all: Call[];
}

/**
 * A fake network. `doh(name, type)` answers DoH JSON queries; `site(call)`
 * answers everything else.
 */
function fakeNet(opts: {
  doh?: (name: string, type: 'A' | 'AAAA', init: RequestInit) => DohAnswer | Response | Promise<DohAnswer | Response>;
  site?: (call: Call) => Response | Promise<Response>;
} = {}): FakeNet {
  const dohCalls: Call[] = [];
  const siteCalls: Call[] = [];
  const all: Call[] = [];
  const doh =
    opts.doh ??
    ((_n: string, type: 'A' | 'AAAA'): DohAnswer =>
      type === 'A' ? { Status: 0, Answer: [A(PUBLIC_V4)] } : { Status: 0, Answer: [AAAA(PUBLIC_V6)] });
  const site = opts.site ?? (() => json('{"ok":true}'));
  const f: FetchLike = async (input, init) => {
    const call = { url: input, init };
    all.push(call);
    if (input.startsWith(DOH)) {
      dohCalls.push(call);
      const u = new URL(input);
      const a = await doh(u.searchParams.get('name')!, u.searchParams.get('type') as 'A' | 'AAAA', init);
      return a instanceof Response ? a : new Response(JSON.stringify(a), { headers: { 'content-type': 'application/dns-json' } });
    }
    siteCalls.push(call);
    return site(call);
  };
  return { fetch: f, dohCalls, siteCalls, all };
}

function json(body: string, init: ResponseInit = {}): Response {
  return new Response(body, { status: 200, ...init, headers: { 'content-type': 'application/json', ...(init.headers as Record<string, string>) } });
}

/** A body stream of `chunk` repeated forever (or `count` times); records pulls and cancellation. */
function streamOf(chunk: Uint8Array, count = Infinity): { stream: ReadableStream<Uint8Array>; state: { pulled: number; cancelled: boolean } } {
  const state = { pulled: 0, cancelled: false };
  const stream = new ReadableStream<Uint8Array>({
    pull(c) {
      if (state.pulled >= count) {
        c.close();
        return;
      }
      state.pulled++;
      c.enqueue(chunk);
    },
    cancel() {
      state.cancelled = true;
    },
  }, { highWaterMark: 0 }); // pulled only when read
  return { stream, state };
}

const CFG: TransportConfig = {
  FETCH_DOH_URL: DOH,
  FETCH_BLOCKED_DOMAINS: ['membershipcard.io'],
  WEBAUTHN_ORIGIN: 'https://wallet.example.net',
  WALLET_SERVICE_ENDPOINT: 'https://wallet-service-dev.acct.workers.dev',
  RELAY_BASE_URL: 'https://relay.example.com/',
};
const OPTS: FetcherOptions = { perHostPerMinute: 60, globalPerMinute: 600 };

function workersFetcher(net: FakeNet, over: Partial<FetcherDeps> = {}, opts: Partial<FetcherOptions> = {}) {
  const t = selectFetchTransport('workerd', CFG, net.fetch);
  const logs: string[] = [];
  const fetcher = createObliviousFetcher(
    { ...OPTS, blockedDomains: t.blockedDomains, ...opts },
    { ...t.deps, log: (l) => logs.push(l), now: () => 1_000_000, ...over }
  );
  return { fetcher, logs, transport: t };
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe('Workers transport: a good fetch', () => {
  it('asks DoH for A and AAAA, then fetches by hostname and returns { status, content_type, body }', async () => {
    const net = fakeNet();
    const { fetcher } = workersFetcher(net);
    const o = await fetcher.fetch(URL_OK);
    expect(o).toEqual({ ok: true, status: 200, content_type: 'application/json', body: new TextEncoder().encode('{"ok":true}') });
    expect(net.dohCalls.map((c) => new URL(c.url).searchParams.get('type')).sort()).toEqual(['A', 'AAAA']);
    for (const c of net.dohCalls) {
      expect(new URL(c.url).origin + new URL(c.url).pathname).toBe(DOH);
      expect(new URL(c.url).searchParams.get('name')).toBe(HOST);
      expect(c.init.headers).toEqual({ accept: 'application/dns-json' });
      expect(c.init.cache).toBe('no-store');
      // workerd rejects redirect 'error' without a compatibility flag (found under wrangler dev).
      expect(c.init.redirect).toBe('manual');
      expect(c.init.signal).toBeInstanceOf(AbortSignal);
    }
    expect(net.siteCalls).toHaveLength(1);
    expect(net.siteCalls[0]!.url).toBe(URL_OK);
  });

  it('defaults to Cloudflare DoH', () => {
    expect(FETCH_DOH_URL_DEFAULT).toBe('https://cloudflare-dns.com/dns-query');
    expect(parseDohUrl(undefined)).toBe(FETCH_DOH_URL_DEFAULT);
    expect(parseDohUrl('')).toBe(FETCH_DOH_URL_DEFAULT);
    expect(parseDohUrl('https://1.1.1.1/dns-query')).toBe('https://1.1.1.1/dns-query');
    expect(() => parseDohUrl('http://cloudflare-dns.com/dns-query')).toThrow(/https/);
    expect(() => parseDohUrl('https://u:p@cloudflare-dns.com/dns-query')).toThrow(/credentials/);
    expect(() => parseDohUrl('not a url')).toThrow();
  });

  it('is not pinned: one request only, even with several checked addresses and a failure', async () => {
    const net = fakeNet({
      doh: (_n, t) => (t === 'A' ? { Status: 0, Answer: [A(PUBLIC_V4), A('93.184.216.35'), A('93.184.216.36')] } : { Status: 0 }),
      site: () => Promise.reject(new TypeError('network connection lost')),
    });
    const { fetcher, transport } = workersFetcher(net);
    expect(transport).toMatchObject({ kind: 'workerd', pinned: false });
    expect(await fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
    expect(net.siteCalls).toHaveLength(1);
  });
});

describe('Workers transport: DoH pre-check', () => {
  it.each([
    ['private A', { A: [A('10.0.0.1')], AAAA: [] }],
    ['loopback A', { A: [A('127.0.0.1')], AAAA: [] }],
    ['metadata A', { A: [A('169.254.169.254')], AAAA: [] }],
    ['loopback AAAA', { A: [], AAAA: [AAAA('::1')] }],
    ['IPv4-mapped AAAA', { A: [], AAAA: [AAAA('::ffff:127.0.0.1')] }],
    ['mixed: public A, private AAAA', { A: [A(PUBLIC_V4)], AAAA: [AAAA('fd00::1')] }],
    ['mixed: public and private A', { A: [A(PUBLIC_V4), A('192.168.1.1')], AAAA: [AAAA(PUBLIC_V6)] }],
    ['CNAME chain ending private', { A: [CNAME('a.cdn.test'), CNAME('b.cdn.test', 'a.cdn.test'), A('10.9.9.9', 'b.cdn.test')], AAAA: [] }],
    ['an AAAA record in the A answer', { A: [A(PUBLIC_V4), AAAA('::1')], AAAA: [] }],
    ['an unparsable address', { A: [A('not-an-ip')], AAAA: [] }],
    ['a non-string address', { A: [{ type: 1, data: 167772161 }], AAAA: [] }],
  ])('refuses %s (FETCH_REFUSED_ADDRESS) and never fetches the site', async (_label, ans) => {
    const net = fakeNet({ doh: (_n, t) => ({ Status: 0, Answer: (ans as Record<string, Rr[]>)[t] }) });
    const { fetcher } = workersFetcher(net);
    expect(await fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_REFUSED_ADDRESS', httpStatus: 403 });
    expect(net.siteCalls).toEqual([]);
  });

  it('a CNAME chain ending in public addresses is fetched', async () => {
    const net = fakeNet({
      doh: (_n, t) =>
        t === 'A'
          ? { Status: 0, Answer: [CNAME('edge.cdn.test'), A(PUBLIC_V4, 'edge.cdn.test')] }
          : { Status: 0, Answer: [CNAME('edge.cdn.test'), AAAA(PUBLIC_V6, 'edge.cdn.test')] },
    });
    expect((await workersFetcher(net).fetcher.fetch(URL_OK)).ok).toBe(true);
  });

  it.each([
    ['NXDOMAIN', () => ({ Status: 3 })],
    ['SERVFAIL', () => ({ Status: 2 })],
    ['REFUSED', () => ({ Status: 5 })],
    ['an empty answer in both families', () => ({ Status: 0 })],
    ['an answer with only a CNAME', () => ({ Status: 0, Answer: [CNAME('nowhere.test')] })],
    ['a DoH HTTP error', () => new Response('nope', { status: 500 })],
    ['a DoH redirect', () => new Response(null, { status: 302, headers: { location: 'https://evil.test/dns-query' } })],
    ['a DoH answer that is not JSON', () => new Response('<html>', { status: 200 })],
    ['a malformed Answer', () => new Response(JSON.stringify({ Status: 0, Answer: 'x' }))],
    ['an oversized DoH answer', () => new Response(new Uint8Array(DOH_MAX_RESPONSE_BYTES + 1))],
  ])('refuses on %s (FETCH_UPSTREAM_ERROR), never fetching the site', async (_l, answer) => {
    const net = fakeNet({ doh: answer as never });
    const { fetcher } = workersFetcher(net);
    expect(await fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
    expect(net.siteCalls).toEqual([]);
  });

  it('NXDOMAIN in one family is enough to refuse', async () => {
    const net = fakeNet({ doh: (_n, t) => (t === 'A' ? { Status: 0, Answer: [A(PUBLIC_V4)] } : { Status: 3 }) });
    expect(await workersFetcher(net).fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_ERROR' });
    expect(net.siteCalls).toEqual([]);
  });

  it('the resolver alone: rejects an already-aborted signal without a query', async () => {
    const net = fakeNet();
    const r = createDohResolver({ dohUrl: DOH, fetch: net.fetch });
    const c = new AbortController();
    c.abort();
    await expect(r(HOST, c.signal)).rejects.toMatchObject({ code: 'ECANCELLED' });
    expect(net.all).toEqual([]);
  });
});

describe('Workers transport: own domains', () => {
  it.each([
    'https://membershipcard.io/r',
    'https://MEMBERSHIPCARD.IO/r',
    'https://membershipcard.io./r',
    'https://wallet.membershipcard.io/r',
    'https://Deep.Sub.MembershipCard.IO./.well-known/membership-login',
    'https://wallet.example.net/r', // WEBAUTHN_ORIGIN
    'https://WALLET.example.net./r',
    'https://wallet-service-dev.acct.workers.dev/fetch', // WALLET_SERVICE_ENDPOINT
    'https://relay.example.com/ohttp/x', // RELAY_BASE_URL
    'https://a.relay.example.com/x',
  ])('refuses %s with FETCH_REFUSED_HOST without any DoH or fetch call', async (url) => {
    const net = fakeNet();
    const { fetcher } = workersFetcher(net);
    expect(await fetcher.fetch(url)).toMatchObject({ ok: false, code: 'FETCH_REFUSED_HOST', httpStatus: 403 });
    expect(net.all).toEqual([]);
  });

  it.each(['https://notmembershipcard.io/r', 'https://membershipcard.io.evil.example/r', 'https://other.example.net/r', 'https://example.com/r'])(
    'does not refuse %s (a label boundary, not a suffix)',
    async (url) => {
      const net = fakeNet();
      expect((await workersFetcher(net).fetcher.fetch(url)).ok).toBe(true);
    }
  );

  it('a blocked host uses up no rate-limit budget', async () => {
    const net = fakeNet();
    const { fetcher } = workersFetcher(net, {}, { perHostPerMinute: 1, globalPerMinute: 1 });
    for (let i = 0; i < 5; i++) expect(await fetcher.fetch('https://membershipcard.io/')).toMatchObject({ code: 'FETCH_REFUSED_HOST' });
    expect((await fetcher.fetch(URL_OK)).ok).toBe(true);
  });

  it('FETCH_BLOCKED_DOMAINS parsing: default, list, normalisation, empty, invalid', () => {
    expect(parseBlockedDomains(undefined)).toEqual(['membershipcard.io']);
    expect(parseBlockedDomains('')).toEqual([]);
    expect(parseBlockedDomains(' Example.COM., *.membershipcard.io , .foo.test,,example.com')).toEqual(['example.com', 'membershipcard.io', 'foo.test']);
    expect(() => parseBlockedDomains('exa mple.com')).toThrow(/not a domain/);
    expect(() => parseBlockedDomains('https://x.test/')).toThrow(/not a domain/);
    expect(normaliseBlockedDomain(' A.B. ')).toBe('a.b');
  });

  it('own hostnames come from the base URL settings; bad and IP values are skipped', () => {
    expect(ownHostnames(['https://Wallet.Example.net:8443/x', 'not a url', undefined, 'https://10.0.0.1/', 'https://[::1]/', 'https://wallet.example.net/'])).toEqual(['wallet.example.net']);
    const t = selectFetchTransport('workerd', CFG);
    expect(t.blockedDomains).toEqual(['membershipcard.io', 'wallet.example.net', 'wallet-service-dev.acct.workers.dev', 'relay.example.com']);
    // The Node path has no host block (it is pinned).
    expect(selectFetchTransport('node', CFG).blockedDomains).toEqual([]);
  });
});

describe('Workers transport: the request', () => {
  it('sends exactly the fixed headers, redirect manual, no-store, the deadline signal, and nothing else', async () => {
    const net = fakeNet();
    await workersFetcher(net).fetcher.fetch(URL_OK);
    const init = net.siteCalls[0]!.init;
    expect(Object.keys(init).sort()).toEqual(['cache', 'headers', 'method', 'redirect', 'signal']);
    expect(init.method).toBe('GET');
    expect(init.headers).toEqual({ accept: 'application/json', 'user-agent': 'membership-card-fetch/1' });
    expect(init.redirect).toBe('manual');
    expect(init.cache).toBe('no-store');
    expect(init.signal).toBeInstanceOf(AbortSignal);
  });

  it('no cookies: a Set-Cookie from the site is never sent back', async () => {
    const net = fakeNet({ site: () => json('{}', { headers: { 'set-cookie': 'sid=abc; Path=/' } }) });
    const { fetcher } = workersFetcher(net);
    expect((await fetcher.fetch(URL_OK)).ok).toBe(true);
    expect((await fetcher.fetch(URL_OK)).ok).toBe(true);
    expect(net.siteCalls).toHaveLength(2);
    for (const c of net.siteCalls) {
      const names = Object.keys(c.init.headers as Record<string, string>).map((n) => n.toLowerCase());
      expect(names).not.toContain('cookie');
      expect(names).not.toContain('authorization');
      expect(c.init).not.toHaveProperty('credentials');
    }
  });

  it.each([301, 302, 303, 307, 308])('a %i redirect is not followed (FETCH_UPSTREAM_STATUS)', async (status) => {
    const net = fakeNet({ site: () => new Response(null, { status, headers: { location: 'https://169.254.169.254/latest/meta-data' } }) });
    const o = await workersFetcher(net).fetcher.fetch(URL_OK);
    expect(o).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_STATUS', upstreamStatus: status });
    expect(net.siteCalls).toHaveLength(1);
  });

  it('an opaqueredirect answer is refused (FETCH_UPSTREAM_STATUS)', async () => {
    const opaque = { type: 'opaqueredirect', status: 0, headers: new Headers(), body: null } as unknown as Response;
    const net = fakeNet({ site: () => opaque });
    expect(await workersFetcher(net).fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UPSTREAM_STATUS', upstreamStatus: 0 });
  });

  it('non-JSON content is refused', async () => {
    const net = fakeNet({ site: () => new Response('<html>', { headers: { 'content-type': 'text/html' } }) });
    expect(await workersFetcher(net).fetcher.fetch(URL_OK)).toMatchObject({ code: 'FETCH_REFUSED_CONTENT_TYPE' });
  });
});

describe('Workers transport: size cap', () => {
  it('stops a streamed body with no content-length at 256 KiB and cancels it', async () => {
    const chunk = new Uint8Array(64 * 1024);
    const s = streamOf(chunk);
    const net = fakeNet({ site: () => new Response(s.stream, { headers: { 'content-type': 'application/json' } }) });
    expect(await workersFetcher(net).fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_TOO_LARGE' });
    expect(s.state.pulled).toBeLessThanOrEqual(FETCH_MAX_BODY_BYTES / chunk.length + 2);
    expect(s.state.cancelled).toBe(true);
  });

  it('a lying content-length (small) does not raise the cap: bytes read are counted', async () => {
    const s = streamOf(new Uint8Array(100 * 1024), 10);
    const net = fakeNet({ site: () => new Response(s.stream, { headers: { 'content-type': 'application/json', 'content-length': '10' } }) });
    expect(await workersFetcher(net).fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_TOO_LARGE' });
    expect(s.state.cancelled).toBe(true);
  });

  it('the cap applies to decoded bytes (a small compressed content-length, a large decoded body)', async () => {
    const s = streamOf(new Uint8Array(64 * 1024), 5);
    const net = fakeNet({
      site: () => new Response(s.stream, { headers: { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': '1200' } }),
    });
    expect(await workersFetcher(net).fetcher.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_TOO_LARGE' });
  });

  it('a declared content-length over the cap is refused before reading', async () => {
    const s = streamOf(new Uint8Array(1), 1);
    const net = fakeNet({ site: () => new Response(s.stream, { headers: { 'content-type': 'application/json', 'content-length': String(FETCH_MAX_BODY_BYTES + 1) } }) });
    expect(await workersFetcher(net).fetcher.fetch(URL_OK)).toMatchObject({ code: 'FETCH_TOO_LARGE' });
    expect(s.state.pulled).toBe(0);
    expect(s.state.cancelled).toBe(true);
  });

  it('exactly 256 KiB is accepted', async () => {
    const s = streamOf(new Uint8Array(64 * 1024), 4);
    const net = fakeNet({ site: () => new Response(s.stream, { headers: { 'content-type': 'application/json' } }) });
    const o = await workersFetcher(net).fetcher.fetch(URL_OK);
    expect(o.ok && o.body.length).toBe(FETCH_MAX_BODY_BYTES);
  });
});

describe('Workers transport: one 5 s deadline across DoH and fetch', () => {
  const delay = (ms: number, signal?: AbortSignal | null) =>
    new Promise<void>((resolve, reject) => {
      const t = setTimeout(resolve, ms);
      signal?.addEventListener('abort', () => {
        clearTimeout(t);
        reject(new DOMException('aborted', 'AbortError'));
      });
    });

  it('3 s of DoH plus 3 s of site is FETCH_TIMEOUT at 5 s, and the site fetch is aborted', async () => {
    vi.useFakeTimers();
    let siteSignal: AbortSignal | undefined;
    const net = fakeNet({
      doh: async (_n, t, init) => {
        await delay(3000, init.signal);
        return t === 'A' ? { Status: 0, Answer: [A(PUBLIC_V4)] } : { Status: 0 };
      },
      site: async (c) => {
        siteSignal = c.init.signal ?? undefined;
        await delay(3000, c.init.signal);
        return json('{}');
      },
    });
    const p = workersFetcher(net).fetcher.fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(4999);
    expect(siteSignal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2);
    expect(await p).toMatchObject({ ok: false, code: 'FETCH_TIMEOUT', httpStatus: 504 });
    expect(siteSignal!.aborted).toBe(true);
  });

  it('a hanging DoH server is FETCH_TIMEOUT and its queries are aborted; the site is never fetched', async () => {
    vi.useFakeTimers();
    const signals: AbortSignal[] = [];
    const net = fakeNet({
      doh: (_n, _t, init) => {
        signals.push(init.signal!);
        return new Promise(() => undefined);
      },
    });
    const p = workersFetcher(net).fetcher.fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(5001);
    expect(await p).toMatchObject({ code: 'FETCH_TIMEOUT' });
    expect(signals).toHaveLength(2);
    expect(signals.every((s) => s.aborted)).toBe(true);
    expect(net.siteCalls).toEqual([]);
  });

  it('a body that trickles past the deadline is FETCH_TIMEOUT and cancelled', async () => {
    vi.useFakeTimers();
    let cancelled = false;
    const net = fakeNet({
      site: () =>
        new Response(
          new ReadableStream<Uint8Array>({
            async pull(c) {
              await delay(1000);
              c.enqueue(new Uint8Array(10));
            },
            cancel() {
              cancelled = true;
            },
          }),
          { headers: { 'content-type': 'application/json' } }
        ),
    });
    const p = workersFetcher(net).fetcher.fetch(URL_OK);
    await vi.advanceTimersByTimeAsync(5001);
    expect(await p).toMatchObject({ code: 'FETCH_TIMEOUT' });
    expect(cancelled).toBe(true);
  });
});

describe('Workers transport: logging', () => {
  it('never logs the URL or the host, in any outcome', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));
    const all: string[] = [];
    const secret = '/r/SECRET-capability-token';
    const run = async (net: FakeNet, url = `https://${HOST}${secret}`) => {
      const { fetcher, logs } = workersFetcher(net);
      await fetcher.fetch(url);
      all.push(...logs);
    };
    await run(fakeNet());
    await run(fakeNet({ doh: () => ({ Status: 0, Answer: [A('10.0.0.1')] }) }));
    await run(fakeNet({ doh: () => ({ Status: 3 }) }));
    await run(fakeNet({ doh: () => new Response(`error for ${HOST}`, { status: 502 }) }));
    await run(fakeNet({ site: () => new Response(null, { status: 302, headers: { location: `https://${HOST}/elsewhere` } }) }));
    await run(fakeNet({ site: () => Promise.reject(new Error(`connect failed ${HOST}${secret}`)) }));
    await run(fakeNet(), `https://secret.membershipcard.io${secret}`);
    const consoleText = spies.flatMap((s) => s.mock.calls.flat().map(String));
    for (const line of [...all, ...consoleText]) {
      expect(line).not.toContain(HOST);
      expect(line).not.toContain('SECRET');
      expect(line).not.toContain('example');
      expect(line).not.toContain('membershipcard');
    }
    expect(all).toContain('[oblivious-fetch] refused FETCH_REFUSED_HOST');
    expect(all).toContain('[oblivious-fetch] refused FETCH_REFUSED_ADDRESS');
    expect(all).toContain('[oblivious-fetch] ok');
    spies.forEach((s) => s.mockRestore());
  });
});

describe('Workers transport: runtime selection', () => {
  it('plain Node picks the pinned Node transport', () => {
    expect(isWorkerdRuntime()).toBe(false);
    expect(detectFetchRuntime()).toBe('node');
    const t = selectFetchTransport('node', CFG);
    expect(t).toMatchObject({ kind: 'node', pinned: true });
    expect(t.deps.runtimeSupported()).toBe(true);
  });

  it('workerd (navigator.userAgent or WebSocketPair) picks the Workers transport, and is not reported as pinned', () => {
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    expect(isWorkerdRuntime()).toBe(true);
    expect(detectFetchRuntime()).toBe('workerd');
    expect(isPinnedFetchRuntime()).toBe(false);
    vi.unstubAllGlobals();
    vi.stubGlobal('WebSocketPair', class {});
    expect(detectFetchRuntime()).toBe('workerd');
    const t = selectFetchTransport(detectFetchRuntime(), CFG);
    expect(t).toMatchObject({ kind: 'workerd', pinned: false });
    expect(t.deps.pinned).toBe(false);
    expect(t.deps.runtimeSupported()).toBe(true);
  });

  it('a runtime that is neither fails closed with FETCH_UNAVAILABLE', async () => {
    const t = selectFetchTransport('unsupported', CFG);
    expect(t.deps.runtimeSupported()).toBe(false);
    const f = createObliviousFetcher(OPTS, { ...t.deps, log: () => undefined, now: () => 0 });
    expect(await f.fetch(URL_OK)).toMatchObject({ ok: false, code: 'FETCH_UNAVAILABLE', httpStatus: 503 });
  });

  it('getObliviousFetcher on workerd uses DoH and the global fetch (no FETCH_UNAVAILABLE), with config-driven DoH URL and blocked domains', async () => {
    const env: Record<string, string> = {
      DATABASE_URL: 'postgres://u:p@localhost:5433/x',
      SESSION_TOKEN_SECRET: 'x'.repeat(32),
      WEBAUTHN_RP_ID: 'wallet.example.net',
      WEBAUTHN_ORIGIN: 'https://wallet.example.net',
      WALLET_SERVICE_ID: 'ws-test',
      WALLET_SERVICE_ENDPOINT: 'https://ws.example.net',
      WALLET_SERVICE_PRIVATE_KEY: 'x',
      RELAY_BASE_URL: 'https://relay.example.net',
      ADMIN_API_KEY: 'x',
      ARBITRUM_RPC_URL: 'http://localhost:8547',
      REGISTRY_CONTRACT_ADDRESS: '0x' + '0'.repeat(40),
      WEBCRYPTO_MASTER_KEY: 'A'.repeat(43),
      SECRETS_BACKEND: 'webcrypto',
      FETCH_DOH_URL: DOH,
      FETCH_BLOCKED_DOMAINS: 'blocked.example',
    };
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    vi.stubEnv('FETCH_ALLOW_PRIVATE_FOR_TESTS', '');
    const net = fakeNet();
    vi.stubGlobal('fetch', net.fetch);
    vi.stubGlobal('navigator', { userAgent: 'Cloudflare-Workers' });
    vi.spyOn(console, 'info').mockImplementation(() => undefined);
    resetConfigCache();
    _resetObliviousFetcherForTests();
    try {
      const f = getObliviousFetcher();
      expect((await f.fetch(URL_OK)).ok).toBe(true);
      expect(net.dohCalls).toHaveLength(2);
      expect(net.siteCalls).toHaveLength(1);
      expect(await f.fetch('https://x.blocked.example/')).toMatchObject({ code: 'FETCH_REFUSED_HOST' });
      expect(await f.fetch('https://membershipcard.io.example.org/')).toMatchObject({ ok: true });
      expect(await f.fetch('https://WS.example.net./')).toMatchObject({ code: 'FETCH_REFUSED_HOST' });
    } finally {
      resetConfigCache();
      _resetObliviousFetcherForTests();
      vi.mocked(console.info).mockRestore();
    }
  });
});

import { describe, it, expect } from 'vitest';
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Pool } from 'pg';
import { dispatch } from '../src/ohttp-router.js';
import { createObliviousFetcher, type FetcherDeps, type PinnedRequest } from '../src/oblivious-fetch/fetcher.js';

// wallet.md §7.9 GET /fetch: dispatched by the OHTTP gateway only.

const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
const dec = (b: string | undefined) => JSON.parse(Buffer.from(b ?? '', 'base64url').toString('utf8'));
const pool = {} as Pool; // GET /fetch never touches the database

function fetcherWith(over: Partial<FetcherDeps> = {}) {
  const requests: PinnedRequest[] = [];
  const fetcher = createObliviousFetcher(
    { perHostPerMinute: 1, globalPerMinute: 100 },
    {
      resolve: async () => ['93.184.216.34'],
      request: async (r) => {
        requests.push(r);
        return {
          status: 200,
          headers: { 'content-type': 'application/json; charset=utf-8' },
          body: (async function* () {
            yield new TextEncoder().encode('{"version":"2"}');
          })(),
          destroy: () => undefined,
        };
      },
      runtimeSupported: () => true,
      log: () => undefined,
      now: () => Date.now(),
      ...over,
    }
  );
  return { fetcher, requests };
}

describe('OHTTP gateway: GET /fetch', () => {
  it('returns { status, content_type, body (base64url) }, no-store', async () => {
    const { fetcher } = fetcherWith();
    const res = await dispatch({ method: 'GET', path: '/fetch', body: enc({ url: 'https://login.example.org/r/1' }) }, { pool, ip: '198.51.100.1', fetcher });
    expect(res.status).toBe(200);
    expect(res.headers).toEqual({ 'cache-control': 'no-store' });
    const body = dec(res.body);
    expect(body).toEqual({ status: 200, content_type: 'application/json; charset=utf-8', body: enc({ version: '2' }) });
    expect(JSON.parse(Buffer.from(body.body, 'base64url').toString())).toEqual({ version: '2' });
  });

  it('forwards nothing from the envelope but the URL: headers in the envelope are ignored', async () => {
    const { fetcher, requests } = fetcherWith();
    await dispatch(
      { method: 'GET', path: '/fetch', headers: { authorization: 'Bearer x', cookie: 'a=b', 'x-forwarded-for': '1.2.3.4' }, body: enc({ url: 'https://login.example.org/r/2', headers: { cookie: 'a=b' } }) },
      { pool, ip: '198.51.100.1', fetcher }
    );
    expect(requests[0]!.headers).toEqual({ accept: 'application/json', 'user-agent': 'membership-card-fetch/1' });
  });

  it('maps refusals to { error: FETCH_* } with the right status, Retry-After and upstream_status', async () => {
    const { fetcher } = fetcherWith();
    const call = (body: string | undefined) => dispatch({ method: 'GET', path: '/fetch', ...(body === undefined ? {} : { body }) }, { pool, ip: 'x', fetcher });

    let r = await call(enc({ url: 'http://login.example.org/' }));
    expect([r.status, dec(r.body)]).toEqual([400, { error: 'FETCH_REFUSED_SCHEME' }]);
    r = await call(undefined);
    expect([r.status, dec(r.body)]).toEqual([400, { error: 'FETCH_BAD_REQUEST' }]);
    r = await call('not-base64-json');
    expect([r.status, dec(r.body)]).toEqual([400, { error: 'FETCH_BAD_REQUEST' }]);
    r = await call(enc({ url: 'https://a.example.org/' }));
    expect(r.status).toBe(200);
    r = await call(enc({ url: 'https://a.example.org/' }));
    expect(r.status).toBe(429);
    expect(dec(r.body)).toEqual({ error: 'FETCH_RATE_LIMITED' });
    expect(Number(r.headers?.['retry-after'])).toBeGreaterThan(0);

    const gone = fetcherWith({
      request: async () => ({ status: 410, headers: {}, body: (async function* () {})(), destroy: () => undefined }),
    });
    r = await dispatch({ method: 'GET', path: '/fetch', body: enc({ url: 'https://b.example.org/' }) }, { pool, ip: 'x', fetcher: gone.fetcher });
    expect([r.status, dec(r.body)]).toEqual([502, { error: 'FETCH_UPSTREAM_STATUS', upstream_status: 410 }]);

    const internal = fetcherWith({ resolve: async () => ['10.0.0.1'] });
    r = await dispatch({ method: 'GET', path: '/fetch', body: enc({ url: 'https://c.example.org/' }) }, { pool, ip: 'x', fetcher: internal.fetcher });
    expect([r.status, dec(r.body)]).toEqual([403, { error: 'FETCH_REFUSED_ADDRESS' }]);
  });

  it('only GET is dispatched', async () => {
    const { fetcher, requests } = fetcherWith();
    for (const method of ['POST', 'PUT', 'DELETE']) {
      const r = await dispatch({ method, path: '/fetch', body: enc({ url: 'https://login.example.org/' }) }, { pool, ip: 'x', fetcher });
      expect(r.status).toBe(404);
    }
    expect(requests).toEqual([]);
  });

  it('has no plaintext route: nothing under server/routes serves /fetch', () => {
    const routes = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../server/routes');
    const files = readdirSync(routes, { recursive: true }).map(String);
    expect(files.filter((f) => /(^|\/)fetch([./]|$)/.test(f))).toEqual([]);
    expect(files.filter((f) => /^\[/.test(f) || /^index\./.test(f))).toEqual([]); // no top-level catch-all that could pick it up
  });
});

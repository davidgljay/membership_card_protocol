// SPDX-License-Identifier: Apache-2.0
// A test client that turns PressService method calls into HTTP requests by the route table (src/routes.ts), so the existing worlds and
// suites can drive a press through the HTTP layer. Method names that are not routes (the test hooks) go to `hooks`.
import { b64u } from '../../press-core/src/index.js';
import { fillPath, routeByName, type RouteSpec } from '../src/routes.js';

const enc = (s: string) => b64u(new TextEncoder().encode(s));
export type Send = (req: Request) => Promise<Response>;

export function buildRequest(r: RouteSpec, args: unknown[], base: string): Request {
  const obj: Record<string, unknown> = r.args ? Object.fromEntries(r.args.map((a, i) => [a, args[i]]).filter(([, v]) => v !== undefined)) : { ...((args[0] as object) ?? {}) };
  const headers: Record<string, string> = {};
  if (typeof obj.client === 'string') { headers['x-test-client'] = obj.client; delete obj.client; }
  if (r.name === 'getStatus') {
    const cards = obj.cards as { card: string; proof?: unknown }[];
    headers['x-fetch-proofs'] = enc(JSON.stringify(cards));
    return new Request(base + fillPath(r, { card: cards[0]?.card ?? 'none' }), { method: 'GET', headers });
  }
  const used = new Set([...r.path.matchAll(/:([A-Za-z]+)/g)].map((m) => m[1]!));
  const path = fillPath(r, obj);
  const rest = Object.fromEntries(Object.entries(obj).filter(([k]) => !used.has(k)));
  if (r.verb === 'GET') {
    const q = new URLSearchParams(Object.entries(rest).map(([k, v]) => [k, String(v)]));
    return new Request(base + path + (q.size ? '?' + q : ''), { method: 'GET', headers });
  }
  return new Request(base + path, { method: 'POST', headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(rest) });
}

export function httpPress<H extends object>(send: Send, hooks: H = {} as H, base = 'http://press.test'): H & Record<string, (...a: any[]) => Promise<any>> {
  return new Proxy({} as never, {
    get(_t, prop: string) {
      if (prop === 'then') return undefined;
      const r = routeByName.get(prop);
      if (!r) return (...a: unknown[]) => (hooks as Record<string, (...x: unknown[]) => unknown>)[prop]!(...a);   // a test hook (a DO stub's methods are RPC: no bind)
      return async (...args: unknown[]) => {
        const res = await send(buildRequest(r, args, base));
        const text = await res.text();
        const body = text ? JSON.parse(text) : null;
        if (r.nullIs404 && res.status === 404 && body?.code === 'NOT_FOUND') return null;
        return body;
      };
    },
  });
}

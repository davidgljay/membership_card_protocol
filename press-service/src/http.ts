// SPDX-License-Identifier: Apache-2.0
// The press HTTP layer (step 6.3): standard `Request` in, `Response` out, so one handler serves the Worker (in front of the Durable Object,
// through its RPC stub) and the Node server. It maps the routes of `routes.ts` to PressService methods and adds nothing else: no state,
// no checks of its own beyond the shape of the HTTP message. Every check of a request is the press's.
//
// Errors have one shape: `{ ok: false, code }`. A refusal from the press is 422 (429 for RATE_LIMITED, 404 for a missing object); a
// malformed message is 400, an oversize body 413, an unknown route 404 `NO_ROUTE`. A thrown error is 500 `INTERNAL` with no detail.
import { b64u, unb64u } from '../../press-core/src/index.js';
import { matchRoute } from './routes.js';

/** The press as the handler sees it: the method names of PressService, called with JSON. A Durable Object stub fits. */
export type PressApi = Record<string, (...args: any[]) => Promise<unknown>>;
export interface HttpOptions {
  /** the address the press counts a request against (`client` in the core); the adapter decides what it is. Default: none. */
  clientAddr?: (req: Request) => string | undefined;
  /** the biggest body accepted, in bytes (default 8 MiB: a blob is at most a few MiB) */
  maxBody?: number;
}
const DEFAULT_MAX_BODY = 8 * 1024 * 1024;
const HEADERS = { 'content-type': 'application/json', 'cache-control': 'no-store' };
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: HEADERS });
const fail = (status: number, code: string) => json(status, { ok: false, code });

function statusOf(code: string): number {
  if (code === 'RATE_LIMITED') return 429;
  if (code === 'NOT_FOUND' || code.startsWith('NO_SUCH')) return 404;
  return 422;
}

async function readBody(req: Request, max: number): Promise<{ ok: true; value: Record<string, unknown> } | { ok: false; res: Response }> {
  const len = Number(req.headers.get('content-length') ?? '0');
  if (len > max) return { ok: false, res: fail(413, 'BODY_TOO_LARGE') };
  if (!req.body) return { ok: true, value: {} };
  const reader = req.body.getReader(); const chunks: Uint8Array[] = []; let n = 0;
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    n += value.length; if (n > max) { await reader.cancel(); return { ok: false, res: fail(413, 'BODY_TOO_LARGE') }; }
    chunks.push(value);
  }
  if (n === 0) return { ok: true, value: {} };
  const buf = new Uint8Array(n); let o = 0; for (const c of chunks) { buf.set(c, o); o += c.length; }
  try {
    const v = JSON.parse(new TextDecoder().decode(buf));
    if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, res: fail(400, 'BAD_REQUEST') };
    return { ok: true, value: v as Record<string, unknown> };
  } catch { return { ok: false, res: fail(400, 'BAD_REQUEST') }; }
}

export async function handleHttp(press: PressApi, req: Request, opts: HttpOptions = {}): Promise<Response> {
  try {
    const url = new URL(req.url);
    const m = matchRoute(req.method, url.pathname);
    if (!m) return fail(404, 'NO_ROUTE');
    const { route, params } = m;
    let body: Record<string, unknown> = {};
    if (route.verb === 'POST') {
      const b = await readBody(req, opts.maxBody ?? DEFAULT_MAX_BODY);
      if (!b.ok) return b.res;
      body = b.value;
    }
    const query: Record<string, unknown> = {};
    for (const [k, v] of url.searchParams) {
      if (route.ints?.includes(k)) { const n = Number(v); if (!/^\d{1,9}$/.test(v) || !Number.isSafeInteger(n)) return fail(400, 'BAD_REQUEST'); query[k] = n; }
      else if (route.args?.includes(k)) query[k] = v;
    }
    const merged: Record<string, unknown> = { ...query, ...body, ...params };
    delete merged.client;   // the address is the transport's, never the caller's word
    const client = opts.clientAddr?.(req);
    let result: unknown;
    if (route.name === 'getStatus') {
      // PR 7: the card in the path, and every card above it with its proof in one header list, one request counted once
      const hdr = req.headers.get('x-fetch-proofs');
      let cards: { card: string; proof?: unknown }[] = [{ card: params.card! }];
      if (hdr) {
        try { const l = JSON.parse(new TextDecoder().decode(unb64u(hdr))); if (!Array.isArray(l) || l.length === 0 || l[0]?.card !== params.card) return fail(400, 'BAD_REQUEST'); cards = l; }
        catch { return fail(400, 'BAD_REQUEST'); }
      }
      result = await press.getStatus({ cards, ...(client ? { client } : {}) });
    } else if (route.args) {
      result = await press[route.name]!(...route.args.map((a) => merged[a]));
    } else {
      if (client && (route.name === 'getBlob' || route.name === 'getHeader' || route.name === 'receiveReport')) merged.client = client;
      if (route.name === 'getBlob') merged.url = req.url;   // a proof in the URL is refused (PCF 6.3)
      result = await press[route.name]!(merged);
    }
    if (result === null || result === undefined) return route.nullIs404 ? fail(404, 'NOT_FOUND') : json(200, null);
    const r = result as { ok?: boolean; code?: string };
    if (r.ok === false) return json(statusOf(String(r.code ?? 'REFUSED')), result);
    return json(200, result);
  } catch {
    return fail(500, 'INTERNAL');
  }
}
void b64u;

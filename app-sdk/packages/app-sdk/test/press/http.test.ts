import { describe, it, expect } from 'vitest';
import { HttpPress } from '../../src/press/index.js';

const fake = (routes: Record<string, { status: number; body: unknown }>) => {
  const seen: { url: string; init?: RequestInit }[] = [];
  const f = (async (url: string, init?: RequestInit) => {
    seen.push({ url, init });
    const hit = routes[new URL(url).pathname];
    if (!hit) return new Response('{"ok":false,"code":"NO_ROUTE"}', { status: 404 });
    return new Response(JSON.stringify(hit.body), { status: hit.status });
  }) as unknown as typeof fetch;
  return { http: new HttpPress({ baseUrl: 'http://press.test/', fetch: f }), seen };
};

describe('HttpPress (step 6.3): the SDK press client over the press HTTP routes', () => {
  it('asks status in one GET with the proofs in a header, never in the URL', async () => {
    const card = 'ab'.repeat(32);
    const { http, seen } = fake({ [`/v1/card/${card}/status`]: { status: 200, body: { ok: true, results: [{ card, head: null, pending: 'unavailable' }] } } });
    const r = await http.status({ cards: [{ card, proof: { proof: { n: 1 }, signature: 's' } }] });
    expect(r).toMatchObject({ ok: true });
    expect(seen[0]!.url).not.toMatch(/proof|signature/);
    expect((seen[0]!.init!.headers as Record<string, string>)['x-fetch-proofs']).toBeTruthy();
  });
  it('a missing object is null, a refusal is a code, an unreachable press is a code', async () => {
    const card = 'cd'.repeat(32);
    const { http } = fake({
      [`/v1/card/${card}/entry/0`]: { status: 404, body: { ok: false, code: 'NOT_FOUND' } },
      [`/v1/card/${card}/blob`]: { status: 422, body: { ok: false, code: 'FETCH_SIGNATURE_INVALID' } },
    });
    expect(await http.entry(card, 0)).toBeNull();
    expect(await http.getBlob({ card, proof: { proof: {}, signature: '' } })).toEqual({ ok: false, code: 'FETCH_SIGNATURE_INVALID' });
    const dead = new HttpPress({ baseUrl: 'http://press.test', fetch: (async () => { throw new Error('down'); }) as unknown as typeof fetch });
    expect(await dead.getBlob({ card, proof: { proof: {}, signature: '' } })).toEqual({ ok: false, code: 'PRESS_UNREACHABLE' });
    expect(await dead.reportNonCompliance({} as never)).toEqual({ ok: false });
  });
});

// SPDX-License-Identifier: Apache-2.0
// The press of the private card format for the integration stack: press-service's Node adapter (TestNodePress, test seeds, in-memory store) behind the
// real HTTP layer (`handleHttp`, the one the Worker and the production Node server use), plus two TEST-ONLY routes the stack needs and a real press
// never has:
//   GET  /test/trust  the press id, network and public keys a wallet service pins (what governance pins in production)
//   POST /test/mint   registers a new member card under a policy card, as a wallet would, and returns the card key it signs with
// Both live under /test/, outside /v1/, and this file is not part of any production image. A card minted here is a real card: its DID log, head and
// certificate are served by the unchanged /v1 routes, which is how the wallet service's card key resolver (card-verifier over HttpPress) reads it.
import { createServer, type IncomingMessage } from 'node:http';
import { TestNodePress } from '../../../press-service/adapters/node.js';
import { handleHttp } from '../../../press-service/src/http.js';
import { SEEDS } from '../../../press-service/test/world.js';
import { scene, type Scene } from '../../../card-verifier/test/harness.js';
import { b64u } from '../../../press-core/src/index.js';

const PORT = Number(process.env['PORT'] ?? 3000);
const press = new TestNodePress(SEEDS, ':memory:');
const world: Promise<Scene> = scene({ press });
// The harness world runs the press clock at a fixed instant; the minted cards' DID logs are dated to it. After each mint the press goes back to the real
// clock, so the head attestations a verifier reads are fresh against its own clock (default freshness 60 s).
let chain: Promise<unknown> = Promise.resolve();
let seq = 1000 + Math.floor(Math.random() * 1_000_000);

async function mint(): Promise<unknown> {
  const s = await world;
  const n = seq++;
  await press.setClock(s.w.now);
  try {
    const m = await s.member('Member' + n, n, { name: 'Member' + n });
    return { scid: m.p.scid, card: m.p.card, publicKey: b64u(m.p.sig.publicKey), secretKey: b64u(m.p.sig.secretKey) };
  } finally { await press.setClock(null); }
}

function toRequest(inc: IncomingMessage): Request {
  const headers = new Headers();
  for (const [k, v] of Object.entries(inc.headers)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  const method = inc.method ?? 'GET';
  const body = method === 'GET' || method === 'HEAD' ? undefined : new ReadableStream({
    start(ctl) { inc.on('data', (c: Buffer) => ctl.enqueue(new Uint8Array(c))); inc.on('end', () => ctl.close()); inc.on('error', (e) => ctl.error(e)); },
    cancel() { inc.destroy(); },
  });
  return new Request('http://press.local' + (inc.url ?? '/'), { method, headers, body, ...(body ? { duplex: 'half' } : {}) } as RequestInit);
}

const server = createServer(async (inc, out) => {
  const send = (status: number, body: unknown) => { out.writeHead(status, { 'content-type': 'application/json' }); out.end(JSON.stringify(body)); };
  try {
    const path = (inc.url ?? '/').split('?')[0];
    if (path === '/test/trust' && inc.method === 'GET') {
      const k = await press.publicKeys();
      return send(200, { net: k.net, id: k.press, cert: k.cert, attest: k.attest });
    }
    if (path === '/test/mint' && inc.method === 'POST') {
      inc.resume();
      const run = chain.then(mint, mint); chain = run.catch(() => undefined);
      return send(200, await run);
    }
    if (path === '/api/health' || path === '/health') { await world; return send(200, { status: 'ok' }); }
    const res = await handleHttp(press as never, toRequest(inc), { clientAddr: () => inc.socket.remoteAddress });
    out.writeHead(res.status, Object.fromEntries((res.headers as unknown as { entries(): Iterable<[string, string]> }).entries()));
    out.end(Buffer.from(await res.arrayBuffer()));
    inc.resume();
  } catch (e) { send(500, { ok: false, code: 'INTERNAL', detail: String((e as Error).message) }); }
});
server.listen(PORT, '0.0.0.0', () => console.log(`press-service (Node adapter, test seeds) listening on ${PORT}`));

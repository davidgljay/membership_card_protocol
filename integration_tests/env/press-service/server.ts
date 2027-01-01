// SPDX-License-Identifier: Apache-2.0
// The press of the private card format for the integration stack: press-service's Node adapter (TestNodePress, test seeds, in-memory store) behind the
// real HTTP layer (`handleHttp`, the one the Worker and the production Node server use), plus two TEST-ONLY routes the stack needs and a real press
// never has:
//   GET  /test/trust  the press id, network and public keys a wallet service pins (what governance pins in production)
//   POST /test/mint   registers a new member card under a policy card, as a wallet would, and returns the card key it signs with, what a bundle entry
//                     for it needs (version, blob hash, content key, key reference) and what a targeted offer needs of the trusted root issuer
//   POST /test/app-list  puts apps on the governance app list (a press takes the signed list from the governance record in production)
// Both live under /test/, outside /v1/, and this file is not part of any production image. A card minted here is a real card: its DID log, head and
// certificate are served by the unchanged /v1 routes, which is how the wallet service's card key resolver (card-verifier over HttpPress) reads it.
import { createServer, type IncomingMessage } from 'node:http';
import { TestNodePress } from '../../../press-service/adapters/node.js';
import { handleHttp } from '../../../press-service/src/http.js';
import { SEEDS } from '../../../press-service/test/world.js';
import { scene, policyDoc, type Scene } from '../../../card-verifier/test/harness.js';
import { b64u, hex } from '../../../press-core/src/index.js';
import type { CardCtx } from '../../../press-service/test/world.js';

const PORT = Number(process.env['PORT'] ?? 3000);
const press = new TestNodePress(SEEDS, ':memory:');
// The policy lets its members' sub-cards carry the capabilities the harnesses register (the wallet's device sub-card: `card_offer_accept`, at attestation
// level T1). The press's own default (no subcard_capabilities = none allowed) is unchanged; the fixture policy states what it allows.
const world: Promise<Scene> = scene({ press, doc: (w) => policyDoc(w, { subcard_capabilities: ['card_offer_accept'], accept_t1: true }) });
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
    const w = s.w;
    // a bundle entry: the card's DID identifier, version, the hash of its proof blob and the content key that opens it (design 2.2)
    const entry = (c: CardCtx) => ({ scid: c.p.scid, version: c.version, blob: hex(c.head!.proofBlob.hash), key: b64u(c.K) });
    const keys = (c: CardCtx) => ({ scid: c.p.scid, card: c.p.card, keyRef: c.p.keyRef, publicKey: b64u(c.p.sig.publicKey), secretKey: b64u(c.p.sig.secretKey), kemPublicKey: b64u(c.p.kem.publicKey), recoveryReceivingKey: b64u(c.p.recKem.publicKey) });
    return {
      scid: m.p.scid, card: m.p.card, publicKey: b64u(m.p.sig.publicKey), secretKey: b64u(m.p.sig.secretKey),
      keyRef: m.p.keyRef, version: m.version, blob: hex(m.head!.proofBlob.hash), header: b64u(m.head!.proofBlob.headerBytes), key: b64u(m.K),
      kemPublicKey: b64u(m.p.kem.publicKey), recoveryReceivingKey: b64u(m.p.recKem.publicKey), epoch: m.epoch, policy: m.policy,
      // the trusted root issuer (the policy's issuer) and the policy card: what an offer under this policy is signed by and names
      root: { ...keys(w.issuer), ...entry(w.issuer) }, policyCard: entry(s.policyCard),
      // the policy's key recipients: every card is sealed to them
      keyRecipients: [w.issuer, w.moderator].map((c) => ({ card: c.p.card, kemPublicKey: b64u(c.p.kem.publicKey) })),
    };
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

const readBody = (inc: IncomingMessage): Promise<string> => new Promise((resolve, reject) => { const c: Buffer[] = []; inc.on('data', (d: Buffer) => c.push(d)); inc.on('end', () => resolve(Buffer.concat(c).toString('utf8'))); inc.on('error', reject); });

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
    if (path === '/test/app-list' && inc.method === 'POST') {
      const apps = JSON.parse(await readBody(inc)) as { apps: { scid: string; key: string; branch: 'app' | 'wallet' | 'login' }[] };
      const k = await press.publicKeys();
      await press.rawPut('gov/applist', { v: 1, net: k.net, list_version: 2, gov_version: 1, prev: null, apps: apps.apps, expires_at: '2030-01-01T00:00:00Z', signature: 'x' });
      return send(200, { ok: true });
    }
    if (path === '/api/health' || path === '/health') { await world; return send(200, { status: 'ok' }); }
    const res = await handleHttp(press as never, toRequest(inc), { clientAddr: () => inc.socket.remoteAddress });
    out.writeHead(res.status, Object.fromEntries((res.headers as unknown as { entries(): Iterable<[string, string]> }).entries()));
    out.end(Buffer.from(await res.arrayBuffer()));
    inc.resume();
  } catch (e) { send(500, { ok: false, code: 'INTERNAL', detail: String((e as Error).message) }); }
});
server.listen(PORT, '0.0.0.0', () => console.log(`press-service (Node adapter, test seeds) listening on ${PORT}`));

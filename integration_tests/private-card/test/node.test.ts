import { afterAll } from 'vitest';
import { TestNodePress } from '../../../press-service/adapters/node.js';
import { servePress } from '../../../press-service/adapters/node-http.js';
import { SEEDS } from '../../../press-service/test/world.js';
import { defineE2E } from './e2e-suite.js';

const servers: { close(): Promise<void> }[] = [];
afterAll(async () => { for (const s of servers) await s.close(); });

// the Node adapter behind a real HTTP server on a local port: every message crosses a socket
defineE2E('end to end over HTTP against the Node adapter (real server)', async () => {
  const press = new TestNodePress(SEEDS);
  const srv = await servePress(press as never); servers.push(srv);
  return { send: async (r: Request) => fetch(r.url.replace('http://press.test', srv.url), { method: r.method, headers: r.headers, body: r.method === 'GET' ? undefined : await r.text() }), hooks: press, base: 'http://press.test' };
});

// ---- the SDK and wallet-service clients against the same real server ---------------------------------------------------------------------------------
import { it, expect } from 'vitest';
import { HttpPress as AppSdkHttpPress } from '../../../app-sdk/packages/app-sdk/src/press/http.js';
import { getPressReaders, resetPressReaders, setPressPorts } from '../../../wallet-service/src/press/readers.js';
import { CardKeyResolver, CardOpener, HttpPress } from '../../../card-verifier/src/index.js';
import { makeStack } from './stack.js';

it('the app-sdk client and the wallet-service readers (built from PRESS_URL, with the verifier ports set at startup) read the press over HTTP: no PRESS_NOT_CONFIGURED', async () => {
  const press = new TestNodePress(SEEDS);
  const srv = await servePress(press as never); servers.push(srv);
  const st = await makeStack({ send: async (r: Request) => fetch(r.url.replace('http://press.test', srv.url), { method: r.method, headers: r.headers, body: r.method === 'GET' ? undefined : await r.text() }), hooks: press, base: 'http://press.test' });
  const m = await st.s.member('Alice', 61, { name: 'Alice', tier: 'gold' });
  // app-sdk: its own copy of the client, structurally the same interfaces
  const app = new AppSdkHttpPress({ baseUrl: srv.url });
  const stat = await app.status({ cards: [{ card: m.p.card }] });
  expect(stat.ok && stat.results[0]!.head?.entry.obj).toBe(m.p.card);
  expect((await app.entries(m.p.card, 0)).length).toBe(1);
  // wallet-service: readers from config; the opener and key resolver come from card-verifier at startup
  resetPressReaders();
  const cfg = { PRESS_URL: srv.url } as never;
  const own = new HttpPress({ baseUrl: srv.url });
  expect(getPressReaders(cfg)!.opener).toBeUndefined();            // not wired yet: routes needing the opener answer PRESS_NOT_CONFIGURED
  setPressPorts({ opener: new CardOpener(st.s.cfg) as never, cardKeys: new CardKeyResolver(st.s.cfg, { registry: own, blobs: own }) as never });
  const readers = getPressReaders(cfg)!;
  expect(readers.opener).toBeDefined();
  const face = await readers.opener!.open({ card: m.p.card, key: m.K, deps: { registry: readers.registry, blobs: readers.blobs } });
  expect(face).toMatchObject({ fields: { name: 'Alice', tier: 'gold' }, issuer: { scid: st.s.w.issuer.p.scid } });
  expect(await readers.cardKeys!.signingKey(m.p.card, undefined, { scid: m.p.scid })).toEqual(m.p.sig.publicKey);
  // wallet-sdk (6.2 call site): readCard reads a card's face through the same interfaces over HTTP
  const { readCard } = await import('../../../wallet-sdk/packages/wallet-sdk/src/cards/readCard.js');
  const rc = await readCard(m.p.card, { registry: app as never, blobs: app as never, keys: { keyFor: async (c: string) => (c === m.p.card ? m.K : null) }, opener: new CardOpener(st.s.cfg) as never });
  expect(rc).toMatchObject({ ok: true, face: { card: m.p.card, fields: { name: 'Alice', tier: 'gold' }, issuerCard: st.s.w.issuer.p.card } });
  const rs = await readers.registry.status({ cards: [{ card: m.p.card }] });
  expect(rs.ok).toBe(true);
  resetPressReaders();
});

// ---- wallet-service card migration (step 6.2, N2): the cardholder key comes from the card's DID log, read from a real press over HTTP -----------------
import { ml_dsa44 } from '../../../wallet-service/node_modules/@noble/post-quantum/ml-dsa.js';
import { verifyAnnouncementEnvelope, shouldAcceptAnnouncement, envelopeToRow, rowToEnvelope, type AnnouncementEnvelope } from '../../../wallet-service/src/federation/binding.js';
import { canonicalize as wsCanonicalize } from '../../../wallet-service/src/canonicalize.js';

it('a card_migration is accepted only with the signed scid of a real card and the key its DID log gives, over HTTP', async () => {
  const press = new TestNodePress(SEEDS);
  const srv = await servePress(press as never); servers.push(srv);
  const st = await makeStack({ send: async (r: Request) => fetch(r.url.replace('http://press.test', srv.url), { method: r.method, headers: r.headers, body: r.method === 'GET' ? undefined : await r.text() }), hooks: press, base: 'http://press.test' });
  const m = await st.s.member('Bob', 62, { name: 'Bob' });
  const own = new HttpPress({ baseUrl: srv.url });
  const keys = new CardKeyResolver(st.s.cfg, { registry: own, blobs: own }) as never;
  const wsSeed = crypto.getRandomValues(new Uint8Array(32));
  const ws = ml_dsa44.keygen(wsSeed);
  const wsId = '0x' + Buffer.from((await import('../../../wallet-service/node_modules/@noble/hashes/sha3.js')).keccak_256(ws.publicKey)).toString('hex');
  const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64url');
  const build = (o: { scid?: string; cardHash?: string; signWith?: Uint8Array } = {}): AnnouncementEnvelope => {
    const payload = {
      type: 'card_migration' as const, card_hash: o.cardHash ?? m.p.card, ...(o.scid === undefined ? { scid: m.p.scid } : o.scid === '' ? {} : { scid: o.scid }),
      wallet_service_id: wsId, endpoint: 'https://new-ws.example.com', timestamp: new Date().toISOString(), nonce: b64(crypto.getRandomValues(new Uint8Array(32))),
    };
    const msg = wsCanonicalize(payload);
    return { payload, signatures: [
      { public_key: b64(ws.publicKey), role: 'wallet_service', signature: b64(ml_dsa44.sign(msg, ws.secretKey)) },
      { public_key: b64(m.p.sig.publicKey), role: 'cardholder', signature: b64(ml_dsa44.sign(msg, o.signWith ?? m.p.sig.secretKey)) },
    ] };
  };
  const ok = build();
  expect(await verifyAnnouncementEnvelope(ok, keys)).toEqual({ ok: true });
  // no scid, or one for another card: refused, never resolved by card id alone
  expect((await verifyAnnouncementEnvelope(build({ scid: '' }), keys)).ok).toBe(false);
  expect((await verifyAnnouncementEnvelope(build({ scid: 'NotThisCard' }), keys)).ok).toBe(false);
  // signed by a key the DID log does not give
  expect((await verifyAnnouncementEnvelope(build({ signWith: ml_dsa44.keygen(crypto.getRandomValues(new Uint8Array(32))).secretKey }), keys)).ok).toBe(false);
  // no resolver wired: never accepted
  expect(await verifyAnnouncementEnvelope(ok)).toMatchObject({ ok: false, code: 'PRESS_NOT_CONFIGURED' });
  // the routing row keeps the scid through GET /bindings (N2) and a migration supersedes a registration
  const row = envelopeToRow(ok);
  expect(rowToEnvelope(row).payload.scid).toBe(m.p.scid);
  expect(shouldAcceptAnnouncement({ ...row, type: 'card_registration' } as never, build().payload)).toBe(true);
  expect(shouldAcceptAnnouncement(row, { ...build().payload, type: 'card_registration' } as never)).toBe(false);
});

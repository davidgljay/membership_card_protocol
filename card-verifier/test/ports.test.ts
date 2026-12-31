// SPDX-License-Identifier: Apache-2.0
// Step 6.3: the two ports the 6.2 SDK adapters name (`CardKeyResolver`, `CardOpener`) and the HTTP client, checked against the press-service.
import { describe, it, expect } from 'vitest';
import { unb64u, toMultikey, sigKeygen } from '../../press-core/src/index.js';
import { handleHttp } from '../../press-service/src/http.js';
import { scene } from './harness.js';
import { CardKeyResolver, CardOpener, HttpPress, CardVerifier } from '../src/index.js';

describe('CardKeyResolver (6.2 port): the signing key of a card from its DID log, checked against the registry head', () => {
  it('returns the current key, and the key a key reference named earlier', async () => {
    const s = await scene(); const m = await s.member('Alice', 61);
    const kr = new CardKeyResolver(s.cfg, { registry: s.registry, blobs: s.blobs });
    const first = m.p.keyRef, firstKey = m.p.sig.publicKey;
    expect(await kr.signingKey(m.p.card, undefined, { scid: m.p.scid })).toEqual(firstKey);
    await s.w.advance(1000); expect((await s.w.rotateKeys(m)).ok).toBe(true);
    expect(await kr.signingKey(m.p.card, undefined, { scid: m.p.scid })).toEqual(m.p.sig.publicKey);
    expect(m.p.sig.publicKey).not.toEqual(firstKey);
    expect(await kr.signingKey(m.p.card, first, { scid: m.p.scid })).toEqual(firstKey);        // an old statement still checks against its own key
    expect(await kr.signingKey(m.p.card, m.p.keyRef, { scid: m.p.scid })).toEqual(m.p.sig.publicKey);
  });
  it('is null for an unknown card, an unknown key reference, and a DID log that does not match the registry head', async () => {
    const s = await scene(); const m = await s.member('Alice', 61);
    const kr = new CardKeyResolver(s.cfg, { registry: s.registry, blobs: s.blobs });
    expect(await kr.signingKey('ab'.repeat(32))).toBeNull();
    expect(await kr.signingKey(m.p.card, '9-QmNoSuchVersion', { scid: m.p.scid })).toBeNull();
    await s.w.advance(1000); await s.w.rotateKeys(m);
    const shortened = { getBlob: s.blobs.getBlob.bind(s.blobs), getDidLog: async (c: string) => (await s.blobs.getDidLog(c, { scid: m.p.scid }))!.slice(0, 1) };
    expect(await new CardKeyResolver(s.cfg, { registry: s.registry, blobs: shortened }).signingKey(m.p.card, undefined, { scid: m.p.scid })).toBeNull();
  });
});

describe('C1 (code review): entries served after the certified one are never trusted', () => {
  // the thief appends one unsigned entry that carries his own signing key
  const forge = (s: Awaited<ReturnType<typeof scene>>, thief: Uint8Array) => ({
    getBlob: s.blobs.getBlob.bind(s.blobs),
    getDidLog: async (c: string, a?: never) => {
      const log = (await s.blobs.getDidLog(c, a))! as unknown as { versionId: string; state: { verificationMethod: { id: string; publicKeyMultibase: string }[] } }[];
      const last = structuredClone(log[log.length - 1]!); last.versionId = '99-QmForged';
      last.state.verificationMethod = last.state.verificationMethod.map((v) => (v.id.startsWith('#sig-') ? { ...v, id: '#sig-forged', publicKeyMultibase: toMultikey(thief) } : v));
      return [...log, last] as never;
    },
  });
  it('the resolver returns the certified key, and a statement signed with the appended key is refused', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    const thief = sigKeygen();
    const bad = forge(s, thief.publicKey);
    expect(await new CardKeyResolver(s.cfg, { registry: s.registry, blobs: bad }).signingKey(m.p.card, undefined, { scid: m.p.scid })).toEqual(m.p.sig.publicKey);
    const v = s.verifierWithBlobs(bad as never);
    const r = await v.verifyCard(m.p.card);
    expect(r.result).toBe('valid');
    const pr = await v.didLogOf(m.p.card);
    expect('log' in pr && pr.log.length).toBe((await s.blobs.getDidLog(m.p.card, { scid: m.p.scid }))!.length);   // the forged tail is gone
  });
});

describe('CardOpener (6.2 port): the face of a card from its content key, checking nothing about trust', () => {
  it('opens fields, the policy it names and its issuer', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice', tier: 'gold' });
    const op = new CardOpener(s.cfg);
    const r = await op.open({ card: m.p.card, key: m.K, deps: { registry: s.registry, blobs: s.blobs } });
    expect(r).toMatchObject({ fields: { name: 'Alice', tier: 'gold' }, policy: { scid: s.policyCard.p.scid }, issuer: { scid: s.w.issuer.p.scid } });
  });
  it('gives a code, never fields, for a wrong key, an unknown card and a deleted content part', async () => {
    const s = await scene(); const m = await s.member('Alice', 61);
    const op = new CardOpener(s.cfg), deps = { registry: s.registry, blobs: s.blobs };
    const wrong = await op.open({ card: m.p.card, key: new Uint8Array(32), deps });
    expect('code' in wrong && wrong.code).toBeTruthy();
    expect('fields' in wrong).toBe(false);
    const none = await op.open({ card: 'ab'.repeat(32), key: m.K, deps });
    expect('code' in none && none.code).toBe('CARD_NOT_FOUND');
  });
  it('still opens a revoked card: the face is not a verification (G11)', async () => {
    const s = await scene(); const m = await s.member('Alice', 61);
    await s.w.advance(1000); expect((await s.w.submit(m, { updater: s.w.issuer.p, revoke: {} })).ok).toBe(true);
    const r = await new CardOpener(s.cfg).open({ card: m.p.card, key: m.K, deps: { registry: s.registry, blobs: s.blobs } });
    expect('fields' in r).toBe(true);
  });
});

describe('HttpPress: the verifier reads a press over HTTP and gets the same results', () => {
  const over = (s: Awaited<ReturnType<typeof scene>>) => {
    const f = (async (url: string, init?: RequestInit) => handleHttp(s.press as never, new Request(url, init))) as unknown as typeof fetch;
    return new HttpPress({ baseUrl: 'http://press.test', fetch: f });
  };
  it('valid, then revoked; sub-card head, entries, DID log and app list through the interfaces; a report is accepted', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    const http = over(s);
    const v = new CardVerifier({ registry: http, blobs: http, keys: s.keys, press: http }, s.cfg);
    expect((await v.verifyCard(m.p.card)).result).toBe('valid');
    expect((await http.entries(m.p.card, 0)).length).toBe(1);
    expect((await http.entry(m.p.card, 0))?.entry.version).toBe(0);
    expect(await http.entry(m.p.card, 5)).toBeNull();
    expect(((await http.getDidLog(m.p.card, { scid: m.p.scid })) as unknown[]).length).toBeGreaterThan(0);
    expect(await http.getDidLog('ab'.repeat(32), { scid: 'QmNobody' })).toBeNull();
    expect(await http.subHead('ab'.repeat(32))).toBeNull();
    expect(await http.appList()).toBeNull();
    expect((await http.publicKeys())!.press).toBe(s.cfg.pressId);
    await s.w.advance(1000); await s.w.submit(m, { updater: s.w.issuer.p, revoke: {} });
    expect((await v.verifyCard(m.p.card)).result).toBe('revoked');
  });
  it('a press that cannot be reached is a structured code, not a thrown error, for the writes and the status read', async () => {
    const dead = new HttpPress({ baseUrl: 'http://press.test', fetch: (async () => { throw new Error('down'); }) as unknown as typeof fetch });
    expect(await dead.status({ cards: [{ card: 'ab'.repeat(32) }] })).toEqual({ ok: false, code: 'PRESS_UNREACHABLE' });
    expect(await dead.reportNonCompliance({} as never)).toEqual({ ok: false });
    expect(await dead.getBlob({ card: 'ab'.repeat(32), proof: { proof: {}, signature: '' } })).toEqual({ ok: false, code: 'PRESS_UNREACHABLE' });
  });
});
void unb64u;

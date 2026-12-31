// SPDX-License-Identifier: Apache-2.0
// Step 6.3: the end-to-end suite. Everything here goes over HTTP: the wallet side (the test world) writes through the press routes, the verifier and the
// SDK client read through `HttpPress`, and a logging recorder sees every message. Test hooks (clock, policy lists) are the only direct calls.
import { describe, it, expect, beforeEach } from 'vitest';
import {
  b64u, hex, unb64u, unhex, randomBytes, genRecipient, sigKeygen, findAndOpen, parseHeaderCore, openEnvelope, signObject, CTX, buildOfferEntry, buildOfferPackage, detailsHash,
  fetchToken, offerId, offerObj, parseOfferHeader, sealEnvelope, signClaim, signOfferCore, signRegisterRequest, signSubDocument, signDeregOrder, subObj, entryDigest, OFFER_ZERO_PREV,
  type Envelope, type OfferCore, type OfferDetails, type SigKey, type SubCardDocument, type AppList,
} from '../../../press-core/src/index.js';
import { signOfferPublish } from '../../../press-service/src/offers.js';
import { issuedNonce } from '../../../press-service/src/press.js';
import { encEnv, iso } from '../../../press-service/src/util.js';
import { NET, PRESS_ID, POLICY, type CardCtx } from '../../../press-service/test/world.js';
import { policyDoc, publishOpenOffer, claimOpenOffer } from '../../../card-verifier/test/harness.js';
import { CardKeyResolver, CardOpener, buildPresentation, sealKeyFor, verifyOfferPackage, type SealedKey } from '../../../card-verifier/src/index.js';
import { genesis, nextRecord, pressEntry } from '../../../press-service/test/govworld.js';
import { CardVerifier, configFromGovernance, governanceView } from '../../../card-verifier/src/index.js';
import { checkCertificate } from '../../../card-verifier/src/trust.js';
import { recordHash } from '../../../press-core/src/index.js';
import { IndependentHolder } from '../../../press-service/src/holder.js';
import { leafHashOf } from '../../../press-service/src/verify.js';
import { makeStack, type Rig, type Stack } from './stack.js';

const DAY = 86_400_000, HOUR = 3_600_000;
const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
const encodings = (k: Uint8Array) => [hex(k), b64u(k), Buffer.from(k).toString('base64'), Buffer.from(k).toString('base64').replace(/=+$/, '')];

export function defineE2E(name: string, makeRig: () => Promise<Rig>) {
  describe(name, () => {
    let rig: Rig;
    beforeEach(async () => { rig = await makeRig(); });
    const keyFromHeader = async (st: Stack, m: CardCtx, who: CardCtx) => {
      const h = await ok(st.press.getHeader({ card: m.p.card, challenge: st.s.w.challenge(who.p, m.p.card) }));
      const K = findAndOpen(h.envelopes.map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }) as Envelope), who.p.kem, { net: NET, card: unhex(m.p.card, 32), version: h.version, nonce: parseHeaderCore(unb64u(h.header)).header.nonce });
      if (!K) throw new Error('no envelope for the signer');
      return K;
    };

    it('create, then show through a logging relay: no content key in any message (matrix 3); the card checks valid over HTTP', async () => {
      const st = await makeStack(rig); const { s, log } = st;
      const m = await s.member('Alice', 61); s.keys.set(m, m.K);
      expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
      // the holder shows the card to a verifier through a relay that logs everything it forwards
      const recipient = genRecipient(), verifier = s.verifierWith({ recipient, verifierId: 'verifier.example' });
      const sealed: SealedKey = sealKeyFor(recipient.publicKey, { net: NET, card: m.p.card, version: m.version, nonce: m.head!.proofBlob.header.nonce }, m.K);
      const statement = { type: 'message', holder: m.p.scid, text: 'hello' };
      const presentation = buildPresentation({ net: NET, holder: m.p.card, subObj: null, verifier: 'verifier.example', nonce: verifier.nonces.issue(), purpose: 'statement', issuedAt: s.w.now, sealed, statement, sk: m.p.sig.secretKey });
      const relayLog: string[] = [];
      const relay = <T>(msg: T): T => { relayLog.push(JSON.stringify(msg)); return JSON.parse(JSON.stringify(msg)); };
      const r = await verifier.verifyStatement(relay({ presentation, statement, scid: m.p.scid, sealed: [sealed] }) as never);
      expect(r.ok).toBe(true); expect(r.card_result?.result).toBe('valid');
      expect(relayLog.join('\n').length).toBeGreaterThan(100);
      for (const enc of encodings(m.K)) { expect(relayLog.join('\n')).not.toContain(enc); expect(log.join('\n')).not.toContain(enc); }
      // the presentation is bound: a relay that forwards it to another verifier gets nothing
      const other = s.verifierWith({ recipient: genRecipient(), verifierId: 'other.example' });
      expect((await other.verifyStatement(relay({ presentation, statement, scid: m.p.scid, sealed: [sealed] }) as never)).ok).toBe(false);
    });

    it('update: the new version checks, the old version shown after the update is not_latest (matrix 4), the registry scan shows no DID', async () => {
      const st = await makeStack(rig); const { s, press } = st;
      const m = await s.member('Alice', 61); s.keys.set(m, m.K);
      await s.w.advance(1000);
      expect(code(await s.w.submit(m, { fields: { name: 'Alice B' }, authors: { name: m.p.card } }))).toBe('OK');
      const r = await s.verifier.verifyCard(m.p.card);
      expect([r.result, r.version]).toEqual(['valid', 1]);
      expect((await s.verifier.verifyCard(m.p.card, { offeredVersion: 0 })).result).toBe('not_latest');
      const entries = await st.http.entries(m.p.card, 0);
      expect(entries.map((e) => e.entry.version)).toEqual([0, 1]);
      expect(JSON.stringify(await press.getPublicLog(0, 1000))).not.toContain(m.p.scid);
    });

    it('freeze and revoke: the signed pending answer shows revocation_pending; the issuer finishes; the card is revoked', async () => {
      const st = await makeStack(rig); const { s, press } = st;
      const m = await s.member('Alice', 61); s.keys.set(m, m.K);
      expect(code(await press.revocationOrder(s.w.freezeOrder(m, s.w.issuer)))).toBe('OK');
      const pend = await s.verifier.verifyCard(m.p.card);
      expect(pend.result).toBe('revocation_pending');
      await s.w.advance(2000);
      m.K = await keyFromHeader(st, m, s.w.issuer);
      expect(code(await s.w.submit(m, { updater: s.w.issuer.p, revoke: {} }))).toBe('OK');
      const r = await s.verifier.verifyCard(m.p.card);
      expect(r.result).toBe('revoked'); expect(r.revoked?.code).toBe(801);
    });

    it('key change: a DID key rotation is followed by the key resolver; a content key change locks a past viewer out and the issuer still revokes (matrix 7, 14)', async () => {
      const st = await makeStack(rig); const { s, http } = st;
      const m = await s.member('Alice', 61); s.keys.set(m, m.K);
      const kr = new CardKeyResolver(s.cfg, { registry: http, blobs: http });
      const oldRef = m.p.keyRef, oldKey = m.p.sig.publicKey;
      await s.w.advance(1000); expect(code(await s.w.rotateKeys(m))).toBe('OK');
      expect(await kr.signingKey(m.p.card, undefined, { scid: m.p.scid })).toEqual(m.p.sig.publicKey);
      expect(await kr.signingKey(m.p.card, oldRef, { scid: m.p.scid })).toEqual(oldKey);
      const oldK = m.K, newK = randomBytes(32);
      await s.w.advance(1000); expect(code(await s.w.submit(m, { newK, fields: { name: 'Alice C' }, authors: { name: m.p.card } }))).toBe('OK');
      const past = await s.verifier.verifyCard(m.p.card, { key: oldK });
      expect(past.result).toBe('unreadable'); expect(past.version).toBeUndefined();
      expect(Array.from(await keyFromHeader(st, m, s.w.issuer))).toEqual(Array.from(newK));       // the issuer learns the new key from the header
      m.K = newK; s.keys.set(m, newK);
      expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
      await s.w.advance(1000);
      expect(code(await s.w.submit(m, { updater: s.w.issuer.p, revoke: {} }))).toBe('OK');
      expect((await s.verifier.verifyCard(m.p.card)).result).toBe('revoked');
    });

    it('delete: after a deletion order no press serves the old content, the current version still checks (matrix 6, 18)', async () => {
      const st = await makeStack(rig, { doc: (w) => policyDoc(w, { deletion_permissions: { holder_may: true } }) }); const { s, press } = st;
      const m = await s.member('Alice', 61);
      for (let i = 1; i <= 2; i++) { await s.w.advance(1000); expect(code(await s.w.submit(m, { fields: { name: 'Alice ' + i }, authors: { name: m.p.card }, newK: randomBytes(32) }))).toBe('OK'); }
      s.keys.set(m, m.K);
      const before = await ok(press.getBlob({ card: m.p.card, version: 0, proof: s.w.fetchProof(m, 'blob') }));
      expect(before.content_status).toBe('present');
      const del = await ok(press.deletionOrder(s.w.deletionReq(m, m, [0, 1])));
      expect(del.receipt.versions).toEqual([0, 1]);
      for (const v of [0, 1]) {
        const r = await ok(press.getBlob({ card: m.p.card, version: v, proof: s.w.fetchProof(m, 'blob') }));
        expect([r.content_blob, r.content_status]).toEqual([null, 'deleted']);
      }
      expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
      expect(code(await press.deletionOrder(s.w.deletionReq(m, m, [2])))).toBe('DELETION_LATEST_VERSION');
    });

    it('open offer: published and claimed over HTTP; the link holder verifies it from the package and the link secret (matrix 43); the claimed card checks valid; a claim past the limit is refused', async () => {
      const st = await makeStack(rig, { doc: (w) => policyDoc(w, { allow_open_offers: true }) }); const { s, press } = st;
      const off = await publishOpenOffer(s, { max: 1 });
      expect(await press.listOffers(s.w.issuer.p.card)).toContain(off.obj);
      expect((await st.http.subHead(off.obj))?.entry).toMatchObject({ kind: 'offer' });
      // the link holder: the press gives the package against the link's fetch token; everything else is k from the link and public reads
      const got = await ok(press.getOffer({ obj: off.obj, token: fetchToken(off.k, off.obj, PRESS_ID) }));
      const verdict = await verifyOfferPackage(s.verifier, { k: off.k, pkg: got.package, obj: off.obj, offerId: off.id });
      expect(verdict.ok).toBe(true);
      expect((await verifyOfferPackage(s.verifier, { k: randomBytes(32), pkg: got.package, obj: off.obj })).ok).toBe(false);
      const c1 = await claimOpenOffer(s, off, 'Claimer', 71);
      expect(c1.result.ok).toBe(true);
      const r = await s.verifier.verifyCard(c1.card.p.card);
      expect([r.result, r.reason]).toEqual(['valid', undefined]);
      const late = await claimOpenOffer(s, off, 'Late', 72);
      expect(late.result.ok).toBe(false);
    });

    it('sub-card: registered over HTTP, the statement verifies from the registry head the press attests; deregistration is permanent and read back', async () => {
      const st = await makeStack(rig, { doc: (w) => policyDoc(w, { subcard_capabilities: ['sign', 'read'], accept_t1: true }) }); const { s, press } = st; const w = s.w;
      const holder = await s.member('Holder', 10), app = await s.member('App', 11);
      const list: AppList = { v: 1, net: NET, list_version: 2, gov_version: 1, prev: null, apps: [{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }], expires_at: '2030-01-01T00:00:00Z', signature: 'x' };
      await (press as unknown as { rawPut(k: string, v: unknown): Promise<void> }).rawPut('gov/applist', list);
      const recipient = genRecipient(), v = s.verifierWith({ recipient, verifierId: 'verifier.example' });
      const sub: SigKey = sigKeygen();
      const d: SubCardDocument = signSubDocument({ v: 2, net: NET, purpose: 'app', holder: { scid: holder.p.scid, key_ref: holder.p.keyRef, epoch: holder.epoch }, app: { scid: app.p.scid, key_ref: app.p.keyRef }, sub: { pubkey: b64u(sub.publicKey) }, capabilities: ['sign'], limitations: [], issued_at: iso(w.now), attestation_level: 'T1', nonce: b64u(randomBytes(16)) }, { sub: sub.secretKey, app: app.p.sig.secretKey, holder: holder.p.sig.secretKey }, true);
      const sealedK = w.sealFor(holder.K, holder.p.card, holder.version, holder.head!.proofBlob.header.nonce);
      const reg = signRegisterRequest({ v: 1, kind: 'subcard-register', net: NET, document: d, primary: { scid: holder.p.scid, version: holder.version }, sealed_keys: [{ press: PRESS_ID, sealed: sealedK }], expires_at: iso(w.now + 300_000), sent_at: iso(w.now) }, holder.p.sig.secretKey, true);
      expect(code(await press.registerSubcard(reg as never))).toBe('OK');
      const sk: SealedKey = sealKeyFor(recipient.publicKey, { net: NET, card: holder.p.card, version: holder.version, nonce: holder.head!.proofBlob.header.nonce }, holder.K);
      const statement = { type: 'sign', holder: d.holder.scid, text: 'hello', timestamp: iso(w.now) };
      const show = () => ({ presentation: buildPresentation({ net: NET, holder: holder.p.card, subObj: subObj(d.holder.scid, sub.publicKey), verifier: 'verifier.example', nonce: v.nonces.issue(), purpose: 'statement', issuedAt: w.now, sealed: sk, statement, sk: sub.secretKey }), statement, document: d, sealed: [sk] });
      const r = await v.verifySubcardStatement(show());
      expect([r.result, r.reason, r.valid]).toEqual(['valid', undefined, true]);
      const dr = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, sub.publicKey), doc: (await st.http.subHead(subObj(holder.p.scid, sub.publicKey)))!.entry.doc, document: d, version: 0, role: 'holder', key_ref: holder.p.keyRef, reason: 801, ordered_at: iso(w.now) }, holder.p.sig.secretKey, true);
      expect(code(await press.deregisterSubcard(dr as never))).toBe('OK');
      const after = await v.verifySubcardStatement(show());
      expect(after.valid).toBe(false);
    });

    it('130 and 209: an issuer with only the DID and the paper keys recovers, reads the issued index, fetches each issued card header with the new key, freezes, revokes and updates', async () => {
      const st = await makeStack(rig); const { s, press } = st; const w = s.w; const iss = w.issuer;
      const a = await s.member('A', 61), b = await s.member('B', 62);
      await w.advance(1000);
      // she has lost the daily keys and the content key: the recovery key and the recovery receiving key open her own header
      const h = await ok(press.getHeader({ card: iss.p.card, challenge: w.recoveryChallenge(iss.p, iss.p.card) }));
      const K = findAndOpen(h.envelopes.map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }) as Envelope), iss.p.recKem, { net: NET, card: unhex(iss.p.card, 32), version: h.version, nonce: parseHeaderCore(unb64u(h.header)).header.nonce });
      expect(K && Array.from(K)).toEqual(Array.from(iss.K));
      iss.K = K!;
      // the recovery entry takes the DID back (a new daily key; the recovery key is committed again)
      expect(code(await w.recover(iss))).toBe('OK');
      await w.advance(1000);
      // with the new key she collects the issued index: each item is a card id sealed to the recovery receiving key
      const idx = await ok(press.getIssuedIndex({ card: iss.p.card, challenge: w.challenge(iss.p, iss.p.card) }));
      const ids = idx.items.map((i: any) => { const c = openEnvelope({ tag: unb64u(i.sealed).slice(0, 32), sealed: unb64u(i.sealed).slice(32) }, iss.p.recKem, { net: NET, card: unhex(iss.p.card, 32), version: i.seq, nonce: issuedNonce(iss.p.card, i.seq) }); return c ? hex(c) : null; });
      expect(ids).toEqual(expect.arrayContaining([a.p.card, b.p.card]));
      // 209: the header of each issued card, with the new key
      for (const m of [a, b]) { const k = await keyFromHeader(st, m, iss); expect(Array.from(k)).toEqual(Array.from(m.K)); }
      // freeze, then revoke A; update B's face as the issuer's policy allows; then update her own card
      expect(code(await press.revocationOrder(w.freezeOrder(a, iss)))).toBe('OK');
      s.keys.set(a, a.K); expect((await s.verifier.verifyCard(a.p.card)).result).toBe('revocation_pending');
      await w.advance(1000); expect(code(await w.submit(a, { updater: iss.p, revoke: {} }))).toBe('OK');
      expect((await s.verifier.verifyCard(a.p.card)).result).toBe('revoked');
      await w.advance(1000); expect(code(await w.submit(iss, { fields: { name: 'Issuer (recovered)' }, authors: { name: iss.p.card } }))).toBe('OK');
      s.keys.set(b, b.K); expect((await s.verifier.verifyCard(b.p.card)).result).toBe('valid');   // the recovered issuer still roots B's chain
      const ro = await new CardOpener(s.cfg).open({ card: b.p.card, key: b.K, deps: { registry: st.http, blobs: st.http } });
      expect(ro).toMatchObject({ fields: { name: 'B' } });
    });

    it('6.4 / matrix 267 (beta path): a governance record adds a second press; the card, its DID log, its certificate and the verifier are unchanged, and the same card checks before and after', async () => {
      const st = await makeStack(rig); const { s, press, http } = st; const w = s.w;
      const m = await s.member('Alice', 61); s.keys.set(m, m.K);
      const pk = await press.publicKeys(); const holder = new IndependentHolder(NET, undefined, () => w.now);
      const p1 = pressEntry(PRESS_ID, { cert: unb64u(pk.cert), attest: unb64u(pk.attest) });
      const g = genesis({ presses: [p1], holderPk: holder.publicKey, days: 90, notBefore: w.now - DAY });
      await (press as unknown as { setGenesis(r: unknown): Promise<void> }).setGenesis(g);
      // the one verifier that exists: its press list, quorum and trust follow the record chain, evaluated at its own clock
      let chain = [{ pkg: { record: g, witness: [] as never[] }, ev: { builtIn: true } }] as { pkg: { record: typeof g; witness: unknown[] }; ev: Record<string, unknown> }[];
      const cfg = configFromGovernance({ net: s.cfg.net, pressId: s.cfg.pressId, now: () => w.now, trustedRoots: s.cfg.trustedRoots, verifierId: 'verifier.example' }, () => ({ genesisHash: recordHash(g), records: chain as never }));
      const verifier = new CardVerifier({ registry: http, blobs: http, keys: s.keys, press: http }, cfg);
      const snapshot = async () => {
        const blob = await ok(press.getBlob({ card: m.p.card, version: 0, proof: w.fetchProof(m, 'blob') }));
        return JSON.stringify({ entry: await http.entry(m.p.card, 0), did: await http.getDidLog(m.p.card, { scid: m.p.scid }), proof_blob: blob.proof_blob, content_blob: blob.content_blob });
      };
      const before = await snapshot();
      expect((await verifier.verifyCard(m.p.card)).result).toBe('valid');
      expect(governanceView({ genesisHash: recordHash(g), records: chain as never }, w.now).state.rules).toEqual({ 1: { presses: [PRESS_ID], q: 1 } });
      // the committee signs record 2: a second press, f = 0, so q = 2; the independent holder has seen it
      const k2 = { cert: sigKeygen(), attest: sigKeygen() };
      const r2 = nextRecord(g, { presses: [p1, pressEntry('press-two', { cert: k2.cert.publicKey, attest: k2.attest.publicKey })] });
      expect(code(await press.adoptRecord({ record: r2, witness: [holder.witnessRecord(r2)] }))).toBe('OK');
      chain = [...chain, { pkg: { record: r2, witness: [holder.witnessRecord(r2)] }, ev: { firstSeen: w.now } }];
      // while the record waits (7 days from the holder's receipt) the old rules apply, and so does the press (M4: it names a record only once it is active)
      expect((await verifier.verifyCard(m.p.card)).result).toBe('valid');
      const upd = await ok(w.submit(m, { fields: { name: 'Alice 2' }, authors: { name: m.p.card } }));
      expect(upd.certificate.gov_version).toBe(1); expect(upd.certificate.commits.length).toBe(1);
      await w.advance(8 * DAY);
      // the independent holder keeps counter-signing; the press then names record 2
      await (press as unknown as { setClock(ms: number): Promise<void> }).setClock(w.now);
      const cp = ((await press.tick()) as { checkpoint: any }).checkpoint;
      if (cp) { const hr = holder.submit(PRESS_ID, unb64u(pk.cert), cp, (await press.getPublicLog()).map(leafHashOf)); if (hr.ok) await ok(press.acceptWitness(hr.witness)); }
      const upd2 = await ok(w.submit(m, { fields: { name: 'Alice 3' }, authors: { name: m.p.card } }));
      expect(upd2.certificate.gov_version).toBe(2); expect(upd2.certificate.commits.length).toBe(1);
      const view = governanceView({ genesisHash: recordHash(g), records: chain as never }, w.now);
      expect(view.active.record.version).toBe(2);
      expect(view.state.rules).toEqual({ 1: { presses: [PRESS_ID], q: 1 }, 2: { presses: [PRESS_ID, 'press-two'], q: 2 } });
      expect(view.presses.map((p) => p.id).sort()).toEqual(['press-alpha-1', 'press-two']);
      // the card made under record 1 checks as before, with the same verifier object, and nothing about it changed: not the entry, the DID log or the blobs
      const v0 = await http.entry(m.p.card, 0);
      expect(checkCertificate(v0!.certificate, cfg, v0!.entry)).toBeNull();
      expect(await snapshot()).toBe(before);
      // what the single-press code cannot do: its record-2 certificate has one commit where record 2 needs two (multi-press voting is not built)
      const head = await http.entry(m.p.card, 2);
      expect(checkCertificate(head!.certificate, cfg, head!.entry)).toBe('CERT_TOO_FEW_COMMITS');
    });
  });
}
void entryDigest; void signObject; void CTX; void POLICY; void HOUR;

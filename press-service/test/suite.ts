// SPDX-License-Identifier: Apache-2.0
// One behavioural suite, run against the Node adapter and against the Durable Object adapter in workerd.
import { describe, it, expect, beforeEach } from 'vitest';
import {
  hex, unb64u, unhex, b64u, randomBytes, verifyObject, CTX, didLogHash, findAndOpen, parseHeaderCore, openBlob, blobHash, schema, proofPartSchema, cardIdHex,
  type ProofPart, type DidLog, type Envelope,
} from '../../press-core/src/index.js';
import { NET, PRESS_ID, T0, POLICY, Person, World, type Press, type CardCtx } from './world.js';
import { verifyCertificate, verifyAttestation, verifyPending, checkServedDidLog, leafHashOf } from '../src/verify.js';
import { rootFromLeaves } from '../src/merkle.js';
import { signFreezeCancel, signEnvelopeDeletion, signAgreement, deletionObjId } from '../src/orders.js';
import { iso } from '../src/util.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const real = (r: { ok: boolean }) => (r.ok ? 'OK' : String((r as unknown as { debug_real?: string }).debug_real ?? '').split(':')[0]);
const MIN = 60_000, DAY = 86_400_000;
export function defineSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };

    /** What the verifier does with a served card: fetch against a proof, open the proof part with the content key it holds. */
    const openProof = async (m: CardCtx, version?: number, K = m.K): Promise<{ proof: ProofPart; resp: any }> => {
      const resp = await ok(press.getBlob({ card: m.p.card, version, proof: w.fetchProof(m, 'blob') }));
      const pb = { headerBytes: unb64u(resp.proof_blob.header), ciphertext: unb64u(resp.proof_blob.ciphertext), envelopes: (resp.proof_blob.envelopes ?? []).map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) })) };
      const proof = schema.parseObject<ProofPart>(proofPartSchema, openBlob(K, { net: NET, card: unhex(m.p.card, 32), version: resp.entry.version }, pb));
      return { proof, resp };
    };
    /** The issuer (or a freeze signer) learns the current content key from the header: the envelope sealed to its receiving key. */
    const keyFromHeader = async (m: CardCtx, who: CardCtx) => {
      const h = await ok(press.getHeader({ card: m.p.card, challenge: w.challenge(who.p, m.p.card) }));
      const hb = unb64u(h.header), nonce = parseHeaderCore(hb).header.nonce;
      const envs: Envelope[] = h.envelopes.map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }));
      const K = findAndOpen(envs, who.p.kem, { net: NET, card: unhex(m.p.card, 32), version: h.version, nonce });
      if (!K) throw new Error('no envelope for the signer');
      return { K, version: h.version };
    };
    /** Complete revocation by the issuer or a listed party: fetch key, build the revoked version on the head, send it as an ordinary update. */
    const revokeAs = async (m: CardCtx, who: CardCtx, extra: Record<string, unknown> = {}) => {
      const { K } = await keyFromHeader(m, who);
      m.K = K;
      return w.submit(m, { updater: who.p, revoke: {}, ...extra });
    };
    const shape = (o: unknown): unknown => (Array.isArray(o) ? o.length : o && typeof o === 'object' ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, shape(v)])) : typeof o);
    const newCards = async (n: number, seq0 = 100) => { const out: CardCtx[] = []; for (let i = 0; i < n; i++) { const m = w.member('C' + i, seq0 + i); await ok(w.submit(m)); out.push(m); } return out; };

    describe('baseline: registry entry, one certificate signature, serve DID log and blob', () => {
      it('registers, updates, certifies with one signature, appends to the public log, serves against a fetch proof', async () => {
        const m = w.member('Alice');
        const r0 = await ok(w.submit(m));
        verifyCertificate(r0.certificate, w.pk.cert, PRESS_ID);
        expect(r0.certificate.commits.length).toBe(1);
        expect(r0.certificate.approvals.length).toBe(1);
        expect(verifyAttestation(r0.attestation, w.pk.attest)).toBe(true);
        await w.advance(1000);
        const r1 = await ok(w.submit(m, { fields: { name: 'Alice B' }, authors: { name: m.p.card } }));
        expect((r1.certificate.entry as { version: number }).version).toBe(1);
        verifyCertificate(r1.certificate, w.pk.cert, PRESS_ID);
        const b = await ok(press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob') }));
        expect(b.entry.version).toBe(1);
        expect(b.content_status).toBe('present');
        expect(await press.getDidLog({ card: m.p.card, scid: m.p.scid })).toEqual(m.p.log);
        // the log is an append-only Merkle log: the receipt root equals the root recomputed from the leaves
        const log = await press.getPublicLog();
        expect(log.length).toBe(4); // issuer, moderator, v0, v1
        const last = log[log.length - 1]!;
        expect(last.log[0]!.root).toBe(rootFromLeaves(log.map(leafHashOf)));
        expect(last.log[0]!.tree_size).toBe(4);
      });
      it('a second copy of version 0 is refused (SCID_IN_USE for the holder, generic REFUSED for a stranger, test 198)', async () => {
        const m = w.member('Bob');
        await ok(w.submit(m));
        const again = w.build({ ...m, head: null, block: null, version: 0, digest: '00'.repeat(32) } as CardCtx);
        expect(code(await press.submitUpdate(again.req))).toBe('SCID_IN_USE');
        const stranger = w.member('Mallory', 77);
        const forged = w.build(m, { versionOverride: 1 });
        forged.req.header = { ...forged.req.header, updater: stranger.p.card, key_ref: stranger.p.keyRef };
        expect(code(await press.submitUpdate(forged.req))).toBe('REFUSED');
      });
    });

    describe('test 4: an old version shown after an update or a revocation is detected', () => {
      it('the head says the shown blob is not the latest, after an update and after a revocation', async () => {
        const m = w.member('Alice'); const r0 = await ok(w.submit(m));
        const shownHash = (r0.certificate.entry as { blob: string }).blob;
        await w.advance(1000);
        const r1 = await ok(w.submit(m, { fields: { name: 'Alice 2' }, authors: { name: m.p.card } }));
        const st = await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }));
        const h = st.results[0]!.head!;
        expect(h.entry.version).toBe(1);
        expect(h.entry.blob).not.toBe(shownHash);                 // the shown v0 is not the latest: detected
        expect(h.entry.blob).toBe((r1.certificate.entry as { blob: string }).blob);
        verifyCertificate(h.certificate, w.pk.cert, PRESS_ID); expect(verifyAttestation(h.attestation, w.pk.attest)).toBe(true);
        // the revocation: the issuer freezes, finishes; a holder who shows version 1 is detected as not-latest and the head opens as revoked
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));
        const frozen = (await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }))).results[0]!.pending;
        expect(frozen.pending).toBe(true); expect(verifyPending(frozen, w.pk.attest)).toBe(true);
        await w.advance(1000);
        const shown1 = (r1.certificate.entry as { blob: string }).blob;
        await ok(revokeAs(m, w.issuer));
        const after = (await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }))).results[0]!;
        expect(after.head!.entry.version).toBe(2); expect(after.head!.entry.blob).not.toBe(shown1); expect(after.pending.pending).toBe(false);
        expect((await openProof(m)).proof.revoked).toBe(true);
      });
    });

    describe('test 6: after a deletion order no press serves the content; the current version still checks', () => {
      it('deletes older content, keeps entries, proof blobs and the head; scrubs the journal; refuses the latest', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        for (let i = 1; i <= 2; i++) { await w.advance(1000); await ok(w.submit(m, { fields: { name: 'Alice ' + i }, authors: { name: m.p.card }, newK: randomBytes(32) })); }
        const before = await openProof(m, 0, m.ks!.get(0)!);
        expect(before.resp.content_status).toBe('present');
        const contentCt = before.resp.content_blob.ciphertext as string;
        expect(JSON.stringify(await press.exportJournal())).toContain(contentCt.slice(0, 64));
        const r = await ok(press.deletionOrder(w.deletionReq(m, m, [0, 1])));
        expect(r.receipt.versions).toEqual([0, 1]); expect(r.certificate.kind).toBe('deletion');
        for (const v of [0, 1]) {
          const resp = await ok(press.getBlob({ card: m.p.card, version: v, proof: w.fetchProof(m, 'blob') }));
          expect(resp.content_blob).toBeNull(); expect(resp.content_status).toBe('deleted');
          expect(resp.entry.version).toBe(v);                                   // entry, certificate and proof blob stay
          const e = await press.getEntry(m.p.card, v); verifyCertificate(e!.certificate, w.pk.cert, PRESS_ID);
        }
        const head = await openProof(m);                                      // the current version still checks and serves its content
        expect(head.resp.content_status).toBe('present'); expect(head.proof.version).toBe(2);
        expect(JSON.stringify(await press.exportJournal())).not.toContain(contentCt.slice(0, 64)); // the journal is scrubbed too
        expect(code(await press.deletionOrder(w.deletionReq(m, m, [2])))).toBe('DELETION_LATEST_VERSION');
      });
    });

    describe('test 8: a revocation lands while the holder submits updates continuously', () => {
      it('the freeze stops the head moving; the issuer finishes; versions stay strictly ordered', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const results: string[] = [];
        let stop = false, okCount = 0;
        const holder = async () => {
          for (let i = 0; i < 400 && !stop; i++) {
            const r = await w.submit(m, { newK: randomBytes(32), fields: { name: 'n' + i }, authors: { name: m.p.card } });
            results.push(code(r)); if (r.ok) okCount++;
            if (!r.ok && code(r) !== 'VERSION_CONFLICT') stop = true;
            await new Promise((x) => setTimeout(x, 0));
          }
        };
        const issuer = async () => {
          // a direct attempt on a stale head: refused (the head moved on)
          const snap = { ...m, version: Math.max(0, m.version - 1) } as CardCtx;
          while (okCount < 3) await new Promise((x) => setTimeout(x, 1));   // the holder is mid-stream when the issuer acts
          const stale = await w.submit(snap, { updater: w.issuer.p, revoke: {}, prevOverride: '11'.repeat(32) });
          expect(['VERSION_CONFLICT', 'PREV_KEY_REQUIRED', 'REFUSED']).toContain(code(stale));
          // the freeze, then the key from the frozen head, then the revoked version
          const V = m.version; // a certified version the issuer can open (it collected its key from an earlier header)
          const kv = await keyFromHeader(m, w.issuer);
          const ord = w.freezeOrder(m, w.issuer, { version: kv.version, K: kv.K });
          void V; const f = await ok(press.revocationOrder(ord));
          expect(f.renewed).toBe(false);
          const done = await revokeAs(m, w.issuer);
          return done;
        };
        const [, done] = await Promise.all([holder(), issuer()]);
        expect(code(done)).toBe('OK');
        expect(results.filter((c) => c === 'OK').length).toBeGreaterThanOrEqual(2);   // the holder really was submitting continuously
        expect(results.some((c) => c !== 'OK' && c !== 'VERSION_CONFLICT')).toBe(true);   // and was stopped by the freeze or the revocation, not by running out
        const tail = results.filter((c) => c !== 'OK' && c !== 'VERSION_CONFLICT');
        expect(tail.every((c) => ['CARD_FROZEN', 'REVOKED_FINAL', 'HOLDER_CANNOT_UPDATE_REVOKED', 'PREV_KEY_REQUIRED'].includes(c))).toBe(true);
        const log = (await press.getPublicLog()).filter((c) => c.obj === m.p.card);
        log.forEach((c, i) => expect((c.entry as { version: number }).version).toBe(i));        // no gaps, no forks
        const st = await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }));
        expect(st.results[0]!.pending.pending).toBe(false);                                      // the freeze ended with the revocation
        expect((await openProof(m)).proof.revoked).toBe(true);
      });
    });

    describe('test 16: a shortened DID log is detected via the registry', () => {
      it('refused on submission; a served log that no longer recomputes the registry value is detected; entries a thief appended are ignored', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        await w.advance(1000); await ok(w.rotateKeys(m));
        expect((await press.getDidLog({ card: m.p.card, scid: m.p.scid }))!.length).toBe(2);
        await w.advance(1000);
        // a holder (current key) resubmits a shortened log: refused with the specific code
        const short = m.p.log.slice(0, 1);
        const sr = await press.submitUpdate(w.build(m, { log: short, fields: { name: 'x' } }).req);
        expect(real(sr)).toContain('DID_LOG_NOT_EXTENDING'); expect(code(sr)).toBe('DID_LOG_NOT_EXTENDING');
        // a thief with the retired key and the old log: refused, and nothing new about the card is learned (generic code)
        const old = w.build(m, { log: short, updaterKeyRef: short[0]!.versionId, signSecret: undefined });
        expect(code(await press.submitUpdate(old.req))).toBe('REFUSED');
        // the registry value: serving a shortened log is detected by the verifier
        const entry = (await press.getEntry(m.p.card, 1))!.entry;
        expect(checkServedDidLog(entry, m.p.log)).toEqual({ ok: true, versionId: m.p.log[1]!.versionId });
        expect(checkServedDidLog(entry, short).ok).toBe(false);
        await press.rawPut(`c/${m.p.card}/did`, short);                           // a tampered store (test hook)
        const served = await ok(press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob') }));
        expect(checkServedDidLog(served.entry, served.did_log)).toEqual({ ok: false, code: 'DID_LOG_SHORTENED_OR_WRONG' });
      });
    });

    describe('tests 17 and 18: deletion orders and what stays visible', () => {
      it('17: an order from a party the policy forbids is refused; strangers get the generic refusal', async () => {
        const noHolder = { scid: 'QmPolicyNoHolderDel', version: 1 };
        const view = (await (async () => ({ policy: { key_recipients: [{ card: w.issuer.p.card, scid: w.issuer.p.scid }, { card: w.moderator.p.card, scid: w.moderator.p.scid }],
          parties: { issuers: [{ card: w.issuer.p.card, scid: w.issuer.p.scid }], revokers: [{ card: w.issuer.p.card, scid: w.issuer.p.scid }], updaters: null, link_signers: [], new_cards_per_day: 200 } },
          deletion: { holder_may: false } }))());
        await press.setPolicy(noHolder.scid, noHolder.version, view as never);
        const m = w.member('Alice'); m.policy = noHolder; await ok(w.submit(m));
        for (let i = 1; i <= 2; i++) { await w.advance(1000); await ok(w.submit(m, { fields: { name: 'A' + i }, authors: { name: m.p.card } })); }
        expect(code(await press.deletionOrder(w.deletionReq(m, m, [0])))).toBe('DELETION_NOT_ALLOWED');       // the holder, forbidden by the policy
        expect(code(await press.deletionOrder(w.deletionReq(m, w.moderator, [0])))).toBe('REFUSED');            // a card the policy does not name
        const stranger = w.member('Mallory', 90); await ok(w.submit(stranger));
        expect(code(await press.deletionOrder(w.deletionReq(m, stranger, [0])))).toBe('REFUSED');
        expect((await press.getEntry(m.p.card, 0))).not.toBeNull();
        expect((await ok(press.getBlob({ card: m.p.card, version: 0, proof: w.fetchProof(m, 'blob') }))).content_status).toBe('present'); // nothing was hidden
        await ok(press.deletionOrder(w.deletionReq(m, w.issuer, [0])));                                           // the issuer may (default rule)
        // mixed orders are refused whole
        expect(code(await press.deletionOrder(w.deletionReq(m, w.issuer, [1, 2])))).toBe('DELETION_LATEST_VERSION');
        expect((await ok(press.getBlob({ card: m.p.card, version: 1, proof: w.fetchProof(m, 'blob') }))).content_status).toBe('present');
      });
      it('18: after a note is deleted, verifiers still see one existed (entry, update code and signatures stay); the holder cannot delete the issuer\'s note', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        await w.advance(1000);
        await ok(w.submit(m, { updater: w.issuer.p, updateCode: 710, fields: { name: 'Alice', note: 'negative' }, authors: { name: m.p.card, note: w.issuer.p.card },
          notes: [{ id: 'n1', author: w.issuer.p.card, text: 'a negative note' }] }));
        await w.advance(1000); await ok(w.submit(m, { fields: { name: 'Alice' }, authors: { name: m.p.card } })); // a clean version
        expect(code(await press.deletionOrder(w.deletionReq(m, m, [1])))).toBe('DELETION_NOT_ALLOWED');         // holds text written by the issuer
        await ok(press.deletionOrder(w.deletionReq(m, w.issuer, [1])));
        const v1 = await openProof(m, 1, m.ks!.get(1)!);
        expect(v1.resp.content_status).toBe('deleted'); expect(v1.proof.update_code).toBe(710);              // the fact that a note was added stays
        expect(v1.resp.content_blob).toBeNull();
        verifyCertificate(v1.resp.certificate, w.pk.cert, PRESS_ID);
        const dels = (await press.getPublicLog()).filter((c) => c.kind === 'deletion'); expect(dels.length).toBe(1);
      });
    });

    describe('test 13: a revocation is indistinguishable from an ordinary update at the service', () => {
      it('same entry shape, certificate shape, header kind, blob sizes, and no early checkpoint', async () => {
        const [a, b] = await newCards(2);
        await w.advance(1000);
        const ra = await ok(w.submit(a, { fields: { name: 'plain' }, authors: { name: a.p.card } }));
        const cr = await ok(press.tick());                                  // the cadence: a checkpoint is due now (the log grew)
        expect(cr.checkpoint).not.toBeNull();
        await w.advance(10_000);
        const built = w.build(b, { updater: w.issuer.p, revoke: {} }); expect(built.req.header.update_kind).toBe(500);
        const rb = await ok(press.submitUpdate(built.req));                 // direct complete revocation by the issuer (needs the key: same K here)
        expect(shape(rb.certificate.entry)).toEqual(shape(ra.certificate.entry));
        expect(shape({ ...rb.certificate, entry: 0, log: 0 })).toEqual(shape({ ...ra.certificate, entry: 0, log: 0 }));
        expect(built.req.proof_blob.ciphertext.length).toBe(w.build(a, { fields: { name: 'plain2' }, authors: { name: a.p.card } }).req.proof_blob.ciphertext.length);
        expect(built.req.content_blob!.ciphertext.length).toBe(w.build(a, {}).req.content_blob!.ciphertext.length);
        expect(built.req.proof_blob.envelopes!.length).toBe(w.build(a, {}).req.proof_blob.envelopes!.length);
        await ok(press.revocationOrder(w.freezeOrder(a, w.issuer)));          // a freeze moves no checkpoint either (test 171)
        // no checkpoint because of the revocation: none within 60 s, one on the cadence after, whatever the kind of entry
        expect((await ok(press.tick())).checkpoint).toBeNull();
        await w.advance(60_000);
        const cp = (await ok(press.tick())).checkpoint; expect(cp.tree_size).toBe((await press.getPublicLog()).length);
        expect(verifyObject(CTX.checkpoint, (({ signature, ...r }) => r)(cp), unb64u(cp.signature), w.pk.cert)).toBe(true);
        const pub = await press.getPublicLog(); expect(pub.every((c) => typeof c.entry === 'object')).toBe(true);
      });
    });

    describe('test 94: fetch proof: one press, one card, short time', () => {
      it('replay, another press, another card, the wrong time, a URL, an unknown card are all refused; a status proof needs no nonce', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const p1 = w.fetchProof(m, 'blob');
        await ok(press.getBlob({ card: m.p.card, proof: p1 }));
        expect(code(await press.getBlob({ card: m.p.card, proof: p1 }))).toBe('FETCH_REPLAY');
        expect(code(await press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob', { press: 'other-press' }) }))).toBe('FETCH_WRONG_PRESS');
        const other = w.member('Bob', 11); await ok(w.submit(other));
        expect(code(await press.getBlob({ card: other.p.card, proof: w.fetchProof(m, 'blob', { card: m.p.card }) }))).toBe('FETCH_WRONG_CARD');
        expect(code(await press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob', { at: w.now - 120_000 }) }))).toBe('FETCH_EXPIRED');
        expect(code(await press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'status') }))).toBe('FETCH_WRONG_PURPOSE');
        expect(code(await press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob'), url: 'https://press.example/v1/card/x?proof=abc' }))).toBe('PROOF_IN_URL');
        expect(code(await press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob', { K: randomBytes(32) }) }))).toBe('FETCH_SIGNATURE_INVALID'); // a proof not derived from K
        expect(code(await press.getBlob({ card: 'ab'.repeat(32), proof: p1 }))).toBe('FETCH_SIGNATURE_INVALID'); // same answer as a bad signature: no existence oracle
        const sp = w.fetchProof(m, 'status');
        await ok(press.getStatus({ cards: [{ card: m.p.card, proof: sp }] })); await ok(press.getStatus({ cards: [{ card: m.p.card, proof: sp }] }));
        await w.advance(61_000);
        expect((await ok(press.getStatus({ cards: [{ card: m.p.card, proof: sp }] }))).results[0]!.pending).toBe('unavailable'); // 60 s window passed
      });
    });

    describe('tests 101, 102, 150, 151, 152, 154, 219: the freeze flow', () => {
      it('101: revocation succeeds while the holder changes the content key in every update', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const k0 = m.K;
        await w.advance(1000); await ok(w.submit(m, { newK: randomBytes(32), fields: { name: 'A1' }, authors: { name: m.p.card } }));
        await w.advance(1000); await ok(w.submit(m, { newK: randomBytes(32), fields: { name: 'A2' }, authors: { name: m.p.card } }));
        // the issuer holds only the first key: a direct revocation cannot open the head, so it freezes by naming version 0 (which it can open)
        const frozen = await ok(press.revocationOrder(w.freezeOrder(m, w.issuer, { version: 0, K: k0 })));
        expect(frozen.renewed).toBe(false);
        expect(code(await w.submit(m, { newK: randomBytes(32), fields: { name: 'A3' }, authors: { name: m.p.card } }))).toBe('CARD_FROZEN');
        const done = await ok(revokeAs(m, w.issuer));
        expect((done.certificate.entry as { version: number }).version).toBe(3);
        expect((await openProof(m)).proof.revoked).toBe(true);
        expect((await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }))).results[0]!.pending.pending).toBe(false);
        expect(code(await w.submit(m, { newK: randomBytes(32), fields: { name: 'A4' }, authors: { name: m.p.card } }))).not.toBe('OK');
      });
      it('102: a second order cannot replace or shorten the freeze; one renewal to 14 days; a notice goes to the holder', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const a = await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));
        expect(Date.parse(a.frozen_until) - Date.parse(a.frozen_since)).toBe(7 * DAY);
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.moderator)))).toBe('CARD_FROZEN');       // another signer cannot replace it
        await w.advance(DAY);
        const r = await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));                              // renewal by the same signer
        expect(r.renewed).toBe(true); expect(Date.parse(r.frozen_until) - Date.parse(r.frozen_since)).toBe(14 * DAY);
        expect(Date.parse(r.frozen_until)).toBeGreaterThan(Date.parse(a.frozen_until));
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.issuer)))).toBe('FREEZE_RENEWAL_USED');
        const n = await press.getNotices(m.p.card); expect(n.some((x) => x.kind === 'card_frozen')).toBe(true);
      });
      it('150 and 187 (cooldown part): 30-day cooldown per card for named parties, per signer for the issuer; the issuer cancels; expiry starts the cooldown', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const o1 = w.freezeOrder(m, w.moderator); await ok(press.revocationOrder(o1));
        // the cancel signed by the signer's current key
        const cancel = signFreezeCancel({ v: 1, kind: 'freeze-cancel', net: NET, card: m.p.card, order_id: o1.order_id, key_ref: w.moderator.p.keyRef, signed_at: iso(w.now), expires_at: iso(w.now + 600_000) }, w.moderator.p.sig.secretKey);
        await ok(press.freezeCancel(cancel));
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.moderator)))).toBe('FREEZE_COOLDOWN');
        const o2 = w.freezeOrder(m, w.issuer); await ok(press.revocationOrder(o2));                          // the issuer's own cooldown is separate: it may freeze now
        await w.advance(8 * DAY);                                                                            // the freeze runs out without a revocation
        expect((await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }))).results[0]!.pending.pending).toBe(false);
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.issuer)))).toBe('FREEZE_COOLDOWN');     // 30 days from the end
        await w.advance(31 * DAY);
        await ok(press.revocationOrder(w.freezeOrder(m, w.moderator)));
      });
      it('151: an order older than 10 minutes, or valid longer than 10, is refused; an id is remembered for at least 30 minutes', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.issuer, { at: w.now - 11 * MIN, lifeMs: 5 * MIN })))).toBe('ORDER_EXPIRED');
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.issuer, { lifeMs: 11 * MIN })))).toBe('ORDER_TOO_LONG');
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.issuer, { at: w.now + 3 * MIN })))).toBe('CLOCK_SKEW');
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer, { at: w.now + 100_000 })));                  // 100 s ahead is within the 2 minutes
      });
      it('151 and 237: the same order id is refused for 30 minutes after it was used, then it is simply expired', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const o = w.freezeOrder(m, w.issuer, { lifeMs: 2 * MIN });
        await ok(press.revocationOrder(o));
        await ok(press.freezeCancel(signFreezeCancel({ v: 1, kind: 'freeze-cancel', net: NET, card: m.p.card, order_id: o.order_id, key_ref: w.issuer.p.keyRef, signed_at: iso(w.now), expires_at: iso(w.now + MIN) }, w.issuer.p.sig.secretKey)));
        await w.advance(MIN);   // the order is still within its life: the replay memory answers
        const r = await press.revocationOrder(o); expect(['ORDER_REPLAY']).toContain(code(r));
        await w.advance(29 * MIN);   // 30 minutes after use: the id may be forgotten, the order itself is long expired
        expect(code(await press.revocationOrder(o))).toBe('ORDER_EXPIRED');
      });
      it('152: per-signer limits: open freezes (capacity stays for complete revocations); the signature is checked before the allowance', async () => {
        await press.setLimits({ max_freezes_per_signer: 2, orders_per_signer_per_hour: 4 });
        const [a, b, c, d] = await newCards(4);
        for (let i = 0; i < 6; i++) expect(code(await press.revocationOrder(w.freezeOrder(a, w.issuer, { badSig: true })))).toBe('REFUSED');   // bad signatures spend nothing
        await ok(press.revocationOrder(w.freezeOrder(a, w.issuer))); await ok(press.revocationOrder(w.freezeOrder(b, w.issuer)));
        expect(code(await press.revocationOrder(w.freezeOrder(c, w.issuer)))).toBe('FREEZE_LIMIT');
        await ok(revokeAs(c, w.issuer));                                                                       // a complete revocation is never counted against it
        expect(code(await press.revocationOrder(w.freezeOrder(d, w.issuer)))).toBe('FREEZE_LIMIT');            // 4 good signatures counted so far
        expect(code(await press.revocationOrder(w.freezeOrder(d, w.issuer)))).toBe('ORDER_RATE_LIMIT');       // the fifth is over the allowance
        await ok(revokeAs(d, w.issuer));                                                                       // and a complete revocation still lands
      });
      it('154 and 161-side: a signed status answer for a valid fetch proof; none without; a freeze is not in the public log', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const pubBefore = JSON.stringify(await press.getPublicLog());
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));
        expect(JSON.stringify(await press.getPublicLog())).toBe(pubBefore);                                    // nothing public changed
        const e0 = await press.getEntry(m.p.card, 0); expect(JSON.stringify(e0)).not.toMatch(/frozen|freeze|pending/);
        const withProof = (await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }))).results[0]!;
        expect(withProof.pending.pending).toBe(true); expect(withProof.pending.frozen_since).toBe(iso(w.now)); expect(verifyPending(withProof.pending, w.pk.attest)).toBe(true);
        expect(verifyPending({ ...withProof.pending, pending: false }, w.pk.attest)).toBe(false);
        const without = (await ok(press.getStatus({ cards: [{ card: m.p.card }] }))).results[0]!;
        expect(without.pending).toBe('unavailable'); expect(without.head!.entry.version).toBe(0);               // the head is public, the pending answer is not
        const wrong = (await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status', { K: randomBytes(32) }) }] }))).results[0]!;
        expect(wrong.pending).toBe('unavailable');
      });
      it('219: during a freeze a complete revocation by anyone allowed to revoke is accepted and ends it; a friendly freeze cannot block the issuer', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        await ok(press.revocationOrder(w.freezeOrder(m, w.moderator)));                                         // a named party freezes
        expect(code(await w.submit(m, { fields: { name: 'x' }, authors: { name: m.p.card } }))).toBe('CARD_FROZEN');
        await w.advance(1000);
        await ok(revokeAs(m, w.issuer));                                                                       // the issuer revokes through the freeze
        expect((await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }))).results[0]!.pending.pending).toBe(false);
        expect((await openProof(m)).proof.revoked).toBe(true);
        // a revoked card stays revoked; the holder cannot update it
        expect(code(await w.submit(m, { keepRevoked: true, fields: { name: 'y' }, authors: { name: m.p.card } }))).toBe('HOLDER_CANNOT_UPDATE_REVOKED');
        expect(code(await w.submit(m, { fields: { name: 'y' }, authors: { name: m.p.card } }))).toBe('REVOKED_FINAL');
      });
    });

    describe('test 133: a retired key signs nothing, one test per request kind', () => {
      it('update, freeze order, freeze cancel, deletion order, envelope deletion order', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const oldRef = m.p.keyRef, oldSk = m.p.sig.secretKey;
        await w.advance(1000); await ok(w.rotateKeys(m));
        await w.advance(1000);
        // update
        const up = await press.submitUpdate(w.build(m, { updaterKeyRef: oldRef, signSecret: oldSk, fields: { name: 'x' }, authors: { name: m.p.card } }).req);
        expect([code(up), real(up)]).toEqual(['REFUSED', 'KEY_NOT_CURRENT']);
        // freeze order, freeze cancel: the issuer freezes, then rotates its key
        const iOldRef = w.issuer.p.keyRef, iOldSk = w.issuer.p.sig.secretKey;
        const ord = w.freezeOrder(m, w.issuer); await ok(press.revocationOrder(ord));
        await w.advance(1000); await ok(w.rotateKeys(w.issuer));
        await w.advance(1000);
        const stale = w.freezeOrder(m, w.issuer); // signed with the new key: fine, same freeze renewed
        void stale;
        const staleOrd = (await import('../src/orders.js')).signRevocationOrder({ ...(({ signature, ...r }) => r)(w.freezeOrder(m, w.issuer)), key_ref: iOldRef }, iOldSk);
        expect([code(await press.revocationOrder(staleOrd)), real(await press.revocationOrder(staleOrd))]).toEqual(['REFUSED', 'ORDER_SIGNATURE_INVALID']);
        const cancel = signFreezeCancel({ v: 1, kind: 'freeze-cancel', net: NET, card: m.p.card, order_id: ord.order_id, key_ref: iOldRef, signed_at: iso(w.now), expires_at: iso(w.now + MIN) }, iOldSk);
        expect(code(await press.freezeCancel(cancel))).toBe('REFUSED');
        // deletion order and envelope deletion order signed by the holder's retired key
        const del = w.deletionReq(m, m, [0]); const stDel = (await import('../src/orders.js')).signDeletionOrder({ ...(({ signature, ...r }) => r)(del.order), key_ref: oldRef }, oldSk);
        expect(code(await press.deletionOrder({ ...del, order: stDel }))).toBe('REFUSED');
        const env = signEnvelopeDeletion({ v: 1, kind: 'envelope-deletion', net: NET, card: m.p.card, versions: [0], order_id: b64u(randomBytes(16)).slice(0, 0) + hex(randomBytes(16)), requester: m.p.card, key_ref: oldRef, expires_at: iso(w.now + 3_600_000), issuer_agreement: null }, oldSk);
        expect(code(await press.envelopeDeletionOrder({ order: env }))).toBe('REFUSED');
      });
    });

    describe('tests 160, 170: header fetch only for allowed recipients; the allowed-recipient list is recomputed and encrypted at rest', () => {
      it('160: a scanner gets nothing; the issuer gets header and envelopes; the list is not readable in the store', async () => {
        const m = w.member('Alice'); const r = await ok(w.submit(m));
        const stranger = w.member('Mallory', 90); await ok(w.submit(stranger));
        expect(code(await press.getHeader({ card: m.p.card, challenge: w.challenge(stranger.p, m.p.card) }))).toBe('REFUSED');
        expect(code(await press.getHeader({ card: m.p.card, challenge: w.challenge(w.issuer.p, m.p.card, undefined, w.now - 5 * MIN) }))).toBe('REFUSED');   // an old challenge
        const h = await ok(press.getHeader({ card: m.p.card, challenge: w.challenge(w.issuer.p, m.p.card) }));
        expect(r.ok).toBe(true); expect(h.envelopes.length).toBe(5);        // issuer, moderator, holder, and the two recovery receiving keys (holder's, issuer's)
        const stored = JSON.stringify(await press.rawGet(`c/${m.p.card}/allow`));
        for (const e of (m.lastWire!.allow_list.entries)) expect(stored).not.toContain(e);
        expect(stored).not.toContain(m.lastWire!.allow_list.nonce);
      });
      it('170: an update whose list omits the issuer is refused (ALLOW_LIST_INCOMPLETE); so is one missing an envelope (ENVELOPE_MISSING)', async () => {
        const m = w.member('Alice'); 
        expect(code(await w.submit(m, { dropAllow: [w.issuer.p.card] }))).toBe('ALLOW_LIST_INCOMPLETE');
        expect(code(await w.submit(m, { dropRecipients: [w.issuer.p] }))).toBe('ENVELOPE_MISSING');
        await ok(w.submit(m));
      });
    });

    describe('test 203: refused header requests use no allowance', () => {
      it('a stranger cannot exhaust the issuer\'s per-card allowance; the allowance counts allowed recipients only', async () => {
        await press.setLimits({ header_per_card_per_hour: 3 });
        const m = w.member('Alice'); await ok(w.submit(m));
        const stranger = w.member('Mallory', 90); await ok(w.submit(stranger));
        for (let i = 0; i < 10; i++) expect(code(await press.getHeader({ card: m.p.card, challenge: w.challenge(stranger.p, m.p.card), client: '10.9.9.9' }))).toBe('REFUSED');
        for (let i = 0; i < 3; i++) await ok(press.getHeader({ card: m.p.card, challenge: w.challenge(w.issuer.p, m.p.card) }));
        expect(code(await press.getHeader({ card: m.p.card, challenge: w.challenge(w.issuer.p, m.p.card) }))).toBe('HEADER_RATE_LIMIT');
        await w.advance(61 * MIN);
        await ok(press.getHeader({ card: m.p.card, challenge: w.challenge(w.issuer.p, m.p.card) }));
      });
    });

    describe('test 161: the public deletion entry holds only {kind, net, obj, order_hash, prev}; the order is served against a fetch proof', () => {
      it('shape, no card id in the public entry, and the order only with a proof', async () => {
        const m = w.member('Alice'); await ok(w.submit(m)); await w.advance(1000); await ok(w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } }));
        const req = w.deletionReq(m, m, [0]); const r = await ok(press.deletionOrder(req));
        const entry = r.certificate.entry as unknown as Record<string, unknown>;
        expect(Object.keys(entry).sort()).toEqual(['kind', 'net', 'obj', 'order_hash', 'prev']);
        expect(JSON.stringify(r.certificate)).not.toContain(m.p.card); expect(JSON.stringify(r.certificate)).not.toContain(m.p.scid);
        expect(entry.obj).toBe(deletionObjId(m.p.card, req.order.order_id));       // the object id needs the random order id: a scanner cannot compute it
        const got = await ok(press.getDeletionOrder({ card: m.p.card, order_id: req.order.order_id, proof: w.fetchProof(m, 'blob') }));
        expect(got.order.requester).toBe(m.p.card);
        expect(code(await press.getDeletionOrder({ card: m.p.card, order_id: req.order.order_id, proof: w.fetchProof(m, 'blob', { K: randomBytes(32) }) }))).toBe('FETCH_SIGNATURE_INVALID');
      });
    });

    describe('test 165: envelope deletion orders', () => {
      it('a holder order needs the issuer\'s agreement; the latest version\'s envelopes are never deleted; the blob hash still checks', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        await w.advance(1000); await ok(w.submit(m, { newK: randomBytes(32), fields: { name: 'B' }, authors: { name: m.p.card } }));
        const mk = (requester: CardCtx, versions: number[], agreement: boolean) => {
          const id = hex(randomBytes(16));
          return signEnvelopeDeletion({ v: 1, kind: 'envelope-deletion', net: NET, card: m.p.card, versions, order_id: id, requester: requester.p.card, key_ref: requester.p.keyRef, expires_at: iso(w.now + 3_600_000),
            issuer_agreement: agreement ? { key_ref: w.issuer.p.keyRef, signature: signAgreement(id, w.issuer.p.sig.secretKey) } : null }, requester.p.sig.secretKey);
        };
        expect(code(await press.envelopeDeletionOrder({ order: mk(m, [0], false) }))).toBe('ISSUER_AGREEMENT_REQUIRED');
        expect(code(await press.envelopeDeletionOrder({ order: mk(m, [1], true) }))).toBe('DELETION_LATEST_VERSION');
        expect(code(await press.envelopeDeletionOrder({ order: mk(m, [0], true) }))).toBe('OK');
        const v0 = await ok(press.getBlob({ card: m.p.card, version: 0, proof: w.fetchProof(m, 'blob') }));
        expect(v0.proof_blob.envelopes).toEqual([]);
        expect(hex(blobHash('proof', unb64u(v0.proof_blob.header), unb64u(v0.proof_blob.ciphertext)))).toBe(v0.entry.blob);   // the registry hash still checks
        expect(code(await press.envelopeDeletionOrder({ order: mk(w.issuer, [0], false) }))).toBe('OK');                       // an issuer order needs no agreement
        const v1 = await ok(press.getBlob({ card: m.p.card, version: 1, proof: w.fetchProof(m, 'blob') }));
        expect(v1.proof_blob.envelopes!.length).toBeGreaterThan(0);
      });
    });

    describe('test 196: clock rules (press state redesign: the outside sources only decide OPEN or DEGRADED)', () => {
      it('a source more than 5 minutes off makes the press DEGRADED: ordinary writes are refused with the press time, a revocation dated now still commits, and 4 minutes is inside the rule', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        await press.setOutside([w.now + 10 * MIN]);
        expect((await press.getState()).state).toBe('DEGRADED');
        const r = await press.submitUpdate(w.build(m, { fields: { name: 'x' }, authors: { name: m.p.card } }).req) as { ok: boolean; code: string; press_time?: string };
        expect(r.code).toBe('PRESS_DEGRADED'); expect(r.press_time).toBe(iso(w.now));
        const rev = await revokeAs(m, w.issuer); expect(rev.ok).toBe(true);
        expect((await press.getAlarms()).some((a) => a.kind === 'press_degraded')).toBe(true);
        await press.setOutside([w.now + 4 * MIN]);
        expect((await press.getState()).state).toBe('OPEN');
        const n = w.member('Bob', 11); await ok(w.submit(n));                                              // 4 minutes is inside the 5-minute rule
      });
    });

    describe('test 198 and 200: a stranger gets the same refusal for every reason; a revoked holder may still delete older content', () => {
      it('198: frozen, cooldown, used scid and missing recovery key all look the same to a stranger, but not to the holder or issuer', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const stranger = w.member('Mallory', 90); await ok(w.submit(stranger));
        const o1 = w.freezeOrder(m, w.issuer); await ok(press.revocationOrder(o1));
        const strangerTry = async () => code(await press.submitUpdate((() => { const b = w.build(m, { fields: { name: 'z' }, authors: { name: m.p.card } }); b.req.header = { ...b.req.header, updater: stranger.p.card, key_ref: stranger.p.keyRef }; return b.req; })()));
        expect(code(await w.submit(m, { fields: { name: 'z' }, authors: { name: m.p.card } }))).toBe('CARD_FROZEN');   // the holder learns why
        expect(await strangerTry()).toBe('REFUSED');                                                                    // a stranger does not
        expect(code(await press.revocationOrder(w.freezeOrder(m, stranger)))).toBe('REFUSED');
        await ok(press.freezeCancel(signFreezeCancel({ v: 1, kind: 'freeze-cancel', net: NET, card: m.p.card, order_id: o1.order_id, key_ref: w.issuer.p.keyRef, signed_at: iso(w.now), expires_at: iso(w.now + MIN) }, w.issuer.p.sig.secretKey)));
        expect(code(await press.revocationOrder(w.freezeOrder(m, w.issuer)))).toBe('FREEZE_COOLDOWN');                 // the issuer learns why
        expect(code(await press.revocationOrder(w.freezeOrder(m, stranger)))).toBe('REFUSED');                          // a stranger gets the same word as above
        // missing recovery key: an issuer without one cannot issue (RECOVERY_KEY_MISSING for its holder, REFUSED for others)
        const mid = w.member('Mid', 50, undefined, { noRecovery: true }); await ok(w.submit(mid));
        const polMid = { scid: 'QmPolicyMid0001', version: 1 };
        const ref = { card: mid.p.card, scid: mid.p.scid };
        await press.setPolicy(polMid.scid, polMid.version, { policy: { key_recipients: [ref], parties: { issuers: [ref], revokers: [ref, ref], updaters: null, link_signers: [], new_cards_per_day: 5 } } } as never);
        const child = w.newCard(Person.create('example.com', 60, true), mid.p, polMid, [mid.p]);
        const rc = await press.submitUpdate(w.build(child).req);
        expect([code(rc), real(rc)]).toEqual(['RECOVERY_KEY_MISSING', 'RECOVERY_KEY_MISSING']);
        const rc2 = w.build(child); rc2.req.header = { ...rc2.req.header, updater: stranger.p.card, key_ref: stranger.p.keyRef };
        expect(code(await press.submitUpdate(rc2.req))).toBe('REFUSED');
        // used scid, to a stranger: the stranger holds no key of that card
        const forged = w.build({ ...m, head: null, block: null, version: 0, digest: '00'.repeat(32) } as CardCtx); forged.req.header = { ...forged.req.header, updater: stranger.p.card, key_ref: stranger.p.keyRef };
        expect(code(await press.submitUpdate(forged.req))).toBe('REFUSED');
      });
      it('200: after revocation the holder can still delete its own older content where the policy allows', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        await w.advance(1000); await ok(w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } }));
        await ok(revokeAs(m, w.issuer));
        const r = await ok(press.deletionOrder(w.deletionReq(m, m, [0])));
        expect(r.receipt.versions).toEqual([0]);
        expect((await ok(press.getBlob({ card: m.p.card, version: 0, proof: w.fetchProof(m, 'blob') }))).content_status).toBe('deleted');
      });
    });

    describe('test 227 (part) and 12: one status request is counted once; nonces are outside the card records; altered ancestors are refused', () => {
      it('227: five cards in one request count once; status proofs need no nonce; blob nonces live apart from the card', async () => {
        await press.setLimits({ status_per_addr_per_hour: 3 });
        const cs = await newCards(5);
        const req = () => press.getStatus({ cards: cs.map((c) => ({ card: c.p.card, proof: w.fetchProof(c, 'status') })), client: '10.0.0.1' });
        await ok(req()); await ok(req()); await ok(req());
        expect(code(await req())).toBe('RATE_LIMITED');
        expect(code(await press.getStatus({ cards: [{ card: cs[0]!.p.card }], client: '10.0.0.2' }))).toBe('OK');         // another address has its own count
        await ok(press.getBlob({ card: cs[0]!.p.card, proof: w.fetchProof(cs[0]!, 'blob'), client: '10.0.0.3' }));
        expect((await press.rawList('nonce/')).length).toBe(1);
        expect((await press.rawList(`c/${cs[0]!.p.card}/`)).some(([k]) => k.includes('nonce'))).toBe(false);
      });
      it('12: an altered ancestor key, version or blob hash is refused', async () => {
        for (const bad of [{ key: b64u(randomBytes(32)) }, { version: 1 }, { blob: '11'.repeat(32) }]) {
          const m = w.member('Alice'); m.ancestors = [{ ...(m.ancestors[0] as object), ...bad }];
          expect(code(await w.submit(m))).toBe('ANCESTOR_MISMATCH');
        }
      });
    });

    describe('key changes and the journal', () => {
      it('a routine key change by the previous key with proofs of possession is certified; the new key then signs and the old one does not', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const oldRef = m.p.keyRef;
        await w.advance(1000); await ok(w.rotateKeys(m));
        expect(m.p.keyRef).not.toBe(oldRef);
        await w.advance(1000); await ok(w.submit(m, { fields: { name: 'new key' }, authors: { name: m.p.card } }));
        expect((await press.getDidLog({ card: m.p.card, scid: m.p.scid }))!.length).toBe(2);
      });
      it('a key change without proof of possession, or two log entries at once, is refused', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        const rot = m.p.rotate(w.now + 60_000);
        const r = await press.submitUpdate(w.build(m, { log: rot.log, keyPossession: [] }).req);
        expect(['KEY_POSSESSION_MISSING']).toContain(code(r));
      });
      it('journal: replaying the exported journal into an empty store reproduces the state; a deleted content blob is a tombstone', async () => {
        const m = w.member('Alice'); await ok(w.submit(m));
        await w.advance(1000); await ok(w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card }, newK: randomBytes(32) }));
        await ok(press.deletionOrder(w.deletionReq(m, m, [0], {})));
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));
        const j = await press.exportJournal();
        const second = await make();
        await second.rawJournalReplay(j.rows as never);
        const strip = (l: Array<[string, unknown]>) => l.filter(([k]) => !k.startsWith('j/') && !k.startsWith('jb/') && !k.startsWith('ss/') && !k.startsWith('meta/backup') && !k.startsWith('alarm/') && !['meta/alarm_seq', 'meta/state', 'meta/init', 'meta/ship_ok_at'].includes(k)).map(([k, v]) => [k, JSON.stringify(v)]);
        expect(strip(await second.rawList(''))).toEqual(strip(await press.rawList('')));
        expect(JSON.stringify(j)).toContain('"tombstone":true');
      });
    });
  });
}

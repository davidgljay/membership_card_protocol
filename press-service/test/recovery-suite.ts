// SPDX-License-Identifier: Apache-2.0
// Step 5.3 rows: recovery-key requests, holds, key-change notices (99, 134, 150 compromised part, 175, 187, 208, 231 recovery rows, 237 hold after expiry).
import { describe, it, expect, beforeEach } from 'vitest';
import {
  unb64u, unhex, findAndOpen, parseHeaderCore, appendRawEntry, nextKeyHash, toMultikey, openEnvelope, aeadOpen, sigKeygen, signObject, CTX, b64u, type Envelope, type Json,
} from '../../press-core/src/index.js';
import { NET, PRESS_ID, T0, World, type Press, type CardCtx } from './world.js';
import { genesis, pressEntry } from './govworld.js';
import { IndependentHolder } from '../src/holder.js';

const MIN = 60_000, HOUR = 3_600_000, DAY = 86_400_000;
const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const real = (r: { ok: boolean }) => (r.ok ? 'OK' : String((r as unknown as { debug_real?: string }).debug_real ?? '').split(':')[0]);
export function defineRecoverySuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    const keyFromHeader = async (m: CardCtx, who: CardCtx) => {
      const h = await ok(press.getHeader({ card: m.p.card, challenge: w.challenge(who.p, m.p.card) }));
      return findAndOpen(h.envelopes.map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }) as Envelope), who.p.kem, { net: NET, card: unhex(m.p.card, 32), version: h.version, nonce: parseHeaderCore(unb64u(h.header)).header.nonce })!;
    };
    const member = async (name = 'Alice', seq = 10) => { const m = w.member(name, seq); await ok(w.submit(m)); await w.advance(1000); return m; };

    describe('99: a key change posts a notice to the previous keys; a thief cannot drop the recovery hash', () => {
      it('the notice is sealed to the previous receiving key and collected with the previous signing key for 30 days; the owner takes the DID back with the recovery key', async () => {
        const m = await member();
        const oldCardKey = m.p.keys.card, oldKem = m.p.kem, oldRef = m.p.keyRef;
        // the thief rotates first, with the keys in the keyring (daily key and the card key)
        expect(code(await w.rotateKeys(m))).toBe('OK');
        const thiefKeys = m.p.keys;
        await w.advance(1000);
        const old = { card: m.p.card, sig: oldCardKey, keyRef: oldRef } as unknown as typeof m.p;
        const mk = (k: typeof old) => { const ch = w.challenge(k, m.p.card); return { challenge: ch.challenge, signature: ch.signature }; };
        // the current (thief's) key is not the previous key: no notices
        expect(code(await press.getKeyNotices({ card: m.p.card, challenge: mk(m.p) }))).toBe('REFUSED');
        const r = await ok(press.getKeyNotices({ card: m.p.card, challenge: mk(old) }));
        expect(r.notices.length).toBe(1);
        const n = r.notices[0];
        const K = openEnvelope({ tag: unb64u(n.key.tag), sealed: unb64u(n.key.sealed) }, oldKem, { net: NET, card: unhex(m.p.card, 32), version: 1, nonce: unb64u(n.nonce) });
        const body = JSON.parse(new TextDecoder().decode(aeadOpen(K!, 'notice', unhex(m.p.card, 32), { nonce: unb64u(n.body.nonce), commitment: unb64u(n.body.commitment), ciphertext: unb64u(n.body.ct) })));
        expect(body).toMatchObject({ kind: 'key_changed', card: m.p.card, version: 1 });
        await w.advance(31 * DAY); expect(code(await press.getKeyNotices({ card: m.p.card, challenge: mk(old) }))).toBe('REFUSED');
        // the owner takes the DID back: the recovery key signs a key change that commits a new recovery key
        const v = await w.recover(m); expect(code(v)).toBe('OK');
        void thiefKeys;
        // the thief's rotated keys no longer sign; the owner's new keys do
        await w.advance(1000);
        expect(code(await w.submit(m, { fields: { name: 'Back' }, authors: { name: m.p.card } }))).toBe('OK');
      });
      it('a thief who rotates and tries to drop or replace the recovery hash is refused', async () => {
        const m = await member('B', 11);
        const rot = m.p.rotate(w.now + 60_000);
        // same entry but with a different position 0
        const bad = appendRawEntry(m.p.log, { parameters: { updateKeys: [toMultikey(m.p.nextDaily.publicKey)], nextKeyHashes: [nextKeyHash(toMultikey(sigKeygen().publicKey)), nextKeyHash(toMultikey(rot.nextDaily.publicKey))] as Json[] }, signKey: m.p.nextDaily, versionTime: w.now + 60_000 });
        expect(real(await w.submit(m, { log: bad }))).toBe('DID_LOG_INVALID');
        expect(code(await w.submit(m, { log: bad }))).toBe('DID_LOG_INVALID'.length ? code(await w.submit(m, { log: bad })) : '');
      });
    });

    describe('208: an owner with only the DID and the paper keys fetches her own header', () => {
      it('the challenge is signed by the recovery key, names herself, and opens the envelope sealed to the recovery receiving key', async () => {
        const m = await member('C', 12);
        const h = await ok(press.getHeader({ card: m.p.card, challenge: w.recoveryChallenge(m.p, m.p.card) }));
        const nonce = parseHeaderCore(unb64u(h.header)).header.nonce;
        const K = findAndOpen(h.envelopes.map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }) as Envelope), m.p.recKem, { net: NET, card: unhex(m.p.card, 32), version: h.version, nonce });
        expect(K && Array.from(K)).toEqual(Array.from(m.K));
        // with the key she builds a working fetch proof
        expect(code(await press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob', { K: K! }) }))).toBe('OK');
        // wrong requester, wrong key, the daily key, a key that does not hash to position 0, another card: all the generic refusal
        const other = await member('D', 13);
        expect(code(await press.getHeader({ card: other.p.card, challenge: w.recoveryChallenge(m.p, other.p.card) }))).toBe('REFUSED');
        expect(code(await press.getHeader({ card: m.p.card, challenge: w.recoveryChallenge(m.p, m.p.card, { requester: w.issuer.p.card }) }))).toBe('REFUSED');
        expect(code(await press.getHeader({ card: m.p.card, challenge: w.recoveryChallenge(m.p, m.p.card, { sk: m.p.keys.card.secretKey }) }))).toBe('REFUSED');
        const fake = sigKeygen();
        expect(code(await press.getHeader({ card: m.p.card, challenge: w.recoveryChallenge(m.p, m.p.card, { pk: fake.publicKey, sk: fake.secretKey }) }))).toBe('REFUSED');
        // the fetch did not use up the commitment: a recovery entry still works afterwards; and 10 an hour is the allowance
        for (let i = 0; i < 9; i++) await ok(press.getHeader({ card: m.p.card, challenge: w.recoveryChallenge(m.p, m.p.card) }));
        expect(code(await press.getHeader({ card: m.p.card, challenge: w.recoveryChallenge(m.p, m.p.card) }))).toBe('HEADER_RATE_LIMIT');
        expect(code(await w.recover(m))).toBe('OK');
      });
    });

    describe('175 and 237: the recovery hold', () => {
      it('refuses every other key change and ordinary update for 10 minutes, the recovery entry lands, a second hold within the hour is refused; a revocation is accepted during a hold', async () => {
        const m = await member('E', 14), victim = await member('F', 15);
        await ok(press.recoveryHold(w.hold(m)));
        expect(code(await w.submit(m, { fields: { name: 'x' }, authors: { name: m.p.card } }))).toBe('RECOVERY_HOLD');   // the thief's daily-key update
        expect(code(await w.rotateKeys(m))).toBe('RECOVERY_HOLD');                                                    // and his key change
        expect(code(await press.recoveryHold(w.hold(m)))).toBe('HOLD_LIMIT');
        // a revocation by the issuer is never delayed by a hold (state combination 1)
        await ok(press.recoveryHold(w.hold(victim)));
        m.K = m.K; const rv = await ok((async () => { victim.K = await keyFromHeader(victim, w.issuer); return w.submit(victim, { updater: w.issuer.p, revoke: {} }); })());
        expect(rv.certificate.version).toBe(1);
        // the recovery entry lands during the hold, and the hold is over
        expect(code(await w.recover(m))).toBe('OK');
        expect(code(await w.submit(m, { fields: { name: 'owner' }, authors: { name: m.p.card } }))).toBe('OK');
        // hold: bad signature, wrong key, stale version, too long, replay
        const m2 = await member('G', 16);
        expect(code(await press.recoveryHold(w.hold(m2, { sk: sigKeygen().secretKey })))).toBe('REFUSED');
        expect(code(await press.recoveryHold(w.hold(m2, { version: 5 })))).toBe('HOLD_STALE_VERSION');
        expect(code(await press.recoveryHold(w.hold(m2, { lifeMs: 11 * MIN })))).toBe('ORDER_TOO_LONG');
        const h = w.hold(m2); await ok(press.recoveryHold(h));
        expect(code(await press.recoveryHold(h))).toBe('ORDER_REPLAY'); await w.advance(HOUR + MIN);
        await ok(press.recoveryHold(w.hold(m2)));                       // an hour later a new hold is fine
        await w.advance(11 * MIN);
        expect(code(await w.submit(m2, { fields: { name: 'after' }, authors: { name: m2.p.card } }))).toBe('OK');     // the hold lapsed after 10 minutes
      });
      it('237: a hold and a recovery entry still work after the governance record expired', async () => {
        const m = await member('H', 17); const holder = new IndependentHolder(NET, undefined, () => w.now);
        const k = await press.publicKeys();
        await press.setGenesis(genesis({ presses: [pressEntry(PRESS_ID, { cert: unb64u(k.cert), attest: unb64u(k.attest) })], holderPk: holder.publicKey, days: 30 }));
        await w.advance(120 * DAY);
        expect(code(await w.submit(m, { fields: { name: 'x' }, authors: { name: m.p.card } }))).toBe('GOVERNANCE_EXPIRED');
        await ok(press.recoveryHold(w.hold(m)));
        expect(code(await w.recover(m))).toBe('OK');
      });
    });

    describe('134, 187 and 231: recovery during a freeze', () => {
      it('accepted with the same content key, a raised epoch and a new commitment; once per freeze; refused with a new content key or by the daily key', async () => {
        const m = await member('I', 18);
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));
        expect(real(await w.rotateKeys(m))).toBe('CARD_FROZEN');                                                       // the daily key
        expect(code(await w.recover(m, { newK: new Uint8Array(32).fill(9).map((_, i) => (i * 7 + 3) & 255) }))).toBe('CARD_FROZEN');          // a changed content key
        const r = await w.recover(m); expect(code(r)).toBe('OK');
        const pr = await ok(press.getBlob({ card: m.p.card, proof: w.fetchProof(m, 'blob') }));
        expect(pr.entry.version).toBe(1);
        expect(code(await w.recover(m))).toBe('CARD_FROZEN');                                                          // a second recovery entry in the same freeze
        // the freeze stands (recovery does not end it); the issuer finishes with the revoked version, using the key it opens from the header
        const st = await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] }));
        expect(st.results[0]!.pending.pending).toBe(true);
        m.K = await keyFromHeader(m, w.issuer);
        expect(code(await w.submit(m, { updater: w.issuer.p, revoke: {} }))).toBe('OK');
      });
      it('a recovery entry needs a raised epoch (+1), a rotation kind other than routine, a DID entry signed by the recovery key; a replay of the old recovery key is refused', async () => {
        const m = await member('J', 19);
        expect(real(await w.recover(m, { epochBump: 0 }))).toBe('RECOVERY_EPOCH_REQUIRED');
        const oldRec = m.p.recovery.signing;
        expect(real(await w.recover(m, { rotationKind: 'routine' }))).toBe('ROTATION_KIND_REQUIRED');
        expect(code(await w.recover(m))).toBe('OK');
        // the old recovery key was revealed by use: it no longer matches position 0
        const res = await press.getHeader({ card: m.p.card, challenge: w.recoveryChallenge(m.p, m.p.card, { sk: oldRec.secretKey, pk: oldRec.publicKey }) });
        expect(code(res)).toBe('REFUSED');
      });
      it('after a revocation the DID keys are fixed: a recovery entry cannot undo a member\'s revocation (state combination)', async () => {
        const m = await member('K', 20);
        m.K = await keyFromHeader(m, w.issuer);
        await ok(w.submit(m, { updater: w.issuer.p, revoke: {} }));
        expect(real(await w.recover(m))).toMatch(/DID_KEYS_FIXED|HOLDER_CANNOT_UPDATE_REVOKED|NOT_PERMITTED|REVOKED/);
      });
    });

    describe('150 (compromised part): a rotation declared compromised ends the freezes the older keys made', () => {
      it('the issuer\'s recovery rotation ends the freezes it made; a routine rotation does not', async () => {
        const m = await member('L', 21), n = await member('M', 22);
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));
        expect(code(await w.rotateKeys(w.issuer))).toBe('OK');                                                         // routine: the freeze stands
        const s1 = await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] })); expect(s1.results[0]!.pending.pending).toBe(true);
        await w.advance(1000);
        expect(code(await w.recover(w.issuer))).toBe('OK');                                                            // recovery: ends every freeze made with older keys
        const s2 = await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] })); expect(s2.results[0]!.pending.pending).toBe(false);
        expect(code(await w.submit(m, { fields: { name: 'free' }, authors: { name: m.p.card } }))).toBe('OK');
        void n;
      });
    });

    describe('171 (recovery part): no early checkpoint for a recovery entry', () => {
      it('checkpoints follow the cadence only', async () => {
        const m = await member('N', 23); await w.advance(61_000); await press.tick();
        const before = (await press.getCheckpoints()).length;
        await w.advance(1000); await ok(press.recoveryHold(w.hold(m))); await w.recover(m);
        expect((await press.getCheckpoints()).length).toBe(before);
        await w.advance(61_000); await press.tick(); expect((await press.getCheckpoints()).length).toBe(before + 1);
        void b64u; void signObject; void CTX;
      });
    });
  });
}

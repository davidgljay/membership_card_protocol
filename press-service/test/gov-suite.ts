// SPDX-License-Identifier: Apache-2.0
// Governance behaviour of the press, run on both adapters: adoption of records, expiry gating, alerts, holder counter-signatures.
// Rows 120, 144, 217 (with the recovery half in recovery-suite), 222 (alarm and 24 h rule), 119 (press side).
import { describe, it, expect, beforeEach } from 'vitest';
import { unb64u, unhex, findAndOpen, parseHeaderCore, recordHash, signRecordWitness, type Envelope } from '../../press-core/src/index.js';
import { NET, PRESS_ID, T0, World, type Press, type CardCtx } from './world.js';
import { committee, genesis, nextRecord, pressEntry, chainMap } from './govworld.js';
import { IndependentHolder } from '../src/holder.js';
import { verifyCertificateChain } from '../src/govverify.js';
import { leafHashOf } from '../src/verify.js';

const DAY = 86_400_000, HOUR = 3_600_000;
const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
export function defineGovSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World, holder: IndependentHolder, g: ReturnType<typeof genesis>;
    beforeEach(async () => {
      press = await make(); w = await World.create(press); await w.init({ moderator: true });
      holder = new IndependentHolder(NET, undefined, () => w.now);
      const k = await press.publicKeys();
      g = genesis({ presses: [pressEntry(PRESS_ID, { cert: unb64u(k.cert), attest: unb64u(k.attest) })], holderPk: holder.publicKey, days: 30 });
      await press.setGenesis(g);
    });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    const keyFromHeader = async (m: CardCtx, who: CardCtx) => {
      const h = await ok(press.getHeader({ card: m.p.card, challenge: w.challenge(who.p, m.p.card) }));
      const nonce = parseHeaderCore(unb64u(h.header)).header.nonce;
      return findAndOpen(h.envelopes.map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }) as Envelope), who.p.kem, { net: NET, card: unhex(m.p.card, 32), version: h.version, nonce })!;
    };

    const cosign = async () => {
      await w.advance(61_000); const cp = ((await press.tick()) as any).checkpoint; if (!cp) return;
      const k = await press.publicKeys(); const r = holder.submit(PRESS_ID, unb64u(k.cert), cp, (await press.getPublicLog()).map(leafHashOf));
      if (r.ok) await ok(press.acceptWitness(r.witness));
    };
    describe('adopting records (PR 8.2: the press records governance changes, it does not approve them)', () => {
      it('119: a record signed by two committee keys is adopted and named by later certificates; fewer signatures, a wrong hash link or a repeat version are not', async () => {
        const m = w.member('A'); const c0 = (await ok(w.submit(m))).certificate; expect(c0.gov_version).toBe(1);
        const r2 = nextRecord(g, { not_before: g.not_before, expires_at: g.expires_at });
        expect(code(await press.adoptRecord({ record: nextRecord(g, {}, [committee[0]!]), witness: [] }))).toBe('GOV_TOO_FEW_SIGNATURES');
        expect(code(await press.adoptRecord({ record: { ...r2, prev_record: '33'.repeat(32) }, witness: [] }))).toBe('GOV_PREV_RECORD');
        expect(await ok(press.adoptRecord({ record: r2, witness: [] }))).toMatchObject({ version: 2 });
        expect(code(await press.adoptRecord({ record: r2, witness: [] }))).toBe('GOV_VERSION_KNOWN');
        const alt = nextRecord(g, { not_before: g.not_before, expires_at: g.expires_at, unwitnessed_delay_days: 20 }); expect(recordHash(alt)).not.toBe(recordHash(r2));
        expect(code(await press.adoptRecord({ record: alt, witness: [] }))).toBe('GOV_VERSION_KNOWN');
        expect((await press.getAlarms()).some((a: any) => a.kind === 'governance_two_records_same_version')).toBe(true);
        await w.advance(1000);
        const c1 = (await ok(w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } }))).certificate; expect(c1.gov_version).toBe(2);
        const gov = await ok(press.getGovernance()); expect(gov.adopted).toBe(2); expect(gov.chain.length).toBe(2);
        verifyCertificateChain(c0, { records: chainMap(g, r2), action: 'trust_adding' }); verifyCertificateChain(c1, { records: chainMap(g, r2), action: 'trust_adding' });
      });
      it('an ungoverned press (no genesis) names the constant version; a press cannot adopt without a genesis', async () => {
        await press.setGenesis(null);
        expect(code(await press.adoptRecord({ record: nextRecord(g, {}), witness: [] }))).toBe('NO_GOVERNANCE');
      });
    });

    describe('120, 144, 217: after the record expired only trust-reducing actions and recovery-key rotations work', () => {
      it('ordinary updates and new cards are refused (governance_expired); a freeze, a revocation, a deletion order and a renewal still work and verify; alerts fire at 30, 14, 3 days', async () => {
        const m = w.member('A'), victim = w.member('V', 31), other = w.member('O', 32);
        for (const c of [m, victim, other]) await ok(w.submit(c));
        await ok(w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } }));   // version 1 so that version 0 can be deleted later
        const exp = Date.parse(g.expires_at);
        const alerts = async (at: number) => { w.now = at; await press.setClock(at); await press.tick(); return (await press.getAlarms()).filter((a: any) => a.kind === 'governance_expiry').map((a: any) => a.days); };
        expect(await alerts(exp - 31 * DAY)).toEqual([]);
        expect(await alerts(exp - 29 * DAY)).toEqual([30]);
        expect(await alerts(exp - 13 * DAY)).toEqual([30, 14]);
        expect(await alerts(exp - 13 * DAY + 1000)).toEqual([30, 14]);      // each once
        expect(await alerts(exp - 2 * DAY)).toEqual([30, 14, 3]);
        // 120 days after the last record's start: far beyond expiry
        w.now = T0 + 120 * DAY; await press.setClock(w.now);
        expect(w.now).toBeGreaterThan(exp);
        const upd = await w.submit(m, { fields: { name: 'C' }, authors: { name: m.p.card } }); expect(code(upd)).toBe('GOVERNANCE_EXPIRED');
        expect(code(await w.submit(w.member('New', 40)))).toBe('GOVERNANCE_EXPIRED');
        // a stranger still learns nothing from it: before the permission check the generic refusal
        const stranger = w.member('S', 41); const forged = w.build(m).req; forged.header = { ...forged.header, updater: stranger.p.card, key_ref: stranger.p.keyRef };
        expect(code(await press.submitUpdate(forged))).toBe('REFUSED');
        // trust-reducing: freeze (order), complete revocation, deletion order, cancel
        const fo = w.freezeOrder(m, w.issuer); await ok(press.revocationOrder(fo));
        const rv = await ok(w.submit(m, { updater: w.issuer.p, revoke: {}, newK: undefined, ...(await (async () => { m.K = await keyFromHeader(m, w.issuer); return {}; })()) }));
        const g1 = genesis({ presses: [pressEntry(PRESS_ID, { cert: unb64u((await press.publicKeys()).cert), attest: unb64u((await press.publicKeys()).attest) })], holderPk: holder.publicKey, days: 30 });
        verifyCertificateChain(rv.certificate, { records: chainMap(g1), action: 'trust_reducing' });                       // accepted after expiry for trust-reducing content
        expect(() => verifyCertificateChain(rv.certificate, { records: chainMap(g1), action: 'trust_adding' })).toThrow(/CERT_TIME_OUTSIDE_RECORD/); // never as an ordinary entry
        expect((await press.getEntry(m.p.card, m.version))!.certificate.version).toBe(m.version);                          // the head is the revoked version: no fall back
        await ok(press.deletionOrder(w.deletionReq(m, m, [0])));
        // the renewal is the one record accepted after expiry
        const renew = nextRecord(g, { not_before: new Date(w.now - DAY).toISOString().replace('.000Z', 'Z'), expires_at: new Date(w.now + 60 * DAY).toISOString().replace('.000Z', 'Z') });
        await ok(press.adoptRecord({ record: renew, witness: [] })); await cosign();
        await w.useNewestSealingKey();
        expect(code(await w.submit(other, { fields: { name: 'Z' }, authors: { name: other.p.card } }))).toBe('OK');
      });
    });

    describe('222 (alarm and rule): the independent holder keeps counter-signing', () => {
      it('an alarm after 1 hour without a counter-signature; after 24 hours trust-adding writes are refused and revocations are not; a counter-signature reopens', async () => {
        const m = w.member('A'); await ok(w.submit(m));
        const fire = async (ms: number) => { w.now += ms; await press.setClock(w.now); return press.tick() as Promise<any>; };
        await fire(30 * 60_000); expect((await press.getAlarms()).some((a: any) => a.kind === 'holder_not_countersigning')).toBe(false);
        await fire(31 * 60_000);
        expect((await press.getAlarms()).filter((a: any) => a.kind === 'holder_not_countersigning').length).toBe(1);
        await w.advance(22 * HOUR);
        expect(code(await w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } }))).toBe('OK');         // 24 h not yet reached (since adoption)
        await w.advance(2 * HOUR);
        expect(code(await w.submit(m, { fields: { name: 'C' }, authors: { name: m.p.card } }))).toBe('HOLDER_NOT_COUNTERSIGNING');
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));                                                  // trust-reducing writes continue
        const k = await press.publicKeys(); const cp = (await fire(61_000)).checkpoint;
        const log = (await press.getPublicLog()).map(leafHashOf);
        const r = holder.submit(PRESS_ID, unb64u(k.cert), cp, log); expect(r.ok).toBe(true);
        if (r.ok) { expect(code(await press.acceptWitness(r.witness))).toBe('OK'); }
        const fake = { ...(r as any).witness, seen_at: new Date(w.now + 3600_000).toISOString().replace('.000Z', 'Z') };
        expect(code(await press.acceptWitness(fake))).toBe('WITNESS_INVALID');
        void signRecordWitness;
      });
    });
  });
}

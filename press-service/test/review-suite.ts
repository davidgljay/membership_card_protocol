// SPDX-License-Identifier: Apache-2.0
// Code review findings (security-review-code.md): one failing test per finding, written before the fix. Runs on the Node and the Durable Object adapter.
import { describe, it, expect, beforeEach } from 'vitest';
import { POLICY, World, type CardCtx, type Press } from './world.js';
import { Person, ROOT_POLICY } from './world.js';
import { POLICY_FIELD } from '../../press-core/src/index.js';

const real = (r: { ok: boolean }) => (r.ok ? 'OK' : ((r as unknown as { debug_real?: string }).debug_real ?? (r as unknown as { code: string }).code).split(':')[0]!);
const HOUR = 3_600_000, DAY = 24 * HOUR;

export function defineReviewSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World, seq: number;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => { press = await make(); w = await World.create(press); seq = 100; await w.init({ moderator: true }); });
    /** a sub-issuer under the root issuer, and a member card issued by it (or by the root issuer) */
    const subIssuer = async () => {
      const sub = w.member('Sub', 60); await ok(w.submit(sub));
      const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
      await press.setPolicy(POLICY.scid, POLICY.version, { policy: { key_recipients: revokers, parties: { issuers: [ref(w.issuer), ref(sub)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 } }, deletion: { holder_may: true }, ...w.extra });
      return sub;
    };
    const memberOf = (iss: CardCtx, nm?: string) => { seq += 1; const p = Person.create('example.com', seq); return w.newCard(p, iss.p, POLICY, [w.issuer.p, w.moderator.p, ...(iss === w.issuer ? [] : [iss.p])].filter((x, i, a) => a.indexOf(x) === i), { name: nm ?? 'M' + seq }); };

    describe('C3: a revoked card signs nothing; the next card up corrects dates', () => {
      it('a revoked sub-issuer cannot edit, revoke, backdate or register; the root can correct, S cannot', async () => {
        const S = await subIssuer();
        const a = memberOf(S, 'A'), b = memberOf(S, 'B'); await ok(w.submit(a)); await ok(w.submit(b));
        await w.advance(1000); await ok(w.submit(S, { updater: w.issuer.p, revoke: {} }));
        await w.advance(HOUR);
        expect(real(await w.submit(a, { updater: S.p, fields: { name: 'edited' }, authors: { name: S.p.card } }))).toBe('UPDATER_REVOKED');
        expect(real(await w.submit(b, { updater: S.p, revoke: { at: w.now - 3 * HOUR } }))).toBe('UPDATER_REVOKED');
        expect(real(await w.submit(memberOf(S, 'New')))).toBe('ISSUER_REVOKED');
        // the correction: the root's recovery key is accepted (it is the next card up that is not revoked), the revoked S's own is not
        const rr = w.issuer.p.recovery.signing, ref0 = w.issuer.p.log[w.issuer.p.log.length - 1]!.versionId;
        const fix = (who: CardCtx, rec: { publicKey: Uint8Array; secretKey: Uint8Array }, ref: string) => w.submit(S, { updater: who.p, keepRevoked: true, revokedAt: w.now - 1000, recoverySigner: rec.publicKey, signSecret: rec.secretKey, updaterKeyRef: ref });
        expect(real(await fix(S, S.p.recovery.signing, S.p.log[S.p.log.length - 1]!.versionId))).not.toBe('OK');
        await w.advance(1000);
        expect(real(await fix(w.issuer, rr, ref0))).toBe('OK');
      });
      it('a revocation date before version 0 of the card is refused, and so is a correction to one', async () => {
        const a = memberOf(w.issuer, 'A'); await ok(w.submit(a));
        await w.advance(DAY);
        expect(real(await w.submit(a, { updater: w.issuer.p, revoke: { at: Date.parse('1999-01-01T00:00:00Z') } }))).toBe('BACKDATE_NOT_ALLOWED');
        expect(real(await w.submit(a, { updater: w.issuer.p, revoke: { at: w.now - DAY / 2 } }))).toBe('OK');   // within the life of the card: the date-setting party may backdate
        await w.advance(1000);
        const rr = w.issuer.p.recovery.signing;
        expect(real(await w.submit(a, { updater: w.issuer.p, keepRevoked: true, revokedAt: Date.parse('1999-01-01T00:00:00Z'), recoverySigner: rr.publicKey, signSecret: rr.secretKey, updaterKeyRef: w.issuer.p.log[w.issuer.p.log.length - 1]!.versionId }))).toBe('BACKDATE_NOT_ALLOWED');
      });
    });

    describe('C6: a policy with a pattern a backtracking engine could not finish is refused at the press', () => {
      it('a policy card whose field_definitions carry (a+)+ is refused; a plain pattern is accepted', async () => {
        const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
        const doc = (defs: unknown[]) => ({ v: 1, key_recipients: revokers, parties: { issuers: [ref(w.issuer)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 }, field_definitions: defs });
        const mk = (n: number, defs: unknown[]) => { const pp = Person.create('example.com', 70 + n), pc = w.newCard(pp, pp, ROOT_POLICY, [], {}); pc.fields = { [POLICY_FIELD]: doc(defs) } as never; pc.authors = {}; return pc; };
        expect(real(await w.submit(mk(1, [{ name: 'role', type: 'text', regex: '^(a+)+$' }])))).toBe('POLICY_PATTERN_UNSAFE');
        expect(real(await w.submit(mk(2, [{ name: 'role', type: 'text', regex: '^(student|audit)$' }])))).toBe('OK');
      });
    });
  });
}

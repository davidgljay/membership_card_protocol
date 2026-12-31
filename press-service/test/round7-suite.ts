// SPDX-License-Identifier: Apache-2.0
// Round 7 (security-review-code-7, findings J2, J4, J5, J6, J7 and the epoch question). Runs on the Node and the Durable Object adapter.
import { describe, it, expect, beforeEach } from 'vitest';
import { randomBytes, NO_EXPIRY } from '../../press-core/src/index.js';
import { World, type CardCtx, type Press } from './world.js';
import { iso } from '../src/util.js';

const HOUR = 3_600_000, DAY = 86_400_000, MIN = 60_000;
const real = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : String((r as { debug_real?: string }).debug_real ?? (r as { code: string }).code).split(':')[0]);
const detail = (r: unknown) => String((r as { debug_real?: string }).debug_real ?? '').split(':').slice(1).join(':');

export function defineRound7Suite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });

    describe('J2: a revocation made under a wrong press clock does not leave the card valid, and the date can be moved back', () => {
      const ahead = async (m: CardCtx) => {
        await w.advance(1000); const truth = w.now;
        await press.setClock(truth + 20 * DAY); await press.setOutside([truth]);
        expect((await press.getState()).state).toBe('DEGRADED');
        const wired = { time: truth + 20 * DAY };                                                                       // the wallet's request header is dated by the press time it was told
        const first = (await w.submit(m, { updater: w.issuer.p, revoke: { at: truth }, ...wired })) as { press_time?: string };
        expect(real(first)).toBe('BACKDATE_NOT_ALLOWED');
        await ok(w.submit(m, { updater: w.issuer.p, revoke: { at: Date.parse(first.press_time!) }, ...wired }));   // the wallet retries with the press time, as the spec says
        await press.setClock(truth); await press.setOutside([truth]); expect((await press.getState()).state).toBe('OPEN');
        return truth;
      };
      it('the date-setting party\'s DAILY key moves a revocation dated in the future back to now (the recovery key is not needed); not further back, not for an ordinary future date by anyone else', async () => {
        const m = w.member('A', 10); await ok(w.submit(m)); const truth = await ahead(m);
        expect(real(await w.submit(m, { updater: w.issuer.p, keepRevoked: true, revokedAt: truth - 2 * HOUR }))).toBe('FROZEN_FIELD_CHANGED');   // back is still the recovery key's job
        expect(real(await w.submit(m, { updater: w.moderator.p, keepRevoked: true, revokedAt: truth }))).not.toBe('OK');                          // not a party that does not set dates
        await ok(w.submit(m, { updater: w.issuer.p, keepRevoked: true, revokedAt: truth }));
        // the original date stays on record, and the move is only from the future: a second one is a correction again
        expect(real(await w.submit(m, { updater: w.issuer.p, keepRevoked: true, revokedAt: truth - 1000 }))).not.toBe('OK');
      });
    });

    describe('J6, J7: nobody ends her own card\'s earlier statements, and the stored expiry never moves later', () => {
      it('J6: a valid_until in the past is refused (VALID_UNTIL_IN_PAST, with the press time) unless it repeats the stored date; a date in the future is fine', async () => {
        const a = w.member('A', 10), b = w.member('B', 11), c = w.member('C', 12);
        const until = w.now + 2 * HOUR; await ok(w.submit(a, { validUntil: until })); await ok(w.submit(b)); await ok(w.submit(c, { validUntil: until })); await w.advance(1000);
        const r = (await w.submit(a, { fields: { name: 'x' }, authors: { name: a.p.card }, validUntil: w.now - HOUR })) as { press_time?: string };
        expect(real(r)).toBe('VALID_UNTIL_IN_PAST'); expect(r.press_time).toBe(iso(w.now));
        expect(real(await w.submit(b, { validUntil: w.now - HOUR }))).toBe('VALID_UNTIL_IN_PAST');                                         // a card that had none
        expect(real(await w.submit(b, { updater: w.issuer.p, validUntil: w.now - HOUR }))).toBe('VALID_UNTIL_IN_PAST');                      // the issuer too
        expect(real(await w.submit(a, { validUntil: w.now + HOUR }))).toBe('OK');                                                              // shortened to the future
        await w.advance(3 * HOUR);                                                                                                            // now the stored date is in the past
        expect(real(await w.submit(c, { updater: w.issuer.p, revoke: {}, validUntil: until }))).toBe('OK');                       // repeats the stored date: allowed, even a revocation
      });
      it('J6: revoking a card that never had an expiry, with a NEW content key, must say so in signed data: the date NO_EXPIRY (otherwise the verifier cannot tell "none" from "unknown")', async () => {
        const a = w.member('A', 10), b = w.member('B', 11), c = w.member('C', 12); for (const x of [a, b, c]) await ok(w.submit(x)); await w.advance(1000);
        const r = await w.submit(a, { updater: a.p, revoke: {}, newK: randomBytes(32) });
        expect(real(r)).toBe('VALID_UNTIL_REQUIRED'); expect(detail(r)).toBe(NO_EXPIRY);
        expect(real(await w.submit(b, { updater: w.issuer.p, revoke: {}, newK: randomBytes(32) }))).toBe('VALID_UNTIL_REQUIRED');             // the issuer too
        expect(real(await w.submit(c, { updater: c.p, revoke: {}, newK: randomBytes(32), validUntil: Date.parse(NO_EXPIRY) }))).toBe('OK');
        await ok(w.submit(a, { updater: a.p, revoke: {}, newK: randomBytes(32), validUntil: Date.parse(NO_EXPIRY) }));
      });
      it('J7: a revocation never moves the stored date later, with the same key as well as a new one; and an edit of a revoked card that leaves the date out does not erase it', async () => {
        const a = w.member('A', 10); await ok(w.submit(a, { validUntil: w.now + HOUR })); const until = w.now + HOUR; await w.advance(2 * HOUR);
        expect(real(await w.submit(a, { updater: a.p, revoke: {}, validUntil: until + 5 * DAY }))).toBe('VALID_UNTIL_REQUIRED');            // same key, later date: refused now
        await ok(w.submit(a, { updater: a.p, revoke: {} }));                                                                                   // same key, no date: the verifier reads the earlier version
        const st = (await press.rawGet(`c/${a.p.card}/st`)) as { valid_until: string };
        expect(Date.parse(st.valid_until)).toBe(until);
        // the issuer's later edit with a new content key and a later date is refused too (it would erase the expiry)
        expect(real(await w.submit(a, { updater: w.issuer.p, keepRevoked: true, newK: randomBytes(32), validUntil: until + 5 * DAY }))).not.toBe('OK');
        expect(real(await w.submit(a, { updater: w.issuer.p, keepRevoked: true, newK: randomBytes(32) }))).toBe('VALID_UNTIL_REQUIRED');
        expect(Date.parse(((await press.rawGet(`c/${a.p.card}/st`)) as { valid_until: string }).valid_until)).toBe(until);
      });
    });
  });
}
void MIN;

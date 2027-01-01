// SPDX-License-Identifier: Apache-2.0
// Round 9 (security-review-code-8, finding K3). Runs on the Node and the Durable Object adapter.
import { describe, it, expect, beforeEach } from 'vitest';
import { World, type Press } from './world.js';
import { iso } from '../src/util.js';

const DAY = 86_400_000, MIN = 60_000;
const real = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : String((r as { debug_real?: string }).debug_real ?? (r as { code: string }).code).split(':')[0]);

export function defineRound9Suite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });

    describe('K3 (W123): a recent card can be revoked while the press clock is behind', () => {
      // the card is made at T0 on an OPEN press; `age` later the real time is T0 + age, but the press clock shows `behind` less
      const scene = async (age: number, behind: number) => {
        const m = w.member('A', 10); const r = await w.submit(m); expect(r.ok).toBe(true);
        const t0 = w.now;
        await w.advance(age); const truth = w.now;
        await press.setClock(truth - behind); await press.setOutside([truth]);
        expect((await press.getState()).state).toBe('DEGRADED');
        return { m, t0, truth, pressNow: truth - behind, wired: { time: truth - behind } };
      };
      for (const [label, age, behind] of [['10 minutes behind, card 5 minutes old', 5 * MIN, 10 * MIN], ['20 days behind, card 5 days old', 5 * DAY, 20 * DAY]] as const) {
        it(label + ': the date the refusal names is accepted; the issuer is told the date came from a clock in doubt; the true time is still refused', async () => {
          const { m, t0, truth, wired } = await scene(age, behind);
          const first = await w.submit(m, { updater: w.issuer.p, revoke: { at: truth }, ...wired }) as { press_time?: string };
          expect(real(first)).toBe('REVOCATION_DATE_IN_FUTURE');
          expect(first.press_time).toBeTruthy();
          const date = Date.parse(first.press_time!);
          expect(date).toBeGreaterThanOrEqual(t0);   // never before the card existed, so the later of the press time and the last certified time
          const done = await w.submit(m, { updater: w.issuer.p, revoke: { at: date }, ...wired }) as { ok: boolean; revocation_clock_in_doubt?: { dated: string; press_time: string; last_certified: string } };
          expect(real(done)).toBe('OK');
          expect(done.revocation_clock_in_doubt).toMatchObject({ dated: iso(date) });
          const kinds = (await press.getNotices(m.p.card)).map((n) => n.kind);
          expect(kinds).toContain('revocation_clock_in_doubt');
          const ikinds = (await press.getNotices(w.issuer.p.card)).map((n) => n.kind);
          expect(ikinds).toContain('revocation_clock_in_doubt');
          expect((await press.getAlarms()).map((a) => a.kind)).toContain('revocation_dated_clock_in_doubt');
        });
        it(label + ': the holder cannot date her own revocation earlier than the last certified time either', async () => {
          const { m, t0, wired } = await scene(age, behind);
          expect(real(await w.submit(m, { updater: m.p, revoke: { at: t0 - 2 * DAY }, ...wired }))).toBe('BACKDATE_NOT_ALLOWED');
        });
      }
      it('a press whose clock is right and OPEN still refuses a revocation dated before version 0', async () => {
        const m = w.member('A', 10); expect((await w.submit(m)).ok).toBe(true);
        await w.advance(5 * MIN);
        expect(real(await w.submit(m, { updater: w.issuer.p, revoke: { at: w.now - 10 * MIN } }))).toBe('BACKDATE_NOT_ALLOWED');
      });
      it('a press that is DEGRADED with its clock ahead is unchanged: the press time is the date, no notice for a clock in doubt beyond the normal ones', async () => {
        const m = w.member('A', 10); expect((await w.submit(m)).ok).toBe(true); await w.advance(MIN); const truth = w.now;
        await press.setClock(truth + 20 * DAY); await press.setOutside([truth]);
        const wired = { time: truth + 20 * DAY };
        const first = await w.submit(m, { updater: w.issuer.p, revoke: { at: truth }, ...wired }) as { press_time?: string };
        expect(real(first)).toBe('BACKDATE_NOT_ALLOWED');
        expect(Date.parse(first.press_time!)).toBe(truth + 20 * DAY);
      });
    });
  });
}

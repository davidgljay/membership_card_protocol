// SPDX-License-Identifier: Apache-2.0
// Round 6 (security-review-code-6, findings G1 to G9). Runs on the Node and the Durable Object adapter.
import { describe, it, expect, beforeEach } from 'vitest';
import { randomBytes } from '../../press-core/src/index.js';
import { World, type Press } from './world.js';
import { iso } from '../src/util.js';

const HOUR = 3_600_000;
const code = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : (r as { code: string }).code);
const real = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : String((r as { debug_real?: string }).debug_real ?? (r as { code: string }).code).split(':')[0]);

export function defineRound6Suite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });

    describe('G7: a revocation with a new content key does not erase the expiry (same rule as R3)', () => {
      it('the holder revokes with a NEW key: without the earlier valid_until, or with a later one, it is refused and the date comes back; with it, it works', async () => {
        const m = w.member('A', 10); await ok(w.submit(m, { validUntil: w.now + HOUR })); const until = w.now + HOUR; await w.advance(1000);
        const noDate = (await w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32) })) as { detail?: string };
        expect(real(noDate)).toBe('VALID_UNTIL_REQUIRED'); expect(noDate.detail).toBe(iso(until));
        expect(real(await w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: until + HOUR }))).toBe('VALID_UNTIL_REQUIRED');
        expect(real(await w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: until - 60_000 }))).toBe('OK');
      });
      it('the same key stays as R3 left it (the verifier reads the earlier version); a card that never had an expiry is not affected; the issuer may revoke with a new key and no date? it needs the date too', async () => {
        const a = w.member('A', 10), b = w.member('B', 11), c = w.member('C', 12);
        await ok(w.submit(a, { validUntil: w.now + HOUR })); await ok(w.submit(b)); await ok(w.submit(c, { validUntil: w.now + HOUR })); await w.advance(1000);
        expect(real(await w.submit(a, { updater: a.p, revoke: {} }))).toBe('OK');                                                  // same key: R3's verifier rule applies
        expect(real(await w.submit(b, { updater: b.p, revoke: {}, newK: randomBytes(32) }))).toBe('OK');                           // no expiry to erase
        expect(real(await w.submit(c, { updater: w.issuer.p, revoke: {}, newK: randomBytes(32) }))).toBe('VALID_UNTIL_REQUIRED');
      });
    });
  });
}
void code; void iso;

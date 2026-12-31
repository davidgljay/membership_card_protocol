// SPDX-License-Identifier: Apache-2.0
// Step 5.4 rows 124, 218, 254 (press side): published sealing keys, monthly rotation, destruction, SEALING_KEY_STALE.
import { describe, it, expect, beforeEach } from 'vitest';
import { checkSealingKeySet, unb64u, verifySealingKeys } from '../../press-core/src/index.js';
import { World, type Press } from './world.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const DAY = 86_400_000;
export function defineSealingSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });

    it('124: the press publishes its own sealing keys, signed by its certificate key, valid at most 31 days', async () => {
      const { set } = await ok(press.getSealingKeys());
      const k = await press.publicKeys();
      expect(verifySealingKeys(set, unb64u(k.cert))).toBe(true);
      expect(() => checkSealingKeySet(set)).not.toThrow();
      expect(set.keys.length).toBe(1); expect(set.keys[0]!.key).toBe(k.sealing); expect(set.seq).toBe(1);
      expect(Date.parse(set.keys[0]!.valid_until) - Date.parse(set.keys[0]!.valid_from)).toBeLessThanOrEqual(31 * DAY);
      expect(verifySealingKeys({ ...set, seq: 2 }, unb64u(k.cert))).toBe(false);
    });

    it('218, 254: the next key is published 7 days ahead; an expired key refuses ordinary requests but not a revocation; the old secret is destroyed; a stale hint answers SEALING_KEY_STALE', async () => {
      const oldPk = w.sealingPk;
      const m = w.member('A', 10), r = w.member('R', 11); await ok(w.submit(m)); await ok(w.submit(r));
      await w.advance(20 * DAY); expect((await ok(press.tick())).sealing?.published ?? false).toBe(false);
      await w.advance(5 * DAY); await ok(press.tick());
      const set2 = (await ok(press.getSealingKeys())).set;
      expect(set2.seq).toBe(2); expect(set2.keys.length).toBe(2);
      expect(Date.parse(set2.keys[1]!.valid_until) - Date.parse(set2.keys[1]!.valid_from)).toBeLessThanOrEqual(31 * DAY);
      await ok(w.submit(m, { fields: { name: 'A2' } }));   // the old key still serves its own validity
      await w.advance(6 * DAY + 3_600_000);   // past the old key's end
      expect(code(await w.submit(m, { fields: { name: 'A3' } }))).toBe('SEALING_KEY_STALE');
      await ok(w.submit(r, { revoke: {} }));   // a revocation sealed to the expired key still passes
      await w.useNewestSealingKey();
      await ok(w.submit(m, { fields: { name: 'A3' } }));
      await ok(press.tick());
      expect(await press.rawGet('ss/k/0000000001')).toBeFalsy();   // destroyed
      expect((await ok(press.getSealingKeys())).set.keys.length).toBe(1);
      // a request that carries a stale hint and opens under no live key gets the dedicated answer, with the press time
      w.sealingPk = oldPk;
      const { req } = w.build(m, { fields: { name: 'A4' } });
      const stale = { ...req, sealed_key: { ...req.sealed_key, seq: 1 } };
      const res = await press.submitUpdate(stale) as any;
      expect(res.code).toBe('SEALING_KEY_STALE'); expect(res.press_time).toBeTruthy();
    });
  });
}

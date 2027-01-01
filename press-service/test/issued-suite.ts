// SPDX-License-Identifier: Apache-2.0
// Step 5.3 row 177: the issuer's issued-card index (PCF 3.5) and compaction only with an issued-ack signed by the recovery key.
import { describe, it, expect, beforeEach } from 'vitest';
import { unb64u, unhex, openEnvelope, signObject, CTX, b64u } from '../../press-core/src/index.js';
import { issuedNonce } from '../src/press.js';
import { NET, World, type Press } from './world.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
export function defineIssuedSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };

    it('177: each issuance adds one sealed item the issuer collects with its current key; a daily-key ack is refused, a recovery-key ack compacts', async () => {
      const a = w.member('A', 10), b = w.member('B', 11);
      await ok(w.submit(a)); await w.advance(1000); await ok(w.submit(b)); await w.advance(1000);
      const iss = a.issuer;
      const got = await ok(press.getIssuedIndex({ card: iss.card, challenge: w.challenge(iss, iss.card) }));
      expect(got.items.length).toBeGreaterThanOrEqual(2);
      const seen = got.items.map((i: any) => {
        const c = openEnvelope({ tag: unb64u(i.sealed).slice(0, 32), sealed: unb64u(i.sealed).slice(32) }, iss.recKem, { net: NET, card: unhex(iss.card, 32), version: i.seq, nonce: issuedNonce(iss.card, i.seq) });
        return c ? Buffer.from(c).toString('hex') : null;
      });
      expect(seen.every((x) => x && x.length === 64)).toBe(true);
      expect(new Set(seen).size).toBe(seen.length);
      // a stranger cannot collect
      expect(code(await press.getIssuedIndex({ card: iss.card, challenge: w.challenge(a.p, iss.card) }))).toBe('REFUSED');
      const mkAck = (upTo: number, sk: Uint8Array, pk: Uint8Array) => {
        const body = { v: 1 as const, kind: 'issued-ack' as const, net: NET, issuer: iss.card, up_to_seq: upTo, signed_at: new Date(w.now).toISOString().replace('.000', ''), signer: 'recovery' as const, recovery_public_key: b64u(pk) };
        return { ...body, signature: b64u(signObject(CTX.issuedAck, body, sk, true)) };
      };
      // the daily key cannot compact
      expect(code(await press.ackIssued(mkAck(got.last_seq, iss.sig.secretKey, iss.sig.publicKey)))).toBe('REFUSED');
      expect((await ok(press.getIssuedIndex({ card: iss.card, challenge: w.challenge(iss, iss.card) }))).items.length).toBe(got.items.length);
      // the recovery key compacts up to the sequence it saw
      const r = await ok(press.ackIssued(mkAck(got.last_seq, iss.recovery.signing.secretKey, iss.recovery.signing.publicKey)));
      expect(r.removed).toBe(got.items.length);
      expect((await ok(press.getIssuedIndex({ card: iss.card, challenge: w.challenge(iss, iss.card) }))).items.length).toBe(0);
    });
  });
}

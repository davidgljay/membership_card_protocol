// SPDX-License-Identifier: Apache-2.0
// C2 (code review): the verifier accepts a recovery key only if it matches the commitment in the DID log entry the proof names. A press whose
// recovery check is broken (a stolen press) must not be able to certify a version that no holder signed.
import { describe, it, expect, vi } from 'vitest';
import { sigKeygen } from '../../press-core/src/index.js';
import { scene, subIssuer } from './harness.js';

const flag = globalThis as unknown as { __anyRecovery?: boolean };
vi.mock('../../press-core/src/did.js', async (orig) => {
  const m = await orig<typeof import('../../press-core/src/did.js')>();
  return { ...m, recoveryKeyMatches: (...a: Parameters<typeof m.recoveryKeyMatches>) => (flag.__anyRecovery ? true : m.recoveryKeyMatches(...a)) };
});

describe('C2: a recovery key named by a proof must be the committed one', () => {
  it('a date correction signed with an invented recovery key, certified by a press that accepts it, is not valid', async () => {
    const s = await scene(); const { S, member } = await subIssuer(s);
    await s.w.advance(2000);
    const m = await member('Corrected', 80); s.keys.set(m, m.K);
    const t0 = s.w.now; await s.w.advance(4000);
    expect((await s.w.submit(S, { updater: s.w.issuer.p, revoke: { at: t0 - 1000 } })).ok).toBe(true);
    await s.w.advance(2000);
    const fake = sigKeygen();
    flag.__anyRecovery = true;
    let fix;
    try { fix = await s.w.submit(S, { updater: s.w.issuer.p, keepRevoked: true, revokedAt: s.w.now, recoverySigner: fake.publicKey, signSecret: fake.secretKey, updaterKeyRef: s.w.issuer.p.log[s.w.issuer.p.log.length - 1]!.versionId }); }
    finally { flag.__anyRecovery = false; }
    expect(fix.ok).toBe(true);                  // the broken press certified it
    const res = await s.verifier.verifyCard(m.p.card);
    expect(res.result).not.toBe('valid');
  });
});

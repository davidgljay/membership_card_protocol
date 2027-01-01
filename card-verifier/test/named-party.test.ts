// SPDX-License-Identifier: Apache-2.0
// N1 (security-review-code-2): a revocation or an edit by a party the policy names, who is neither the issuer nor an ancestor, must not make the card invalid.
import { describe, it, expect } from 'vitest';
import { randomBytes } from '../../press-core/src/index.js';
import { scene, policyDoc, ref } from './harness.js';

describe('N1 named revoker or updater outside the chain', () => {
  it('a moderator who revokes a member gives `revoked`, with date and code', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.w.submit(m, { updater: s.w.moderator.p, revoke: {} })).ok).toBe(true); s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card);
    expect([r.result, r.reason]).toEqual(['revoked', 'REVOKED']);
    expect(r.revoked).toBeTruthy();
  });
  it('a listed updater who makes an ordinary edit leaves the card `valid`', async () => {
    const s = await scene({ doc: (w) => policyDoc(w, { parties: { ...policyDoc(w).parties, updaters: [ref(w.moderator)] } }) });
    const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.w.submit(m, { updater: s.w.moderator.p, newK: randomBytes(32) })).ok).toBe(true); s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card);
    expect([r.result, r.reason]).toEqual(['valid', undefined]);
  });
});

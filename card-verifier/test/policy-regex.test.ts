// SPDX-License-Identifier: Apache-2.0
// C6 (code review): a field pattern in a policy must not be able to hang the verifier. The press now refuses such a policy, so the scene is built with
// the press check switched off (a press that does not check, or a policy that came from elsewhere).
import { describe, it, expect, vi } from 'vitest';
import { scene, policyDoc } from './harness.js';

const flag = globalThis as unknown as { __anyRegex?: boolean; __anyRule?: boolean };
vi.mock('../../press-core/src/policy.js', async (orig) => {
  const m = await orig<typeof import('../../press-core/src/policy.js')>();
  return { ...m, usesAllUnderPolicy: (d: unknown) => (flag.__anyRule ? false : m.usesAllUnderPolicy(d)),
    permissionsOf: (p: Parameters<typeof m.permissionsOf>[0], c: string, u: boolean) => m.permissionsOf(flag.__anyRule ? { ...p, parties: { ...p.parties, revokers: [] } } : p, c, u) };
});
vi.mock('../../press-core/src/subcard.js', async (orig) => {
  const m = await orig<typeof import('../../press-core/src/subcard.js')>();
  return { ...m, isLinearTimeRegex: (s: string) => (flag.__anyRegex ? true : m.isLinearTimeRegex(s)) };
});

import { checkFieldDefinitions } from '../src/policy.js';
describe('C6: policy patterns', () => {
  it('the field check itself finishes within 50 ms on the review pattern and a 40-character value', () => {
    const t = Date.now();
    const f = checkFieldDefinitions([{ name: 'role', type: 'text', regex: '^(a+)+$' }], { role: 'a'.repeat(40) + '!' });
    expect(Date.now() - t).toBeLessThan(50);
    expect(f).toEqual(['FIELD_REGEX_UNSAFE:role']);
    expect(checkFieldDefinitions([{ name: 'r', type: 'text', regex: '^a*$' }], { r: 'a'.repeat(5000) })).toEqual(['FIELD_INVALID:r']);   // over the length cap
  });
  it('a catastrophic pattern does not hang a whole card check, with a trusted chain or an untrusted one; an invalid pattern is a policy failure, not `unavailable`', async () => {
    flag.__anyRegex = true;
    let s, broken;
    try {
      s = await scene({ doc: (w) => policyDoc(w, { field_definitions: [{ name: 'role', type: 'text', regex: '^(a+)+$', required: true }] }) });
      broken = await scene({ doc: (w) => policyDoc(w, { field_definitions: [{ name: 'role', type: 'text', regex: '(', required: true }] }) });
    } finally { flag.__anyRegex = false; }
    const bad = await s.member('Bad', 61, { role: 'a'.repeat(40) + '!' }); s.keys.set(bad, bad.K);
    let t = Date.now(); const r = await s.verifier.verifyCard(bad.p.card);
    expect(Date.now() - t).toBeLessThan(2000);
    expect([r.result, r.reason]).toEqual(['invalid', 'POLICY_VIOLATION']);
    t = Date.now(); const u = await s.verifierWith({ trustedRoots: [] }).verifyCard(bad.p.card);
    expect(Date.now() - t).toBeLessThan(2000);
    expect([u.result, u.reason]).toEqual(['invalid', 'CHAIN_NOT_TRUSTED']);
    const m = await broken.member('M', 61, { role: 'x' }); broken.keys.set(m, m.K);
    const rb = await broken.verifier.verifyCard(m.p.card);
    expect([rb.result, rb.reason]).toEqual(['invalid', 'POLICY_VIOLATION']);
  }, 200_000);
});

describe('C6 (code review 2): several repetitions in a row cannot slow the check', () => {
  it('`^.*.*.*!$` on a value at the length cap is decided in well under a second, and the six-part pattern too', () => {
    for (const regex of ['^.*.*.*!$', '^.*.*.*.*.*.*!$']) {
      const t = Date.now();
      const f = checkFieldDefinitions([{ name: 'role', type: 'text', regex }], { role: 'a'.repeat(4096) });
      expect(Date.now() - t, regex).toBeLessThan(500);
      expect(f).toEqual(['FIELD_INVALID:role']);
    }
    expect(checkFieldDefinitions([{ name: 'role', type: 'text', regex: '^.*.*.*!$' }], { role: 'ab!' })).toEqual([]);
  });
});

describe('C6 (code review 3): the work for a whole card is budgeted', () => {
  it('40 fields with a large-class pattern finish well under a second and are refused with FIELD_BUDGET_EXCEEDED', () => {
    const cls = '[' + Array.from({ length: 80 }, (_, i) => String.fromCharCode(0x4e00 + i * 3) + String.fromCharCode(0x4e00 + i * 3 + 1)).join('') + ']{999}b';
    const defs = Array.from({ length: 40 }, (_, i) => ({ name: 'f' + i, type: 'text', regex: cls }));
    const fields = Object.fromEntries(defs.map((d) => [d.name, String.fromCharCode(0x4e00).repeat(4096)]));
    const t = Date.now(); const f = checkFieldDefinitions(defs, fields);
    expect(Date.now() - t).toBeLessThan(900);
    expect(f).toContain('FIELD_BUDGET_EXCEEDED');
  });
  it('an ordinary card is still judged field by field', () => {
    const defs = Array.from({ length: 40 }, (_, i) => ({ name: 'f' + i, type: 'text', regex: '^[a-z]+$' }));
    const fields = Object.fromEntries(defs.map((d) => [d.name, 'abc']));
    expect(checkFieldDefinitions(defs, fields)).toEqual([]);
  });
});

describe('N1 (code review 3), provisional: revokers all_under_policy is not accepted in the alpha', () => {
  it('a card under such a policy is invalid with POLICY_VIOLATION and the distinct code in the policy check', async () => {
    flag.__anyRule = true; let s, m;     // the press would refuse this policy, so it is built with the press check off
    try { s = await scene({ doc: (w) => policyDoc(w, { parties: { issuers: [{ card: w.issuer.p.card, scid: w.issuer.p.scid }], revokers: 'all_under_policy', updaters: null, link_signers: [], new_cards_per_day: 200 } }) });     m = await s.member('M', 61, { role: 'x' }); s.keys.set(m, m.K); } finally { flag.__anyRule = false; }
    const r = await s.verifier.verifyCard(m.p.card);
    expect([r.result, r.reason]).toEqual(['invalid', 'POLICY_VIOLATION']);
    expect(JSON.stringify(r)).toContain('POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA');
  });
});

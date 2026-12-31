// SPDX-License-Identifier: Apache-2.0
// Stage 5a (card_validation): policy creation compliance. A policy card's field_definitions must satisfy every `policy_creation` restriction collected up the chain of its issuers' own policies.
import { describe, it, expect } from 'vitest';
import { b64u, hex, POLICY_FIELD } from '../../press-core/src/index.js';
import { scene, subIssuer, policyDoc, Person, ROOT_POLICY } from './harness.js';

const restrictions = { field_restrictions: [{ name: 'department', required: true, type: 'text', regex: '^(news|ads)$' }, { name: 'secret', prohibited: true }] };
const dept = { name: 'department', type: 'text', regex: '^(news|ads)$', required: true };

async function world(defs: unknown[]) {
  const s = await scene({ policyCreation: restrictions });
  const sub = await subIssuer(s);
  const { w } = s;
  const pp2 = Person.create('example.com', 90);
  const P2 = w.newCard(pp2, sub.S.p, sub.policyB, [sub.S.p, w.issuer.p], {});
  P2.ancestors = [sub.ancS, sub.ancB, s.issuerAnc] as never;
  P2.fields = { [POLICY_FIELD]: { ...policyDoc(w), field_definitions: defs } } as never; P2.authors = {};
  const r = await w.submit(P2); if (!r.ok) throw new Error('policy card refused ' + JSON.stringify(r));
  s.keys.set(P2, P2.K);
  const ancP2 = { card: P2.p.card, scid: P2.p.scid, version: 0, blob: hex(P2.head!.proofBlob.hash), key: b64u(P2.K) };
  const member = async () => {
    const p = Person.create('example.com', 91);
    const m = w.newCard(p, w.issuer.p, { scid: pp2.scid, version: 0 }, [w.issuer.p, w.moderator.p], { name: 'Member' });
    m.ancestors = [s.issuerAnc, ancP2, sub.ancS, sub.ancB] as never;
    const x = await w.submit(m); if (!x.ok) throw new Error('member refused ' + JSON.stringify(x));
    s.keys.set(m, m.K); return m;
  };
  return { s, P2, member };
}
describe('Stage 5a: policy creation compliance', () => {
  it('a policy card that meets every collected restriction is compliant', async () => {
    const { s, P2 } = await world([dept]);
    const r = await s.verifier.verifyPolicyCard(P2.p.card);
    expect([r.card.result, r.compliant, r.failed]).toEqual(['valid', true, []]);
  });
  it('a policy card that lacks a required field, has another regex, or carries a prohibited field is non-compliant; cards issued under it inherit the flag and are reported', async () => {
    for (const [defs, code] of [[[], 'POLICY_CREATION:MISSING:department'], [[{ ...dept, regex: '^.*$' }], 'POLICY_CREATION:REGEX:department'], [[dept, { name: 'secret', type: 'text' }], 'POLICY_CREATION:PROHIBITED:secret']] as const) {
      const { s, P2, member } = await world([...defs]);
      const r = await s.verifier.verifyPolicyCard(P2.p.card);
      expect([r.compliant, r.failed]).toEqual([false, [code]]);
      const m = await member();
      const c = await s.verifier.verifyCard(m.p.card);
      expect([c.result, c.reason, c.policy_compliant, c.non_compliance_reported]).toEqual(['invalid', 'POLICY_VIOLATION', false, true]);
      expect(s.reports.list[0]!.failed).toContain(code);
    }
  });
  it('a policy card with no restriction above it, and a card that is not a policy card, are handled', async () => {
    const s = await scene(); const sub = await subIssuer(s); void sub;
    const m = await s.member('Plain', 61); s.keys.set(m, m.K);
    const r = await s.verifier.verifyPolicyCard(m.p.card);
    expect([r.compliant, r.failed]).toEqual([null, ['NOT_A_POLICY_CARD']]);
    void ROOT_POLICY;
  });
});

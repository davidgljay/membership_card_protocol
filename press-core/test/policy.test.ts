// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { cardIdHex } from '../src/hash.js';
import { POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA, usesAllUnderPolicy, POLICY_FIELD, findPolicyAncestor, parsePolicyDocument, policyFromContent, MAX_KEY_RECIPIENTS, checkPolicyPublishable, linkSigningDecision, mayIssue, mayUpdatePolicy, parsePolicyParties, permissionsOf, requiredRecipientCards, type PartyRef, type PolicyParties } from '../src/policy.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };
const ref = (name: string): PartyRef => ({ card: cardIdHex(name), scid: name });
const A = ref('QmA'), B = ref('QmB'), C = ref('QmC'), D = ref('QmD');
const policy = (over: Partial<PolicyParties['parties']> = {}, kr: PartyRef[] = [A, B]): PolicyParties => ({
  key_recipients: kr, parties: { issuers: [A], revokers: [A, B], updaters: null, link_signers: [], new_cards_per_day: 200, ...over },
});

describe('policy parties (tests 236, 241, 153, 220, 242, 243, 199, 170)', () => {
  it('236: key_recipients carry {card, scid}; the card id must equal H(scid); unknown members refused', () => {
    expect(parsePolicyParties(policy()).key_recipients[0]!.scid).toBe('QmA');
    expect(code(() => parsePolicyParties({ ...policy(), key_recipients: [{ card: cardIdHex('QmX'), scid: 'QmY' }] }))).toBe('PARTY_CARD_SCID_MISMATCH');
    expect(code(() => parsePolicyParties({ ...policy(), extra: 1 }))).toBe('UNKNOWN_FIELD');
    expect(code(() => parsePolicyParties({ key_recipients: [], parties: { ...policy().parties, bogus: 1 } }))).toBe('UNKNOWN_FIELD');
    expect(code(() => parsePolicyParties({ key_recipients: [], parties: { issuers: [] } }))).toBe('MISSING_FIELD');
  });
  it('236 and 220: the two-revoker check works from the policy text alone; POLICY_REVOKERS_MISSING', () => {
    expect(() => checkPolicyPublishable(policy())).not.toThrow();
    expect(code(() => checkPolicyPublishable(policy({ revokers: [A] })))).toBe('POLICY_REVOKERS_MISSING');
    expect(code(() => checkPolicyPublishable(policy({ revokers: [] })))).toBe('POLICY_REVOKERS_MISSING');
    // listed as a revoker but without an envelope (not in key_recipients) does not count
    expect(code(() => checkPolicyPublishable(policy({ revokers: [A, C] })))).toBe('POLICY_REVOKERS_MISSING');
    expect(code(() => checkPolicyPublishable(policy({ revokers: [A, A] })))).toBe('POLICY_REVOKERS_MISSING'); // one card twice is one
  });
  it('220: the rule all_under_policy is refused in the alpha (provisional, security-review-code-3 N1); a revoked card is not counted', () => {
    expect(code(() => checkPolicyPublishable(policy({ revokers: 'all_under_policy' })))).toBe('POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA');
    expect(usesAllUnderPolicy({ parties: { revokers: 'all_under_policy' } })).toBe(true); expect(usesAllUnderPolicy({ parties: { revokers: [] } })).toBe(false); expect(usesAllUnderPolicy(null)).toBe(false);
    expect(POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA).toBe('POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA');
    expect(code(() => checkPolicyPublishable(policy(), { isRevoked: (c) => c === B.card }))).toBe('POLICY_REVOKERS_MISSING');
  });
  it('199: more than six key_recipients or three auditors refused; no card needs over 12 envelopes', () => {
    const many = ['QmK1', 'QmK2', 'QmK3', 'QmK4', 'QmK5', 'QmK6', 'QmK7'].map(ref);
    expect(code(() => checkPolicyPublishable(policy({ revokers: 'all_under_policy' }, many)))).toBe('TOO_MANY_KEY_RECIPIENTS');
    expect(code(() => checkPolicyPublishable(policy({ revokers: 'all_under_policy' }), { auditors: [A, B, C, D] }))).toBe('TOO_MANY_AUDITORS');
    const six = many.slice(0, MAX_KEY_RECIPIENTS);
    expect(() => checkPolicyPublishable(policy({ revokers: [A, B] }, six.length >= 2 ? [A, B, ...six.slice(2)] : six), { auditors: [A, B, C] })).not.toThrow(); // 3 + 6 + 3 = 12
  });
  it('241: a range of cards may update the policy; updaters null defers upward', () => {
    expect(mayUpdatePolicy(policy({ updaters: [A, C] }), C.card, () => false)).toBe(true);
    expect(mayUpdatePolicy(policy({ updaters: [A, C] }), D.card, () => true)).toBe(false);
    expect(mayUpdatePolicy(policy({ updaters: null }), D.card, () => true)).toBe(true);
    expect(mayUpdatePolicy(policy({ updaters: null }), D.card, () => false)).toBe(false);
  });
  it('153: key_recipients and revokers may freeze and revoke; the rule alone gives revoke only', () => {
    const p = policy();
    expect(permissionsOf(p, A.card, true)).toMatchObject({ revoke: true, freeze: true, envelope: true });
    expect(permissionsOf(p, C.card, true)).toMatchObject({ revoke: false, freeze: false, envelope: false });
    const rule = policy({ revokers: 'all_under_policy' });
    expect(code(() => permissionsOf(rule, C.card, true))).toBe('POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA');   // refused in evaluation too, until updater_ref carries the DID
    // revoker not in key_recipients: may revoke but not freeze
    expect(permissionsOf(policy({ revokers: [A, B, C] }), C.card, true)).toMatchObject({ revoke: true, freeze: false });
  });
  it('242: a list of revokers has no per-signer cap; all_under_policy is parked for the alpha', () => {
    const many = Array.from({ length: 64 }, (_, i) => ref('Qm' + i)); const rule = policy({ revokers: many });
    for (const m of many) expect(permissionsOf(rule, m.card, true).revoke).toBe(true);
    expect(code(() => checkPolicyPublishable(policy({ revokers: 'all_under_policy' })))).toBe('POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA');
  });
  it('243: a revoker that is not a link signer cannot sign a link or issue; link signer above the limit uses recovery', () => {
    const p = policy({ link_signers: [C] });
    expect(linkSigningDecision(p, { card: B.card, isIssuer: false, issuerRevoked: false }, 0)).toMatchObject({ allowed: false });
    expect(mayIssue(p, B.card)).toBe(false); expect(mayIssue(p, A.card)).toBe(true);
    expect(linkSigningDecision(p, { card: C.card, isIssuer: false, issuerRevoked: true }, 3)).toEqual({ allowed: true, needsRecovery: false });
    expect(linkSigningDecision(p, { card: C.card, isIssuer: false, issuerRevoked: true }, 20)).toEqual({ allowed: true, needsRecovery: true });
    // a revoked issuer that is not listed signs nothing
    expect(linkSigningDecision(p, { card: A.card, isIssuer: true, issuerRevoked: true }, 0).allowed).toBe(false);
  });
  it('221 and 244: after the issuer is revoked, listed revokers revoke members; no new content key is required; a revoked card is not a required recipient', () => {
    const p = policy({ link_signers: [C] });
    expect(permissionsOf(p, B.card, true).revoke).toBe(true);
    expect(requiredRecipientCards(p, A.card, [], () => false)).toEqual([A.card, B.card].sort());
    expect(requiredRecipientCards(p, A.card, [], (c) => c === A.card)).toEqual([B.card]);
  });
  it('170 (library part): required recipients include issuer, key_recipients and auditors', () => {
    expect(requiredRecipientCards(policy(), C.card, [D], () => false)).toEqual([C.card, A.card, B.card, D.card].sort());
  });
});

describe('policy document (PCF 4.8, W60)', () => {
  const A = { card: cardIdHex('QmA'), scid: 'QmA' };
  const base = () => ({ v: 1, key_recipients: [A], parties: { issuers: [A], revokers: 'all_under_policy', updaters: null, link_signers: [], new_cards_per_day: 200 } });
  it('parses every member the code reads; optional members stay absent', () => {
    const full = { ...base(), auditors: [A], deletion_permissions: { holder_may: false, named: [A.card] }, subcard_capabilities: ['login'], subcard_max_validity_days: 30, max_active_subcards: 8,
      accept_t1: true, dns_admin: false, allow_open_offers: true, open_offer_limits: { allow_unbounded: false, max_acceptances_cap: 10 } };
    expect(parsePolicyDocument(full).deletion_permissions?.holder_may).toBe(false);
    expect(parsePolicyDocument(base()).auditors).toBeUndefined();
  });
  it('refuses an unknown member, an unknown version, a missing parties member and a party whose card is not H(scid)', () => {
    expect(code(() => parsePolicyDocument({ ...base(), surprise: 1 }))).toBe('UNKNOWN_FIELD');
    expect(code(() => parsePolicyDocument({ ...base(), v: 2 }))).toBe('BAD_VALUE');
    expect(code(() => parsePolicyDocument({ ...base(), open_offer_limits: { bogus: 1 } }))).toBe('UNKNOWN_FIELD');
    const { parties, ...rest } = base();
    expect(code(() => parsePolicyDocument(rest))).toBe('MISSING_FIELD');
    expect(code(() => parsePolicyDocument({ ...base(), auditors: [{ card: cardIdHex('QmX'), scid: 'QmY' }] }))).toBe('PARTY_CARD_SCID_MISMATCH');
  });
  it('the document is the member mcp.policy of the content fields', () => {
    expect(policyFromContent({ fields: { [POLICY_FIELD]: base() } }).v).toBe(1);
    expect(code(() => policyFromContent({ fields: {} }))).toBe('POLICY_DOCUMENT_MISSING');
  });
  it('ancestor reader rule: exactly one entry for the reference, with card = H(scid)', () => {
    const e = { card: A.card, scid: 'QmA', version: 3, blob: '00'.repeat(32), key: 'x' };
    expect(findPolicyAncestor([e], { scid: 'QmA', version: 3 })).toBe(e);
    expect(findPolicyAncestor([e], { scid: 'QmA', version: 2 })).toBeNull();
    expect(findPolicyAncestor([e, { ...e }], { scid: 'QmA', version: 3 })).toBeNull();
    expect(findPolicyAncestor([{ ...e, card: cardIdHex('QmB') }], { scid: 'QmA', version: 3 })).toBeNull();
  });
});

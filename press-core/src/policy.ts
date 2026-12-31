// SPDX-License-Identifier: Apache-2.0
// Policy fields of this format (PCF 4.3, 4.8): key_recipients and parties; who may revoke, freeze, issue, update, sign links.
import { FormatError, hex } from './bytes.js';
import { cardIdHex } from './hash.js';
import { policyPartiesSchema } from './objects.js';
import { validate } from './schema.js';

export interface PartyRef { card: string; scid: string }
export interface PolicyParties {
  key_recipients: PartyRef[];
  parties: { issuers: PartyRef[]; revokers: 'all_under_policy' | PartyRef[]; updaters: PartyRef[] | null; link_signers: PartyRef[]; new_cards_per_day: number };
}
export const MAX_KEY_RECIPIENTS = 6, MAX_AUDITORS = 3, MAX_HEADER_ENVELOPES = 12, FIXED_ENVELOPES = 3;

/** Strict parse of the members this format adds to a policy (unknown members refused), and the card id = H(scid) check of 4.3 (test 236). */
export function parsePolicyParties(o: unknown): PolicyParties {
  validate(policyPartiesSchema, o);
  const p = o as PolicyParties;
  const lists: PartyRef[][] = [p.key_recipients, p.parties.issuers, Array.isArray(p.parties.revokers) ? p.parties.revokers : [], p.parties.updaters ?? [], p.parties.link_signers];
  for (const l of lists) for (const r of l) if (cardIdHex(r.scid) !== r.card) throw new FormatError('PARTY_CARD_SCID_MISMATCH');
  return p;
}

export interface PublishCheck { isRevoked?: (card: string) => boolean; auditors?: PartyRef[] }
/**
 * A policy used to issue is refused when published unless revokers is the rule "all_under_policy" or lists at least two
 * cards that are not revoked, each also listed in key_recipients (POLICY_REVOKERS_MISSING). Computed from the policy text
 * (and the revoked state of the named cards) alone. A policy naming too many recipients or auditors is refused (test 199).
 */
export function checkPolicyPublishable(p: PolicyParties, c: PublishCheck = {}): { warnings: string[] } {
  const isRevoked = c.isRevoked ?? (() => false);
  if (p.key_recipients.length > MAX_KEY_RECIPIENTS) throw new FormatError('TOO_MANY_KEY_RECIPIENTS');
  if ((c.auditors?.length ?? 0) > MAX_AUDITORS) throw new FormatError('TOO_MANY_AUDITORS');
  if (FIXED_ENVELOPES + p.key_recipients.length + (c.auditors?.length ?? 0) > MAX_HEADER_ENVELOPES) throw new FormatError('TOO_MANY_ENVELOPES');
  const warnings: string[] = [];
  const rv = p.parties.revokers;
  if (rv === 'all_under_policy') warnings.push('ALL_UNDER_POLICY_REVOKERS'); // wallet warns on publish (test 242)
  else {
    const ok = rv.filter((r) => !isRevoked(r.card) && p.key_recipients.some((k) => k.card === r.card));
    if (new Set(ok.map((r) => r.card)).size < 2) throw new FormatError('POLICY_REVOKERS_MISSING');
  }
  return { warnings };
}

export interface Permissions { revoke: boolean; freeze: boolean; issue: boolean; signLink: boolean; updatePolicy: boolean; envelope: boolean }
const has = (l: PartyRef[], card: string) => l.some((r) => r.card === card);
/**
 * Permission to revoke gives no other power (4.3). The rule "all cards under this policy" alone gives revoke, not freeze.
 * Freeze needs a listing in BOTH key_recipients and parties.revokers (R5-H2).
 */
export function permissionsOf(p: PolicyParties, card: string, underPolicy: boolean): Permissions {
  const rv = p.parties.revokers;
  const listedRevoker = Array.isArray(rv) && has(rv, card);
  const revoke = listedRevoker || (rv === 'all_under_policy' && underPolicy);
  return {
    revoke, freeze: listedRevoker && has(p.key_recipients, card), issue: has(p.parties.issuers, card),
    signLink: has(p.parties.link_signers, card), updatePolicy: p.parties.updaters !== null && has(p.parties.updaters, card),
    envelope: has(p.key_recipients, card),
  };
}

/** parties.updaters: any card in the range may publish a new policy version; null defers to the policy above (test 241). */
export function mayUpdatePolicy(p: PolicyParties, card: string, deferUp: () => boolean): boolean {
  return p.parties.updaters === null ? deferUp() : has(p.parties.updaters, card);
}

/** Successor link signing (7.3): only link signers; above the per-issuer daily limit the issuer's recovery key is needed (test 243). */
export function linkSigningDecision(p: PolicyParties, signer: { card: string; isIssuer: boolean; issuerRevoked: boolean }, linksToday: number, dailyLimit = 20):
  { allowed: boolean; needsRecovery: boolean; reason?: string } {
  const listed = has(p.parties.link_signers, signer.card);
  if (!signer.isIssuer && !listed) return { allowed: false, needsRecovery: false, reason: 'NOT_LINK_SIGNER' };
  if (signer.isIssuer && signer.issuerRevoked && !listed) return { allowed: false, needsRecovery: false, reason: 'NOT_LINK_SIGNER' };
  return { allowed: true, needsRecovery: linksToday >= dailyLimit };
}
/** A revoker that is not a listed issuer cannot issue a new card (test 243). */
export const mayIssue = (p: PolicyParties, card: string) => has(p.parties.issuers, card);

/**
 * The allowed-recipient list the readers recompute (4.3, R3-H1): issuer, issuer's recovery receiving key holder, every
 * key_recipients entry, every auditor. A revoked card is never a required recipient (R5-M1).
 */
export function requiredRecipientCards(p: PolicyParties, issuerCard: string, auditors: PartyRef[], isRevoked: (c: string) => boolean): string[] {
  const out = new Set<string>();
  if (!isRevoked(issuerCard)) out.add(issuerCard);
  for (const r of [...p.key_recipients, ...auditors]) if (!isRevoked(r.card)) out.add(r.card);
  return [...out].sort();
}
export { hex };

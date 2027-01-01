// SPDX-License-Identifier: Apache-2.0
// Policy fields of this format (PCF 4.3, 4.8): key_recipients and parties; who may revoke, freeze, issue, update, sign links.
import { isLinearTimeRegex } from './subcard.js';
import { FormatError, hex } from './bytes.js';
import { cardIdHex } from './hash.js';
import { policyPartiesSchema } from './objects.js';
import * as S from './schema.js';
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


// ---- the policy content document (PCF 4.8, W60) --------------------------------------------------------------------------------------
/** The member of the policy card's content part `fields` that holds the policy document. */
export const POLICY_FIELD = 'mcp.policy';
export const POLICY_DOCUMENT_VERSION = 1;
const partyRef = S.obj({ card: S.hex32, scid: S.re(/^[A-Za-z0-9]{1,128}$/) });
export const policyDocumentSchema: S.S = S.obj({
  v: S.lit(POLICY_DOCUMENT_VERSION),
  key_recipients: S.arr(partyRef, 64),
  parties: S.obj({
    issuers: S.arr(partyRef, 64), revokers: S.oneOf(S.lit('all_under_policy'), S.arr(partyRef, 64)),
    updaters: S.nullable(S.arr(partyRef, 64)), link_signers: S.arr(partyRef, 64), new_cards_per_day: S.int(1, 100000),
  }),
  auditors: S.opt(S.arr(partyRef, 8)),
  deletion_permissions: S.opt(S.obj({ holder_may: S.opt(S.bool), named: S.opt(S.arr(S.hex32, 16)) })),
  subcard_capabilities: S.opt(S.arr(S.str(128), 64)),
  subcard_max_validity_days: S.opt(S.int(1, 3650)),
  max_active_subcards: S.opt(S.int(1, 1024)),
  accept_t1: S.opt(S.bool),
  dns_admin: S.opt(S.bool),
  allow_open_offers: S.opt(S.bool),
  open_offer_limits: S.opt(S.obj({
    max_acceptances_cap: S.opt(S.int(1, 0xffffffff)), max_validity_days: S.opt(S.int(1, 3650)), allow_unbounded: S.opt(S.bool),
    max_active_offers_per_issuer: S.opt(S.int(1, 10000)), claim_rate_cap_per_minute: S.opt(S.int(1, 1_000_000)),
  })),
  field_definitions: S.opt(S.arr(S.any, 256)),         // older members, defined by card_protocol_spec.md; presses do not evaluate them
  revocation_permissions: S.opt(S.any),
  requester_predicate: S.opt(S.any),
});
export interface PolicyDocument {
  v: 1; key_recipients: PartyRef[]; parties: PolicyParties['parties'];
  auditors?: PartyRef[]; deletion_permissions?: { holder_may?: boolean; named?: string[] };
  subcard_capabilities?: string[]; subcard_max_validity_days?: number; max_active_subcards?: number; accept_t1?: boolean; dns_admin?: boolean;
  allow_open_offers?: boolean;
  open_offer_limits?: { max_acceptances_cap?: number; max_validity_days?: number; allow_unbounded?: boolean; max_active_offers_per_issuer?: number; claim_rate_cap_per_minute?: number };
  field_definitions?: unknown[]; revocation_permissions?: unknown; requester_predicate?: unknown;
}
/** Strict parse of a policy document: exact members (unknown refused), version 1, and card id = H(scid) for every named party (4.3). */
export function parsePolicyDocument(o: unknown): PolicyDocument {
  validate(policyDocumentSchema, o);
  const d = o as PolicyDocument;
  parsePolicyParties({ key_recipients: d.key_recipients, parties: d.parties });
  for (const r of d.auditors ?? []) if (cardIdHex(r.scid) !== r.card) throw new FormatError('PARTY_CARD_SCID_MISMATCH');
  return d;
}
/** The policy document of a policy card's content part (`fields["mcp.policy"]`), or a refusal. */
export function policyFromContent(content: { fields: unknown }): PolicyDocument {
  const f = content.fields as Record<string, unknown> | null;
  if (!f || typeof f !== 'object' || !(POLICY_FIELD in f)) throw new FormatError('POLICY_DOCUMENT_MISSING');
  return parsePolicyDocument(f[POLICY_FIELD]);
}
export interface AncestorKey { card: string; scid: string; version: number; blob: string; key: string }
/**
 * The ancestor-key reader rule (PCF 10.1, W60): a policy is read from the ancestor list of the proof part of a card that names it.
 * The entry is the one whose `scid` and `version` are the card's `policy` reference; its `card` must be H(scid). Anything else
 * (no entry, a second entry for the same reference, a wrong card id) is "policy unknown" and the reader fails closed.
 */
export function findPolicyAncestor(ancestors: AncestorKey[], ref: { scid: string; version: number }): AncestorKey | null {
  const m = ancestors.filter((a) => a.scid === ref.scid && a.version === ref.version);
  if (m.length !== 1 || cardIdHex(m[0]!.scid) !== m[0]!.card) return null;
  return m[0]!;
}

/**
 * PROVISIONAL, ALPHA ONLY (security-review-code-3 N1, SPEC-QUESTIONS [OWNER]): the rule `revokers: "all_under_policy"` is refused at publication and in
 * evaluation until `updater_ref` carries the updater's DID, so that a verifier can read such a revocation. The schema still accepts the rule.
 * This temporarily narrows the owner's decision that any range of cards may be revokers, all-under-policy included.
 */
export const POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA = 'POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA';
export const usesAllUnderPolicy = (doc: unknown): boolean => (doc as { parties?: { revokers?: unknown } } | null)?.parties?.revokers === 'all_under_policy';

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
  if (rv === 'all_under_policy') throw new FormatError(POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA);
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
  if (rv === 'all_under_policy') throw new FormatError(POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA);
  void underPolicy;       // only the all_under_policy rule used it; kept so callers do not change when the rule returns
  const listedRevoker = has(rv, card);
  const revoke = listedRevoker;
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

/**
 * C6: the field patterns of a policy document must be ones a linear-time engine could run (`isLinearTimeRegex`). Returns the first field name whose pattern
 * is not, or null. A press refuses a policy card that carries one; the verifier never runs one.
 */
export function unsafePolicyPattern(doc: unknown): string | null {
  const defs = (doc as { field_definitions?: unknown } | null)?.field_definitions;
  if (!Array.isArray(defs)) return null;
  for (const d of defs) {
    const x = d as { name?: unknown; type?: unknown; regex?: unknown } | null;
    if (x && typeof x === 'object' && typeof x.regex === 'string' && !isLinearTimeRegex(x.regex)) return typeof x.name === 'string' ? x.name : '?';
  }
  return null;
}

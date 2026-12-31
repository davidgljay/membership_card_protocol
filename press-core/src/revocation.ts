// SPDX-License-Identifier: Apache-2.0
// Revocation rules of PCF 7.1 as pure functions: results and their priority, who may revoke, date rules, frozen fields,
// the chain date table. Time is passed in; nothing here reads a clock.
import { FormatError } from './bytes.js';
import { type ProofPart } from './version.js';

// ---- the twelve results and their priority (7.1) -----------------------------------------------------------
export const RESULTS = [
  'invalid', 'revoked', 'governance_expired', 'governance_unwitnessed', 'expired', 'unavailable', 'not_latest', 'unreadable',
  'content_missing', 'chain_unconfirmed', 'revocation_pending', 'issuance_policy_unavailable', 'valid',
] as const;
export type Result = (typeof RESULTS)[number];
/** "When several apply, the result is the first in the table above, top to bottom." */
export function pickResult(applicable: Result[]): Result {
  for (const r of RESULTS) if (applicable.includes(r)) return r;
  throw new FormatError('NO_RESULT');
}

// ---- who may revoke (7.1 "Who may self-revoke", H6) ------------------------------------------------------------
export type RevokerKind = 'self_daily' | 'self_recovery' | 'card_above' | 'listed_party' | 'rule_party' | 'higher_recovery';
export interface RevokeTarget { usedAsPolicyRootOrIssuer: boolean; hasRecoveryKey: boolean }
/** Daily-key self-revocation of a policy, root or issuing card is refused; those need the recovery key or the card above (test 135). */
export function checkRevoker(kind: RevokerKind, t: RevokeTarget): void {
  if (kind === 'self_daily' && t.usedAsPolicyRootOrIssuer) throw new FormatError('SELF_REVOCATION_NOT_ALLOWED');
  if (kind === 'self_recovery' && !t.hasRecoveryKey) throw new FormatError('RECOVERY_KEY_MISSING');
}

/** Round 7 (J6, W111): the `valid_until` a revoked version states when the card never had an expiry, so a verifier that cannot read the earlier version can tell "none" from "unknown". */
export const NO_EXPIRY = '9999-12-31T23:59:59Z';
export const isNoExpiry = (d: string | null | undefined): boolean => !!d && Date.parse(d) === Date.parse(NO_EXPIRY);

// ---- date rules (7.1 "Who may set the date") -------------------------------------------------------------------------
export const CLOCK_TOLERANCE_MS = 30_000;
export const MEMBER_BACKDATE_MS = 24 * 3600 * 1000;
export type DateSigner = 'self' | 'self_recovery' | 'date_setting_daily' | 'date_setting_recovery' | 'named_party' | 'committee';
export interface RevocationDateInput {
  certTime: number; effective: number; signer: DateSigner;
  /** the revoked card has issued others, by function (a policy, a root or an issuer) */
  cardIssuedOthers: boolean; isRoot: boolean;
  /** the signer's own governing revocation date, when the signer is a card that is itself revoked and signs after it */
  signerGoverningDate?: number;
  /** a named party's complete revocation ended a freeze, so the date-setting party must use its recovery key (R5-L9) */
  endedFreezeByNamedParty?: boolean;
}
/**
 * Returns the effective date the press records. Throws REVOCATION_DATE_IN_FUTURE or BACKDATE_NOT_ALLOWED.
 * Tests 189, 210, 211, 239, 240, 253.
 */
export function checkRevocationDate(i: RevocationDateInput): number {
  if (i.effective > i.certTime + CLOCK_TOLERANCE_MS) throw new FormatError('REVOCATION_DATE_IN_FUTURE');
  // "Revocation after the signer's own date reads as certificate time" (R5-H1): a hostile card's backdating cannot invalidate the community.
  if (i.signerGoverningDate !== undefined && i.signerGoverningDate <= i.certTime) return i.certTime;
  const backdated = i.effective < i.certTime - CLOCK_TOLERANCE_MS;
  if (!backdated) return i.effective;
  const selfSigner = i.signer === 'self' || i.signer === 'self_recovery';
  if (i.isRoot) { if (i.signer === 'committee') return i.effective; throw new FormatError('BACKDATE_NOT_ALLOWED'); }
  if (i.signer === 'date_setting_daily') {
    if (i.endedFreezeByNamedParty) throw new FormatError('BACKDATE_NOT_ALLOWED'); // needs the recovery key
    return i.effective;
  }
  if (i.signer === 'date_setting_recovery') return i.effective;
  if (selfSigner && !i.cardIssuedOthers && i.effective >= i.certTime - MEMBER_BACKDATE_MS) return i.effective; // member: at most 24 h back
  throw new FormatError('BACKDATE_NOT_ALLOWED');
}

/** The date-setting party of a revoked card: the card above; if revoked, the next card up that is not revoked; at the top, the committee. */
export function dateSettingParty(chainAbove: { card: string; revoked: boolean }[]): { card: string } | 'committee' {
  for (const c of chainAbove) if (!c.revoked) return { card: c.card };
  return 'committee';
}

export interface DateCorrection { signerCard: string; signerRevoked: boolean; signerIsRevokedCard: boolean; usesRecoveryKey: boolean; signerRank: number }
/**
 * Correction is made with the recovery key of the date-setting party or any higher card that is not revoked, in either direction.
 * A card's own recovery key cannot correct its own revocation; a revoked card signs nothing (R5-H1). Tests 212, 239, 211.
 */
export function checkDateCorrection(c: DateCorrection, dateSetting: { card: string } | 'committee', chainAboveCards: string[]): void {
  if (c.signerRevoked) throw new FormatError('REVOKED_CARD_SIGNS_NOTHING');
  if (c.signerIsRevokedCard) throw new FormatError('OWN_RECOVERY_CANNOT_CORRECT');
  if (!c.usesRecoveryKey) throw new FormatError('CORRECTION_NEEDS_RECOVERY_KEY');
  const ds = dateSetting === 'committee' ? null : dateSetting.card;
  const idx = chainAboveCards.indexOf(c.signerCard);
  const dsIdx = ds === null ? -1 : chainAboveCards.indexOf(ds);
  if (idx < 0 || (ds !== null && idx < dsIdx)) throw new FormatError('CORRECTION_NOT_ALLOWED');
}

export interface DateState { revoked_at: string | null; revoked_at_original: string | null }
/** The corrected date governs and both dates are kept. */
export function applyCorrection(prev: DateState, newDate: string): DateState {
  return { revoked_at: newDate, revoked_at_original: prev.revoked_at_original ?? prev.revoked_at };
}
/** When several revoked versions exist, the earliest effective date governs, except a correction by a higher card, which governs (a higher rank wins). */
export function governingDate(vs: { effective: number; correctionRank?: number }[]): number {
  const corrected = vs.filter((v) => v.correctionRank !== undefined);
  if (corrected.length) return corrected.reduce((a, b) => ((b.correctionRank as number) >= (a.correctionRank as number) ? b : a)).effective;
  return Math.min(...vs.map((v) => v.effective));
}
/** Frozen-then-revoked: only the date-setting party may use the freeze start as the date (R4-M8, test 228). */
export function suggestedDate(frozenSince: number | null, signer: DateSigner, certTime: number): number {
  if (frozenSince !== null && (signer === 'date_setting_daily' || signer === 'date_setting_recovery')) return frozenSince;
  return certTime;
}
/** A loud (9xx) date earlier than the revocation is a backdated effective date: no compromised_since on a revocation. Code range check. */
export const isLoud = (code: number) => code >= 900 && code <= 999;
export const isQuiet = (code: number) => code >= 800 && code <= 899;

// ---- an update on a revoked card (7.1 "Revoked stays revoked", "What else is frozen once revoked") ----------------------
export const FROZEN_AFTER_REVOCATION = ['revoked', 'issuance_block', 'replaces', 'recovery_receiving_key', 'ancestors', 'policy', 'issuer', 'subcard_epoch', 'revocation_code', 'recovery_commitment'] as const;
export interface RevokedUpdateCtx {
  updaterIsHolder: boolean; updaterAllowedByPolicy: boolean;
  /** who set `successor`: only the issuer, or when the issuer is revoked a party the policy names */
  successorSetBy?: 'issuer' | 'policy_party' | 'other';
  dateCorrection?: { authorised: boolean };
}
/** Tests 103, 104, 145, 190. Throws REVOKED_FINAL, HOLDER_CANNOT_UPDATE_REVOKED, UPDATER_NOT_ALLOWED, FROZEN_FIELD_CHANGED. */
export function checkUpdateOfRevoked(prev: ProofPart, next: ProofPart, ctx: RevokedUpdateCtx): void {
  if (!prev.revoked) return;
  if (!next.revoked) throw new FormatError('REVOKED_FINAL');
  if (ctx.updaterIsHolder) throw new FormatError('HOLDER_CANNOT_UPDATE_REVOKED');
  if (!ctx.updaterAllowedByPolicy) throw new FormatError('UPDATER_NOT_ALLOWED');
  for (const f of FROZEN_AFTER_REVOCATION) if (JSON.stringify(prev[f]) !== JSON.stringify(next[f])) throw new FormatError('FROZEN_FIELD_CHANGED', f);
  if (prev.revoked_at !== next.revoked_at || prev.revoked_at_original !== next.revoked_at_original) {
    if (!ctx.dateCorrection?.authorised) throw new FormatError('FROZEN_FIELD_CHANGED', 'revoked_at');
    if (next.revoked_at_original !== (prev.revoked_at_original ?? prev.revoked_at)) throw new FormatError('FROZEN_FIELD_CHANGED', 'revoked_at_original'); // both dates kept
  }
  if (JSON.stringify(prev.successor) !== JSON.stringify(next.successor) && ctx.successorSetBy !== 'issuer' && ctx.successorSetBy !== 'policy_party') throw new FormatError('SUCCESSOR_NOT_ALLOWED');
}
/** A revoked self-issued card (holder is also the issuer) has no permitted updater unless the policy names one (test 169). */
export function permittedUpdatersOfRevoked(opts: { holder: string; issuer: string; policyUpdaters: string[] }): string[] {
  return opts.policyUpdaters.filter((c) => c !== opts.holder);
}

// ---- the chain date table (7.1 "How a verifier uses the date") -------------------------------------------------
export type AncestorState = { kind: 'revoked'; governingDate: number } | { kind: 'frozen'; frozenSince: number } | { kind: 'itself_frozen' } | { kind: 'ok' };
export type ChainStep = 'carry_on' | 'ISSUED_AFTER_ISSUER_REVOKED' | 'revocation_pending';
/** Y is the card below A; `v0CertTime` is the certificate time of version 0 of Y, never the latest version. */
export function chainStep(a: AncestorState, v0CertTime: number): ChainStep {
  switch (a.kind) {
    case 'revoked': return v0CertTime < a.governingDate ? 'carry_on' : 'ISSUED_AFTER_ISSUER_REVOKED';
    case 'frozen': return v0CertTime < a.frozenSince ? 'carry_on' : 'revocation_pending';
    case 'itself_frozen': return 'revocation_pending';
    case 'ok': return 'carry_on';
  }
}
/** A version signed by an updater whose governing date is on or before that version's certificate time is not confirmed. Only an issuer or listed revoker re-signing clears it (R5-M7). */
export function versionConfirmed(updaterGoverningDate: number | null, versionCertTime: number): boolean {
  return updaterGoverningDate === null || versionCertTime < updaterGoverningDate;
}
export const clearsUnconfirmed = (updater: 'issuer' | 'listed_revoker' | 'holder' | 'other') => updater === 'issuer' || updater === 'listed_revoker';

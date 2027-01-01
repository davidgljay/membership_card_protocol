// SPDX-License-Identifier: Apache-2.0
// The successor link (PCF 7.3): a revoked card may point to a new card. A link moves an identity only when both cards agree and the issuer signed it;
// anything less is "claimed by the holder" and moves nothing. Only the `issuer` and `issuer_recovery` signers are checked here (see README: deferred).
import { CTX, cardIdHex, recoveryKeyMatches, unb64u, verifyObject } from '../../press-core/src/index.js';
import type { CardVerifier, VerifyOptions } from './card.js';
import { keyAt, keyValidAt } from './trust.js';
import type { CardResult } from './types.js';

export interface LinkResult {
  status: 'moved' | 'claimed_by_holder';
  /** why it is not a move, or which rule it passed; a code */
  reason?: string;
  old?: CardResult; new?: CardResult;
}
export interface LinkOptions {
  /** the old card's current key, sent by the new card's holder (R3-L11): the old card may have changed its key before the revoked version */
  oldKey?: Uint8Array; newKey?: Uint8Array;
}

export async function verifyLink(vf: CardVerifier, oldCard: string, newCard: string, o: LinkOptions = {}): Promise<LinkResult> {
  const claimed = (reason: string, extra: Partial<LinkResult> = {}): LinkResult => ({ status: 'claimed_by_holder', reason, ...extra });
  const sOld: NonNullable<VerifyOptions['sink']> = {};
  const old = await vf.verifyCard(oldCard, { ...(o.oldKey ? { key: o.oldKey } : {}), sink: sOld });
  if (old.result !== 'revoked' || !sOld.main) return claimed('OLD_' + old.result.toUpperCase(), { old });
  const link = sOld.main.proof.successor as null | { v: 1; kind: 'successor'; net: string; old_card: string; new_card: string; old_version: number; key_ref: string; signer: string; recovery_public_key?: string; signature: string };
  if (!link) return claimed('NO_LINK_IN_OLD', { old });
  if (link.new_card !== newCard) return claimed('LINK_NAMES_OTHER_CARD', { old });      // two links on one old card: the one in the latest version wins
  if (link.net !== vf.cfg.net || link.old_card !== oldCard || link.old_version !== sOld.main.version) return claimed('LINK_BODY_MISMATCH', { old });
  // signed by the issuer's current key (or its recovery key above the daily limit), and that key was current when the old card's entry was certified
  const issuerCard = cardIdHex(sOld.main.proof.issuer.scid);
  const il = await vf.didLogOf(issuerCard, sOld.main.proof.issuer.scid);
  if ('code' in il) return claimed('LINK_SIGNER_LOG_' + il.code, { old });
  const { signature, ...body } = link;
  let key: Uint8Array | null = null;
  if (link.signer === 'issuer') {
    key = keyAt(il.log, link.key_ref);           // the key named by `key_ref`, dated below: it may have been replaced since
    if (!key) return claimed('LINK_KEY_UNKNOWN', { old });
  } else if (link.signer === 'issuer_recovery') {
    if (!link.recovery_public_key) return claimed('LINK_BODY_MISMATCH', { old });
    const info = il.result.entries.find((e) => e.versionId === link.key_ref);
    if (!info || !recoveryKeyMatches(unb64u(link.recovery_public_key), info)) return claimed('LINK_RECOVERY_KEY_MISMATCH', { old });
    key = unb64u(link.recovery_public_key);
  } else return claimed('LINK_SIGNER_UNSUPPORTED', { old });
  let ok = false; try { ok = verifyObject(CTX.successor, body, unb64u(signature), key); } catch { ok = false; }
  if (!ok) return claimed('LINK_SIGNATURE_INVALID', { old });
  const entries = await vf.entriesOf(issuerCard);
  const certTime = Date.parse((await vf.entriesOf(oldCard))[sOld.main.version]?.certificate.time ?? '');
  if (link.signer === 'issuer' && !keyValidAt(il.log, link.key_ref, entries, certTime)) return claimed('LINK_SIGNER_KEY_NOT_VALID_AT_ENTRY', { old });
  // a link certified on or after the effective date of a revocation of its signer does not count (R4-M11)
  const signerRev = old.chain.find((c) => c.card === issuerCard)?.revoked;
  if (signerRev && Date.parse(signerRev.at) <= certTime) return claimed('LINK_SIGNED_AFTER_SIGNER_REVOKED', { old });
  // the new card must verify by itself, name the old card, and have the same policy and issuer
  const sNew: NonNullable<VerifyOptions['sink']> = {};
  const nw = await vf.verifyCard(newCard, { ...(o.newKey ? { key: o.newKey } : {}), sink: sNew });
  if (nw.result !== 'valid' || !sNew.main) return claimed('NEW_' + nw.result.toUpperCase(), { old, new: nw });
  const np = sNew.main.proof;
  if (np.replaces !== oldCard) return claimed('NEW_DOES_NOT_NAME_OLD', { old, new: nw });
  if (np.policy.scid !== sOld.main.proof.policy.scid) return claimed('POLICY_DIFFERS', { old, new: nw });
  if (np.issuer.scid !== sOld.main.proof.issuer.scid) {
    // when the old issuer's card is revoked, an issuer or link signer the policy lists may issue the new card
    const pol = sNew.policy; const nIssuer = cardIdHex(np.issuer.scid);
    const listed = !!pol && !!signerRev && (pol.parties.issuers.some((x) => x.card === nIssuer) || pol.parties.link_signers.some((x) => x.card === nIssuer));
    if (!listed) return claimed('ISSUER_DIFFERS', { old, new: nw });
  }
  return { status: 'moved', old, new: nw };
}

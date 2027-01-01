// SPDX-License-Identifier: Apache-2.0
// Key change authority, rotation fields, epoch steps and the "no two cards share a key" index (PCF 3.2, 3.5, 4.2, 4.0 H5, H7).
import { FormatError, b64u, hex, unb64u } from './bytes.js';
import { CTX, keyHash } from './hash.js';
import { type EntryInfo, fromMultikey, nextKeyHash, recoveryKeyMatches, toMultikey } from './did.js';
import { type ProofPart } from './version.js';
import { verify } from './sig.js';
import { verifyKeyPossession } from './requests.js';

export interface KeyChangeRequest {
  net: string; card: string; version: number;
  /** the bytes that were signed (the signed body of the proof part, or the request) and the context */
  message: Uint8Array; context?: string; signature: Uint8Array;
  signer: 'current' | 'recovery'; recoveryPublicKey?: Uint8Array;
  keyPossession: { role: 'sig' | 'update'; key_hash: string; signature: string }[];
}

/**
 * H7: a log entry that changes any of the card's keys needs (a) a signature by the previous ML-DSA card key
 * or by the committed recovery key, and (b) proof that each new key is held. A webvh update key alone is never enough.
 * `prev` is the latest certified entry before the change; `next` is the entry that changes the keys.
 */
export function authoriseKeyChange(prev: EntryInfo, next: EntryInfo, req: KeyChangeRequest): void {
  const sigOf = (s: EntryInfo['state']) => (s.verificationMethod as { id: string; publicKeyMultibase: string }[]).find((v) => v.id.startsWith('#sig-'))!.publicKeyMultibase;
  const cardKeyChanged = sigOf(prev.state) !== sigOf(next.state);
  const updateKeyChanged = prev.updateKey !== next.updateKey;
  if (!cardKeyChanged && !updateKeyChanged) return;
  const ctx = req.context ?? CTX.proof;
  if (req.signer === 'recovery') {
    if (!req.recoveryPublicKey || !recoveryKeyMatches(req.recoveryPublicKey, prev)) throw new FormatError('RECOVERY_KEY_NOT_COMMITTED');
    if (!verify(ctx, req.message, req.signature, req.recoveryPublicKey)) throw new FormatError('KEY_CHANGE_UNAUTHORISED');
  } else {
    const prevCardKey = fromMultikey(sigOf(prev.state));          // the key that was current just before the change
    if (!verify(ctx, req.message, req.signature, prevCardKey)) throw new FormatError('KEY_CHANGE_UNAUTHORISED');
  }
  const need: ('sig' | 'update')[] = [...(cardKeyChanged ? ['sig' as const] : []), ...(updateKeyChanged ? ['update' as const] : [])];
  for (const role of need) {
    const kp = req.keyPossession.find((k) => k.role === role);
    const newKey = fromMultikey(role === 'sig' ? sigOf(next.state) : next.updateKey);
    if (!kp || !verifyKeyPossession(req.net, req.card, req.version, kp, newKey)) throw new FormatError('KEY_POSSESSION_MISSING');
  }
}

/** rotation_kind other than "routine" and compromised_since are refused unless the version is signed by the recovery key of a card that has one (R3-M2, test 183). */
export function checkRotationFields(p: Pick<ProofPart, 'rotation_kind' | 'compromised_since' | 'revoked'>, signedByRecoveryKey: boolean): void {
  if (p.rotation_kind !== 'routine' && !signedByRecoveryKey) throw new FormatError('ROTATION_KIND_NEEDS_RECOVERY_KEY');
  if (p.compromised_since !== null && p.rotation_kind === 'routine') throw new FormatError('COMPROMISED_SINCE_NEEDS_ROTATION_KIND');
  if (p.compromised_since !== null && !signedByRecoveryKey) throw new FormatError('ROTATION_KIND_NEEDS_RECOVERY_KEY');
  if (p.revoked && p.compromised_since !== null) throw new FormatError('COMPROMISED_SINCE_ON_REVOCATION'); // never set on a revocation (7.1)
}

/** The epoch rises by at most 1 per version (R3-H3); lowering is refused. */
export function checkEpochStep(prevEpoch: number, nextEpoch: number): void {
  if (nextEpoch < prevEpoch) throw new FormatError('EPOCH_LOWERED');
  if (nextEpoch - prevEpoch > 1) throw new FormatError('EPOCH_JUMP');
}

/**
 * The proof part's recovery_commitment must be the did:webvh position-0 value, and the recovery receiving key must hash to
 * recoveryReceivingKeyHash in the DID document (R3-H4).
 */
export function checkProofRecoveryFields(latest: EntryInfo, p: Pick<ProofPart, 'recovery_commitment' | 'recovery_receiving_key'>, kemHash: (pk: Uint8Array) => string): void {
  if (p.recovery_commitment !== latest.nextHashes[0]) throw new FormatError('RECOVERY_COMMITMENT_MISMATCH');
  const want = latest.state.recoveryReceivingKeyHash as string;
  if (p.recovery_receiving_key !== null) {
    if (kemHash(unb64u(p.recovery_receiving_key)) !== want) throw new FormatError('RECOVERY_RECEIVING_KEY_MISMATCH');
  }
}

/** Test 109 and PCF 13 item 14: no two cards share a receiving, update or recovery key, or a recovery commitment. */
export class KeyIndex {
  private seen = new Map<string, string>();
  /** Registers a card's keys, or throws KEY_SHARED naming the first key already held by another card. "none" values are not keys. */
  register(card: string, keys: { receiving: Uint8Array; update: Uint8Array; card?: Uint8Array; recoveryCommitment: string | null; recoveryReceivingHash?: string | null }, none: { commitment: string; kemHash: string }): void {
    const items: [string, string][] = [
      ['receiving', hex(keyHash(keys.receiving))], ['update', hex(keyHash(keys.update))],
      ...(keys.card ? [['card', hex(keyHash(keys.card))] as [string, string]] : []),
      ...(keys.recoveryCommitment && keys.recoveryCommitment !== none.commitment ? [['recovery', keys.recoveryCommitment] as [string, string]] : []),
      ...(keys.recoveryReceivingHash && keys.recoveryReceivingHash !== none.kemHash ? [['recovery-receiving', keys.recoveryReceivingHash] as [string, string]] : []),
    ];
    for (const [role, h] of items) {
      const k = `${role}:${h}`, other = this.seen.get(k);
      if (other !== undefined && other !== card) throw new FormatError('KEY_SHARED', role);
    }
    // a signing key must not double as another role (receiving keys are X-Wing, so only card/update/recovery overlap is checkable)
    const cross = new Set(items.filter(([r]) => r === 'card' || r === 'update').map(([, h]) => h));
    if (cross.size !== items.filter(([r]) => r === 'card' || r === 'update').length) throw new FormatError('KEY_SHARED', 'card key equals update key');
    for (const [role, h] of items) this.seen.set(`${role}:${h}`, card);
  }
}
export { b64u, toMultikey, nextKeyHash };

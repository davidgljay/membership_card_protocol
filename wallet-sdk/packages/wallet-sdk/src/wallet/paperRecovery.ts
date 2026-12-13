import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToBase64Url, canonicalize } from '@membership-card-protocol/app-sdk';
import { entropyToWords, wordsToEntropy, type WordsDecodeResult } from './bip39.js';

/**
 * The paper recovery code's keys and its recovery proof
 * (`wallet_backup_and_recovery.md §Recovery Code`, §Byte Formats "Recovery
 * proof"; spec-change-1.10-review3.md part 1, approved by David as drafted,
 * 2026-12-13).
 *
 *   wrap_key         = HKDF-SHA3-256(paper_secret, no salt, "card-paper-wrap-v1", 32)
 *   recovery_mac_key = HKDF-SHA3-256(paper_secret, no salt, "card-paper-recovery-mac-v1", 32)
 *   paper_proof      = HMAC-SHA3-256(recovery_mac_key, canonicalize({ purpose: "paper-recovery",
 *                        card_hash, backup_id, webauthn_credential_id, challenge }))
 *
 * `recovery_mac_key` is registered with the backup as `paper_verifier`: the
 * service checks a recovery's MAC with it and never sees `paper_secret` or
 * `wrap_key` (independent HKDF outputs). Every function here wipes the keys it
 * derives before returning; the caller owns `paper_secret` and wipes it.
 */

export const PAPER_SECRET_BYTES = 16;
export const PAPER_WRAP_INFO = 'card-paper-wrap-v1';
export const PAPER_RECOVERY_MAC_INFO = 'card-paper-recovery-mac-v1';
export const PAPER_RECOVERY_PROOF_PURPOSE = 'paper-recovery';

function assertPaperSecret(paperSecret: Uint8Array, where: string): void {
  if (!(paperSecret instanceof Uint8Array) || paperSecret.length !== PAPER_SECRET_BYTES) {
    throw new Error(`${where}: paper_secret must be ${PAPER_SECRET_BYTES} bytes.`);
  }
}

/** A fresh 128-bit paper secret from the CSPRNG. The caller wipes it once the sheet is shown. */
export function generatePaperSecret(): Uint8Array {
  return randomBytes(PAPER_SECRET_BYTES);
}

/** The 12 BIP-39 English words of a paper secret (with BIP-39's checksum). */
export function paperSecretToWords(paperSecret: Uint8Array): string[] {
  assertPaperSecret(paperSecret, 'paperSecretToWords');
  return entropyToWords(paperSecret);
}

/** The paper secret from its 12 words; a failed checksum is reported before anything is derived or sent. */
export function wordsToPaperSecret(words: string | string[]): WordsDecodeResult {
  const r = wordsToEntropy(words);
  if (r.ok && r.entropy.length !== PAPER_SECRET_BYTES) {
    r.entropy.fill(0);
    return { ok: false, reason: 'word_count' };
  }
  return r;
}

/** `wrap_key`: the AES-GCM key that wraps `decryption_key` in a paper backup. The caller wipes it. */
export function derivePaperWrapKey(paperSecret: Uint8Array): Uint8Array {
  assertPaperSecret(paperSecret, 'derivePaperWrapKey');
  return hkdf(sha3_256, paperSecret, undefined, new TextEncoder().encode(PAPER_WRAP_INFO), 32);
}

/** `recovery_mac_key`, registered as the backup's `paper_verifier`. The caller wipes it. */
export function derivePaperRecoveryMacKey(paperSecret: Uint8Array): Uint8Array {
  assertPaperSecret(paperSecret, 'derivePaperRecoveryMacKey');
  return hkdf(sha3_256, paperSecret, undefined, new TextEncoder().encode(PAPER_RECOVERY_MAC_INFO), 32);
}

/** The `paper_verifier` a paper backup registers (base64url of `recovery_mac_key`). */
export function paperVerifier(paperSecret: Uint8Array): string {
  const key = derivePaperRecoveryMacKey(paperSecret);
  try {
    return bytesToBase64Url(key);
  } finally {
    key.fill(0);
  }
}

export interface PaperRecoveryProofInput {
  cardHash: string;
  backupId: string;
  /** The recovering device's WebAuthn credential id, base64url (as sent in the request). */
  credentialId: string;
  /** The `kind: 'recovery'` security challenge, as the service issued it (base64url string). */
  challenge: string;
}

/** The bytes the MAC covers (RFC 8785). */
export function paperRecoveryProofMessage(p: PaperRecoveryProofInput): Uint8Array {
  return canonicalize({
    purpose: PAPER_RECOVERY_PROOF_PURPOSE,
    card_hash: p.cardHash,
    backup_id: p.backupId,
    webauthn_credential_id: p.credentialId,
    challenge: p.challenge,
  });
}

/** `paper_proof` (base64url) for one recovery start. Derives `recovery_mac_key` and wipes it. */
export function paperRecoveryProof(paperSecret: Uint8Array, p: PaperRecoveryProofInput): string {
  const key = derivePaperRecoveryMacKey(paperSecret);
  try {
    return bytesToBase64Url(hmac(sha3_256, key, paperRecoveryProofMessage(p)));
  } finally {
    key.fill(0);
  }
}

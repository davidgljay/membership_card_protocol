import { hkdf } from '@noble/hashes/hkdf.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToBase64Url, base64UrlToBytes, canonicalize } from '@membership-card-protocol/app-sdk';
import { entropyToWords, wordsToEntropy, type WordsDecodeResult } from './bip39.js';
import { recoveryIdsFromBytes, recoveryIdsToAccountWords, recoveryIdsToBytes, type RecoveryIds } from './recoveryIds.js';

/**
 * The paper recovery code's keys, its recovery proof and its printed sheet
 * (`wallet_backup_and_recovery.md §Recovery Code`, §Byte Formats "Recovery
 * proof" and "Recovery ids").
 *
 * Review 4, part 5 (spec-change-1.10-review4.md, approved by David as
 * drafted, 2026-12-14): the verifier is an Ed25519 public key and the proof a
 * signature, so the service holds nothing that can make a proof. Before, the
 * verifier was the MAC key itself.
 *
 *   wrap_key           = HKDF-SHA3-256(paper_secret, no salt, "card-paper-wrap-v1", 32)
 *   paper_signing_key  = HKDF-SHA3-256(paper_secret, no salt, "card-paper-recovery-sign-v1", 32)   (an Ed25519 secret key)
 *   paper_verifier     = Ed25519 public key of paper_signing_key (32 bytes)
 *   paper_proof        = Ed25519.Sign(paper_signing_key, canonicalize({ purpose: "paper-recovery",
 *                          card_hash, backup_id, webauthn_credential_id, challenge }))
 *
 * `wrap_key` and `paper_signing_key` are independent HKDF outputs. Every
 * function here wipes the keys it derives before returning; the caller owns
 * `paper_secret` and wipes it.
 *
 * Review 4, part 4: the sheet also carries `card_hash` and `backup_id` (the
 * QR payload, and 36 "account words"), so a new device finds the account
 * with no server lookup (`paperSheet`, `parsePaperQr`).
 */

export const PAPER_SECRET_BYTES = 16;
export const PAPER_WRAP_INFO = 'card-paper-wrap-v1';
/** HKDF label of the Ed25519 paper signing key (review 4, part 5). Replaces `card-paper-recovery-mac-v1`. */
export const PAPER_SIGN_INFO = 'card-paper-recovery-sign-v1';
export const PAPER_RECOVERY_PROOF_PURPOSE = 'paper-recovery';
/** QR payload prefix since review 4 (part 4): secret and ids. `v1` carried the secret alone. */
export const PAPER_QR_PREFIX = 'mcard-recovery:v2:';
const PAPER_QR_PREFIX_V1 = 'mcard-recovery:v1:';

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

/** `paper_signing_key`: the 32-byte Ed25519 secret key that signs a paper recovery proof. The caller wipes it. */
export function derivePaperSigningKey(paperSecret: Uint8Array): Uint8Array {
  assertPaperSecret(paperSecret, 'derivePaperSigningKey');
  return hkdf(sha3_256, paperSecret, undefined, new TextEncoder().encode(PAPER_SIGN_INFO), 32);
}

/** The `paper_verifier` a paper backup registers: base64url of the Ed25519 public key of `paper_signing_key`. */
export function paperVerifier(paperSecret: Uint8Array): string {
  const key = derivePaperSigningKey(paperSecret);
  try {
    return bytesToBase64Url(ed25519.getPublicKey(key));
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

/** The bytes the signature covers (RFC 8785). */
export function paperRecoveryProofMessage(p: PaperRecoveryProofInput): Uint8Array {
  return canonicalize({
    purpose: PAPER_RECOVERY_PROOF_PURPOSE,
    card_hash: p.cardHash,
    backup_id: p.backupId,
    webauthn_credential_id: p.credentialId,
    challenge: p.challenge,
  });
}

/** `paper_proof` (base64url, 64 bytes) for one recovery start: an Ed25519 signature. Derives `paper_signing_key` and wipes it. */
export function paperRecoveryProof(paperSecret: Uint8Array, p: PaperRecoveryProofInput): string {
  const key = derivePaperSigningKey(paperSecret);
  try {
    return bytesToBase64Url(ed25519.sign(paperRecoveryProofMessage(p), key));
  } finally {
    key.fill(0);
  }
}

/** What the wallet app prints (review 4, part 4). */
export interface PaperSheet {
  /** The secret: 12 BIP-39 words of `paper_secret`. */
  words: string[];
  /** Not secret: `card_hash` (24 words) then `backup_id` (12 words), each group with its own checksum. */
  accountWords: string[];
  /** The QR code's text: `mcard-recovery:v2:` + base64url(paper_secret (16) || card_hash (32) || backup_id (16)). */
  qr: string;
  /** The ids the sheet names. */
  ids: RecoveryIds;
}

/**
 * The sheet for a paper backup: its 12 secret words, its 36 account words and
 * its QR text. Shown once, printed on the device, never stored or uploaded.
 * The caller owns and wipes `paperSecret`.
 */
export function paperSheet(paperSecret: Uint8Array, ids: RecoveryIds): PaperSheet {
  assertPaperSecret(paperSecret, 'paperSheet');
  const idBytes = recoveryIdsToBytes(ids);
  const payload = new Uint8Array(PAPER_SECRET_BYTES + idBytes.length);
  try {
    payload.set(paperSecret, 0);
    payload.set(idBytes, PAPER_SECRET_BYTES);
    return {
      words: entropyToWords(paperSecret),
      accountWords: recoveryIdsToAccountWords(ids),
      qr: PAPER_QR_PREFIX + bytesToBase64Url(payload),
      ids,
    };
  } finally {
    payload.fill(0);
  }
}

export type PaperQrDecodeResult =
  /** The caller wipes `paperSecret`. `ids` is absent for a v1 code (secret only). */
  | { ok: true; paperSecret: Uint8Array; ids?: RecoveryIds }
  | { ok: false; reason: 'not_a_recovery_code' | 'malformed' };

/** Reads a scanned recovery QR (v2, or a v1 code that carries the secret alone). */
export function parsePaperQr(text: string): PaperQrDecodeResult {
  const t = text.trim();
  const v2 = t.startsWith(PAPER_QR_PREFIX);
  if (!v2 && !t.startsWith(PAPER_QR_PREFIX_V1)) return { ok: false, reason: 'not_a_recovery_code' };
  let bytes: Uint8Array;
  try {
    bytes = base64UrlToBytes(t.slice((v2 ? PAPER_QR_PREFIX : PAPER_QR_PREFIX_V1).length));
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  try {
    if (!v2) return bytes.length === PAPER_SECRET_BYTES ? { ok: true, paperSecret: bytes.slice() } : { ok: false, reason: 'malformed' };
    if (bytes.length !== PAPER_SECRET_BYTES + 48) return { ok: false, reason: 'malformed' };
    return { ok: true, paperSecret: bytes.slice(0, PAPER_SECRET_BYTES), ids: recoveryIdsFromBytes(bytes.subarray(PAPER_SECRET_BYTES)) };
  } finally {
    bytes.fill(0);
  }
}

/** The `card_hash` and `backup_id` a scanned v2 recovery QR names, with no server lookup; null for anything else. The secret is wiped here. */
export function recoveryIdsFromPaperQr(text: string): RecoveryIds | null {
  const r = parsePaperQr(text);
  if (!r.ok) return null;
  r.paperSecret.fill(0);
  return r.ids ?? null;
}

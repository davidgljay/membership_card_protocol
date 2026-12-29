/**
 * Proof of the backup factor for `POST /accounts/{card_hash}/recovery`
 * (review 3, part 1; spec-change-1.10-review3.md, approved by David as
 * drafted, 2026-12-13; wallet.md §7.4).
 *
 * Before, a recovery needed only a `backup_id` and the new device's
 * credential. A thief holding the primary card key and a session could start
 * a "recovery" of the holder's YubiKey backup, approve it from his device
 * (Process 2d), and rotate, evicting the holder. Now the initiation carries a
 * proof that the caller holds the backup factor itself, over a security
 * challenge (`security-challenge.ts`, kind `recovery`) bound to
 * `{ card_hash, backup_id, recovering webauthn_credential_id }`:
 *
 *  - `yubikey` / `synced_passkey`: a WebAuthn assertion by the backup's own
 *    registered credential (`cancel_credential`), verified against its stored
 *    public key, with the signature counter checked and advanced.
 *  - `paper`: since review 4 (part 5, approved by David as drafted,
 *    2026-12-14), `paper_proof = Ed25519.Sign(paper_signing_key, message)`.
 *    The holder's device derives the keypair from the paper secret and
 *    registered its public key as `paper_verifier`; `message` is the canonical
 *    JSON of the purpose, card, backup, credential and challenge
 *    (wallet_backup_and_recovery.md §Byte Formats, Paper recovery proof). The
 *    service never sees the paper secret, and nothing it stores can make a
 *    proof (before, the verifier was the MAC key itself). Verified with
 *    @noble/curves: workerd's node:crypto may lack Ed25519 (and has no SHA-3).
 *    A paper backup registered under the old MAC rule is flagged
 *    `needs_reregistration` (migration 1772402000000) and refused.
 *
 * The challenge is checked (issued here, for this card and binding, not
 * expired) and then spent, whether or not the proof verifies, exactly as for
 * the other backup-factor actions. This module only verifies; the caller
 * counts failures.
 */

import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { Pool } from 'pg';
import { ed25519 } from '@noble/curves/ed25519';
import { updateCancelSignCount, type BackupRegistrationRow } from '../../server/db/backups.js';
import { canonicalize } from '../canonicalize.js';
import { loadConfig } from '../config.js';
import { securityChallengeBinding } from './backup-factor.js';
import { checkSecurityChallenge, spendSecurityChallenge } from './security-challenge.js';
import { verifyWebAuthnLogin } from './webauthn.js';

export const PAPER_RECOVERY_PROOF_PURPOSE = 'paper-recovery';

/** The bytes a paper backup's signature covers (RFC 8785 canonical JSON). */
export function paperRecoveryProofMessage(p: {
  cardHash: string;
  backupId: string;
  credentialId: string;
  challenge: string;
}): Uint8Array {
  return canonicalize({
    purpose: PAPER_RECOVERY_PROOF_PURPOSE,
    card_hash: p.cardHash,
    backup_id: p.backupId,
    webauthn_credential_id: p.credentialId,
    challenge: p.challenge,
  });
}

/**
 * Review 4 (part 5): an Ed25519 signature (base64url, 64 bytes) by the paper
 * signing key over `message`, under `verifierB64` (the registered
 * `paper_verifier`, base64url, 32 bytes). RFC 8032 strict verification
 * (`zip215: false`: canonical encodings only). Never throws.
 */
export function verifyPaperSignature(verifierB64: string, message: Uint8Array, proofB64: string): boolean {
  if (!PROOF_RE.test(proofB64)) return false;
  try {
    return ed25519.verify(
      new Uint8Array(Buffer.from(proofB64, 'base64url')),
      message,
      new Uint8Array(Buffer.from(verifierB64, 'base64url')),
      { zip215: false }
    );
  } catch {
    return false;
  }
}

export type RecoveryProofResult = { ok: true } | { ok: false; statusMessage: string };

/** An Ed25519 signature: 64 bytes, base64url (86 characters, unpadded). */
const PROOF_RE = /^[A-Za-z0-9_-]{86}$/;

/**
 * Verifies the backup-factor proof of a recovery initiation. `backup` is the
 * live registration named by the request, already known to belong to the
 * account of `cardHash`.
 */
export async function verifyRecoveryProof(params: {
  pool: Pick<Pool, 'query'>;
  cardHash: string;
  backup: BackupRegistrationRow;
  credentialId: string;
  challenge: unknown;
  assertion: unknown;
  paperProof: unknown;
}): Promise<RecoveryProofResult> {
  const { pool, cardHash, backup, credentialId, challenge, assertion, paperProof } = params;
  if (typeof challenge !== 'string' || challenge.length === 0 || challenge.length > 512) {
    return { ok: false, statusMessage: 'A recovery needs proof of the backup factor: challenge is missing.' };
  }
  const isPaper = backup.type === 'paper';
  if (isPaper ? typeof paperProof !== 'string' : !assertion || typeof assertion !== 'object') {
    return {
      ok: false,
      statusMessage: isPaper
        ? 'A paper recovery needs paper_proof.'
        : 'A recovery needs an assertion by the backup factor.',
    };
  }

  // One app-clock instant for the expiry check and the spent-row pruning.
  const now = Date.now();
  const binding = securityChallengeBinding({ kind: 'recovery', targetId: backup.id, credentialId });
  const checked = checkSecurityChallenge(challenge, cardHash, binding, now);
  if (!checked.ok) return { ok: false, statusMessage: 'Invalid or expired challenge.' };
  if (!(await spendSecurityChallenge(pool, challenge, checked.expiresAt, now))) {
    return { ok: false, statusMessage: 'Invalid or expired challenge.' };
  }

  if (isPaper) {
    if (!backup.paper_verifier) return { ok: false, statusMessage: 'This backup has no verifier.' };
    if (backup.needs_reregistration) {
      return { ok: false, statusMessage: 'This paper backup predates signed paper proofs and must be registered again.' };
    }
    if (!PROOF_RE.test(paperProof as string)) return { ok: false, statusMessage: 'Paper proof failed.' };
    const message = paperRecoveryProofMessage({ cardHash, backupId: backup.id, credentialId, challenge });
    if (!verifyPaperSignature(backup.paper_verifier, message, paperProof as string)) {
      return { ok: false, statusMessage: 'Paper proof failed.' };
    }
    return { ok: true };
  }

  const cred = backup.cancel_credential;
  if (!cred) {
    return { ok: false, statusMessage: 'This backup has no registered credential and cannot start a recovery.' };
  }
  const a = assertion as AuthenticationResponseJSON;
  if (typeof a.id !== 'string' || a.id !== cred.webauthn_credential_id) {
    return { ok: false, statusMessage: "The assertion is not by this backup's credential." };
  }
  const config = loadConfig();
  const result = await verifyWebAuthnLogin(a, challenge, config.WEBAUTHN_RP_ID, config.WEBAUTHN_ORIGIN, {
    id: cred.webauthn_credential_id,
    publicKey: new Uint8Array(Buffer.from(cred.webauthn_public_key, 'base64url')),
    counter: Number(backup.cancel_sign_count),
  });
  if (!result.ok) return { ok: false, statusMessage: `WebAuthn verification failed: ${result.reason}.` };
  await updateCancelSignCount(pool, backup.id, result.newCounter);
  return { ok: true };
}

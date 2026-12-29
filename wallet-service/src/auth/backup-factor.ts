/**
 * WebAuthn assertion by a backup factor's `cancel_credential`
 * (wallet_backup_and_recovery.md v0.5 §The Device-Add Delay and the Transfer
 * Window). It can cancel a pending add, restore a removed device, reverse a
 * recent add, and cancel a recovery started with a different backup
 * registration. It can never add a device, open a transfer window or read anything.
 *
 * Verification reuses `verifyWebAuthnLogin` (challenge binding, rpId, origin,
 * user verification, signature counter). The counter is stored per backup
 * registration (`cancel_sign_count`).
 */

import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { Pool } from 'pg';
import { listBackupRegistrationsForHolder, updateCancelSignCount, type BackupRegistrationRow } from '../../server/db/backups.js';
import { createKvStore } from '../../server/utils/kv-store.js';
import { checkSlidingWindow } from '../../server/utils/rate-limit.js';
import { kvKeys } from '../kv.js';
import { checkSecurityChallenge, spendSecurityChallenge } from './security-challenge.js';
import { verifyWebAuthnLogin } from './webauthn.js';
import { loadConfig } from '../config.js';
import { isSafeString } from '../routes/outcome.js';

export type BackupFactorResult =
  | { ok: true; backup: BackupRegistrationRow }
  | { ok: false; statusCode: 400 | 401 | 403; statusMessage: string };

/** Looks up the holder's live backup registration whose cancel_credential matches `assertion.id`. */
export async function findBackupByCancelCredential(
  pool: Pool,
  holderId: string,
  credentialId: string
): Promise<BackupRegistrationRow | null> {
  const backups = await listBackupRegistrationsForHolder(pool, holderId);
  return backups.find((b) => b.cancel_credential?.webauthn_credential_id === credentialId) ?? null;
}

/**
 * Verifies `assertion` against a cancel_credential of one of the holder's live
 * backups. `challenge` must be one the caller already trusts is single-use
 * (see `verifyBackupFactorWithSecurityChallenge`) or a deterministic value the
 * caller checks itself (recovery cancel).
 */
export async function verifyBackupFactorAssertion(params: {
  pool: Pool;
  holderId: string;
  assertion: AuthenticationResponseJSON | undefined;
  expectedChallenge: string;
  /** Registrations the assertion must NOT come from (the one that started a recovery). */
  excludeBackupId?: string;
}): Promise<BackupFactorResult> {
  const { pool, holderId, assertion, expectedChallenge, excludeBackupId } = params;
  if (!assertion || typeof assertion !== 'object' || typeof assertion.id !== 'string') {
    return { ok: false, statusCode: 400, statusMessage: 'assertion is required.' };
  }
  const backup = await findBackupByCancelCredential(pool, holderId, assertion.id);
  if (!backup || !backup.cancel_credential) {
    return { ok: false, statusCode: 401, statusMessage: 'Unknown backup credential.' };
  }
  if (excludeBackupId && backup.id === excludeBackupId) {
    return { ok: false, statusCode: 403, statusMessage: 'This backup factor started the recovery and cannot cancel it.' };
  }
  const config = loadConfig();
  const result = await verifyWebAuthnLogin(assertion, expectedChallenge, config.WEBAUTHN_RP_ID, config.WEBAUTHN_ORIGIN, {
    id: backup.cancel_credential.webauthn_credential_id,
    publicKey: new Uint8Array(Buffer.from(backup.cancel_credential.webauthn_public_key, 'base64url')),
    counter: Number(backup.cancel_sign_count),
  });
  if (!result.ok) {
    return { ok: false, statusCode: 401, statusMessage: `WebAuthn verification failed: ${result.reason}.` };
  }
  await updateCancelSignCount(pool, backup.id, result.newCounter);
  return { ok: true, backup };
}

/** What a security challenge is issued for: one action on one object. */
export type SecurityChallengeKind = 'device' | 'security_action' | 'recovery';
export const SECURITY_CHALLENGE_KINDS: ReadonlySet<string> = new Set<SecurityChallengeKind>(['device', 'security_action', 'recovery']);

/** What a backup factor does to a device (Process 5): named by the factor and bound to its challenge. */
export type DeviceBackupAction = 'reverse' | 'restore';
export const DEVICE_BACKUP_ACTIONS: ReadonlySet<string> = new Set<DeviceBackupAction>(['reverse', 'restore']);

export type SecurityChallengeBinding =
  /** DELETE /accounts/{c}/devices/{target_id} with `action`: reverse a recent add, or restore a suspended device. */
  | { kind: 'device'; targetId: string; action: DeviceBackupAction }
  /** POST /security-actions/{target_id}/cancel. */
  | { kind: 'security_action'; targetId: string }
  /**
   * POST /accounts/{c}/recovery (review 3): start a recovery of backup
   * `targetId` for the recovering device `credentialId`. The backup factor's
   * proof over this challenge is what starts the recovery.
   */
  | { kind: 'recovery'; targetId: string; credentialId: string };

/**
 * The canonical form of a binding, MACed into a security challenge
 * (`security-challenge.ts`): `device:<action>:<id>`, `security_action:<id>`
 * or `recovery:<backup_id>:<webauthn_credential_id>`. Ids are UUIDs, compared
 * lowercase; a credential id is base64url and compared exactly.
 */
export function securityChallengeBinding(b: SecurityChallengeBinding): string {
  switch (b.kind) {
    case 'device':
      return `device:${b.action}:${b.targetId.toLowerCase()}`;
    case 'security_action':
      return `security_action:${b.targetId.toLowerCase()}`;
    case 'recovery':
      return `recovery:${b.targetId.toLowerCase()}:${b.credentialId}`;
  }
}

/** Failed backup-factor assertions per card per hour before a failure is answered 429 instead of 401 (H3, review 2). */
export const SECURITY_ASSERTION_FAILURES_PER_CARD = 20;
export const SECURITY_ASSERTION_FAILURE_WINDOW_SECONDS = 60 * 60;

/**
 * Backup-factor authorization for the security-action endpoints: the assertion's
 * challenge was issued by `POST /accounts/{card_hash}/security-challenge` FOR
 * this card and `binding` (the same kind, action and target) and has not
 * expired, it has not been spent before (it is spent here, whether or not the
 * assertion then verifies), and the assertion verifies against a live
 * backup's cancel credential. A challenge
 * issued to restore one device cannot reverse it, cancel a security action, or
 * act on another device.
 *
 * H3 (review 2): challenges are stateless (`security-challenge.ts`) and issued
 * without limit. Only FAILED attempts are counted, per card; once a card is
 * over `SECURITY_ASSERTION_FAILURES_PER_CARD` in the hour a failure is
 * answered 429 instead of 401. A valid assertion is always checked in full
 * first and is never refused by that count, so nobody can use it to block the
 * holder.
 */
export async function verifyBackupFactorWithSecurityChallenge(params: {
  pool: Pool;
  cardHash: string;
  holderId: string;
  challenge: string | undefined;
  assertion: AuthenticationResponseJSON | undefined;
  binding: SecurityChallengeBinding;
}): Promise<BackupFactorResult | { ok: false; statusCode: 429; statusMessage: string; retryAfterSeconds: number }> {
  const { pool, cardHash, holderId, challenge, assertion, binding } = params;
  if (!isSafeString(challenge, 512) || !assertion || typeof assertion !== 'object') {
    return { ok: false, statusCode: 400, statusMessage: 'challenge and assertion are required.' };
  }
  const failed = async (statusCode: 401 | 403, statusMessage: string) => {
    const counted = await checkSlidingWindow(
      createKvStore(),
      kvKeys.securityAssertionFailureRate(cardHash),
      SECURITY_ASSERTION_FAILURES_PER_CARD,
      SECURITY_ASSERTION_FAILURE_WINDOW_SECONDS
    );
    if (!counted.allowed) {
      return { ok: false as const, statusCode: 429 as const, statusMessage: 'Too many failed backup-factor attempts for this card.', retryAfterSeconds: counted.retryAfterSeconds };
    }
    return { ok: false as const, statusCode, statusMessage };
  };

  // One app-clock instant for the expiry check and the spent-row pruning.
  const now = Date.now();
  const checked = checkSecurityChallenge(challenge, cardHash, securityChallengeBinding(binding), now);
  if (!checked.ok) return failed(401, 'Invalid or expired challenge.');
  // Spent on any attempt that names a genuine, unexpired challenge, whether
  // or not the assertion verifies (as before): only whoever asked for it
  // knows it, so nobody else can burn the holder's challenge.
  if (!(await spendSecurityChallenge(pool, challenge, checked.expiresAt, now))) return failed(401, 'Invalid or expired challenge.');
  const factor = await verifyBackupFactorAssertion({ pool, holderId, assertion, expectedChallenge: challenge });
  if (!factor.ok) return factor.statusCode === 400 ? factor : failed(factor.statusCode, factor.statusMessage);
  return factor;
}

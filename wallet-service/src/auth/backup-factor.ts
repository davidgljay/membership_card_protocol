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
import { consumeChallenge } from '../../server/db/challenges.js';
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
export type SecurityChallengeKind = 'device' | 'security_action';
export const SECURITY_CHALLENGE_KINDS: ReadonlySet<string> = new Set<SecurityChallengeKind>(['device', 'security_action']);

/** What a backup factor does to a device (Process 5): named by the factor and bound to its challenge. */
export type DeviceBackupAction = 'reverse' | 'restore';
export const DEVICE_BACKUP_ACTIONS: ReadonlySet<string> = new Set<DeviceBackupAction>(['reverse', 'restore']);

export type SecurityChallengeBinding =
  /** DELETE /accounts/{c}/devices/{target_id} with `action`: reverse a recent add, or restore a suspended device. */
  | { kind: 'device'; targetId: string; action: DeviceBackupAction }
  /** POST /security-actions/{target_id}/cancel. */
  | { kind: 'security_action'; targetId: string };

/**
 * The stored form of a binding (`auth_challenges.binding`): `device:<action>:<id>`
 * or `security_action:<id>`. Ids are UUIDs, compared lowercase.
 */
export function securityChallengeBinding(b: SecurityChallengeBinding): string {
  return b.kind === 'device' ? `device:${b.action}:${b.targetId.toLowerCase()}` : `security_action:${b.targetId.toLowerCase()}`;
}

/**
 * Backup-factor authorization for the security-action endpoints: the assertion's
 * challenge was issued by `POST /accounts/{card_hash}/security-challenge` FOR
 * `binding` (the same kind, action and target), and is consumed here (single
 * use) whether or not the assertion verifies. A challenge issued to restore
 * one device cannot reverse it, cancel a security action, or act on another
 * device.
 */
export async function verifyBackupFactorWithSecurityChallenge(params: {
  pool: Pool;
  cardHash: string;
  holderId: string;
  challenge: string | undefined;
  assertion: AuthenticationResponseJSON | undefined;
  binding: SecurityChallengeBinding;
}): Promise<BackupFactorResult> {
  const { pool, cardHash, holderId, challenge, assertion, binding } = params;
  if (!isSafeString(challenge, 512) || !assertion || typeof assertion !== 'object') {
    return { ok: false, statusCode: 400, statusMessage: 'challenge and assertion are required.' };
  }
  if (!(await consumeChallenge(pool, 'security_action', cardHash, challenge, securityChallengeBinding(binding)))) {
    return { ok: false, statusCode: 401, statusMessage: 'Invalid or expired challenge.' };
  }
  return verifyBackupFactorAssertion({ pool, holderId, assertion, expectedChallenge: challenge });
}

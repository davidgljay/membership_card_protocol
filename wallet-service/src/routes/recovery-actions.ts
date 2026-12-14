/**
 * Cancel, early approval and release of a pending recovery
 * (wallet.md §7.4; wallet_backup_and_recovery.md Processes 2a-2d).
 * Framework-agnostic, so the H3 routes and the tests call the same code.
 *
 * State machine of a recovery window (`recovery_windows.status`, plus `approved_at`):
 *   pending --72h elapsed, GET release--> released
 *   pending --cancel--> cancelled                       (not once approved)
 *   pending --approve (open transfer window)--> pending + approved_at (releasable now, no longer cancellable)
 * Cancel and approve are each one-shot and exclude each other.
 */

import type { Pool } from 'pg';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import {
  findRecoveryWindowById,
  cancelRecoveryWindow,
  releaseRecoveryWindow,
  approveRecoveryWindow,
} from '../../server/db/recovery.js';
import { findBackupRegistrationById } from '../../server/db/backups.js';
import { findAccountByHolderId } from '../../server/db/accounts.js';
import { consumeTransferWindow } from '../../server/db/transfers.js';
import { verifyPrimaryCardSignature } from '../auth/primary-card-signature.js';
import { verifyBackupFactorAssertion } from '../auth/backup-factor.js';
import { parseTimestamp, withinSkew } from '../auth/signed-action.js';
import { canonicalize } from '../canonicalize.js';
import { mayCancelRecovery, type RecoveryCanceller } from '../recovery/cancellation-policy.js';
import { fanOutRecoveryNotifications } from '../../server/utils/notification-fanout.js';
import { notifyHolderChannels } from '../../server/utils/security-notifications.js';
import { executeDueActions } from '../security/execute.js';
import { requireDeviceSession } from '../auth/device-session.js';
import type { BackupType } from '../../server/db/backups.js';
import { auditLog } from '../../server/utils/audit-log.js';
import { fail, UUID_RE, isSafeString, type Fail } from './outcome.js';

// ------------------------------------------------------------------ cancel

export type RecoveryCancelOutcome = { ok: true; cancelled: true } | Fail<400 | 401 | 403 | 404 | 410>;

/**
 * Two ways to authenticate, chosen by the body:
 *  - `{ challenge, signature }`: the primary card key signs the recovery_id's own bytes (unchanged).
 *  - `{ assertion }`: a WebAuthn assertion by another backup registration's cancel_credential; the
 *    assertion's challenge is the base64url of the recovery_id's UTF-8 bytes, the same value the
 *    key-signature path uses. The recovery it names is the only thing such an assertion can affect.
 */
export async function handleRecoveryCancel(params: {
  pool: Pool;
  recoveryId: string | undefined;
  body: { challenge?: string; signature?: string; assertion?: AuthenticationResponseJSON } | undefined;
}): Promise<RecoveryCancelOutcome> {
  const { pool, recoveryId, body } = params;
  if (!isSafeString(recoveryId)) return fail(400, 'recovery_id is required.');
  const expectedChallenge = Buffer.from(recoveryId, 'utf8').toString('base64url');

  const recovery = UUID_RE.test(recoveryId) ? await findRecoveryWindowById(pool, recoveryId) : null;

  let canceller: RecoveryCanceller;
  if (body?.assertion) {
    if (typeof body.assertion !== 'object') return fail(400, 'assertion must be an object.');
    if (!recovery) return fail(404, 'No recovery window found.');
    const backup = await findBackupRegistrationById(pool, recovery.backup_reg_id);
    if (!backup) return fail(404, 'No backup registration found.');
    const factor = await verifyBackupFactorAssertion({
      pool,
      holderId: backup.holder_id,
      assertion: body.assertion,
      expectedChallenge,
    });
    if (!factor.ok) return factor;
    canceller = { kind: 'backup_cancel_credential', backupId: factor.backup.id, type: factor.backup.type };
    if (!mayCancelRecovery({ backupId: backup.id, type: backup.type }, canceller)) {
      // Review 4 (part 2): the synced passkey never cancels a YubiKey recovery.
      return fail(
        403,
        factor.backup.id === backup.id
          ? 'This backup factor started the recovery and cannot cancel it.'
          : 'The synced passkey cannot cancel a recovery started with a YubiKey.'
      );
    }
  } else {
    const { challenge, signature } = body ?? {};
    if (!isSafeString(challenge, 512) || !isSafeString(signature, 8192)) return fail(400, 'challenge and signature are required (strings).');
    // The challenge is the recovery_id's own bytes: a signature captured for another window is refused.
    if (Buffer.from(challenge, 'base64url').toString('utf8') !== recoveryId) {
      return fail(401, 'challenge does not match recovery_id.');
    }
    if (!recovery) return fail(404, 'No recovery window found.');
    const backup = await findBackupRegistrationById(pool, recovery.backup_reg_id);
    if (!backup) return fail(404, 'No backup registration found.');
    if (!verifyPrimaryCardSignature(new Uint8Array(Buffer.from(challenge, 'base64url')), signature, backup.cancellation_pubkey)) {
      return fail(401, 'Invalid cancellation signature.');
    }
    canceller = { kind: 'primary_card_key' };
    if (!mayCancelRecovery({ backupId: backup.id, type: backup.type }, canceller)) {
      return fail(403, 'This credential may not cancel this recovery.');
    }
  }

  const backup = (await findBackupRegistrationById(pool, recovery!.backup_reg_id))!;
  const cancelled = await cancelRecoveryWindow(pool, recoveryId);
  if (!cancelled) {
    // Lost the atomic race, or the window was never cancellable: re-read to classify.
    const current = await findRecoveryWindowById(pool, recoveryId);
    if (current?.status === 'cancelled') return { ok: true, cancelled: true };
    return fail(410, 'Recovery window can no longer be cancelled.'); // released, expired or approved
  }
  await fanOutRecoveryNotifications(pool, cancelled, backup, 'cancellation_confirmed');
  auditLog('info', 'recovery_cancelled', { recovery_id: recoveryId });
  return { ok: true, cancelled: true };
}

// ----------------------------------------------------------------- approve

export interface RecoveryApprovalBody {
  approval?: {
    recovery_id?: unknown;
    card_hash?: unknown;
    transfer_window_id?: unknown;
    approved_at?: unknown;
  };
  signature?: string;
}

/**
 * The bytes the primary card key signs to approve a recovery early (Process 2d):
 * `canonicalize({ purpose: 'recovery-approval', payload: approval })`. The
 * purpose label is domain separation, the same as every signed action
 * (`signed-action.ts`): an approval signature is never also valid as any other
 * message the primary key signs, and no other signature is valid as an approval.
 */
export const RECOVERY_APPROVAL_PURPOSE = 'recovery-approval';
export function recoveryApprovalMessage(approval: unknown): Uint8Array {
  return canonicalize({ purpose: RECOVERY_APPROVAL_PURPOSE, payload: approval });
}

export type RecoveryApproveOutcome =
  | { ok: true; approved: true; approved_at: string }
  | Fail<400 | 401 | 403 | 404 | 410>;

/**
 * Process 2d. The approval is signed with the primary card key (the
 * registration's `cancellation_pubkey`) over `recoveryApprovalMessage(approval)`. It must name an open,
 * unconsumed transfer window of the same account, which it consumes in the same
 * transaction that marks the recovery approved: a window is never spent on a
 * recovery that turned out to be cancelled, and never spent twice.
 *
 * Replay: a repeat of an accepted approval is a no-op 200 and consumes nothing.
 * An approval for a recovery that was cancelled is refused (410).
 */
export async function handleRecoveryApprove(params: {
  pool: Pool;
  recoveryId: string | undefined;
  body: RecoveryApprovalBody | undefined;
}): Promise<RecoveryApproveOutcome> {
  const { pool, recoveryId, body } = params;
  if (!isSafeString(recoveryId)) return fail(400, 'recovery_id is required.');
  const approval = body?.approval;
  const signature = body?.signature;
  if (!approval || typeof approval !== 'object' || !isSafeString(signature, 8192)) return fail(400, 'approval and signature are required.');
  if (approval.recovery_id !== recoveryId) return fail(400, 'approval.recovery_id does not match the path.');
  if (typeof approval.card_hash !== 'string' || typeof approval.transfer_window_id !== 'string') {
    return fail(400, 'approval needs card_hash and transfer_window_id.');
  }

  const recovery = UUID_RE.test(recoveryId) ? await findRecoveryWindowById(pool, recoveryId) : null;
  if (!recovery) return fail(404, 'No recovery window found.');
  const backup = await findBackupRegistrationById(pool, recovery.backup_reg_id);
  if (!backup) return fail(404, 'No backup registration found.');
  const account = await findAccountByHolderId(pool, backup.holder_id);
  if (!account || account.card_hash !== approval.card_hash) return fail(404, 'No recovery window found.');

  let message: Uint8Array;
  try {
    message = recoveryApprovalMessage(approval);
  } catch {
    return fail(400, 'approval is not canonicalizable.');
  }
  if (!verifyPrimaryCardSignature(message, signature, backup.cancellation_pubkey)) {
    return fail(401, 'Invalid approval signature.');
  }

  // Authenticated from here on.
  if (recovery.approved_at) {
    return { ok: true, approved: true, approved_at: recovery.approved_at.toISOString() }; // idempotent
  }
  if (recovery.status === 'cancelled') return fail(410, 'Recovery was cancelled.');
  if (recovery.status === 'released' || recovery.expires_at.getTime() <= Date.now()) {
    return fail(410, 'Recovery window already elapsed or released.');
  }
  if (!withinSkew(parseTimestamp(approval.approved_at))) return fail(400, 'approval.approved_at is not close to the current time.');

  const client = await pool.connect();
  let approved;
  try {
    await client.query('BEGIN');
    approved = await approveRecoveryWindow(client, recoveryId, approval.transfer_window_id);
    if (!approved) {
      await client.query('ROLLBACK');
    } else if (!(await consumeTransferWindow(client, approval.transfer_window_id, account.id, `recovery:${recoveryId}`))) {
      await client.query('ROLLBACK');
      return fail(403, 'transfer_window_id does not name an open transfer window for this account.');
    } else {
      await client.query('COMMIT');
    }
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
  if (!approved) {
    // Raced a cancel, a release or another approval: report what is true now.
    const now = await findRecoveryWindowById(pool, recoveryId);
    if (now?.approved_at) return { ok: true, approved: true, approved_at: now.approved_at.toISOString() };
    return fail(410, now?.status === 'cancelled' ? 'Recovery was cancelled.' : 'Recovery window already elapsed or released.');
  }

  await executeDueActions(pool, account.id);
  await notifyHolderChannels(pool, account.id, 'recovery_approved', { recovery_id: recoveryId }, { recoveryId });
  auditLog('info', 'recovery_approved_early', { card_hash: account.card_hash, recovery_id: recoveryId });
  return { ok: true, approved: true, approved_at: approved.approved_at!.toISOString() };
}

// ----------------------------------------------------------------- release

export type RecoveryReleaseOutcome =
  | {
      ok: true;
      wrapped_blob: string;
      keyring_id: string;
      current_keyring_id: string;
      /**
       * Review 4 (part 1): true when the recovery was approved early (Process
       * 2d). It then adds its device (POST /accounts/{card_hash}/devices with
       * recovery_id) and cannot rotate; false when its 72 hours ran.
       */
      approved_early: boolean;
    }
  | Fail<400 | 404 | 410 | 425>;

/** GET /recovery/{id}/release: 425 until the 72 hours elapse, or at once if approved early (Process 2d). */
export async function handleRecoveryRelease(params: {
  pool: Pool;
  recoveryId: string | undefined;
}): Promise<RecoveryReleaseOutcome> {
  const { pool, recoveryId } = params;
  if (!isSafeString(recoveryId)) return fail(400, 'recovery_id is required.');
  const recovery = UUID_RE.test(recoveryId) ? await findRecoveryWindowById(pool, recoveryId) : null;
  if (!recovery) return fail(404, 'No recovery window found.');
  const backup = await findBackupRegistrationById(pool, recovery.backup_reg_id);
  if (!backup) return fail(404, 'No backup registration found.');

  // current_keyring_id: the account's keyring now (it may be newer than the
  // backup's), which the re-registration PUT names as expected_keyring_id (§7.3).
  const account = await findAccountByHolderId(pool, backup.holder_id);
  if (!account) return fail(404, 'No account found for this recovery.');
  const blob = {
    ok: true as const,
    wrapped_blob: backup.wrapped_blob,
    keyring_id: backup.keyring_id,
    current_keyring_id: account.keyring_id,
    approved_early: recovery.approved_at !== null,
  };
  if (recovery.status === 'released') return blob;
  if (recovery.status === 'cancelled') return fail(410, 'Recovery was cancelled.');

  if (!recovery.approved_at && recovery.expires_at.getTime() > Date.now()) {
    return fail(425, 'Too early: the 72-hour cancellation window has not yet elapsed.', Math.ceil((recovery.expires_at.getTime() - Date.now()) / 1000));
  }
  const released = await releaseRecoveryWindow(pool, recoveryId);
  if (!released) {
    const current = await findRecoveryWindowById(pool, recoveryId);
    if (current?.status === 'released') return blob;
    return fail(410, 'Recovery was cancelled.');
  }
  auditLog('info', 'recovery_key_released', { recovery_id: recoveryId });
  return blob;
}

// -------------------------------------------- GET /accounts/{card_hash}/recoveries

/** One open recovery of the account, as a device's wallet app shows it. */
export interface RecoveryListItem {
  recovery_id: string;
  backup_id: string;
  backup_type: BackupType;
  initiated_at: string;
  /** When it is (or was) releasable: `approved_at` if approved early, else the end of its 72 hours. */
  releases_at: string;
  /** `pending`: not released yet. `released`: released and not yet spent on a rotation or device add. */
  status: 'pending' | 'released';
  approved: boolean;
}

export type RecoveriesListOutcome = { ok: true; recoveries: RecoveryListItem[] } | Fail<400 | 401 | 403 | 404>;

/**
 * Review 5 (spec-change-1.10-review5.md part 1, approved by David as drafted,
 * 2026-12-14): the account's open recoveries, for a session of an active
 * device, so the wallet app can show them and the holder can cancel, approve
 * or remove the backup. "Open" is every window that can still do something:
 * pending (running, approved early, or past its 72 hours and never released)
 * or released and not yet spent. Cancelled and spent windows are left out.
 * Nothing secret: no wrapped blob, no recovering credential.
 */
export async function handleRecoveriesList(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
}): Promise<RecoveriesListOutcome> {
  const { pool, cardHash, authorizationHeader } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
  if (!session.ok) return session;
  const { rows } = await pool.query<{
    id: string;
    backup_reg_id: string;
    type: BackupType;
    initiated_at: Date;
    expires_at: Date;
    approved_at: Date | null;
    status: 'pending' | 'released';
  }>(
    `SELECT r.id, r.backup_reg_id, b.type, r.initiated_at, r.expires_at, r.approved_at, r.status
     FROM recovery_windows r JOIN backup_registrations b ON b.id = r.backup_reg_id
     WHERE b.holder_id = $1
       AND (r.status = 'pending' OR (r.status = 'released' AND r.rotation_used_at IS NULL))
     ORDER BY r.initiated_at, r.id`,
    [session.account.id]
  );
  return {
    ok: true,
    recoveries: rows.map((r) => ({
      recovery_id: r.id,
      backup_id: r.backup_reg_id,
      backup_type: r.type,
      initiated_at: r.initiated_at.toISOString(),
      releases_at: (r.approved_at ?? r.expires_at).toISOString(),
      status: r.status,
      approved: r.approved_at !== null,
    })),
  };
}

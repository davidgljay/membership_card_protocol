/**
 * Executes delayed security actions that have reached `execute_at`
 * (wallet_backup_and_recovery.md v0.5 §The Device-Add Delay and the Transfer
 * Window: device add, device removal becoming final, notification-channel
 * changes, backup removal).
 *
 * Time is a column compared to the database clock, never an in-process timer.
 * Handlers call `executeDueActions(pool, holderId)` before they read state a
 * due action would change, and a scheduled task sweeps every holder
 * (server/tasks/execute-security-actions.ts), so the 72 hours need no worker
 * to be alive at the moment they elapse.
 *
 * Claim and effect share one transaction: an action is never marked executed
 * without its effect, or the reverse. Each effect runs under its own savepoint
 * (review 5): one that raises is rolled back alone and the action is marked
 * `failed` (logged, not retried), so it cannot stall the holder's other
 * actions, every other holder's in the sweep, or the handlers that call this.
 */

import type { Pool, PoolClient } from 'pg';
import { claimDueActions, markSecurityActionFailed, type SecurityActionRow } from '../../server/db/security-actions.js';
import { updateNotificationChannels, type NotificationChannels } from '../../server/db/backups.js';
import { softRemoveBackupRegistration, listBackupRegistrationsForHolder, createBackupRegistration } from '../../server/db/backups.js';
import { findPendingRecoveryForBackup } from '../../server/db/recovery.js';
import type { BackupType } from '../../server/db/backups.js';
import { blocksRemovalWhileRecovering } from '../recovery/cancellation-policy.js';
import type { PendingBackupRegistration } from '../routes/create-backup.js';
import { notifyHolderChannels, enqueueHolderChannelNotifications, dispatchHolderNotifications } from '../../server/utils/security-notifications.js';
import type { NotificationJobRow } from '../../server/db/notification-jobs.js';
import { auditLog } from '../../server/utils/audit-log.js';

interface Applied {
  action: SecurityActionRow;
  /** Channels that should hear about it (the effect may have changed the set). */
  channels?: NotificationChannels[];
  /**
   * Notices enqueued with the effect, in its transaction (review 6, L1: one
   * `recovery_cancelled_backup_removed` per recovery a backup removal cancelled), sent after COMMIT.
   */
  notices?: NotificationJobRow[];
}

export async function executeDueActions(pool: Pool, holderId: string | null): Promise<number> {
  const client = await pool.connect();
  const applied: Applied[] = [];
  const failed: Array<{ action: SecurityActionRow; reason: string }> = [];
  try {
    await client.query('BEGIN');
    const due = await claimDueActions(client, holderId);
    for (const action of due) {
      // Review 5 (M1): each action's effect runs under its own savepoint. One
      // that raises (a backup_add whose id is already a registration, say) is
      // rolled back alone and marked failed; the others still apply, and the
      // holder's handlers and the global sweep never see its error.
      await client.query('SAVEPOINT security_action');
      try {
        const outcome = await applyAction(pool, client, action);
        await client.query('RELEASE SAVEPOINT security_action');
        if (outcome) applied.push(outcome);
      } catch (err) {
        await client.query('ROLLBACK TO SAVEPOINT security_action');
        const reason = failureReason(err);
        await markSecurityActionFailed(client, action.id, reason);
        await client.query('RELEASE SAVEPOINT security_action');
        failed.push({ action, reason });
      }
    }
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }

  for (const { action, reason } of failed) {
    auditLog('error', 'security_action_failed', { kind: action.kind, security_action_id: action.id, reason });
  }
  for (const { action, channels, notices } of applied) {
    auditLog('info', 'security_action_executed', { kind: action.kind });
    if (notices?.length) {
      await dispatchHolderNotifications(pool, notices).catch((err) => console.warn(`[wallet-service] security notice failed: ${String(err)}`));
    }
    if (action.kind === 'device_add') continue; // the add's own notifications cover it
    await notifyHolderChannels(
      pool,
      action.holder_id,
      action.kind === 'device_removal_final' ? 'device_removal_final' : 'security_action_executed',
      {
        ...(action.kind === 'device_removal_final' ? {} : { action_summary: describeAction(action) }),
      },
      { ...(channels ? { channels } : {}) }
    ).catch((err) => console.warn(`[wallet-service] security notice failed: ${String(err)}`));
  }
  return applied.length;
}

/** Applies one claimed action's effect. Null when it was put back for later (a removal blocked by a recovery). */
async function applyAction(pool: Pool, client: PoolClient, action: SecurityActionRow): Promise<Applied | null> {
  const before = (await listBackupRegistrationsForHolder(pool, action.holder_id)).map((b) => b.notification_channels);
  switch (action.kind) {
    case 'device_add':
      // Nothing to apply: the mailbox became readable at `releases_at`.
      break;
    case 'device_removal_final':
      await client.query(
        `UPDATE holder_devices
         SET status = 'removed', removed_at = now(), device_wrapper = NULL, suspended_until = NULL
         WHERE id = $1 AND status = 'suspended'`,
        [action.ref]
      );
      break;
    case 'notification_channels_change': {
      const next = (action.payload as { notification_channels?: NotificationChannels } | null)?.notification_channels;
      if (next) await updateNotificationChannels(client, action.ref, next);
      before.push(...(next ? [next] : []));
      break;
    }
    case 'backup_removal': {
      // A YubiKey backup that started a pending recovery cannot be removed
      // until that recovery ends (Process 1): put the removal back and look
      // again an hour after the recovery's 72 hours, or an hour from now.
      // Review 5 (part 1): only a YubiKey's. A synced passkey or paper backup
      // is removed now, and the removal cancels its pending recovery.
      const { rows: typeRows } = await client.query<{ type: BackupType }>('SELECT type FROM backup_registrations WHERE id = $1', [action.ref]);
      const type = typeRows[0]?.type;
      const recovery = type && blocksRemovalWhileRecovering(type) ? await findPendingRecoveryForBackup(client, action.ref) : null;
      if (recovery) {
        await client.query(
          `UPDATE pending_security_actions
           SET status = 'pending', executed_at = NULL, execute_at = greatest($2::timestamptz, now()) + interval '1 hour'
           WHERE id = $1`,
          [action.id, recovery.expires_at]
        );
        return null;
      }
      // Review 6 (L1): the removal also cancels a recovery of this backup that
      // was released but not yet spent, and each cancelled recovery is
      // announced on every channel, the removed backup's included.
      const cancelled = await softRemoveBackupRegistration(client, action.ref);
      const notices: NotificationJobRow[] = [];
      for (const rec of cancelled) {
        notices.push(
          ...(await enqueueHolderChannelNotifications(client, action.holder_id, 'recovery_cancelled_backup_removed', { recovery_id: rec.id }, { channels: before }))
        );
      }
      return { action, channels: before, notices };
    }
    case 'backup_add': {
      const reg = (action.payload as { backup?: PendingBackupRegistration } | null)?.backup;
      if (!reg) break;
      // Review 7: refused, so marked failed, if its cancel credential is
      // already a live registration's of this account (one queued before the
      // check at registration, say). The partial unique index backs this up.
      const credentialId = reg.cancel_credential?.webauthn_credential_id;
      if (credentialId !== undefined) {
        const { rows: taken } = await client.query(
          `SELECT 1 FROM backup_registrations
           WHERE holder_id = $1 AND removed_at IS NULL AND cancel_credential ->> 'webauthn_credential_id' = $2 LIMIT 1`,
          [action.holder_id, credentialId]
        );
        if (taken.length > 0) throw new Error(CANCEL_CREDENTIAL_TAKEN_FAILURE);
      }
      await createBackupRegistration(client, {
        id: action.ref,
        holderId: action.holder_id,
        type: reg.type,
        wrappedBlob: reg.wrapped_blob,
        keyringId: reg.keyring_id,
        notificationChannels: reg.notification_channels,
        cancellationPubkey: reg.cancellation_pubkey,
        cancelCredential: reg.cancel_credential,
        paperVerifier: reg.paper_verifier ?? null,
        needsReregistration: reg.needs_reregistration === true,
      });
      before.push(reg.notification_channels);
      break;
    }
  }
  return { action, channels: before };
}

/** The `failure_reason` of a `backup_add` refused at execution because its cancel credential is taken (review 7). */
export const CANCEL_CREDENTIAL_TAKEN_FAILURE = 'cancel_credential_taken: a live backup registration of this account already has this cancel_credential';

/** A short, loggable reason: the SQLSTATE and message, never a payload. */
function failureReason(err: unknown): string {
  if (err instanceof Error) {
    const code = 'code' in err && typeof err.code === 'string' ? `${err.code}: ` : '';
    return `${code}${err.message}`;
  }
  return String(err);
}

export function describeAction(action: Pick<SecurityActionRow, 'kind'>): string {
  switch (action.kind) {
    case 'notification_channels_change':
      return 'Notification channels of a backup registration were changed';
    case 'backup_removal':
      return 'A backup registration was removed';
    case 'device_add':
      return 'A device was added';
    case 'device_removal_final':
      return 'A device removal became final';
    case 'backup_add':
      return 'A backup factor was added';
  }
}

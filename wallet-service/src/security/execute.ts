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
 * without its effect, or the reverse.
 */

import type { Pool } from 'pg';
import { claimDueActions, type SecurityActionRow } from '../../server/db/security-actions.js';
import { updateNotificationChannels, type NotificationChannels } from '../../server/db/backups.js';
import { softRemoveBackupRegistration, listBackupRegistrationsForHolder, createBackupRegistration } from '../../server/db/backups.js';
import { findPendingRecoveryForBackup } from '../../server/db/recovery.js';
import type { PendingBackupRegistration } from '../routes/create-backup.js';
import { notifyHolderChannels } from '../../server/utils/security-notifications.js';
import { auditLog } from '../../server/utils/audit-log.js';

interface Applied {
  action: SecurityActionRow;
  /** Channels that should hear about it (the effect may have changed the set). */
  channels?: NotificationChannels[];
}

export async function executeDueActions(pool: Pool, holderId: string | null): Promise<number> {
  const client = await pool.connect();
  const applied: Applied[] = [];
  try {
    await client.query('BEGIN');
    const due = await claimDueActions(client, holderId);
    for (const action of due) {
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
          // A backup that started a pending recovery cannot be removed until
          // that recovery ends (Process 1): put the removal back and look again
          // an hour after the recovery's 72 hours, or an hour from now.
          const recovery = await findPendingRecoveryForBackup(client, action.ref);
          if (recovery) {
            await client.query(
              `UPDATE pending_security_actions
               SET status = 'pending', executed_at = NULL, execute_at = greatest($2::timestamptz, now()) + interval '1 hour'
               WHERE id = $1`,
              [action.id, recovery.expires_at]
            );
            continue;
          }
          await softRemoveBackupRegistration(client, action.ref);
          break;
        }
        case 'backup_add': {
          const reg = (action.payload as { backup?: PendingBackupRegistration } | null)?.backup;
          if (!reg) break;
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
          });
          before.push(reg.notification_channels);
          break;
        }
      }
      applied.push({ action, channels: before });
    }
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }

  for (const { action, channels } of applied) {
    auditLog('info', 'security_action_executed', { kind: action.kind });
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

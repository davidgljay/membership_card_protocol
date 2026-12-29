/**
 * Recovery notification fan-out (implementation-plan.md §Step 3.2, §Step
 * 3.3). Enqueues a durable job per configured channel, then makes one
 * immediate inline dispatch attempt per job — this is what gets all
 * channels notified within the spec's window in the common case, without
 * waiting on the retry sweep. Failed inline attempts are left `pending`
 * for the scheduled sweep to retry with backoff.
 */

import type { Pool } from 'pg';
import type { BackupRegistrationRow } from '../db/backups.js';
import type { RecoveryWindowRow } from '../db/recovery.js';
import { enqueueNotificationJob, markJobSent, markJobFailed } from '../db/notification-jobs.js';
import type { NotificationChannel, NotificationJobRow } from '../db/notification-jobs.js';
import { dispatchNotificationJob, type NotificationJobPayload } from '../../src/notifications/dispatch.js';
import type { NotificationKind } from '../../src/notifications/templates.js';
import { getDispatchDeps } from './notification-providers.js';

interface PlannedJob {
  channel: NotificationChannel;
  payload: NotificationJobPayload;
}

function planJobs(
  recovery: RecoveryWindowRow,
  backup: BackupRegistrationRow,
  kind: NotificationKind
): PlannedJob[] {
  const base = {
    kind,
    recovery_id: recovery.id,
    method: backup.type,
    initiated_at: recovery.initiated_at.toISOString(),
    cancellation_code: recovery.id,
  };
  const channels = backup.notification_channels;
  const jobs: PlannedJob[] = [];

  if (channels.email) {
    jobs.push({ channel: 'email', payload: { ...base, to: channels.email } });
  }
  if (channels.sms) {
    jobs.push({ channel: 'sms', payload: { ...base, to: channels.sms } });
  }
  if (channels.webhook) {
    jobs.push({ channel: 'webhook', payload: { ...base, to: channels.webhook } });
  }
  if (channels.secondary_contact?.email) {
    jobs.push({
      channel: 'secondary_contact_email',
      payload: { ...base, to: channels.secondary_contact.email, name: channels.secondary_contact.name },
    });
  }
  if (channels.secondary_contact?.sms) {
    jobs.push({
      channel: 'secondary_contact_sms',
      payload: { ...base, to: channels.secondary_contact.sms, name: channels.secondary_contact.name },
    });
  }
  return jobs;
}

/**
 * Enqueues one durable job per configured channel, on `db`: pass the
 * transaction client of the change the notice announces (outbox), so the
 * jobs commit or roll back with it. Dispatch them after COMMIT with
 * `dispatchRecoveryNotifications`.
 */
export async function enqueueRecoveryNotifications(
  db: Pick<Pool, 'query'>,
  recovery: RecoveryWindowRow,
  backup: BackupRegistrationRow,
  kind: NotificationKind
): Promise<NotificationJobRow[]> {
  // Sequential: a transaction client runs one query at a time anyway.
  const rows: NotificationJobRow[] = [];
  for (const job of planJobs(recovery, backup, kind)) {
    rows.push(await enqueueNotificationJob(db, recovery.id, job.channel, job.payload));
  }
  return rows;
}

/**
 * One inline dispatch attempt per enqueued job (after their transaction
 * committed). A failed attempt is left `pending` for the retry sweep.
 * Returns the channels (implementation-plan.md §Step 3.2 `notified_channels`).
 */
export async function dispatchRecoveryNotifications(pool: Pool, rows: NotificationJobRow[]): Promise<NotificationChannel[]> {
  const deps = getDispatchDeps();
  await Promise.all(
    rows.map(async (row) => {
      try {
        await dispatchNotificationJob(row.channel, row.payload as unknown as NotificationJobPayload, deps);
        await markJobSent(pool, row.id);
      } catch (err) {
        console.warn(`[wallet-service] notification dispatch failed, will retry: channel=${row.channel} ${String(err)}`);
        await markJobFailed(pool, row.id, row.attempts);
      }
    })
  );
  return rows.map((row) => row.channel);
}

/** Enqueues + makes one inline dispatch attempt per configured channel. Returns the list of channels enqueued (implementation-plan.md §Step 3.2 `notified_channels`). */
export async function fanOutRecoveryNotifications(
  pool: Pool,
  recovery: RecoveryWindowRow,
  backup: BackupRegistrationRow,
  kind: NotificationKind
): Promise<NotificationChannel[]> {
  return dispatchRecoveryNotifications(pool, await enqueueRecoveryNotifications(pool, recovery, backup, kind));
}

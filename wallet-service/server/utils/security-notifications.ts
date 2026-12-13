/**
 * Notifications for the multi-device flows (wallet_backup_and_recovery.md v0.5:
 * "notifies every configured channel" at each step). "Every channel" means the
 * union of the notification channels of the account's live backup registrations,
 * de-duplicated. Same durable-queue-then-inline-attempt shape as
 * notification-fanout.ts; failures are left pending for the retry sweep.
 */

import type { Pool } from 'pg';
import { listBackupRegistrationsForHolder, type NotificationChannels } from '../db/backups.js';
import {
  enqueueHolderNotificationJob,
  markJobSent,
  markJobFailed,
  type NotificationChannel,
  type NotificationJobRow,
} from '../db/notification-jobs.js';
import { dispatchNotificationJob, type NotificationJobPayload } from '../../src/notifications/dispatch.js';
import type { SecurityNotificationKind, SecurityNoticeDetails } from '../../src/notifications/templates.js';
import { getDispatchDeps } from './notification-providers.js';
import { sanitizeDescription } from '../../src/routes/outcome.js';

interface Target {
  channel: NotificationChannel;
  to: string;
  name?: string;
}

export function targetsFromChannels(all: NotificationChannels[]): Target[] {
  const seen = new Set<string>();
  const out: Target[] = [];
  const add = (t: Target) => {
    const key = `${t.channel}:${t.to}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(t);
  };
  for (const c of all) {
    if (c.email) add({ channel: 'email', to: c.email });
    if (c.sms) add({ channel: 'sms', to: c.sms });
    if (c.webhook) add({ channel: 'webhook', to: c.webhook });
    if (c.secondary_contact?.email) add({ channel: 'secondary_contact_email', to: c.secondary_contact.email, name: c.secondary_contact.name });
    if (c.secondary_contact?.sms) add({ channel: 'secondary_contact_sms', to: c.secondary_contact.sms, name: c.secondary_contact.name });
  }
  return out;
}

/**
 * Enqueues one pending notification_jobs row per channel and sends nothing.
 * Given a transaction client, the rows commit or roll back with the change
 * they announce: once it commits, the notice cannot be lost (a crash before
 * `dispatchHolderNotifications` leaves the rows pending, and the retry sweep
 * `sweep-notification-retries` sends them).
 */
export async function enqueueHolderChannelNotifications(
  db: Pick<Pool, 'query'>,
  holderId: string,
  kind: SecurityNotificationKind,
  details: Omit<SecurityNoticeDetails, 'occurred_at'>,
  opts: { recoveryId?: string; channels?: NotificationChannels[] } = {}
): Promise<NotificationJobRow[]> {
  const sources =
    opts.channels ?? (await listBackupRegistrationsForHolder(db, holderId)).map((b) => b.notification_channels);
  const targets = targetsFromChannels(sources);
  const full: SecurityNoticeDetails = { occurred_at: new Date().toISOString(), ...details };
  // A device description is attacker-chosen (the target names itself). Whatever
  // was stored, a notice only ever carries the neutralised form: no CR/LF or
  // other control, bidi or zero-width characters, at most 80 characters.
  if (typeof full.device_description === 'string') {
    const clean = sanitizeDescription(full.device_description);
    if (clean) full.device_description = clean;
    else delete full.device_description;
  }
  // Sequential: a transaction client runs one query at a time anyway.
  const rows: NotificationJobRow[] = [];
  for (const t of targets) {
    const payload: NotificationJobPayload = {
      kind,
      details: full,
      to: t.to,
      ...(t.name ? { name: t.name } : {}),
      ...(opts.recoveryId ? { recovery_id: opts.recoveryId } : {}),
    };
    rows.push(await enqueueHolderNotificationJob(db, holderId, opts.recoveryId ?? null, t.channel, payload));
  }
  return rows;
}

/**
 * The inline delivery attempt for enqueued rows (after their transaction
 * committed). A failure is left pending for the retry sweep.
 */
export async function dispatchHolderNotifications(pool: Pool, rows: NotificationJobRow[]): Promise<NotificationChannel[]> {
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
  return rows.map((r) => r.channel);
}

export async function notifyHolderChannels(
  pool: Pool,
  holderId: string,
  kind: SecurityNotificationKind,
  details: Omit<SecurityNoticeDetails, 'occurred_at'>,
  opts: { recoveryId?: string; channels?: NotificationChannels[] } = {}
): Promise<NotificationChannel[]> {
  return dispatchHolderNotifications(pool, await enqueueHolderChannelNotifications(pool, holderId, kind, details, opts));
}

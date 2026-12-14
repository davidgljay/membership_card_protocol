/**
 * pending_security_actions (wallet.md §7.12): one row per delayed action so
 * cancellation has a single endpoint. Execution is a claim-then-apply step
 * (see src/security/execute.ts); the claim is the atomic UPDATE below.
 */

import type { Pool } from 'pg';
import type { Queryable } from './transfers.js';

export type SecurityActionKind =
  | 'device_add'
  | 'device_removal_final'
  | 'notification_channels_change'
  | 'backup_removal'
  | 'backup_add';
/** `failed` (review 5): the effect raised when it came due; it never took effect, and is not retried. */
export type SecurityActionStatus = 'pending' | 'executed' | 'cancelled' | 'failed';

export interface SecurityActionRow {
  id: string;
  holder_id: string;
  kind: SecurityActionKind;
  ref: string;
  payload: Record<string, unknown> | null;
  execute_at: Date;
  status: SecurityActionStatus;
  cancelled_by: string | null;
  created_at: Date;
  executed_at: Date | null;
  cancelled_at: Date | null;
  failed_at: Date | null;
  failure_reason: string | null;
}

/** The delay for every delayed security action. Fixed at 72 hours in v1 (OQ-DEVICE-3, resolved): no caller can pick another. */
export const SECURITY_ACTION_DELAY_HOURS = 72;

export async function createSecurityAction(
  db: Queryable,
  input: { holderId: string; kind: SecurityActionKind; ref: string; payload?: object | null; executeAtNow?: boolean }
): Promise<SecurityActionRow> {
  const { rows } = await db.query<SecurityActionRow>(
    `INSERT INTO pending_security_actions (holder_id, kind, ref, payload, execute_at)
     VALUES ($1, $2, $3, $4, now() + make_interval(hours => $5))
     RETURNING *`,
    [input.holderId, input.kind, input.ref, input.payload ? JSON.stringify(input.payload) : null, SECURITY_ACTION_DELAY_HOURS]
  );
  return rows[0]!;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function findSecurityAction(pool: Pool, id: string): Promise<SecurityActionRow | null> {
  if (!UUID.test(id)) return null;
  const { rows } = await pool.query<SecurityActionRow>('SELECT * FROM pending_security_actions WHERE id = $1', [id]);
  return rows[0] ?? null;
}

export async function findPendingActionForRef(
  pool: Pool,
  holderId: string,
  kind: SecurityActionKind,
  ref: string
): Promise<SecurityActionRow | null> {
  const { rows } = await pool.query<SecurityActionRow>(
    `SELECT * FROM pending_security_actions
     WHERE holder_id = $1 AND kind = $2 AND ref = $3 AND status = 'pending' ORDER BY created_at DESC LIMIT 1`,
    [holderId, kind, ref]
  );
  return rows[0] ?? null;
}

/**
 * Cancels a pending action that has not reached `execute_at`. Returns null when
 * it is no longer cancellable (executed, due, or already cancelled): the caller
 * re-reads to pick 200 (idempotent) vs 410.
 */
export async function cancelSecurityAction(db: Queryable, id: string, cancelledBy: string): Promise<SecurityActionRow | null> {
  const { rows } = await db.query<SecurityActionRow>(
    `UPDATE pending_security_actions
     SET status = 'cancelled', cancelled_by = $2, cancelled_at = now()
     WHERE id = $1 AND status = 'pending' AND execute_at > now()
     RETURNING *`,
    [id, cancelledBy]
  );
  return rows[0] ?? null;
}

/** Claims one due action for execution (inside the caller's transaction). */
export async function claimDueActions(db: Queryable, holderId: string | null): Promise<SecurityActionRow[]> {
  const { rows } = await db.query<SecurityActionRow>(
    `UPDATE pending_security_actions
     SET status = 'executed', executed_at = now()
     WHERE id IN (
       SELECT id FROM pending_security_actions
       WHERE status = 'pending' AND execute_at <= now() AND ($1::uuid IS NULL OR holder_id = $1::uuid)
       ORDER BY execute_at FOR UPDATE SKIP LOCKED
     )
     RETURNING *`,
    [holderId]
  );
  return rows;
}

/**
 * Marks a claimed action failed (review 5): its effect raised, so it was rolled
 * back to its savepoint, and it stays failed rather than being claimed again
 * on every run. Run it in the executing transaction, after the rollback.
 */
export async function markSecurityActionFailed(db: Queryable, id: string, reason: string): Promise<void> {
  await db.query(
    `UPDATE pending_security_actions SET status = 'failed', executed_at = NULL, failed_at = now(), failure_reason = $2 WHERE id = $1`,
    [id, reason.slice(0, 500)]
  );
}

/**
 * A service_secret rotation (recovery re-registration) cancels EVERY pending
 * security action of the account (H2, review 2, approved 2026-12-13): device
 * adds and their transfer sessions (the hand-off carries the old
 * service_secret, Process 4 step 8), device removals (every device but the
 * kept one is removed anyway), and backup adds, backup removals and
 * notification-channel changes. A thief holding one unlocked device may have
 * planted any of those (a `backup_add` labelled `yubikey`, say, which the
 * primary card key cannot cancel); none may take effect after the holder has
 * recovered. Returns the cancelled rows. Run it in the rotation's transaction.
 */
export async function cancelAllPendingSecurityActions(db: Queryable, holderId: string, cardHash: string): Promise<SecurityActionRow[]> {
  const { rows } = await db.query<SecurityActionRow>(
    `UPDATE pending_security_actions SET status = 'cancelled', cancelled_by = 'service_secret_rotation', cancelled_at = now()
     WHERE holder_id = $1 AND status = 'pending'
     RETURNING *`,
    [holderId]
  );
  await db.query(
    `UPDATE transfer_sessions SET status = 'cancelled', mailbox_blob = NULL, mailbox_read_key = NULL, terminal_at = now()
     WHERE card_hash = $1 AND status IN ('open', 'authorized', 'released')`,
    [cardHash]
  );
  return rows;
}

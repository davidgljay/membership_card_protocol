/**
 * transfer_sessions (the transfer mailbox) and transfer_windows
 * (wallet.md §7.12). Everything the target and source put here is opaque
 * ciphertext or a MAC'd blob; the service never parses it.
 */

import { randomBytes } from 'node:crypto';
import type { Pool } from 'pg';

/** A Pool or a checked-out client (for the few multi-statement transactions). */
export type Queryable = Pick<Pool, 'query'>;

export type TransferStatus = 'open' | 'authorized' | 'released' | 'completed' | 'cancelled' | 'expired';

export interface TransferSessionRow {
  transfer_id: string;
  card_hash: string | null;
  target_entry: unknown;
  device_add_authorization: Record<string, unknown> | null;
  target_webauthn_credential_id: string | null;
  target_description: string | null;
  mailbox_blob: string | null;
  /** Verifier key for mailbox reads (wallet.md §7.12): HKDF of transfer_secret, uploaded by the source with the blob. */
  mailbox_read_key: string | null;
  releases_at: Date | null;
  security_action_id: string | null;
  status: TransferStatus;
  expires_at: Date;
  terminal_at: Date | null;
  created_at: Date;
}

/** Pairing must happen within 10 minutes (Process 4 Step 2). */
export const MAILBOX_PAIRING_MINUTES = 10;
/** How long an authorized mailbox may wait for the target after `releases_at`. Not in the spec (see report). */
export const MAILBOX_GRACE_DAYS = 7;
export const TERMINAL_RETENTION_HOURS = 24;

export async function createTransferSession(pool: Pool, targetEntry: unknown): Promise<TransferSessionRow> {
  const id = randomBytes(16).toString('base64url');
  const { rows } = await pool.query<TransferSessionRow>(
    `INSERT INTO transfer_sessions (transfer_id, target_entry, expires_at)
     VALUES ($1, $2, now() + make_interval(mins => $3))
     RETURNING *`,
    [id, JSON.stringify(targetEntry), MAILBOX_PAIRING_MINUTES]
  );
  return rows[0]!;
}

export async function findTransferSession(pool: Pool, id: string): Promise<TransferSessionRow | null> {
  const { rows } = await pool.query<TransferSessionRow>('SELECT * FROM transfer_sessions WHERE transfer_id = $1', [id]);
  return rows[0] ?? null;
}

/** Reads a session and locks its row until the caller's transaction ends. */
export async function lockTransferSession(db: Queryable, id: string): Promise<TransferSessionRow | null> {
  const { rows } = await db.query<TransferSessionRow>('SELECT * FROM transfer_sessions WHERE transfer_id = $1 FOR UPDATE', [id]);
  return rows[0] ?? null;
}

/** Flips sessions past their expiry to 'expired' and drops any ciphertext they hold. */
export async function expireTransferSessions(pool: Pool): Promise<void> {
  await pool.query(
    `UPDATE transfer_sessions
     SET status = 'expired', mailbox_blob = NULL, mailbox_read_key = NULL, terminal_at = now()
     WHERE status IN ('open', 'authorized', 'released') AND expires_at <= now()`
  );
}

/**
 * Atomically authorizes an `open`, unexpired session. Returns the row, or null
 * if it was not open (already authorized, cancelled, expired or unknown).
 */
export async function authorizeTransferSession(
  pool: Queryable,
  id: string,
  params: {
    cardHash: string;
    authorization: Record<string, unknown>;
    targetCredentialId: string;
    targetDescription: string | null;
    releasesAtSql: 'now' | 'delayed';
    delayHours: number;
    securityActionId: string | null;
  }
): Promise<TransferSessionRow | null> {
  const { rows } = await pool.query<TransferSessionRow>(
    `UPDATE transfer_sessions
     SET status = 'authorized', card_hash = $2, device_add_authorization = $3, target_webauthn_credential_id = $4,
         target_description = $5,
         releases_at = CASE WHEN $6 = 'now' THEN now() ELSE now() + make_interval(hours => $7) END,
         expires_at = (CASE WHEN $6 = 'now' THEN now() ELSE now() + make_interval(hours => $7) END)
                      + make_interval(days => $8),
         security_action_id = $9
     WHERE transfer_id = $1 AND status = 'open' AND expires_at > now()
     RETURNING *`,
    [
      id,
      params.cardHash,
      JSON.stringify(params.authorization),
      params.targetCredentialId,
      params.targetDescription,
      params.releasesAtSql,
      params.delayHours,
      MAILBOX_GRACE_DAYS,
      params.securityActionId,
    ]
  );
  return rows[0] ?? null;
}

export async function setSecurityActionOnTransfer(pool: Queryable, id: string, actionId: string): Promise<void> {
  await pool.query('UPDATE transfer_sessions SET security_action_id = $2 WHERE transfer_id = $1', [id, actionId]);
}

/** Stores the mailbox blob and its read verifier on an authorized session that has none yet. */
export async function putMailboxBlob(pool: Pool, id: string, blob: string, readKey: string): Promise<boolean> {
  const { rowCount } = await pool.query(
    `UPDATE transfer_sessions SET mailbox_blob = $2, mailbox_read_key = $3
     WHERE transfer_id = $1 AND status = 'authorized' AND mailbox_blob IS NULL AND expires_at > now()`,
    [id, blob, readKey]
  );
  return (rowCount ?? 0) > 0;
}

/**
 * Serves the mailbox to a reader that has already proven knowledge of
 * `transfer_secret` (wallet.md §7.12): only after `releases_at`, never when the
 * add's security action was cancelled, and never after the session ended.
 * The blob is NOT deleted: it stays readable until the target registers as a
 * device (`completeTransferSession`), or the transfer expires or is
 * cancelled, so a lost response can be read again. The first read moves the
 * session from `authorized` to `released` (device registration needs that).
 *
 * The row lock (FOR UPDATE) is what orders a read against a cancel:
 * `cancelDeviceAdd` takes the same lock and flips the session to `cancelled` in
 * the transaction that cancels the action, so a read either commits first (and
 * the cancel is refused as too late) or sees `cancelled` and returns null.
 * The NOT EXISTS is a second line: a session whose action is cancelled is never
 * served, whatever its own status says.
 */
export async function readMailbox(pool: Pool, id: string): Promise<string | null> {
  const { rows } = await pool.query<{ blob: string }>(
    `WITH cur AS (
       SELECT s.transfer_id, s.mailbox_blob AS blob FROM transfer_sessions s
       WHERE s.transfer_id = $1 AND s.status IN ('authorized', 'released') AND s.releases_at <= now()
         AND s.mailbox_blob IS NOT NULL AND s.expires_at > now()
         AND NOT EXISTS (
           SELECT 1 FROM pending_security_actions a WHERE a.id = s.security_action_id AND a.status = 'cancelled'
         )
       FOR UPDATE OF s
     )
     UPDATE transfer_sessions t SET status = 'released'
     FROM cur WHERE t.transfer_id = cur.transfer_id
     RETURNING cur.blob`,
    [id]
  );
  return rows[0]?.blob ?? null;
}

export async function completeTransferSession(pool: Queryable, id: string): Promise<boolean> {
  const { rowCount } = await pool.query(
    `UPDATE transfer_sessions SET status = 'completed', mailbox_blob = NULL, mailbox_read_key = NULL, terminal_at = now()
     WHERE transfer_id = $1 AND status = 'released'`,
    [id]
  );
  return (rowCount ?? 0) > 0;
}

/** Cancels a not-yet-released session and deletes its ciphertext. */
export async function cancelTransferSession(pool: Queryable, id: string): Promise<boolean> {
  const { rowCount } = await pool.query(
    `UPDATE transfer_sessions SET status = 'cancelled', mailbox_blob = NULL, mailbox_read_key = NULL, terminal_at = now()
     WHERE transfer_id = $1 AND status IN ('open', 'authorized')`,
    [id]
  );
  return (rowCount ?? 0) > 0;
}

/** Rows are deleted 24 hours after reaching a terminal status (wallet.md §7.12). */
export async function pruneTerminalTransferSessions(pool: Pool): Promise<number> {
  const { rowCount } = await pool.query(
    `DELETE FROM transfer_sessions
     WHERE status IN ('completed', 'cancelled', 'expired', 'released')
       AND terminal_at IS NOT NULL AND terminal_at < now() - make_interval(hours => $1)`,
    [TERMINAL_RETENTION_HOURS]
  );
  return rowCount ?? 0;
}

// ---------------------------------------------------------------- windows

export interface TransferWindowRow {
  id: string;
  holder_id: string;
  opened_at: Date;
  expires_at: Date;
  consumed_by: string | null;
  consumed_at: Date | null;
}

export async function createTransferWindow(pool: Pool, holderId: string, expiresAt: Date): Promise<TransferWindowRow> {
  const { rows } = await pool.query<TransferWindowRow>(
    `INSERT INTO transfer_windows (holder_id, expires_at) VALUES ($1, $2) RETURNING *`,
    [holderId, expiresAt]
  );
  return rows[0]!;
}

/**
 * Atomically consumes an open, unexpired window belonging to `holderId`.
 * Returns false if it does not exist, is another account's, is expired or was
 * already consumed. A window is single-use by construction.
 */
export async function consumeTransferWindow(
  pool: Queryable,
  windowId: string,
  holderId: string,
  consumedBy: string
): Promise<boolean> {
  // A non-uuid id must not reach the uuid column (it would raise instead of failing closed).
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(windowId)) return false;
  const { rowCount } = await pool.query(
    `UPDATE transfer_windows SET consumed_by = $3, consumed_at = now()
     WHERE id = $1 AND holder_id = $2 AND consumed_by IS NULL AND expires_at > now()`,
    [windowId, holderId, consumedBy]
  );
  return (rowCount ?? 0) > 0;
}

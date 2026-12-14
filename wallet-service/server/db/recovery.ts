/**
 * recovery_windows repository (implementation-plan.md §Step 3.2, §Step 3.4,
 * §Step 3.5). The 72-hour timer is a persisted `expires_at` column, never
 * an in-process timer (strategic-plan.md §Why the 72-hour window must be
 * hardened) — every check here is a comparison against server-side
 * `now()`, never client-supplied time.
 */

import type { Pool } from 'pg';

export type RecoveryStatus = 'pending' | 'cancelled' | 'released';

export interface RecoveryWindowRow {
  id: string;
  backup_reg_id: string;
  initiated_at: Date;
  expires_at: Date;
  status: RecoveryStatus;
  cancelled_at: Date | null;
  released_at: Date | null;
  /**
   * Process 2d: set when approved early from an existing device; the window is
   * then releasable at once and no longer cancellable. It is also the flag
   * that the window was approved early (review 4, part 1): such a window can
   * only add its recovering device (`consumeRecoveryForDeviceAdd`), never
   * authorize the evicting rotation (`consumeRecoveryForRotation`).
   */
  approved_at: Date | null;
  approved_transfer_window_id: string | null;
  /**
   * Set when the recovery was spent: by a `service_secret` rotation (a window
   * whose 72 hours ran without approval), or, for a window approved early, by
   * the device add (review 4, part 1). Each recovery is spent once.
   */
  rotation_used_at: Date | null;
  /**
   * H1 (review 2): the WebAuthn credential of the device that started the
   * recovery. The rotation that spends it must keep exactly this device
   * (wallet.md §7.3). Null for windows opened before it was recorded: no
   * rotation can spend those.
   */
  recovering_credential_id: string | null;
  /** COSE public key of that credential, registered by the rotation if the device is new. */
  recovering_public_key: string | null;
}

/** The device that starts a recovery (POST /accounts/{card_hash}/recovery). */
export interface RecoveringDevice {
  credentialId: string;
  publicKey: string;
}

const RECOVERY_WINDOW_HOURS = 72;

/**
 * The running recovery of a backup: pending and inside its 72 hours.
 *
 * Review 3 (part 3): a window whose 72 hours passed without a release counts
 * as ended here as everywhere else (`holderHasPendingRecovery`,
 * `findPendingRecoveryForBackup`), so a stuck window never blocks a new
 * initiation. It can still be released by its own device, until a new
 * initiation of that backup or a rotation cancels it.
 */
export async function findActiveRecoveryWindow(
  pool: Pick<Pool, 'query'>,
  backupRegId: string
): Promise<RecoveryWindowRow | null> {
  const { rows } = await pool.query<RecoveryWindowRow>(
    `SELECT * FROM recovery_windows WHERE backup_reg_id = $1 AND status = 'pending' AND expires_at > now()
     ORDER BY initiated_at DESC LIMIT 1`,
    [backupRegId]
  );
  return rows[0] ?? null;
}

/**
 * Review 3 (part 3): a new initiation with a fresh backup proof replaces every
 * pending window of the backup, running or past its 72 hours, so at most one
 * recovery of a backup is ever open. Cancels them and returns them.
 */
export async function cancelPendingRecoveriesOfBackup(
  db: Pick<Pool, 'query'>,
  backupRegId: string
): Promise<RecoveryWindowRow[]> {
  const { rows } = await db.query<RecoveryWindowRow>(
    `UPDATE recovery_windows SET status = 'cancelled', cancelled_at = now()
     WHERE backup_reg_id = $1 AND status = 'pending'
     RETURNING *`,
    [backupRegId]
  );
  return rows;
}

/**
 * Review 3 (part 4): a `service_secret` rotation cancels every other open
 * recovery window of the account, in the rotation's own transaction: pending
 * (running, approved early, or past its 72 hours and never released) and,
 * since review 4 (M1), released but not yet spent on a rotation. Otherwise a
 * second released recovery outlives the holder's recovery and evicts the
 * holder with its own rotation (wallet.md §7.3: "no other recovery stays
 * open after the holder recovers"). A cancelled window no longer hands out
 * the wrapped blob either (GET release answers 410).
 */
export async function cancelOtherPendingRecoveriesOfHolder(
  db: Pick<Pool, 'query'>,
  holderId: string,
  exceptRecoveryId: string
): Promise<RecoveryWindowRow[]> {
  const { rows } = await db.query<RecoveryWindowRow>(
    `UPDATE recovery_windows r SET status = 'cancelled', cancelled_at = now()
     FROM backup_registrations b
     WHERE b.id = r.backup_reg_id AND b.holder_id = $1 AND r.id <> $2
       AND (r.status = 'pending' OR (r.status = 'released' AND r.rotation_used_at IS NULL))
     RETURNING r.*`,
    [holderId, exceptRecoveryId]
  );
  return rows;
}

/**
 * Opens a 72-hour window. `device` is the recovering device (H1): the route
 * always records it. Leaving it out (tests of cancel, approve and release,
 * which never rotate) opens a window no rotation can spend.
 */
export async function createRecoveryWindow(
  pool: Pick<Pool, 'query'>,
  backupRegId: string,
  device?: RecoveringDevice
): Promise<RecoveryWindowRow> {
  const { rows } = await pool.query<RecoveryWindowRow>(
    `INSERT INTO recovery_windows (backup_reg_id, expires_at, recovering_credential_id, recovering_public_key)
     VALUES ($1, now() + make_interval(hours => $2), $3, $4)
     RETURNING *`,
    [backupRegId, RECOVERY_WINDOW_HOURS, device?.credentialId ?? null, device?.publicKey ?? null]
  );
  const row = rows[0];
  if (!row) {
    throw new Error('createRecoveryWindow: insert returned no row.');
  }
  return row;
}

export async function findRecoveryWindowById(
  pool: Pool,
  id: string
): Promise<RecoveryWindowRow | null> {
  const { rows } = await pool.query<RecoveryWindowRow>('SELECT * FROM recovery_windows WHERE id = $1', [
    id,
  ]);
  return rows[0] ?? null;
}

/**
 * Atomically cancels a pending, unexpired window. Returns the updated row,
 * or null if conditions weren't met — the caller re-reads the row to
 * distinguish idempotent-cancel (already 'cancelled') from too-late
 * (expired or 'released': implementation-plan.md §Step 3.4 "cancellation
 * after 72-hour expiry returns 410").
 */
export async function cancelRecoveryWindow(pool: Pool, id: string): Promise<RecoveryWindowRow | null> {
  const { rows } = await pool.query<RecoveryWindowRow>(
    `UPDATE recovery_windows
     SET status = 'cancelled', cancelled_at = now()
     WHERE id = $1 AND status = 'pending' AND expires_at > now() AND approved_at IS NULL
     RETURNING *`,
    [id]
  );
  return rows[0] ?? null;
}

/** Atomically releases a pending, expired window. Returns the updated row, or null if conditions aren't met (caller inspects current status to pick 425 vs 410). */
export async function releaseRecoveryWindow(pool: Pool, id: string): Promise<RecoveryWindowRow | null> {
  const { rows } = await pool.query<RecoveryWindowRow>(
    `UPDATE recovery_windows
     SET status = 'released', released_at = now()
     WHERE id = $1 AND status = 'pending' AND (expires_at < now() OR approved_at IS NOT NULL)
     RETURNING *`,
    [id]
  );
  return rows[0] ?? null;
}

/**
 * Process 2d: marks a pending, unexpired, not-yet-approved window as approved
 * early. Takes the caller's transaction client so the transfer window is
 * consumed in the same transaction. Returns null if the window is not in a
 * state that can be approved.
 */
export async function approveRecoveryWindow(
  db: Pick<Pool, 'query'>,
  id: string,
  transferWindowId: string
): Promise<RecoveryWindowRow | null> {
  const { rows } = await db.query<RecoveryWindowRow>(
    `UPDATE recovery_windows
     SET approved_at = now(), approved_transfer_window_id = $2
     WHERE id = $1 AND status = 'pending' AND expires_at > now() AND approved_at IS NULL
     RETURNING *`,
    [id, transferWindowId]
  );
  return rows[0] ?? null;
}

/**
 * True when any of the holder's backup registrations has a recovery window
 * that is still running (wallet.md §7.12: device adds are refused meanwhile).
 *
 * A window whose 72 hours have elapsed keeps `status = 'pending'` until someone
 * calls release, but it is no longer pending in the sense that matters here:
 * it can no longer be cancelled, only released. Counting it would let an
 * abandoned recovery block every device add for good, so only windows with
 * `expires_at` in the future count (compared to the database clock).
 */
export async function holderHasPendingRecovery(pool: Pool, holderId: string): Promise<boolean> {
  const { rows } = await pool.query(
    `SELECT 1 FROM recovery_windows r JOIN backup_registrations b ON b.id = r.backup_reg_id
     WHERE b.holder_id = $1 AND r.status = 'pending' AND r.expires_at > now() LIMIT 1`,
    [holderId]
  );
  return rows.length > 0;
}

/**
 * Spends a recovery on one `service_secret` rotation (wallet.md §7.3; Process
 * 3): the window must belong to `holderId`, be released after its full 72
 * hours ran WITHOUT approval (review 4, part 1: a window approved early never
 * authorizes the rotation that evicts every other device; it only adds its
 * device, `consumeRecoveryForDeviceAdd`), not have been spent before, and
 * have been started by the device the rotation keeps (`credentialId`, H1).
 * Atomic: of two concurrent rotations naming the same recovery, exactly one
 * gets the row. A recovery whose backup was removed is never spent (review 6,
 * L1), even if its window was somehow left open. Run it in the rotation's own transaction so a failed rotation
 * leaves the recovery unspent.
 */
export async function consumeRecoveryForRotation(
  db: Pick<Pool, 'query'>,
  recoveryId: string,
  holderId: string,
  credentialId: string
): Promise<RecoveryWindowRow | null> {
  const { rows } = await db.query<RecoveryWindowRow>(
    `UPDATE recovery_windows r
     SET rotation_used_at = now()
     FROM backup_registrations b
     WHERE r.id = $1 AND b.id = r.backup_reg_id AND b.holder_id = $2 AND b.removed_at IS NULL
       AND r.rotation_used_at IS NULL
       AND r.recovering_credential_id = $3
       AND r.status = 'released' AND r.approved_at IS NULL
     RETURNING r.*`,
    [recoveryId, holderId, credentialId]
  );
  return rows[0] ?? null;
}

/**
 * Review 4 (part 1): spends a recovery approved early (Process 2d) on adding
 * its recovering device, the same as an immediate device add. The window must
 * belong to `holderId`, have been approved early, not be cancelled or spent,
 * and have been started by `credentialId` with `publicKey` (H1). It is marked
 * released and spent in the same statement. Atomic, like the rotation's. A
 * recovery whose backup was removed is never spent (review 6, L1).
 */
export async function consumeRecoveryForDeviceAdd(
  db: Pick<Pool, 'query'>,
  recoveryId: string,
  holderId: string,
  device: RecoveringDevice
): Promise<RecoveryWindowRow | null> {
  const { rows } = await db.query<RecoveryWindowRow>(
    `UPDATE recovery_windows r
     SET rotation_used_at = now(), status = 'released', released_at = coalesce(r.released_at, now())
     FROM backup_registrations b
     WHERE r.id = $1 AND b.id = r.backup_reg_id AND b.holder_id = $2 AND b.removed_at IS NULL
       AND r.rotation_used_at IS NULL
       AND r.approved_at IS NOT NULL
       AND r.status IN ('pending', 'released')
       AND r.recovering_credential_id = $3 AND r.recovering_public_key = $4
     RETURNING r.*`,
    [recoveryId, holderId, device.credentialId, device.publicKey]
  );
  return rows[0] ?? null;
}

/**
 * The pending recovery a backup registration started, if any (Process 1: such
 * a backup cannot be removed until that recovery ends). "Ends" is released,
 * cancelled, or (L3, review 2) past its 72 hours: a window that expired
 * without being released counts as ended, so an abandoned recovery does not
 * block the backup's removal for good. Compared to the database clock.
 */
export async function findPendingRecoveryForBackup(pool: Pick<Pool, 'query'>, backupRegId: string): Promise<RecoveryWindowRow | null> {
  const { rows } = await pool.query<RecoveryWindowRow>(
    `SELECT * FROM recovery_windows
     WHERE backup_reg_id = $1 AND status = 'pending' AND expires_at > now()
     ORDER BY initiated_at DESC LIMIT 1`,
    [backupRegId]
  );
  return rows[0] ?? null;
}

/** Operator visibility (strategic-plan.md §Goal 5) — every currently-pending window, no card_hash join (recovery_windows has none; card identity stays out of admin output by construction). */
export async function listPendingRecoveryWindows(pool: Pool): Promise<RecoveryWindowRow[]> {
  const { rows } = await pool.query<RecoveryWindowRow>(
    `SELECT * FROM recovery_windows WHERE status = 'pending' ORDER BY expires_at`
  );
  return rows;
}

/**
 * backup_registrations repository (implementation-plan.md §Step 3.1).
 * The wallet service never decrypts `wrapped_blob`; it is stored and
 * returned opaquely, and only ever returned in full to the holder's own
 * client at registration time (Step 3.1) and at key release (Step 3.5) —
 * never echoed back by the GET-by-id lookup used for display.
 */

import type { Pool } from 'pg';

export type BackupType = 'synced_passkey' | 'yubikey' | 'paper';

/** A backup factor's WebAuthn credential for cancelling and reversing (v0.5 §The Device-Add Delay and the Transfer Window). */
export interface CancelCredential {
  webauthn_credential_id: string;
  webauthn_public_key: string; // COSE, base64url
}

export interface NotificationChannels {
  email?: string;
  sms?: string;
  webhook?: string;
  secondary_contact?: { name: string; email?: string; sms?: string };
}

export interface BackupRegistrationRow {
  id: string;
  holder_id: string;
  type: BackupType;
  wrapped_blob: string;
  keyring_id: string;
  notification_channels: NotificationChannels;
  cancellation_pubkey: string;
  cancel_credential: CancelCredential | null;
  cancel_sign_count: string; // bigint
  /**
   * Paper backups only (review 3): the `recovery_mac_key` the holder's device
   * derived from the paper secret, base64url, 32 bytes. A recovery initiation
   * MACs its challenge with it (`src/auth/recovery-proof.ts`). Null otherwise.
   */
  paper_verifier: string | null;
  /**
   * Review 4 (L3): a synced_passkey or YubiKey backup registered before
   * review 3 without a cancel_credential. It cannot prove the backup factor,
   * so it can never start a recovery; the holder must register it again.
   */
  needs_reregistration: boolean;
  removed_at: Date | null;
  created_at: Date;
}

export interface CreateBackupRegistrationInput {
  /** Pre-chosen id: a delayed `backup_add` promises the client its backup_id before the row exists. */
  id?: string;
  holderId: string;
  type: BackupType;
  wrappedBlob: string;
  keyringId: string;
  notificationChannels: NotificationChannels;
  cancellationPubkey: string;
  cancelCredential?: CancelCredential | null;
  /** Required for type 'paper', refused for the others. */
  paperVerifier?: string | null;
  /** Review 5 (L2): a queued paper add that still carries a pre-review-4 MAC key is registered flagged. */
  needsReregistration?: boolean;
}

export async function createBackupRegistration(
  pool: Pick<Pool, 'query'>,
  input: CreateBackupRegistrationInput
): Promise<BackupRegistrationRow> {
  const { rows } = await pool.query<BackupRegistrationRow>(
    `INSERT INTO backup_registrations (
       id, holder_id, type, wrapped_blob, keyring_id, notification_channels, cancellation_pubkey, cancel_credential, paper_verifier,
       needs_reregistration
     )
     VALUES (COALESCE($8::uuid, gen_random_uuid()), $1, $2, $3, $4, $5, $6, $7, $9, $10)
     RETURNING *`,
    [
      input.holderId,
      input.type,
      input.wrappedBlob,
      input.keyringId,
      JSON.stringify(input.notificationChannels),
      input.cancellationPubkey,
      input.cancelCredential ? JSON.stringify(input.cancelCredential) : null,
      input.id ?? null,
      input.paperVerifier ?? null,
      input.needsReregistration === true,
    ]
  );
  const row = rows[0];
  if (!row) {
    throw new Error('createBackupRegistration: insert returned no row.');
  }
  return row;
}

export async function findBackupRegistrationById(
  pool: Pool,
  id: string
): Promise<BackupRegistrationRow | null> {
  const { rows } = await pool.query<BackupRegistrationRow>(
    'SELECT * FROM backup_registrations WHERE id = $1 AND removed_at IS NULL',
    [id]
  );
  return rows[0] ?? null;
}

/**
 * A backup registration whatever its state, removed ones included (review 6,
 * L1: to tell a recovery whose backup was removed from one of another
 * account). Callers that act on a backup use `findBackupRegistrationById`.
 */
export async function findBackupRegistrationIncludingRemoved(
  pool: Pick<Pool, 'query'>,
  id: string
): Promise<BackupRegistrationRow | null> {
  const { rows } = await pool.query<BackupRegistrationRow>('SELECT * FROM backup_registrations WHERE id = $1', [id]);
  return rows[0] ?? null;
}

/** Live (not removed) backup registrations of an account. */
export async function listBackupRegistrationsForHolder(pool: Pick<Pool, 'query'>, holderId: string): Promise<BackupRegistrationRow[]> {
  const { rows } = await pool.query<BackupRegistrationRow>(
    'SELECT * FROM backup_registrations WHERE holder_id = $1 AND removed_at IS NULL ORDER BY created_at, id',
    [holderId]
  );
  return rows;
}

export async function updateNotificationChannels(
  db: Pick<Pool, 'query'>,
  backupId: string,
  channels: NotificationChannels
): Promise<void> {
  await db.query('UPDATE backup_registrations SET notification_channels = $2 WHERE id = $1 AND removed_at IS NULL', [
    backupId,
    JSON.stringify(channels),
  ]);
}

/**
 * Removes a backup registration (an executed `backup_removal`). Soft delete: a
 * recovery_windows row may reference it. The wrapped blob is wiped, the backup
 * can no longer start a recovery, and every recovery it started that is still
 * open is cancelled: pending (running, approved early, or past its 72 hours
 * and never released) and (review 6, L1) released but not yet spent on a
 * rotation or a device add. Otherwise a thief's released recovery outlives
 * the removal of the backup it came from. Returns the windows it cancelled,
 * so the caller can announce each one.
 */
export async function softRemoveBackupRegistration(
  db: Pick<Pool, 'query'>,
  backupId: string
): Promise<Array<{ id: string }>> {
  const { rows } = await db.query<{ id: string }>(
    `UPDATE recovery_windows SET status = 'cancelled', cancelled_at = now()
     WHERE backup_reg_id = $1
       AND (status = 'pending' OR (status = 'released' AND rotation_used_at IS NULL))
     RETURNING id`,
    [backupId]
  );
  await db.query(
    `UPDATE backup_registrations
     SET removed_at = now(), wrapped_blob = '', cancel_credential = NULL, paper_verifier = NULL
     WHERE id = $1 AND removed_at IS NULL`,
    [backupId]
  );
  return rows;
}

export async function updateCancelSignCount(pool: Pick<Pool, 'query'>, backupId: string, counter: number): Promise<void> {
  await pool.query('UPDATE backup_registrations SET cancel_sign_count = $2 WHERE id = $1', [backupId, counter]);
}

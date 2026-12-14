/**
 * holder_devices repository (wallet_backup_and_recovery.md v0.5 §Keyring Key
 * and Device Wrappers; wallet.md §5, §7.12). One row per device credential.
 * `device_wrapper` is opaque ciphertext and is never selected into list views.
 */

import type { Pool } from 'pg';
import type { Queryable } from './transfers.js';

export type DeviceStatus = 'active' | 'suspended' | 'removed';

export interface HolderDeviceRow {
  id: string;
  holder_id: string;
  webauthn_credential_id: string;
  webauthn_public_key: string;
  webauthn_sign_count: string; // bigint
  device_wrapper: string | null;
  description: string;
  status: DeviceStatus;
  suspended_until: Date | null;
  suspended_by_device_id: string | null;
  added_via_transfer_id: string | null;
  /** Review 4 (part 1): the early-approved recovery whose spending added this device (Process 2d). */
  added_via_recovery_id: string | null;
  added_at: Date;
  last_unlocked_at: Date | null;
  removed_at: Date | null;
}

export type DeviceListItem = Omit<
  HolderDeviceRow,
  | 'device_wrapper'
  | 'webauthn_credential_id'
  | 'webauthn_public_key'
  | 'webauthn_sign_count'
  | 'holder_id'
  | 'suspended_by_device_id'
>;

export async function findDeviceById(pool: Pool, id: string): Promise<HolderDeviceRow | null> {
  const { rows } = await pool.query<HolderDeviceRow>('SELECT * FROM holder_devices WHERE id = $1', [id]);
  return rows[0] ?? null;
}

export async function findDeviceByCredentialId(pool: Pool, credentialId: string): Promise<HolderDeviceRow | null> {
  const { rows } = await pool.query<HolderDeviceRow>(
    'SELECT * FROM holder_devices WHERE webauthn_credential_id = $1',
    [credentialId]
  );
  return rows[0] ?? null;
}

export async function listDevicesForHolder(pool: Pool, holderId: string): Promise<HolderDeviceRow[]> {
  const { rows } = await pool.query<HolderDeviceRow>(
    `SELECT * FROM holder_devices WHERE holder_id = $1 AND status <> 'removed' ORDER BY added_at, id`,
    [holderId]
  );
  return rows;
}

export async function listActiveDevicesForHolder(pool: Pool, holderId: string): Promise<HolderDeviceRow[]> {
  const { rows } = await pool.query<HolderDeviceRow>(
    `SELECT * FROM holder_devices WHERE holder_id = $1 AND status = 'active' ORDER BY added_at, id`,
    [holderId]
  );
  return rows;
}

export async function insertDevice(
  pool: Queryable,
  input: {
    holderId: string;
    credentialId: string;
    publicKey: string;
    deviceWrapper: string | null;
    description: string;
    addedViaTransferId: string | null;
    addedViaRecoveryId?: string | null;
  }
): Promise<HolderDeviceRow> {
  const { rows } = await pool.query<HolderDeviceRow>(
    `INSERT INTO holder_devices
       (holder_id, webauthn_credential_id, webauthn_public_key, device_wrapper, description, added_via_transfer_id, added_via_recovery_id)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING *`,
    [input.holderId, input.credentialId, input.publicKey, input.deviceWrapper, input.description, input.addedViaTransferId, input.addedViaRecoveryId ?? null]
  );
  return rows[0]!;
}

/** Records a verified login: new counter and last-unlock time. Active devices only. */
export async function recordDeviceLogin(pool: Pool, id: string, newCounter: number): Promise<void> {
  await pool.query(
    `UPDATE holder_devices SET webauthn_sign_count = $2, last_unlocked_at = now() WHERE id = $1 AND status = 'active'`,
    [id, newCounter]
  );
}

export async function setDeviceWrapper(pool: Pick<Pool, 'query'>, id: string, deviceWrapper: string): Promise<void> {
  await pool.query('UPDATE holder_devices SET device_wrapper = $2 WHERE id = $1', [id, deviceWrapper]);
}

/** Immediate, final removal: the wrapper is wiped so nothing is left to fetch. */
export async function markDeviceRemoved(pool: Queryable, id: string): Promise<boolean> {
  const { rowCount } = await pool.query(
    `UPDATE holder_devices
     SET status = 'removed', removed_at = now(), device_wrapper = NULL, suspended_until = NULL
     WHERE id = $1 AND status <> 'removed'`,
    [id]
  );
  return (rowCount ?? 0) > 0;
}

/** Suspends an active device until `now + hours`. Returns false if it was not active. */
export async function suspendDevice(
  pool: Queryable,
  id: string,
  hours: number,
  suspendedByDeviceId: string | null
): Promise<boolean> {
  const { rowCount } = await pool.query(
    `UPDATE holder_devices
     SET status = 'suspended', suspended_until = now() + make_interval(hours => $2), suspended_by_device_id = $3
     WHERE id = $1 AND status = 'active'`,
    [id, hours, suspendedByDeviceId]
  );
  return (rowCount ?? 0) > 0;
}

export async function restoreDevice(pool: Queryable, id: string): Promise<boolean> {
  const { rowCount } = await pool.query(
    `UPDATE holder_devices
     SET status = 'active', suspended_until = NULL, suspended_by_device_id = NULL
     WHERE id = $1 AND status = 'suspended'`,
    [id]
  );
  return (rowCount ?? 0) > 0;
}

/**
 * Process 3 / PUT keyring with rotate_service_secret: true. Every wrapper was
 * made under the old service_secret and is now useless: clear them all.
 */
export async function clearAllWrappers(pool: Queryable, holderId: string): Promise<void> {
  await pool.query(`UPDATE holder_devices SET device_wrapper = NULL WHERE holder_id = $1`, [holderId]);
}

/** Removes every device of the holder except `keepId` (post-recovery: one device remains). */
export async function removeAllDevicesExcept(pool: Queryable, holderId: string, keepId: string): Promise<void> {
  await pool.query(
    `UPDATE holder_devices
     SET status = 'removed', removed_at = now(), device_wrapper = NULL, suspended_until = NULL
     WHERE holder_id = $1 AND id <> $2 AND status <> 'removed'`,
    [holderId, keepId]
  );
}

export function toListItem(d: HolderDeviceRow): DeviceListItem {
  return {
    id: d.id,
    description: d.description,
    status: d.status,
    suspended_until: d.suspended_until,
    added_via_transfer_id: d.added_via_transfer_id,
    added_via_recovery_id: d.added_via_recovery_id,
    added_at: d.added_at,
    last_unlocked_at: d.last_unlocked_at,
    removed_at: d.removed_at,
  };
}

/**
 * Devices, delayed security actions and the service-secret/wrapper fetch
 * (wallet.md §7.12; wallet_backup_and_recovery.md v0.5 Process 5 and §The
 * Device-Add Delay and the Transfer Window). Framework-agnostic.
 *
 * Invariants kept here:
 *  - Every delayed action runs 72 hours (fixed, OQ-DEVICE-3): nothing a client
 *    sends can choose or shorten it.
 *  - A suspended or removed device cannot fetch its wrapper or `service_secret`.
 *  - Only a backup factor can restore a suspended device or reverse an add; the
 *    primary card key alone never can.
 *  - A backup-factor restore also suspends the device that issued the removal
 *    (OQ-DEVICE-4, resolved), under the same rules.
 */

import type { Pool } from 'pg';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import {
  findAccountByCardHash,
  findAccountByHolderId,
  type HolderAccountRow,
} from '../../server/db/accounts.js';
import {
  findDeviceById,
  listDevicesForHolder,
  markDeviceRemoved,
  suspendDevice,
  restoreDevice,
  toListItem,
  type HolderDeviceRow,
} from '../../server/db/devices.js';
import {
  cancelSecurityAction,
  createSecurityAction,
  findPendingActionForRef,
  findSecurityAction,
  SECURITY_ACTION_DELAY_HOURS,
  type SecurityActionRow,
} from '../../server/db/security-actions.js';
import { cancelTransferSession, lockTransferSession } from '../../server/db/transfers.js';
import {
  listBackupRegistrationsForHolder,
  type BackupRegistrationRow,
  type BackupType,
  type NotificationChannels,
} from '../../server/db/backups.js';
import { mayOverrideBackupFactor, blocksRemovalWhileRecovering } from '../recovery/cancellation-policy.js';
import { issueSecurityChallenge } from '../auth/security-challenge.js';
import { requireDeviceSession } from '../auth/device-session.js';
import { sessionTokenId } from '../auth/session-token.js';
import { verifySignedAction, parseTimestamp, withinSkew } from '../auth/signed-action.js';
import {
  verifyBackupFactorWithSecurityChallenge,
  securityChallengeBinding,
  SECURITY_CHALLENGE_KINDS,
  DEVICE_BACKUP_ACTIONS,
  type DeviceBackupAction,
  type SecurityChallengeBinding,
} from '../auth/backup-factor.js';
import { findPendingRecoveryForBackup } from '../../server/db/recovery.js';
import { executeDueActions } from '../security/execute.js';
import { getSecretsService } from '../../server/utils/secrets.js';
import { notifyHolderChannels } from '../../server/utils/security-notifications.js';
import { auditLog } from '../../server/utils/audit-log.js';
import { fail, UUID_RE, isSafeString, isBase64url, type Fail } from './outcome.js';

export const REVERSAL_DAYS = 7;
const REASONS = new Set(['retired', 'lost', 'not_mine']);


// ------------------------------------------------ GET service-secret + wrapper

export type ServiceSecretOutcome =
  | { ok: true; service_secret: string; device_wrapper: string | null; keyring_id: string }
  | Fail<400 | 401 | 403 | 404>;

/**
 * The session's own `device_wrapper` rides along with `service_secret`.
 * `device_wrapper` is null for a device migrated from v0.4 that has not yet
 * installed one (the client generates a random decryption_key and PUTs it).
 */
export async function handleServiceSecretGet(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
}): Promise<ServiceSecretOutcome> {
  const { pool, cardHash, authorizationHeader } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
  if (!session.ok) return session;
  let plaintext: Buffer;
  try {
    plaintext = await getSecretsService().decryptSecret(session.account.service_secret_enc, session.account.service_secret_dek_enc);
  } catch (err) {
    auditLog('error', 'secrets_backend_failure', { operation: 'decryptSecret', card_hash: cardHash, error: String(err) });
    throw err;
  }
  // Access event only: card_hash + the non-reversible token id, never the token (audit-log-schema.md).
  auditLog('info', 'service_secret_accessed', {
    card_hash: cardHash,
    session_token_id: sessionTokenId((authorizationHeader ?? '').slice('Bearer '.length)),
  });
  return {
    ok: true,
    service_secret: plaintext.toString('base64url'),
    device_wrapper: session.device.device_wrapper,
    // The account's current keyring (wallet.md §7.3: a keyring PUT names it as expected_keyring_id).
    keyring_id: session.account.keyring_id,
  };
}

// ------------------------------------------------------- GET devices (list)

export type DevicesListOutcome =
  | { ok: true; devices: Array<ReturnType<typeof toListItem> & { is_current: boolean }> }
  | Fail<400 | 401 | 403 | 404>;

export async function handleDevicesList(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
}): Promise<DevicesListOutcome> {
  const { pool, cardHash, authorizationHeader } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
  if (!session.ok) return session;
  await executeDueActions(pool, session.account.id);
  const devices = await listDevicesForHolder(pool, session.account.id);
  return {
    ok: true,
    devices: devices.map((d) => ({ ...toListItem(d), is_current: d.id === session.device.id })),
  };
}

// ----------------------------------------- DELETE devices/{id}: Process 5

export type DeviceDeleteOutcome =
  | {
      ok: true;
      device_id: string;
      status: 'removed' | 'suspended' | 'active';
      suspended_until?: string;
      security_action_id?: string;
    }
  | Fail<400 | 401 | 403 | 404 | 429>;

/**
 * The type of a backup registration by id, removed or not: what a past action
 * by that registration is weighed as (review 4, part 2).
 */
async function backupTypeById(pool: Pick<Pool, 'query'>, id: unknown): Promise<BackupType | null> {
  if (typeof id !== 'string' || !UUID_RE.test(id)) return null;
  const { rows } = await pool.query<{ type: BackupType }>('SELECT type FROM backup_registrations WHERE id = $1', [id]);
  return rows[0]?.type ?? null;
}

/** The type of the backup registration that started recovery `recoveryId`, removed or not. */
async function recoveryBackupType(pool: Pick<Pool, 'query'>, recoveryId: string): Promise<BackupType | null> {
  const { rows } = await pool.query<{ type: BackupType }>(
    'SELECT b.type FROM recovery_windows r JOIN backup_registrations b ON b.id = r.backup_reg_id WHERE r.id = $1',
    [recoveryId]
  );
  return rows[0]?.type ?? null;
}

/**
 * The types of the backup factors that restored `deviceId` (cancelled one of
 * its pending removals), removed registrations included.
 */
async function restoredByTypes(pool: Pick<Pool, 'query'>, holderId: string, deviceId: string): Promise<BackupType[]> {
  const { rows } = await pool.query<{ type: BackupType }>(
    `SELECT b.type FROM pending_security_actions s
     JOIN backup_registrations b ON s.cancelled_by = 'backup:' || b.id::text
     WHERE s.holder_id = $1 AND s.kind = 'device_removal_final' AND s.ref = $2 AND s.status = 'cancelled'`,
    [holderId, deviceId]
  );
  return rows.map((r) => r.type);
}

/**
 * Restores a suspended device on a backup factor's say-so, and applies
 * OQ-DEVICE-4: the device that issued the removal is suspended in turn
 * (72 hours, final unless a backup factor restores it). That second
 * suspension is issued by no device, so restoring it never cascades. It
 * records the backup factor that caused it (`payload.caused_by_backup_id`).
 *
 * Review 4 (part 2): a synced passkey can't restore a device whose suspension
 * a YubiKey restore caused (`mayOverrideBackupFactor`). Otherwise a thief
 * holding the phone and its synced passkey would bring his phone straight
 * back after the holder's YubiKey restored the device he had suspended.
 */
export async function restoreSuspendedDevice(params: {
  pool: Pool;
  account: HolderAccountRow;
  device: HolderDeviceRow;
  backup: BackupRegistrationRow;
}): Promise<{ ok: true } | (Fail<403> & { reason: 'not_restorable' | 'factor_rule' })> {
  const { pool, account, device, backup } = params;
  const backupId = backup.id;
  const pending = await findPendingActionForRef(pool, account.id, 'device_removal_final', device.id);
  if (device.status !== 'suspended' || !pending || pending.execute_at.getTime() <= Date.now()) {
    return { ...fail(403, 'This device can no longer be restored.'), reason: 'not_restorable' };
  }
  const causedBy = await backupTypeById(pool, pending.payload?.['caused_by_backup_id']);
  if (causedBy && !mayOverrideBackupFactor(backup.type, causedBy)) {
    return { ...fail(403, 'The synced passkey cannot undo a YubiKey restore: this device was suspended by one.'), reason: 'factor_rule' };
  }
  const issuerId = device.suspended_by_device_id;
  const client = await pool.connect();
  let issuerSuspended: HolderDeviceRow | null = null;
  try {
    await client.query('BEGIN');
    if (!(await cancelSecurityAction(client, pending.id, `backup:${backupId}`))) {
      await client.query('ROLLBACK');
      return { ...fail(403, 'This device can no longer be restored.'), reason: 'not_restorable' };
    }
    await restoreDevice(client, device.id);
    if (issuerId && issuerId !== device.id) {
      const issuer = await client.query<HolderDeviceRow>('SELECT * FROM holder_devices WHERE id = $1 FOR UPDATE', [issuerId]);
      const row = issuer.rows[0];
      if (row && row.holder_id === account.id && row.status === 'active') {
        if (await suspendDevice(client, row.id, SECURITY_ACTION_DELAY_HOURS, null)) {
          await createSecurityAction(client, {
            holderId: account.id,
            kind: 'device_removal_final',
            ref: row.id,
            payload: { caused_by_backup_id: backupId },
          });
          issuerSuspended = row;
        }
      }
    }
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
  const until = new Date(Date.now() + SECURITY_ACTION_DELAY_HOURS * 3600 * 1000).toISOString();
  await notifyHolderChannels(pool, account.id, 'device_restored', { device_description: device.description });
  if (issuerSuspended) {
    await notifyHolderChannels(pool, account.id, 'device_suspended', {
      device_description: (issuerSuspended as HolderDeviceRow).description,
      until,
    });
  }
  auditLog('info', 'device_restored', { card_hash: account.card_hash, issuer_suspended: issuerSuspended !== null });
  return { ok: true };
}

export async function handleDeviceDelete(params: {
  pool: Pool;
  cardHash: string | undefined;
  deviceId: string | undefined;
  authorizationHeader: string | undefined;
  body:
    | {
        challenge?: string;
        signature?: string;
        removal?: { card_hash?: unknown; device_id?: unknown; reason?: unknown; signed_at?: unknown };
        assertion?: AuthenticationResponseJSON;
        /** Backup-factor path: what the factor is doing, the same action its challenge was issued for. */
        action?: unknown;
      }
    | undefined;
}): Promise<DeviceDeleteOutcome> {
  const { pool, cardHash, deviceId, authorizationHeader, body } = params;
  if (!isSafeString(cardHash) || !isSafeString(deviceId)) return fail(400, 'card_hash and device_id are required.');
  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return fail(404, 'No account found for this card_hash.');
  await executeDueActions(pool, account.id);

  const target = UUID_RE.test(deviceId) ? await findDeviceById(pool, deviceId) : null;
  if (!target || target.holder_id !== account.id) return fail(404, 'No such device.');

  // ---- (b) backup factor: reversal or restore, named by the factor and bound to its challenge
  if (body?.assertion) {
    const action = body.action;
    if (typeof action !== 'string' || !DEVICE_BACKUP_ACTIONS.has(action)) {
      return fail(400, "A backup-factor request must name its action: 'reverse' or 'restore'.");
    }
    const factor = await verifyBackupFactorWithSecurityChallenge({
      pool,
      cardHash,
      holderId: account.id,
      challenge: body.challenge,
      assertion: body.assertion,
      binding: { kind: 'device', targetId: target.id, action: action as DeviceBackupAction },
    });
    if (!factor.ok) return factor;

    if (action === 'reverse') {
      // Process 4 step 14: a device added through a transfer in the last 7
      // days, whether it is active or suspended by a removal meanwhile.
      // Review 4 (part 1): a device added by spending an early-approved
      // recovery is an immediate add too, and reversible the same way.
      const recent =
        (target.added_via_transfer_id !== null || target.added_via_recovery_id !== null) &&
        Date.now() - target.added_at.getTime() <= REVERSAL_DAYS * 24 * 3600 * 1000;
      if (!recent || (target.status !== 'active' && target.status !== 'suspended')) {
        return fail(403, 'Only a device added through a transfer in the last 7 days can be reversed.');
      }
      // Review 5 (part 3): a device a recovery added is weighed as that
      // recovery's backup factor, the same rule as cancelling: the synced
      // passkey never reverses a device a YubiKey recovery added.
      const addedBy = target.added_via_recovery_id ? await recoveryBackupType(pool, target.added_via_recovery_id) : null;
      if (addedBy && !mayOverrideBackupFactor(factor.backup.type, addedBy)) {
        return fail(403, 'The synced passkey cannot reverse a device that a YubiKey recovery added.');
      }
      // Review 4 (part 2): the synced passkey never undoes a YubiKey restore.
      for (const restoredBy of await restoredByTypes(pool, account.id, target.id)) {
        if (!mayOverrideBackupFactor(factor.backup.type, restoredBy)) {
          return fail(403, 'The synced passkey cannot reverse a device that a YubiKey restored.');
        }
      }
      if (!(await reverseDeviceAdd(pool, account.id, target.id, factor.backup.id))) return fail(404, 'No such device.');
      await notifyHolderChannels(pool, account.id, 'device_add_reversed', { device_description: target.description });
      auditLog('info', 'device_add_reversed', { card_hash: cardHash });
      return { ok: true, device_id: target.id, status: 'removed' };
    }
    if (target.status !== 'suspended') return fail(403, 'Only a suspended device can be restored.');
    const restored = await restoreSuspendedDevice({ pool, account, device: target, backup: factor.backup });
    if (!restored.ok) return fail(403, restored.statusMessage);
    return { ok: true, device_id: target.id, status: 'active' };
  }

  // ---- (a) primary card key + session
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
  if (!session.ok) return session;
  const removal = body?.removal;
  if (
    !removal ||
    removal.card_hash !== cardHash ||
    removal.device_id !== deviceId ||
    typeof removal.reason !== 'string' ||
    !REASONS.has(removal.reason)
  ) {
    return fail(400, 'removal must carry card_hash, device_id and reason (retired | lost | not_mine).');
  }
  if (!withinSkew(parseTimestamp(removal.signed_at))) return fail(400, 'removal.signed_at is not close to the current time.');
  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: account.primary_pubkey,
    purpose: 'device-removal',
    challenge: body?.challenge,
    signature: body?.signature,
    payload: removal,
  });
  if (!verified.ok) return verified;

  if (target.status === 'removed') return fail(404, 'No such device.');

  if (target.id === session.device.id) {
    await markDeviceRemoved(pool, target.id); // retire: immediate and final
    await notifyHolderChannels(pool, account.id, 'device_removed', { device_description: target.description });
    auditLog('info', 'device_retired', { card_hash: cardHash });
    return { ok: true, device_id: target.id, status: 'removed' };
  }

  if (target.status === 'suspended') {
    const existing = await findPendingActionForRef(pool, account.id, 'device_removal_final', target.id);
    return {
      ok: true,
      device_id: target.id,
      status: 'suspended',
      ...(target.suspended_until ? { suspended_until: target.suspended_until.toISOString() } : {}),
      ...(existing ? { security_action_id: existing.id } : {}),
    };
  }

  // Remove another device: suspended at once, final after 72 hours, restorable by a backup factor.
  const client = await pool.connect();
  let action: SecurityActionRow;
  let suspendedUntil: Date;
  try {
    await client.query('BEGIN');
    if (!(await suspendDevice(client, target.id, SECURITY_ACTION_DELAY_HOURS, session.device.id))) {
      await client.query('ROLLBACK');
      return fail(404, 'No such device.');
    }
    action = await createSecurityAction(client, { holderId: account.id, kind: 'device_removal_final', ref: target.id });
    suspendedUntil = action.execute_at;
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
  await notifyHolderChannels(pool, account.id, 'device_suspended', {
    device_description: target.description,
    until: suspendedUntil.toISOString(),
    security_action_id: action.id,
  });
  auditLog('info', 'device_suspended', { card_hash: cardHash });
  return {
    ok: true,
    device_id: target.id,
    status: 'suspended',
    suspended_until: suspendedUntil.toISOString(),
    security_action_id: action.id,
  };
}

/**
 * A backup-factor reversal: the device is removed at once, and a removal of it
 * that was pending (it was suspended) is cancelled, both in one transaction.
 */
async function reverseDeviceAdd(pool: Pool, holderId: string, deviceId: string, backupId: string): Promise<boolean> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (!(await markDeviceRemoved(client, deviceId))) {
      await client.query('ROLLBACK');
      return false;
    }
    await client.query(
      `UPDATE pending_security_actions SET status = 'cancelled', cancelled_by = $3, cancelled_at = now()
       WHERE holder_id = $1 AND kind = 'device_removal_final' AND ref = $2 AND status = 'pending'`,
      [holderId, deviceId, `backup:${backupId}`]
    );
    await client.query('COMMIT');
    return true;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

// --------------------------------------------------------- security-challenge

export type SecurityChallengeOutcome =
  | { ok: true; challenge: string; allowed_credentials: string[]; expires_at: string }
  | Fail<400 | 404>;

/**
 * Body `{ kind, target_id, action? }` names the one action the challenge is
 * for (`device` + a device id + `action` 'reverse' | 'restore': reverse or
 * restore that device; `security_action` + an action id: cancel that action).
 * The challenge is bound to it at issue and only that action accepts it.
 *
 * No rate limit (H3, review 2, approved 2026-12-13): the challenge is
 * stateless, HMAC-bound to the card, the action and a 5-minute expiry
 * (`src/auth/security-challenge.ts`), so issuing one stores nothing and costs
 * nothing to hold back. Single use is enforced when an assertion spends it,
 * and only failed assertions are rate-limited, per card. Before this, a
 * per-IP limit counted the OHTTP relay's IP, so anyone could block every
 * holder's backup factors through the relay.
 */
export async function handleSecurityChallenge(params: {
  pool: Pool;
  cardHash: string | undefined;
  body?: { kind?: unknown; target_id?: unknown; action?: unknown; webauthn_credential_id?: unknown } | undefined;
}): Promise<SecurityChallengeOutcome> {
  const { pool, cardHash, body } = params;
  if (!isSafeString(cardHash)) return fail(400, 'card_hash is required.');
  const kind = body?.kind;
  const targetId = body?.target_id;
  const action = body?.action;
  const credentialId = body?.webauthn_credential_id;
  if (typeof kind !== 'string' || !SECURITY_CHALLENGE_KINDS.has(kind) || typeof targetId !== 'string' || !UUID_RE.test(targetId)) {
    return fail(400, "kind ('device' | 'security_action' | 'recovery') and target_id (a uuid) are required.");
  }
  if (kind !== 'recovery' && credentialId !== undefined) return fail(400, 'webauthn_credential_id is only accepted with kind recovery.');
  let binding: SecurityChallengeBinding;
  if (kind === 'device') {
    if (typeof action !== 'string' || !DEVICE_BACKUP_ACTIONS.has(action)) {
      return fail(400, "A device challenge must name its action: 'reverse' or 'restore'.");
    }
    binding = { kind: 'device', targetId, action: action as DeviceBackupAction };
  } else if (kind === 'recovery') {
    // Review 3: the proof that starts a recovery of backup `target_id` for the
    // recovering device `webauthn_credential_id`.
    if (action !== undefined) return fail(400, 'action is only accepted with kind device.');
    if (!isBase64url(credentialId, 1024)) {
      return fail(400, 'A recovery challenge names the recovering device: webauthn_credential_id (base64url).');
    }
    binding = { kind: 'recovery', targetId, credentialId };
  } else {
    if (action !== undefined) return fail(400, 'action is only accepted with kind device.');
    binding = { kind: 'security_action', targetId };
  }
  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return fail(404, 'No account found for this card_hash.');
  const backups = await listBackupRegistrationsForHolder(pool, account.id);
  const { challenge, expiresAt } = issueSecurityChallenge(cardHash, securityChallengeBinding(binding));
  // A recovery is proved by the named backup's own credential only (none for a
  // paper backup, or for an id that is not a live backup of this account).
  const offered = binding.kind === 'recovery' ? backups.filter((b) => b.id === binding.targetId.toLowerCase()) : backups;
  return {
    ok: true,
    challenge,
    allowed_credentials: offered.flatMap((b) => (b.cancel_credential ? [b.cancel_credential.webauthn_credential_id] : [])),
    expires_at: expiresAt.toISOString(),
  };
}

// ----------------------------------------- POST /security-actions/{id}/cancel

/** The `403` a backup factor gets for a `backup_removal` (review 7). Message prefix `backup_removal_needs_primary_key`. */
export const BACKUP_REMOVAL_CANCEL_REFUSED =
  'backup_removal_needs_primary_key: only the primary card key, with the session of an active device, can cancel a backup removal; no backup factor can.';

export type SecurityCancelOutcome =
  | { ok: true; security_action_id: string; status: 'cancelled' }
  | Fail<400 | 401 | 403 | 404 | 410 | 429>;

/**
 * Cancels a pending security action, with a backup factor's assertion or with
 * the primary card key.
 *
 * Review 5 (spec-change-1.10-review5.md part 1, approved by David as drafted,
 * 2026-12-14):
 *  - the primary card key also needs a session of an active device of the
 *    account (`Authorization: Bearer`). A thief keeps the primary card key
 *    after the holder's recovery, but the rotation removed his devices, so he
 *    can no longer cancel the holder's backup removals, backup adds or channel
 *    changes;
 *  - a backup factor never cancels its own removal: the synced passkey a thief
 *    still holds cannot keep the holder from removing it.
 *
 * Review 7 (approved by David, 2026-12-14): no backup factor cancels any
 * `backup_removal`, its own or another backup's. Only the primary card key
 * together with an active device's session does. Otherwise two synced
 * passkeys a thief holds each cancel the other's removal. The refusal comes
 * right after authentication, before the action's status is answered.
 */
export async function handleSecurityActionCancel(params: {
  pool: Pool;
  actionId: string | undefined;
  authorizationHeader?: string | undefined;
  body: { challenge?: string; signature?: string; assertion?: AuthenticationResponseJSON } | undefined;
}): Promise<SecurityCancelOutcome> {
  const { pool, actionId, body, authorizationHeader } = params;
  if (!isSafeString(actionId)) return fail(400, 'security action id is required.');
  const found = await findSecurityAction(pool, actionId);
  if (!found) return fail(404, 'No such security action.');
  const account = await findAccountByHolderId(pool, found.holder_id);
  if (!account) return fail(404, 'No such security action.');
  await executeDueActions(pool, account.id);
  const action = (await findSecurityAction(pool, actionId))!;

  // Authenticate first: nothing below is visible to an unauthenticated caller.
  let viaBackup: BackupRegistrationRow | null = null;
  if (body?.assertion) {
    const factor = await verifyBackupFactorWithSecurityChallenge({
      pool,
      cardHash: account.card_hash,
      holderId: account.id,
      challenge: body.challenge,
      assertion: body.assertion,
      binding: { kind: 'security_action', targetId: action.id },
    });
    if (!factor.ok) return factor;
    viaBackup = factor.backup;
  } else {
    // Review 5 (part 1): the primary card key alone is not enough; checked
    // before the signature, so a refused call spends no challenge.
    const session = await requireDeviceSession({ pool, authorizationHeader, cardHash: account.card_hash });
    if (!session.ok) return session;
    const verified = await verifySignedAction({
      pool,
      cardHash: account.card_hash,
      primaryPubkey: account.primary_pubkey,
      purpose: 'security-action-cancel',
      challenge: body?.challenge,
      signature: body?.signature,
      payload: { security_action_id: actionId },
    });
    if (!verified.ok) return verified;
  }

  // Review 7: a backup removal is cancelled only by the primary card key with
  // an active device's session, never by any backup factor.
  if (viaBackup && action.kind === 'backup_removal') {
    return fail(403, BACKUP_REMOVAL_CANCEL_REFUSED);
  }

  if (action.status === 'cancelled') return { ok: true, security_action_id: actionId, status: 'cancelled' };
  if (action.status === 'executed') return fail(410, 'This action already took effect.');

  if (action.kind === 'device_removal_final') {
    // Cancelling a removal is restoring the device: backup factors only.
    if (!viaBackup) return fail(403, 'Only a backup factor can restore a suspended device.');
    const device = await findDeviceById(pool, action.ref);
    if (!device) return fail(404, 'No such device.');
    const restored = await restoreSuspendedDevice({ pool, account, device, backup: viaBackup });
    if (!restored.ok) return restored.reason === 'factor_rule' ? fail(403, restored.statusMessage) : fail(410, restored.statusMessage);
    return { ok: true, security_action_id: actionId, status: 'cancelled' };
  }

  const cancelledBy = viaBackup ? `backup:${viaBackup.id}` : 'primary_card_key';
  const cancelled =
    action.kind === 'device_add' ? await cancelDeviceAdd(pool, action, cancelledBy) : await cancelSecurityAction(pool, actionId, cancelledBy);
  if (!cancelled) {
    const current = await findSecurityAction(pool, actionId);
    if (current?.status === 'cancelled') return { ok: true, security_action_id: actionId, status: 'cancelled' };
    return fail(410, 'This action can no longer be cancelled.');
  }
  if (action.kind === 'device_add') {
    await notifyHolderChannels(pool, account.id, 'device_add_cancelled', {});
  } else {
    await notifyHolderChannels(pool, account.id, 'security_action_cancelled', {
      action_summary:
        action.kind === 'backup_removal'
          ? 'A backup removal'
          : action.kind === 'backup_add'
            ? 'Adding a backup factor'
            : 'A change of notification channels',
    });
  }
  auditLog('info', 'security_action_cancelled', { card_hash: account.card_hash, kind: action.kind });
  return { ok: true, security_action_id: actionId, status: 'cancelled' };
}

/**
 * Cancels a pending device add and its transfer session as one transaction
 * (M2). The session row is locked first, the same lock `readMailbox` takes,
 * so a cancel and a mailbox read are strictly ordered: either the hand-off was
 * already read at least once (status `released`, the cancel is refused as too late and the
 * action stays pending) or the action and the session are cancelled together
 * and the blob deleted, and no later read can release it.
 */
async function cancelDeviceAdd(pool: Pool, action: SecurityActionRow, cancelledBy: string): Promise<SecurityActionRow | null> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const session = await lockTransferSession(client, action.ref);
    if (session && session.status !== 'open' && session.status !== 'authorized') {
      await client.query('ROLLBACK');
      return null; // already released, completed, cancelled or expired
    }
    const cancelled = await cancelSecurityAction(client, action.id, cancelledBy);
    if (!cancelled) {
      await client.query('ROLLBACK');
      return null;
    }
    if (session) await cancelTransferSession(client, action.ref); // deletes the mailbox blob
    await client.query('COMMIT');
    return cancelled;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

// ----------------------- PUT notification-channels / DELETE backup (delayed)

export type DelayedChangeOutcome =
  | { ok: true; security_action_id: string; execute_at: string }
  | Fail<400 | 401 | 403 | 404 | 409>;

function cleanChannels(v: unknown): NotificationChannels | null {
  if (!v || typeof v !== 'object') return null;
  const c = v as Record<string, unknown>;
  const out: NotificationChannels = {};
  for (const key of ['email', 'sms', 'webhook'] as const) {
    const val = c[key];
    if (val === undefined) continue;
    if (typeof val !== 'string' || val.length === 0 || val.length > 512) return null;
    out[key] = val;
  }
  const sc = c['secondary_contact'];
  if (sc !== undefined) {
    if (!sc || typeof sc !== 'object') return null;
    const s = sc as Record<string, unknown>;
    if (typeof s['name'] !== 'string' || (s['email'] === undefined && s['sms'] === undefined)) return null;
    out.secondary_contact = {
      name: s['name'] as string,
      ...(typeof s['email'] === 'string' ? { email: s['email'] } : {}),
      ...(typeof s['sms'] === 'string' ? { sms: s['sms'] } : {}),
    };
  }
  return out.email || out.sms || out.webhook || out.secondary_contact ? out : null;
}

async function createDelayedBackupAction(params: {
  pool: Pool;
  cardHash: string | undefined;
  backupId: string | undefined;
  authorizationHeader: string | undefined;
  challenge: string | undefined;
  signature: string | undefined;
  kind: 'notification_channels_change' | 'backup_removal';
  signedPayload: (cardHash: string, backupId: string) => unknown;
  actionPayload: object | null;
  summary: string;
}): Promise<DelayedChangeOutcome> {
  const { pool, cardHash, backupId, authorizationHeader } = params;
  if (!isSafeString(cardHash) || !isSafeString(backupId)) return fail(400, 'card_hash and backup_id are required.');
  const session = await requireDeviceSession({ pool, authorizationHeader, cardHash });
  if (!session.ok) return session;
  await executeDueActions(pool, session.account.id);
  const backups = await listBackupRegistrationsForHolder(pool, session.account.id);
  const backup = backups.find((b) => b.id === backupId);
  if (!backup) return fail(404, 'No such backup registration.');

  const verified = await verifySignedAction({
    pool,
    cardHash,
    primaryPubkey: session.account.primary_pubkey,
    purpose: params.kind === 'backup_removal' ? 'backup-removal' : 'notification-channels-change',
    challenge: params.challenge,
    signature: params.signature,
    payload: params.signedPayload(cardHash, backupId),
  });
  if (!verified.ok) return verified;

  // A YubiKey backup that started a pending recovery cannot be removed until
  // that recovery ends (Process 1): removing it would cancel the recovery, and
  // a thief holding the primary card key must not stop the holder's YubiKey
  // recovery that way. Review 5 (part 1): a synced passkey or paper backup is
  // not protected so. The primary card key can cancel its recovery anyway, so
  // the block protected nothing, and it let a thief holding the old synced
  // passkey keep the holder from removing it by restarting a recovery.
  if (params.kind === 'backup_removal' && blocksRemovalWhileRecovering(backup.type) && (await findPendingRecoveryForBackup(pool, backupId))) {
    return fail(409, 'This backup started a recovery that is still pending; it can be removed once that recovery ends.');
  }
  // A second backup-removal request while one is pending is the same request.
  if (params.kind === 'backup_removal') {
    const existing = await findPendingActionForRef(pool, session.account.id, 'backup_removal', backupId);
    if (existing) return { ok: true, security_action_id: existing.id, execute_at: existing.execute_at.toISOString() };
  }
  const action = await createSecurityAction(pool, {
    holderId: session.account.id,
    kind: params.kind,
    ref: backupId,
    payload: params.actionPayload,
  });
  // Tell the channels as they stand NOW, before the change, so a device holder
  // cannot silence the alerts first.
  await notifyHolderChannels(pool, session.account.id, 'security_action_pending', {
    action_summary: params.summary,
    releases_at: action.execute_at.toISOString(),
    security_action_id: action.id,
  });
  auditLog('info', 'security_action_created', { card_hash: cardHash, kind: params.kind });
  return { ok: true, security_action_id: action.id, execute_at: action.execute_at.toISOString() };
}

export async function handleNotificationChannelsChange(params: {
  pool: Pool;
  cardHash: string | undefined;
  backupId: string | undefined;
  authorizationHeader: string | undefined;
  body: { challenge?: string; signature?: string; notification_channels?: unknown } | undefined;
}): Promise<DelayedChangeOutcome> {
  const channels = cleanChannels(params.body?.notification_channels);
  if (!channels) return fail(400, 'notification_channels must hold at least one valid channel.');
  return createDelayedBackupAction({
    ...params,
    challenge: params.body?.challenge,
    signature: params.body?.signature,
    kind: 'notification_channels_change',
    signedPayload: (card_hash, backup_id) => ({ card_hash, backup_id, notification_channels: params.body?.notification_channels }),
    actionPayload: { notification_channels: channels },
    summary: 'Change the notification channels of a backup registration',
  });
}

export async function handleBackupRemove(params: {
  pool: Pool;
  cardHash: string | undefined;
  backupId: string | undefined;
  authorizationHeader: string | undefined;
  body: { challenge?: string; signature?: string } | undefined;
}): Promise<DelayedChangeOutcome> {
  return createDelayedBackupAction({
    ...params,
    challenge: params.body?.challenge,
    signature: params.body?.signature,
    kind: 'backup_removal',
    signedPayload: (card_hash, backup_id) => ({ card_hash, backup_id }),
    actionPayload: null,
    summary: 'Remove a backup registration',
  });
}


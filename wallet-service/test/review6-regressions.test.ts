/**
 * Review 6 regressions (code-only findings).
 *
 * L1: a released but unspent recovery outlived the removal of its backup.
 * Removing a backup cancelled only its `pending` recovery windows, the spend
 * queries never looked at `backup_registrations.removed_at`, and the keyring
 * PUT skipped its recovery checks when the backup lookup (which hides removed
 * backups) came back empty. A thief whose synced-passkey recovery had been
 * released could still rotate (evicting the holder) or add his device after
 * the holder removed that synced passkey.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { handleBackupRemove } from '../src/routes/devices.js';
import { handleDeviceRegister } from '../src/routes/transfer.js';
import { handleKeyringUpdate, RECOVERY_BACKUP_REMOVED } from '../src/routes/keyring-put.js';
import { executeDueActions } from '../src/security/execute.js';
import { findBackupRegistrationById } from '../server/db/backups.js';
import { findRecoveryWindowById, consumeRecoveryForRotation, consumeRecoveryForDeviceAdd } from '../server/db/recovery.js';
import { findDeviceById, listDevicesForHolder } from '../server/db/devices.js';
import { DATABASE_URL, FakeAuthenticator, elapseAction, makeHolder, recoveringDevice, signedKeyringBody, type Holder } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const channels = { email: 'holder@example.com', sms: '+15550006666' };
const blob = () => randomBytes(96).toString('base64url');

async function rotate(h: Holder, body: Record<string, unknown>) {
  return handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), ...body })) as never });
}

/** Requests the removal of backup `backupIdx` from device `actor` and lets its 72 hours pass and execute. */
async function removeBackupNow(h: Holder, backupIdx: number, actor: number): Promise<void> {
  const backupId = h.backups[backupIdx]!.id;
  const rm = await handleBackupRemove({
    pool,
    cardHash: h.cardHash,
    backupId,
    authorizationHeader: h.bearer(actor),
    body: await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: backupId }),
  });
  if (!rm.ok) throw new Error(rm.statusMessage);
  await elapseAction(pool, rm.security_action_id);
  expect(await executeDueActions(pool, h.holderId)).toBe(1);
  expect(await findBackupRegistrationById(pool, backupId)).toBeNull();
}

/** A recovery of backup `backupIdx` approved early and released, bound to `auth`, not yet spent on a device add. */
async function approvedReleasedRecovery(h: Holder, backupIdx: number, auth: FakeAuthenticator): Promise<string> {
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO recovery_windows (backup_reg_id, expires_at, status, released_at, approved_at, recovering_credential_id, recovering_public_key)
     VALUES ($1, now() + interval '70 hours', 'released', now(), now(), $2, $3) RETURNING id`,
    [h.backups[backupIdx]!.id, auth.credentialId, auth.publicKeyCose]
  );
  return rows[0]!.id;
}

async function registerRecoveredDevice(h: Holder, recoveryId: string, auth: FakeAuthenticator) {
  const payload = { card_hash: h.cardHash, recovery_id: recoveryId, webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose, description: 'Thief phone' };
  const signed = await h.sign('recovery-device-register', payload);
  const { card_hash: _c, ...body } = payload;
  return handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...signed, ...body } });
}

describe('L1: a released but unspent recovery does not outlive the removal of its backup', () => {
  it('control: without the removal, the thief\'s released synced-passkey recovery would rotate', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const thief = await recoveringDevice(pool, h, 0);
    expect((await rotate(h, { recovery_id: thief.recoveryId, device: thief.device })).ok).toBe(true);
  });

  it('the thief\'s released synced-passkey recovery can neither rotate nor add a device once that backup\'s removal executes; every channel is told', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels: { email: 'second@example.com' } }] });
    // Released after its 72 hours, bound to the thief's phone (rotation path).
    const forRotation = await recoveringDevice(pool, h, 0);
    // Approved early and released, not yet spent (device-add path).
    const addPhone = new FakeAuthenticator();
    const forAdd = await approvedReleasedRecovery(h, 0, addPhone);

    await removeBackupNow(h, 0, 1);

    for (const id of [forRotation.recoveryId, forAdd]) {
      const w = (await findRecoveryWindowById(pool, id))!;
      expect(w.status).toBe('cancelled');
      expect(w.rotation_used_at).toBeNull();
    }
    const told = await h.jobs('recovery_cancelled_backup_removed');
    // Two cancelled recoveries, each on every channel, the removed backup's included.
    expect(told.map((j) => j.to).sort()).toEqual(
      ['holder@example.com', 'holder@example.com', '+15550006666', '+15550006666', 'second@example.com', 'second@example.com'].sort()
    );

    const r = await rotate(h, { recovery_id: forRotation.recoveryId, device: forRotation.device });
    expect(r).toMatchObject({ ok: false, statusCode: 403 });
    expect(r.ok ? '' : r.statusMessage).toMatch(new RegExp(`^${RECOVERY_BACKUP_REMOVED}:`));
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.status).toBe('active');

    expect((await registerRecoveredDevice(h, forAdd, addPhone)).ok).toBe(false);
    const creds = (await listDevicesForHolder(pool, h.holderId)).map((d) => d.webauthn_credential_id);
    expect(creds).not.toContain(addPhone.credentialId);
    expect(creds).not.toContain(forRotation.auth.credentialId);
    expect((await findRecoveryWindowById(pool, forAdd))!.rotation_used_at).toBeNull();
  });

  it('defense in depth: a window left released on a removed backup is still never spent (the spend queries and the keyring PUT check removed_at)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const forRotation = await recoveringDevice(pool, h, 0);
    const addPhone = new FakeAuthenticator();
    const forAdd = await approvedReleasedRecovery(h, 0, addPhone);
    // The backup is removed while its windows stay released (as rows written before this fix could be).
    await pool.query(`UPDATE backup_registrations SET removed_at = now(), wrapped_blob = '' WHERE id = $1`, [h.backups[0]!.id]);

    expect(await consumeRecoveryForRotation(pool, forRotation.recoveryId, h.holderId, forRotation.auth.credentialId)).toBeNull();
    expect(await consumeRecoveryForDeviceAdd(pool, forAdd, h.holderId, { credentialId: addPhone.credentialId, publicKey: addPhone.publicKeyCose })).toBeNull();

    const r = await rotate(h, { recovery_id: forRotation.recoveryId, device: forRotation.device });
    expect(r).toMatchObject({ ok: false, statusCode: 403 });
    expect(r.ok ? '' : r.statusMessage).toMatch(new RegExp(`^${RECOVERY_BACKUP_REMOVED}:`));
    expect((await registerRecoveredDevice(h, forAdd, addPhone)).ok).toBe(false);

    for (const id of [forRotation.recoveryId, forAdd]) {
      const w = (await findRecoveryWindowById(pool, id))!;
      expect(w.status).toBe('released');
      expect(w.rotation_used_at).toBeNull();
    }
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.status).toBe('active');
  });
});

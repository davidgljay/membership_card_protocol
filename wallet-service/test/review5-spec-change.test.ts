/**
 * Regression tests for the fifth 1.10 review's spec change
 * (plans/wallet-site/spec-change-1.10-review5.md, parts 1 and 3, approved by
 * David as drafted, 2026-12-14). Each of the reviewer's scratch exploits
 * (E1, E2, E4, E5) is here, now refused:
 *
 *  Part 1. Cutting off a thief after recovery.
 *   E1. a backup factor can never cancel its own removal (and, since review 7,
 *       no other backup's either: test/review7-regressions.test.ts);
 *   E2. cancelling a security action with the primary card key also needs a
 *       session of an active device (the rotation removed the thief's);
 *   E4. a pending recovery blocks removing its backup only for a YubiKey; a
 *       synced passkey or paper backup is removed, and its recovery cancelled;
 *   GET /accounts/{card_hash}/recoveries lists the account's open recoveries.
 *  Part 3.
 *   E5. the synced passkey can't reverse a device a YubiKey recovery added.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import {
  handleBackupRemove,
  handleDeviceDelete,
  handleNotificationChannelsChange,
  handleSecurityActionCancel,
} from '../src/routes/devices.js';
import { handleCreateBackup, type CreateBackupBody } from '../src/routes/create-backup.js';
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
import { handleRecoveryApprove, handleRecoveriesList, recoveryApprovalMessage } from '../src/routes/recovery-actions.js';
import { handleTransferWindowOpen, handleDeviceRegister } from '../src/routes/transfer.js';
import { dispatch } from '../src/ohttp-router.js';
import { executeDueActions } from '../src/security/execute.js';
import { signedBodyPayload } from '../src/auth/signed-action.js';
import { blocksRemovalWhileRecovering } from '../src/recovery/cancellation-policy.js';
import { findBackupRegistrationById } from '../server/db/backups.js';
import { findRecoveryWindowById, createRecoveryWindow } from '../server/db/recovery.js';
import { findSecurityAction } from '../server/db/security-actions.js';
import {
  DATABASE_URL,
  FakeAuthenticator,
  deviceStatus,
  elapseAction,
  forAction,
  forDevice,
  iso,
  makeHolder,
  mlSign,
  type Holder,
} from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const channels = { email: 'h@example.com' };

/** The thief's devices are gone, as the holder's rotation (Process 3) leaves them. */
async function removeDevice(pool: Pool, id: string): Promise<void> {
  await pool.query("UPDATE holder_devices SET status = 'removed', removed_at = now(), device_wrapper = NULL WHERE id = $1", [id]);
}

async function requestBackupRemoval(h: Holder, backupIdx: number, actor: number) {
  const backupId = h.backups[backupIdx]!.id;
  const r = await handleBackupRemove({
    pool,
    cardHash: h.cardHash,
    backupId,
    authorizationHeader: h.bearer(actor),
    body: await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: backupId }),
  });
  return r;
}

const keyCancel = async (h: Holder, id: string, authorizationHeader: string | undefined) =>
  handleSecurityActionCancel({ pool, actionId: id, authorizationHeader, body: await h.sign('security-action-cancel', { security_action_id: id }) });

describe('E1: a backup factor never cancels its own removal', () => {
  it('the synced passkey cannot cancel the removal of the synced passkey backup (403); the action stays pending and executes', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const rm = await requestBackupRemoval(h, 0, 1);
    if (!rm.ok) throw new Error(rm.statusMessage);
    const own = await h.backupAssertion(0, forAction(rm.security_action_id));
    expect(await handleSecurityActionCancel({ pool, actionId: rm.security_action_id, body: own })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findSecurityAction(pool, rm.security_action_id))!.status).toBe('pending');
    await elapseAction(pool, rm.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect(await findBackupRegistrationById(pool, h.backups[0]!.id)).toBeNull();
  });

  it('the YubiKey cannot cancel its own removal either', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const rm = await requestBackupRemoval(h, 1, 0);
    if (!rm.ok) throw new Error(rm.statusMessage);
    const own = await h.backupAssertion(1, forAction(rm.security_action_id));
    expect(await handleSecurityActionCancel({ pool, actionId: rm.security_action_id, body: own })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findSecurityAction(pool, rm.security_action_id))!.status).toBe('pending');
  });

  // Review 7 (approved by David, 2026-12-14) changed this case: another backup
  // factor no longer cancels a backup removal either (test/review7-regressions.test.ts).
  it('another backup factor cannot cancel a backup removal (review 7); the primary card key with a session still does', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const a = await requestBackupRemoval(h, 0, 1);
    if (!a.ok) throw new Error(a.statusMessage);
    const byYubiKey = await h.backupAssertion(1, forAction(a.security_action_id));
    expect(await handleSecurityActionCancel({ pool, actionId: a.security_action_id, body: byYubiKey })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findSecurityAction(pool, a.security_action_id))!.status).toBe('pending');
    expect(await keyCancel(h, a.security_action_id, h.bearer(0))).toMatchObject({ ok: true, status: 'cancelled' });

    const b = await requestBackupRemoval(h, 0, 1);
    if (!b.ok) throw new Error(b.statusMessage);
    expect(await keyCancel(h, b.security_action_id, h.bearer(0))).toMatchObject({ ok: true, status: 'cancelled' });
    expect((await findSecurityAction(pool, b.security_action_id))!.cancelled_by).toBe('primary_card_key');
  });
});

describe('E2: the primary card key cancels a security action only with an active device session', () => {
  async function backupAdd(h: Holder, actor: number) {
    const a = new FakeAuthenticator();
    const body = {
      type: 'yubikey',
      wrapped_blob: 'w',
      keyring_id: 'k',
      notification_channels: channels,
      cancellation_pubkey: h.pk,
      cancel_credential: { webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose },
    } as CreateBackupBody;
    const s = await h.sign('backup-add', signedBodyPayload(body as Record<string, unknown>));
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(actor), body: { ...body, ...s } });
    if (!r.ok || r.status !== 'pending') throw new Error('expected a pending backup add');
    return r.security_action_id;
  }
  async function channelChange(h: Holder, actor: number) {
    const backupId = h.backups[0]!.id;
    const notification_channels = { email: 'new@example.com' };
    const s = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: backupId, notification_channels });
    const r = await handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId, authorizationHeader: h.bearer(actor), body: { ...s, notification_channels } });
    if (!r.ok) throw new Error(r.statusMessage);
    return r.security_action_id;
  }

  it('a backup removal, a backup add and a channel change: no session or a removed device\'s session is 401 and spends nothing; an active device\'s session cancels', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const removal = await requestBackupRemoval(h, 0, 1);
    if (!removal.ok) throw new Error(removal.statusMessage);
    const ids = [removal.security_action_id, await backupAdd(h, 1), await channelChange(h, 1)];
    const thiefBearer = h.bearer(0);
    await removeDevice(pool, h.devices[0]!.id);

    for (const id of ids) {
      expect(await keyCancel(h, id, undefined), `no session, ${id}`).toMatchObject({ ok: false, statusCode: 401 });
      expect(await keyCancel(h, id, thiefBearer), `removed device, ${id}`).toMatchObject({ ok: false, statusCode: 401 });
      expect((await findSecurityAction(pool, id))!.status).toBe('pending');
    }
    // The session is checked before the signature: a refused call does not spend its challenge.
    const sig = await h.sign('security-action-cancel', { security_action_id: ids[0] });
    expect(await handleSecurityActionCancel({ pool, actionId: ids[0]!, body: sig })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await handleSecurityActionCancel({ pool, actionId: ids[0]!, authorizationHeader: h.bearer(1), body: sig })).toMatchObject({ ok: true, status: 'cancelled' });

    for (const id of ids.slice(1)) {
      expect(await keyCancel(h, id, h.bearer(1))).toMatchObject({ ok: true, status: 'cancelled' });
    }
  });

  it("another account's session does not count", async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const o = await makeHolder(pool);
    const rm = await requestBackupRemoval(h, 0, 1);
    if (!rm.ok) throw new Error(rm.statusMessage);
    expect(await keyCancel(h, rm.security_action_id, o.bearer(0))).toMatchObject({ ok: false, statusCode: 403 }); // a token for another card
    expect((await findSecurityAction(pool, rm.security_action_id))!.status).toBe('pending');
  });

  // Review 7: a backup factor no longer cancels a backup removal at all, so
  // this is shown on a channel change, which it still cancels.
  it('a backup-factor cancel still needs no session', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const id = await channelChange(h, 1);
    const y = await h.backupAssertion(1, forAction(id));
    expect(await handleSecurityActionCancel({ pool, actionId: id, authorizationHeader: undefined, body: y })).toMatchObject({ ok: true });
    expect((await findSecurityAction(pool, id))!.cancelled_by).toBe(`backup:${h.backups[1]!.id}`);
  });

  it('through the OHTTP router, the Authorization header reaches the cancel', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const rm = await requestBackupRemoval(h, 0, 1);
    if (!rm.ok) throw new Error(rm.statusMessage);
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const path = `/security-actions/${rm.security_action_id}/cancel`;
    const sig = await h.sign('security-action-cancel', { security_action_id: rm.security_action_id });
    const without = await dispatch({ method: 'POST', path, body: enc(sig) } as never, { pool, ip: '10.55.0.1' });
    expect(without.status).toBe(401);
    const withSession = await dispatch({ method: 'POST', path, headers: { authorization: h.bearer(1) }, body: enc(sig) } as never, { pool, ip: '10.55.0.1' });
    expect(withSession.status).toBe(200);
    expect((await findSecurityAction(pool, rm.security_action_id))!.status).toBe('cancelled');
  });
});

describe('E4: a pending recovery blocks removing its backup only for a YubiKey', () => {
  it('blocksRemovalWhileRecovering: YubiKey only', () => {
    expect(blocksRemovalWhileRecovering('yubikey')).toBe(true);
    expect(blocksRemovalWhileRecovering('synced_passkey')).toBe(false);
    expect(blocksRemovalWhileRecovering('paper')).toBe(false);
  });

  it('a running synced-passkey recovery does not block its removal; when the removal executes, the recovery is cancelled', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const thief = new FakeAuthenticator();
    const r = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, thief) });
    if (!r.ok) throw new Error(r.statusMessage);
    const rm = await requestBackupRemoval(h, 0, 1);
    expect(rm).toMatchObject({ ok: true });
    if (!rm.ok) return;
    // The thief keeps the recovery running: the removal is not put back.
    await elapseAction(pool, rm.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect((await findSecurityAction(pool, rm.security_action_id))!.status).toBe('executed');
    expect(await findBackupRegistrationById(pool, h.backups[0]!.id)).toBeNull();
    expect((await findRecoveryWindowById(pool, r.recovery_id))!.status).toBe('cancelled');
  });

  it('a removal already queued is not held back when a synced-passkey or paper recovery starts later', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'paper', channels }] });
    for (const i of [0, 1]) {
      const rm = await requestBackupRemoval(h, i, 1);
      if (!rm.ok) throw new Error(rm.statusMessage);
      const rec = await createRecoveryWindow(pool, h.backups[i]!.id);
      await elapseAction(pool, rm.security_action_id);
      expect(await executeDueActions(pool, h.holderId)).toBe(1);
      expect(await findBackupRegistrationById(pool, h.backups[i]!.id)).toBeNull();
      expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('cancelled');
    }
  });

  it('a paper backup with a running recovery can be removed', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'paper', channels }] });
    await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await requestBackupRemoval(h, 0, 1)).toMatchObject({ ok: true });
  });

  it('a YubiKey with a running recovery still cannot be removed (409), and a queued removal is still held back', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const rm = await requestBackupRemoval(h, 1, 1);
    if (!rm.ok) throw new Error(rm.statusMessage);
    const rec = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(1, new FakeAuthenticator()) });
    if (!rec.ok) throw new Error(rec.statusMessage);
    await pool.query(`UPDATE pending_security_actions SET status = 'cancelled' WHERE id = $1`, [rm.security_action_id]);
    expect(await requestBackupRemoval(h, 1, 1)).toMatchObject({ ok: false, statusCode: 409 });
    // A removal queued before the recovery started waits for it.
    await pool.query(`UPDATE pending_security_actions SET status = 'pending' WHERE id = $1`, [rm.security_action_id]);
    await elapseAction(pool, rm.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(0);
    expect(await findBackupRegistrationById(pool, h.backups[1]!.id)).not.toBeNull();
    expect((await findRecoveryWindowById(pool, rec.recovery_id))!.status).toBe('pending');
  });
});

describe('after a theft: the holder removes the old synced passkey and the thief cannot stop it', () => {
  it('with the primary card key and the old synced passkey, but no device, the thief can neither cancel the removal nor hold it back with recoveries', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    // The holder's rotation removed the thief's phone (device 0).
    await removeDevice(pool, h.devices[0]!.id);
    const rm = await requestBackupRemoval(h, 0, 1);
    if (!rm.ok) throw new Error(rm.statusMessage);
    const id = rm.security_action_id;
    // The primary card key alone, and the synced passkey itself: both refused.
    expect(await keyCancel(h, id, undefined)).toMatchObject({ ok: false, statusCode: 401 });
    expect(await handleSecurityActionCancel({ pool, actionId: id, body: await h.backupAssertion(0, forAction(id)) })).toMatchObject({ ok: false, statusCode: 403 });
    // He starts synced-passkey recoveries; they don't hold the removal back.
    const r = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, new FakeAuthenticator()) });
    if (!r.ok) throw new Error(r.statusMessage);
    await elapseAction(pool, id);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect(await findBackupRegistrationById(pool, h.backups[0]!.id)).toBeNull();
    expect((await findRecoveryWindowById(pool, r.recovery_id))!.status).toBe('cancelled');
    // And with the backup removed, its credential can start nothing more.
    const again = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: { backup_id: h.backups[0]!.id, webauthn_credential_id: 'x', webauthn_public_key: 'y' } });
    expect(again.ok).toBe(false);
  });
});

/** Runs a recovery of backup `backupIdx` approved early from device 1, and registers its device (Process 2d). */
async function deviceAddedByRecovery(h: Holder, backupIdx: number): Promise<{ deviceId: string; recoveryId: string }> {
  const n = new FakeAuthenticator();
  const r = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(backupIdx, n) });
  if (!r.ok) throw new Error(r.statusMessage);
  const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(10 * 60_000) };
  const win = await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: { ...(await h.sign('transfer-window', tw)), transfer_window: tw } });
  if (!win.ok) throw new Error(win.statusMessage);
  const approval = { recovery_id: r.recovery_id, card_hash: h.cardHash, transfer_window_id: win.transfer_window_id, approved_at: iso() };
  const approved = await handleRecoveryApprove({ pool, recoveryId: r.recovery_id, body: { approval, signature: mlSign(h.sk, recoveryApprovalMessage(approval)) } });
  if (!approved.ok) throw new Error(approved.statusMessage);
  const payload = { card_hash: h.cardHash, recovery_id: r.recovery_id, webauthn_credential_id: n.credentialId, webauthn_public_key: n.publicKeyCose, description: 'New phone' };
  const signed = await h.sign('recovery-device-register', payload);
  const { card_hash: _c, ...body } = payload;
  const reg = await handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...signed, ...body } });
  if (!reg.ok) throw new Error(reg.statusMessage);
  return { deviceId: (reg as { device_id: string }).device_id, recoveryId: r.recovery_id };
}

const reverse = async (h: Holder, backupIdx: number, deviceId: string) =>
  handleDeviceDelete({
    pool,
    cardHash: h.cardHash,
    deviceId,
    authorizationHeader: undefined,
    body: { ...(await h.backupAssertion(backupIdx, forDevice(deviceId, 'reverse'))), action: 'reverse' },
  });

describe('E5: reversing a device a recovery added follows the cancel rule for that recovery\'s backup', () => {
  it('the synced passkey cannot reverse the device a YubiKey recovery added (403, still active); a YubiKey can', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }, { type: 'yubikey', channels }] });
    const { deviceId } = await deviceAddedByRecovery(h, 1);
    expect(await reverse(h, 0, deviceId)).toMatchObject({ ok: false, statusCode: 403 });
    expect(await deviceStatus(pool, deviceId)).toBe('active');
    expect(await reverse(h, 2, deviceId)).toMatchObject({ ok: true, status: 'removed' });
    expect(await deviceStatus(pool, deviceId)).toBe('removed');
  });

  it('the synced passkey still cannot reverse it once the YubiKey backup is removed', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const { deviceId } = await deviceAddedByRecovery(h, 1);
    await pool.query('UPDATE backup_registrations SET removed_at = now() WHERE id = $1', [h.backups[1]!.id]);
    expect(await reverse(h, 0, deviceId)).toMatchObject({ ok: false, statusCode: 403 });
    expect(await deviceStatus(pool, deviceId)).toBe('active');
  });

  it('a device a synced-passkey recovery added: the YubiKey and the synced passkey can both reverse it', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const a = await deviceAddedByRecovery(h, 0);
    expect(await reverse(h, 1, a.deviceId)).toMatchObject({ ok: true, status: 'removed' });
    const b = await deviceAddedByRecovery(h, 0);
    expect(await reverse(h, 0, b.deviceId)).toMatchObject({ ok: true, status: 'removed' });
  });
});

describe('GET /accounts/{card_hash}/recoveries: the open recoveries, for an active device', () => {
  it('lists pending, approved-early and released-but-unspent windows with their backup type; leaves out cancelled, spent and other accounts\'', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }, { type: 'paper', channels }] });
    const o = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }] });
    await createRecoveryWindow(pool, o.backups[0]!.id);

    const running = await createRecoveryWindow(pool, h.backups[1]!.id);
    const approved = await createRecoveryWindow(pool, h.backups[0]!.id);
    await pool.query('UPDATE recovery_windows SET approved_at = now() WHERE id = $1', [approved.id]);
    const released = await createRecoveryWindow(pool, h.backups[2]!.id);
    await pool.query(`UPDATE recovery_windows SET status = 'released', released_at = now(), expires_at = now() - interval '1 minute' WHERE id = $1`, [released.id]);
    const spent = await createRecoveryWindow(pool, h.backups[2]!.id);
    await pool.query(`UPDATE recovery_windows SET status = 'released', released_at = now(), rotation_used_at = now() WHERE id = $1`, [spent.id]);
    const cancelled = await createRecoveryWindow(pool, h.backups[0]!.id);
    await pool.query(`UPDATE recovery_windows SET status = 'cancelled', cancelled_at = now() WHERE id = $1`, [cancelled.id]);

    const list = await handleRecoveriesList({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) });
    if (!list.ok) throw new Error(list.statusMessage);
    const byId = new Map(list.recoveries.map((r) => [r.recovery_id, r]));
    expect([...byId.keys()].sort()).toEqual([running.id, approved.id, released.id].sort());
    const runningRow = (await findRecoveryWindowById(pool, running.id))!;
    expect(byId.get(running.id)).toEqual({
      recovery_id: running.id,
      backup_id: h.backups[1]!.id,
      backup_type: 'yubikey',
      initiated_at: runningRow.initiated_at.toISOString(),
      releases_at: runningRow.expires_at.toISOString(),
      status: 'pending',
      approved: false,
    });
    const approvedRow = (await findRecoveryWindowById(pool, approved.id))!;
    expect(byId.get(approved.id)).toMatchObject({ backup_type: 'synced_passkey', status: 'pending', approved: true, releases_at: approvedRow.approved_at!.toISOString() });
    expect(byId.get(released.id)).toMatchObject({ backup_type: 'paper', status: 'released', approved: false });
    // Nothing secret: no wrapped blob and no recovering credential.
    expect(JSON.stringify(list)).not.toMatch(/wrapped|credential|public_key/);
  });

  it('needs a session of an active device of this account', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const o = await makeHolder(pool);
    await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await handleRecoveriesList({ pool, cardHash: h.cardHash, authorizationHeader: undefined })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await handleRecoveriesList({ pool, cardHash: h.cardHash, authorizationHeader: o.bearer(0) })).toMatchObject({ ok: false, statusCode: 403 }); // a token for another card
    const stale = h.bearer(0);
    await removeDevice(pool, h.devices[0]!.id);
    expect(await handleRecoveriesList({ pool, cardHash: h.cardHash, authorizationHeader: stale })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await handleRecoveriesList({ pool, cardHash: undefined, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleRecoveriesList({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: true });
  });

  it('an empty list when nothing is open, and reachable through the OHTTP router', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }] });
    expect(await handleRecoveriesList({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) })).toEqual({ ok: true, recoveries: [] });
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    const res = await dispatch({ method: 'GET', path: `/accounts/${h.cardHash}/recoveries`, headers: { authorization: h.bearer(0) } } as never, { pool, ip: '10.55.0.2' });
    expect(res.status).toBe(200);
    const body = JSON.parse(Buffer.from(res.body!, 'base64url').toString()) as { recoveries: Array<{ recovery_id: string }> };
    expect(body.recoveries.map((r) => r.recovery_id)).toEqual([rec.id]);
    const noAuth = await dispatch({ method: 'GET', path: `/accounts/${h.cardHash}/recoveries` } as never, { pool, ip: '10.55.0.2' });
    expect(noAuth.status).toBe(401);
  });
});

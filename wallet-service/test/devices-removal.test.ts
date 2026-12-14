import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import {
  handleDevicesList,
  handleDeviceDelete,
  handleSecurityChallenge,
  handleSecurityActionCancel,
  handleNotificationChannelsChange,
  handleBackupRemove,
  handleServiceSecretGet,
  restoreSuspendedDevice,
} from '../src/routes/devices.js';
import { handleTransferCreate, handleTransferAuthorize, handleTransferPayloadPut, handleTransferPayloadGet, handleDeviceRegister } from '../src/routes/transfer.js';
import { handleLogin, handleLoginChallenge } from '../src/routes/passkey-login.js';
import { handleCreateBackup } from '../src/routes/create-backup.js';
import { executeDueActions } from '../src/security/execute.js';
import { findDeviceById } from '../server/db/devices.js';
import { findPendingActionForRef, findSecurityAction } from '../server/db/security-actions.js';
import { findBackupRegistrationById } from '../server/db/backups.js';
import { createRecoveryWindow, findRecoveryWindowById } from '../server/db/recovery.js';
import { findTransferSession } from '../server/db/transfers.js';
import { issueChallenge } from '../server/db/challenges.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, iso, elapseAction, mlSign, forDevice, forAction, TEST_READ_KEY, readProof, paperVerifierOf, type Holder } from './helpers/multi-device.js';

const HOUR = 3_600_000;
let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

/** Primary-key removal (path a): device `actor` removes `target`. */
async function removeVia(h: Holder, actor: number, targetId: string, reason: 'retired' | 'lost' | 'not_mine' = 'lost', over: { signedAt?: string } = {}) {
  const removal = { card_hash: h.cardHash, device_id: targetId, reason, signed_at: over.signedAt ?? iso() };
  const signed = await h.sign('device-removal', removal);
  return handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: targetId, authorizationHeader: h.bearer(actor), body: { ...signed, removal } });
}

/** Backup-factor removal/restore/reversal (path b). */
async function removeVia_backup(h: Holder, targetId: string, action: 'reverse' | 'restore', backupIdx = 0) {
  const { challenge, assertion } = await h.backupAssertion(backupIdx, forDevice(targetId, action));
  return handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: targetId, authorizationHeader: undefined, body: { challenge, assertion, action } });
}

const status = async (id: string) => (await findDeviceById(pool, id))!.status;
const channels = { email: 'holder@example.com', sms: '+15557654321' };

describe('Settings -> Devices list', () => {
  it('lists devices with their state and which one is current, and never a wrapper or credential', async () => {
    const h = await makeHolder(pool, { extraDevices: 2 });
    await removeVia(h, 0, h.devices[2]!.id);
    const r = await handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) });
    if (!r.ok) throw new Error(r.statusMessage);
    expect(r.devices.map((d) => [d.description, d.status, d.is_current])).toEqual([
      ['Device 0', 'active', false],
      ['Device 1', 'active', true],
      ['Device 2', 'suspended', false],
    ]);
    const text = JSON.stringify(r);
    expect(text).not.toMatch(/wrapper|credential|public_key|sign_count/);
    expect(r.devices[2]!.suspended_until).toBeTruthy();
  });

  it('refuses a missing token and another account\'s token', async () => {
    const h = await makeHolder(pool);
    const o = await makeHolder(pool);
    expect(await handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: undefined })).toMatchObject({ statusCode: 401 });
    expect(await handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: o.bearer(0) })).toMatchObject({ statusCode: 403 });
  });
});

describe('Process 5: retire (remove this device, from itself)', () => {
  it('is immediate and final, wipes the wrapper, and kills the device\'s session', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const r = await removeVia(h, 1, h.devices[1]!.id, 'retired');
    expect(r).toMatchObject({ ok: true, status: 'removed' });
    const row = (await findDeviceById(pool, h.devices[1]!.id))!;
    expect(row.status).toBe('removed');
    expect(row.device_wrapper).toBeNull();
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await h.jobs('device_removed')).map((j) => j.channel).sort()).toEqual(['email', 'sms']);
    // and no pending removal exists: nothing a backup factor could "restore"
    expect(await findPendingActionForRef(pool, h.holderId, 'device_removal_final', h.devices[1]!.id)).toBeNull();
  });
});

describe('Process 5: remove another device', () => {
  it('suspends at once (no wrapper, no service_secret), schedules finality at +72h, and notifies every channel', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const r = await removeVia(h, 0, h.devices[1]!.id, 'lost');
    if (!r.ok) throw new Error(r.statusMessage);
    expect(r.status).toBe('suspended');
    const delay = new Date(r.suspended_until!).getTime() - Date.now();
    expect(delay).toBeGreaterThan(72 * HOUR - 10_000);
    expect(delay).toBeLessThan(72 * HOUR + 10_000);
    const action = (await findSecurityAction(pool, r.security_action_id!))!;
    expect([action.kind, action.ref, action.status]).toEqual(['device_removal_final', h.devices[1]!.id, 'pending']);
    expect(action.execute_at.getTime() - Date.now()).toBeGreaterThan(72 * HOUR - 10_000);
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: false, statusCode: 403 });
    const c = await handleLoginChallenge({ pool, body: { card_hash: h.cardHash } });
    if (!c.ok) throw new Error('challenge');
    expect(await handleLogin({ pool, body: { card_hash: h.cardHash, challenge: c.challenge, assertion: h.devices[1]!.auth.assert(c.challenge) } })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await h.jobs('device_suspended')).map((j) => j.channel).sort()).toEqual(['email', 'sms']);
    // removing it again is a no-op that reports the same state
    expect(await removeVia(h, 0, h.devices[1]!.id)).toMatchObject({ ok: true, status: 'suspended', security_action_id: r.security_action_id });
  });

  it('becomes final after 72 hours: removed, wrapper wiped, and a backup factor can no longer restore it', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const r = await removeVia(h, 0, h.devices[1]!.id);
    if (!r.ok) throw new Error(r.statusMessage);
    await elapseAction(pool, r.security_action_id!);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    const row = (await findDeviceById(pool, h.devices[1]!.id))!;
    expect([row.status, row.device_wrapper]).toEqual(['removed', null]);
    expect(await removeVia_backup(h, h.devices[1]!.id, 'restore')).toMatchObject({ ok: false, statusCode: 403 });
    expect((await h.jobs('device_removal_final')).length).toBe(2);
    // executing twice does nothing twice
    expect(await executeDueActions(pool, h.holderId)).toBe(0);
  });

  it('finalizes lazily on the next handler call even if no sweep ran', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{}] });
    const r = await removeVia(h, 0, h.devices[1]!.id);
    if (!r.ok) throw new Error(r.statusMessage);
    await elapseAction(pool, r.security_action_id!);
    const list = await handleDevicesList({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) });
    expect(list.ok && list.devices.map((d) => d.id)).toEqual([h.devices[0]!.id]);
  });

  it('a backup-factor restore brings the device back AND suspends the device that issued the removal (OQ-DEVICE-4)', async () => {
    const h = await makeHolder(pool, { extraDevices: 2, backups: [{ channels }] });
    const [a, b, c] = h.devices as [typeof h.devices[0], typeof h.devices[0], typeof h.devices[0]];
    // thief on device A removes the holder's device B
    const removed = await removeVia(h, 0, b.id, 'lost');
    if (!removed.ok) throw new Error(removed.statusMessage);
    expect(await status(b.id)).toBe('suspended');

    const restored = await removeVia_backup(h, b.id, 'restore');
    expect(restored).toMatchObject({ ok: true, status: 'active' });
    expect(await status(b.id)).toBe('active');
    expect(await status(a.id)).toBe('suspended'); // the issuer
    expect(await status(c.id)).toBe('active'); // bystander untouched
    // B works again, A does not
    expect((await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).ok).toBe(true);
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0) })).toMatchObject({ ok: false, statusCode: 403 });
    // same rules: final after 72h unless a backup factor restores it
    const aAction = await findPendingActionForRef(pool, h.holderId, 'device_removal_final', a.id);
    expect(aAction).not.toBeNull();
    expect(aAction!.execute_at.getTime() - Date.now()).toBeGreaterThan(72 * HOUR - 10_000);
    // the original removal is cancelled, so it cannot finalize B later
    expect(await findPendingActionForRef(pool, h.holderId, 'device_removal_final', b.id)).toBeNull();
    expect((await h.jobs('device_restored')).length).toBe(2);
    expect((await h.jobs('device_suspended')).length).toBe(4); // original removal + the issuer, two channels each

    // restoring the issuer does NOT cascade: it was suspended by the service, not by a device
    expect(await removeVia_backup(h, a.id, 'restore')).toMatchObject({ ok: true, status: 'active' });
    expect(await status(a.id)).toBe('active');
    expect(await status(b.id)).toBe('active');
    expect(await status(c.id)).toBe('active');
  });

  it('if the issuer is no longer active when the restore happens, nothing else is suspended', async () => {
    const h = await makeHolder(pool, { extraDevices: 2, backups: [{}] });
    const removed = await removeVia(h, 0, h.devices[1]!.id);
    if (!removed.ok) throw new Error(removed.statusMessage);
    await removeVia(h, 2, h.devices[0]!.id); // device 2 now removes device 0 (the issuer)
    expect(await status(h.devices[0]!.id)).toBe('suspended');
    expect((await removeVia_backup(h, h.devices[1]!.id, 'restore')).ok).toBe(true);
    expect(await status(h.devices[2]!.id)).toBe('active');
  });

  it('only a backup factor restores: the primary key cancelling the removal action is refused, and a backup-factor cancel restores', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{}] });
    const r = await removeVia(h, 0, h.devices[1]!.id);
    if (!r.ok) throw new Error(r.statusMessage);
    const sig = await h.sign('security-action-cancel', { security_action_id: r.security_action_id });
    expect(await handleSecurityActionCancel({ pool, actionId: r.security_action_id!, authorizationHeader: h.bearer(0), body: sig })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(h.devices[1]!.id)).toBe('suspended');
    const { challenge, assertion } = await h.backupAssertion(0, forAction(r.security_action_id!));
    expect(await handleSecurityActionCancel({ pool, actionId: r.security_action_id!, body: { challenge, assertion } })).toMatchObject({ ok: true, status: 'cancelled' });
    expect(await status(h.devices[1]!.id)).toBe('active');
    expect(await status(h.devices[0]!.id)).toBe('suspended'); // OQ-DEVICE-4 applies on this path too
  });

  it('refuses a missing/invalid signature, a replayed one, a bad reason, a stale signed_at, a body for another device, and a suspended actor', async () => {
    const h = await makeHolder(pool, { extraDevices: 2, backups: [{}] });
    const target = h.devices[1]!.id;
    const call = (body: object, actor = 0) =>
      handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: target, authorizationHeader: h.bearer(actor), body: body as never });
    const removal = { card_hash: h.cardHash, device_id: target, reason: 'lost', signed_at: iso() };

    expect(await call({})).toMatchObject({ ok: false, statusCode: 400 });
    expect(await call({ removal })).toMatchObject({ ok: false, statusCode: 400 });
    const good = await h.sign('device-removal', removal);
    expect(await call({ ...good, removal: { ...removal, reason: 'whatever' } })).toMatchObject({ ok: false, statusCode: 400 });
    const s2 = await h.sign('device-removal', { ...removal, signed_at: iso(-HOUR) });
    expect(await call({ ...s2, removal: { ...removal, signed_at: iso(-HOUR) } })).toMatchObject({ ok: false, statusCode: 400 });
    const s3 = await h.sign('device-removal', { ...removal, device_id: h.devices[2]!.id });
    expect(await call({ ...s3, removal: { ...removal, device_id: h.devices[2]!.id } })).toMatchObject({ ok: false, statusCode: 400 });
    // a signature for another purpose, then a flipped bit
    const wrongPurpose = await h.sign('device-add', removal);
    expect(await call({ ...wrongPurpose, removal })).toMatchObject({ ok: false, statusCode: 401 });
    const flipped = await h.sign('device-removal', removal);
    const bytes = Buffer.from(flipped.signature, 'base64url');
    bytes[10] = bytes[10]! ^ 1;
    expect(await call({ challenge: flipped.challenge, signature: bytes.toString('base64url'), removal })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await status(target)).toBe('active');
    // replay of an accepted request
    expect((await call({ ...good, removal })).ok).toBe(true);
    expect(await call({ ...good, removal })).toMatchObject({ ok: false, statusCode: 401 });
    // a suspended device cannot issue removals; unknown and foreign devices are 404
    await removeVia(h, 0, h.devices[0]!.id).catch(() => {});
    expect(await removeVia(h, 1, h.devices[2]!.id)).toMatchObject({ ok: false, statusCode: 403 });
    const other = await makeHolder(pool);
    expect(await removeVia(h, 0, other.devices[0]!.id)).toMatchObject({ ok: false, statusCode: 404 });
    expect(await status(other.devices[0]!.id)).toBe('active');
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: 'not-a-uuid', authorizationHeader: h.bearer(0), body: {} })).toMatchObject({ statusCode: 404 });
  });
});

describe('Process 5: reversal by a backup factor (within 7 days of the add)', () => {
  /** Adds a device through the real transfer flow and returns it. */
  async function addDevice(h: Holder) {
    const target = new FakeAuthenticator();
    const created = await handleTransferCreate({ pool, ip: `10.9.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`, body: { target_entry: { x: 1 } } });
    if (!created.ok) throw new Error('create');
    const authorization = { card_hash: h.cardHash, transfer_id: created.transfer_id, target_kem_pk_hash: 'k', target_webauthn_credential_id: target.credentialId, authorized_at: iso() };
    const signed = await h.sign('device-add', authorization);
    const auth = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, authorization } });
    if (!auth.ok) throw new Error(auth.statusMessage);
    await handleTransferPayloadPut({ pool, transferId: created.transfer_id, authorizationHeader: h.bearer(0), body: { mailbox_blob: randomBytes(50).toString('base64url'), mailbox_read_key: TEST_READ_KEY } });
    await elapseAction(pool, auth.security_action_id!);
    await pool.query(`UPDATE transfer_sessions SET releases_at = now() - interval '1 second' WHERE transfer_id = $1`, [created.transfer_id]);
    await handleTransferPayloadGet({ pool, transferId: created.transfer_id, authorizationHeader: readProof(created.transfer_id) });
    const payload = { card_hash: h.cardHash, transfer_id: created.transfer_id, webauthn_credential_id: target.credentialId, webauthn_public_key: target.publicKeyCose, device_wrapper: randomBytes(40).toString('base64url'), description: 'New phone' };
    const s2 = await h.sign('device-register', payload);
    const reg = await handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...s2, ...payload } });
    if (!reg.ok) throw new Error(reg.statusMessage);
    return { id: reg.device_id, target, token: `Bearer ${reg.session_token}` };
  }

  it('removes a recently added device immediately and for good, and notifies every channel', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const added = await addDevice(h);
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: added.token })).toMatchObject({ ok: true });
    expect(await removeVia_backup(h, added.id, 'reverse')).toMatchObject({ ok: true, status: 'removed' });
    expect(await status(added.id)).toBe('removed');
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: added.token })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await h.jobs('device_add_reversed')).map((j) => j.channel).sort()).toEqual(['email', 'sms']);
    expect(await removeVia_backup(h, added.id, 'reverse')).toMatchObject({ ok: false, statusCode: 403 }); // already removed
  });

  it('is refused 7 days after the add', async () => {
    const h = await makeHolder(pool, { backups: [{}] });
    const added = await addDevice(h);
    await pool.query(`UPDATE holder_devices SET added_at = now() - interval '7 days 1 minute' WHERE id = $1`, [added.id]);
    expect(await removeVia_backup(h, added.id, 'reverse')).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(added.id)).toBe('active');
    await pool.query(`UPDATE holder_devices SET added_at = now() - interval '6 days 23 hours' WHERE id = $1`, [added.id]);
    expect(await removeVia_backup(h, added.id, 'reverse')).toMatchObject({ ok: true, status: 'removed' });
  });

  it('never touches the original device (not added by transfer), however new the account', async () => {
    const h = await makeHolder(pool, { backups: [{}] });
    expect(await removeVia_backup(h, h.devices[0]!.id, 'reverse')).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(h.devices[0]!.id)).toBe('active');
  });

  it('refuses a backup without a cancel credential, an unknown credential, a reused challenge, a challenge issued for another account, and a plain request', async () => {
    const h = await makeHolder(pool, { backups: [{}, { cancel: false, type: 'yubikey' }] });
    const added = await addDevice(h);
    const call = (body: object) => handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: added.id, authorizationHeader: undefined, body: { action: 'reverse', ...body } as never });

    const stranger = new FakeAuthenticator();
    const c1 = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(added.id, 'reverse') });
    if (!c1.ok) throw new Error('challenge');
    expect(c1.allowed_credentials).toEqual([h.backups[0]!.auth!.credentialId]); // paper-like backup: no credential offered
    expect(await call({ challenge: c1.challenge, assertion: stranger.assert(c1.challenge) })).toMatchObject({ ok: false, statusCode: 401 });
    // that failed attempt consumed the challenge
    expect(await call({ challenge: c1.challenge, assertion: h.backups[0]!.auth!.assert(c1.challenge) })).toMatchObject({ ok: false, statusCode: 401 });

    const other = await makeHolder(pool, { backups: [{}] });
    const oc = await handleSecurityChallenge({ pool, cardHash: other.cardHash, body: forDevice(added.id, 'reverse') });
    if (!oc.ok) throw new Error('challenge');
    expect(await call({ challenge: oc.challenge, assertion: h.backups[0]!.auth!.assert(oc.challenge) })).toMatchObject({ ok: false, statusCode: 401 });

    // the other account's own backup factor cannot touch this account's device
    const foreign = await other.backupAssertion(0, forDevice(added.id, 'reverse'));
    expect(await call(foreign)).toMatchObject({ ok: false, statusCode: 401 });
    expect(await call({})).toMatchObject({ ok: false, statusCode: 401 }); // no assertion, no session
    expect(await status(added.id)).toBe('active');
  });

  it('applies the WebAuthn checks: wrong origin, wrong rpId, no user verification, a replayed counter', async () => {
    const h = await makeHolder(pool, { backups: [{}] });
    const added = await addDevice(h);
    const call = async (opts: object) => {
      const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(added.id, 'reverse') });
      if (!c.ok) throw new Error('challenge');
      return handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: added.id, authorizationHeader: undefined, body: { challenge: c.challenge, assertion: h.backups[0]!.auth!.assert(c.challenge, opts), action: 'reverse' } });
    };
    expect(await call({ origin: 'https://evil.example' })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await call({ rpId: 'evil.example' })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await call({ userVerified: false })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await call({ counter: 50 })).toMatchObject({ ok: true });
    // a fresh device add, then a counter that does not advance past 50
    const added2 = await addDevice(h);
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(added2.id, 'reverse') });
    if (!c.ok) throw new Error('challenge');
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: added2.id, authorizationHeader: undefined, body: { challenge: c.challenge, assertion: h.backups[0]!.auth!.assert(c.challenge, { counter: 50 }), action: 'reverse' } })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await status(added2.id)).toBe('active');
  });
});

describe('POST /security-actions/{id}/cancel', () => {
  async function pendingAdd(h: Holder) {
    const target = new FakeAuthenticator();
    const created = await handleTransferCreate({ pool, ip: `10.8.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`, body: { target_entry: { x: 1 } } });
    if (!created.ok) throw new Error('create');
    const authorization = { card_hash: h.cardHash, transfer_id: created.transfer_id, target_kem_pk_hash: 'k', target_webauthn_credential_id: target.credentialId, authorized_at: iso() };
    const signed = await h.sign('device-add', authorization);
    const auth = await handleTransferAuthorize({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...signed, authorization } });
    if (!auth.ok) throw new Error(auth.statusMessage);
    await handleTransferPayloadPut({ pool, transferId: created.transfer_id, authorizationHeader: h.bearer(0), body: { mailbox_blob: randomBytes(50).toString('base64url'), mailbox_read_key: TEST_READ_KEY } });
    return { transferId: created.transfer_id, actionId: auth.security_action_id! };
  }
  const cancelWithKey = async (h: Holder, id: string) => handleSecurityActionCancel({ pool, actionId: id, authorizationHeader: h.bearer(0), body: await h.sign('security-action-cancel', { security_action_id: id }) });

  it('a pending add is cancelled by the primary key from another device: the mailbox is deleted and the target is told it is over', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const { transferId, actionId } = await pendingAdd(h);
    expect(await cancelWithKey(h, actionId)).toMatchObject({ ok: true, status: 'cancelled' });
    const s = (await findTransferSession(pool, transferId))!;
    expect([s.status, s.mailbox_blob]).toEqual(['cancelled', null]);
    expect(await handleTransferPayloadGet({ pool, transferId, authorizationHeader: readProof(transferId) })).toMatchObject({ ok: false, statusCode: 410 });
    expect((await findSecurityAction(pool, actionId))!.cancelled_by).toBe('primary_card_key');
    expect((await h.jobs('device_add_cancelled')).map((j) => j.channel).sort()).toEqual(['email', 'sms']);
  });

  it('a pending add is cancelled by a backup factor assertion (YubiKey) too', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey' }, { type: 'yubikey' }] });
    const { transferId, actionId } = await pendingAdd(h);
    const { challenge, assertion } = await h.backupAssertion(1, forAction(actionId));
    expect(await handleSecurityActionCancel({ pool, actionId, body: { challenge, assertion } })).toMatchObject({ ok: true });
    expect((await findTransferSession(pool, transferId))!.status).toBe('cancelled');
    expect((await findSecurityAction(pool, actionId))!.cancelled_by).toBe(`backup:${h.backups[1]!.id}`);
  });

  it('is idempotent, and 410 once the action has executed (cancel after release)', async () => {
    const h = await makeHolder(pool, { backups: [{}] });
    const a = await pendingAdd(h);
    expect((await cancelWithKey(h, a.actionId)).ok).toBe(true);
    expect(await cancelWithKey(h, a.actionId)).toMatchObject({ ok: true, status: 'cancelled' });

    const b = await pendingAdd(h);
    await elapseAction(pool, b.actionId); // releases_at reached
    expect(await cancelWithKey(h, b.actionId)).toMatchObject({ ok: false, statusCode: 410 });
    const { challenge, assertion } = await h.backupAssertion(0, forAction(b.actionId));
    expect(await handleSecurityActionCancel({ pool, actionId: b.actionId, body: { challenge, assertion } })).toMatchObject({ ok: false, statusCode: 410 });
    expect((await findTransferSession(pool, b.transferId))!.status).toBe('authorized'); // untouched
  });

  it('authenticates before saying anything: bad signature 401, replayed challenge 401, missing 400/401, unknown id 404', async () => {
    const h = await makeHolder(pool, { backups: [{}] });
    const o = await makeHolder(pool);
    const { actionId } = await pendingAdd(h);
    expect(await handleSecurityActionCancel({ pool, actionId, authorizationHeader: h.bearer(0), body: {} })).toMatchObject({ ok: false, statusCode: 400 });
    const c = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
    expect(await handleSecurityActionCancel({ pool, actionId, authorizationHeader: h.bearer(0), body: { challenge: c.challenge, signature: mlSign(o.sk, new Uint8Array(8)) } })).toMatchObject({ statusCode: 401 });
    // a valid signature made for ANOTHER action id
    const wrongId = await h.sign('security-action-cancel', { security_action_id: crypto.randomUUID() });
    expect(await handleSecurityActionCancel({ pool, actionId, authorizationHeader: h.bearer(0), body: wrongId })).toMatchObject({ statusCode: 401 });
    const good = await h.sign('security-action-cancel', { security_action_id: actionId });
    expect((await handleSecurityActionCancel({ pool, actionId, authorizationHeader: h.bearer(0), body: good })).ok).toBe(true);
    expect(await handleSecurityActionCancel({ pool, actionId, authorizationHeader: h.bearer(0), body: good })).toMatchObject({ statusCode: 401 }); // replay
    expect(await handleSecurityActionCancel({ pool, actionId: crypto.randomUUID(), authorizationHeader: h.bearer(0), body: good })).toMatchObject({ statusCode: 404 });
    expect(await handleSecurityActionCancel({ pool, actionId: 'nope', authorizationHeader: h.bearer(0), body: good })).toMatchObject({ statusCode: 404 });
    // another account's backup factor cannot cancel this account's action
    const oo = await makeHolder(pool, { backups: [{}] });
    const again = await pendingAdd(h);
    const foreign = await oo.backupAssertion(0, forAction(again.actionId));
    expect(await handleSecurityActionCancel({ pool, actionId: again.actionId, body: foreign })).toMatchObject({ statusCode: 401 });
    expect((await findSecurityAction(pool, again.actionId))!.status).toBe('pending');
  });
});

describe('delayed notification-channel changes and backup removal', () => {
  async function changeChannels(h: Holder, backupIdx: number, notification_channels: unknown, extra: object = {}, actor = 0) {
    const backupId = h.backups[backupIdx]!.id;
    const signed = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: backupId, notification_channels });
    return handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId, authorizationHeader: h.bearer(actor), body: { ...signed, notification_channels, ...extra } });
  }
  async function removeBackup(h: Holder, backupIdx: number, actor = 0) {
    const backupId = h.backups[backupIdx]!.id;
    const signed = await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: backupId });
    return handleBackupRemove({ pool, cardHash: h.cardHash, backupId, authorizationHeader: h.bearer(actor), body: signed });
  }

  it('a channel change waits 72 hours, tells the OLD channels, and applies only then (the client cannot shorten it)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const attackerChannels = { email: 'attacker@example.com' };
    const r = await changeChannels(h, 0, attackerChannels, { execute_at: iso(), delay_hours: 0, execute_after_seconds: 0 });
    if (!r.ok) throw new Error(r.statusMessage);
    expect(new Date(r.execute_at).getTime() - Date.now()).toBeGreaterThan(72 * HOUR - 10_000);
    expect((await findBackupRegistrationById(pool, h.backups[0]!.id))!.notification_channels).toEqual(channels);
    const told = await h.jobs('security_action_pending');
    expect(told.map((j) => j.to).sort()).toEqual(['+15557654321', 'holder@example.com']);
    expect(told.some((j) => j.to === 'attacker@example.com')).toBe(false);

    expect(await executeDueActions(pool, h.holderId)).toBe(0); // not due
    await elapseAction(pool, r.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect((await findBackupRegistrationById(pool, h.backups[0]!.id))!.notification_channels).toEqual(attackerChannels);
  });

  it('can be cancelled by another device (primary key) or a backup factor before it applies, and then never applies', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }, { type: 'yubikey' }] });
    const r = await changeChannels(h, 0, { email: 'x@example.com' });
    if (!r.ok) throw new Error(r.statusMessage);
    const { challenge, assertion } = await h.backupAssertion(1, forAction(r.security_action_id));
    expect(await handleSecurityActionCancel({ pool, actionId: r.security_action_id, body: { challenge, assertion } })).toMatchObject({ ok: true });
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [r.security_action_id]);
    expect(await executeDueActions(pool, h.holderId)).toBe(0);
    expect((await findBackupRegistrationById(pool, h.backups[0]!.id))!.notification_channels).toEqual(channels);
    expect((await h.jobs('security_action_cancelled')).length).toBeGreaterThan(0);

    const r2 = await changeChannels(h, 0, { email: 'y@example.com' });
    if (!r2.ok) throw new Error(r2.statusMessage);
    expect((await handleSecurityActionCancel({ pool, actionId: r2.security_action_id, authorizationHeader: h.bearer(0), body: await h.sign('security-action-cancel', { security_action_id: r2.security_action_id }) })).ok).toBe(true);
  });

  it('validates the channels, the signature, the session and the backup', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    expect(await changeChannels(h, 0, {})).toMatchObject({ ok: false, statusCode: 400 });
    expect(await changeChannels(h, 0, { email: 5 })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await changeChannels(h, 0, null)).toMatchObject({ ok: false, statusCode: 400 });
    const backupId = h.backups[0]!.id;
    const ch = { email: 'z@example.com' };
    const call = (body: object, auth = h.bearer(0), id = backupId) => handleNotificationChannelsChange({ pool, cardHash: h.cardHash, backupId: id, authorizationHeader: auth, body: body as never });
    expect(await call({ notification_channels: ch })).toMatchObject({ ok: false, statusCode: 400 }); // unsigned
    const forgedCh = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
    expect(await call({ challenge: forgedCh.challenge, signature: 'AAAA', notification_channels: ch })).toMatchObject({ ok: false, statusCode: 401 });
    const signed = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: backupId, notification_channels: ch });
    expect(await call({ ...signed, notification_channels: { email: 'other@example.com' } })).toMatchObject({ ok: false, statusCode: 401 }); // payload not what was signed
    const s2 = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: backupId, notification_channels: ch });
    expect(await call({ ...s2, notification_channels: ch }, h.bearer(0), crypto.randomUUID())).toMatchObject({ ok: false, statusCode: 404 });
    await pool.query(`UPDATE holder_devices SET status = 'suspended' WHERE id = $1`, [h.devices[1]!.id]);
    const s3 = await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: backupId, notification_channels: ch });
    expect(await call({ ...s3, notification_channels: ch }, h.bearer(1))).toMatchObject({ ok: false, statusCode: 403 });
    expect(await call({ ...s3, notification_channels: ch }, '')).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findBackupRegistrationById(pool, backupId))!.notification_channels).toEqual(channels);
  });

  it('backup removal waits 72 hours, is idempotent while pending, then removes the backup; a recovery the YubiKey backup started holds the removal back until it ends', async () => {
    // Review 5 (part 1): only a YubiKey's recovery holds its removal back.
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'synced_passkey', channels }] });
    const r = await removeBackup(h, 0);
    if (!r.ok) throw new Error(r.statusMessage);
    expect(new Date(r.execute_at).getTime() - Date.now()).toBeGreaterThan(72 * HOUR - 10_000);
    expect(await removeBackup(h, 0)).toMatchObject({ ok: true, security_action_id: r.security_action_id });
    expect((await findBackupRegistrationById(pool, h.backups[0]!.id))!.wrapped_blob).not.toBe('');
    expect((await h.jobs('security_action_pending')).length).toBe(2); // one request, not two

    // Step 1.10: a recovery started with this YubiKey backup after the removal
    // was requested holds the removal back (it would otherwise cancel the recovery).
    const rec = await createRecoveryWindow(pool, h.backups[0]!.id);
    await elapseAction(pool, r.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(0);
    expect(await findBackupRegistrationById(pool, h.backups[0]!.id)).not.toBeNull();
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('pending');
    const deferred = (await findSecurityAction(pool, r.security_action_id))!;
    expect(deferred.status).toBe('pending');
    expect(deferred.execute_at.getTime()).toBeGreaterThan((await findRecoveryWindowById(pool, rec.id))!.expires_at.getTime());
    // the recovery ends (cancelled), and the removal then goes through
    await pool.query(`UPDATE recovery_windows SET status = 'cancelled', cancelled_at = now() WHERE id = $1`, [rec.id]);

    await elapseAction(pool, r.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect(await findBackupRegistrationById(pool, h.backups[0]!.id)).toBeNull(); // gone to every recovery path
    const { rows } = await pool.query('SELECT wrapped_blob, cancel_credential FROM backup_registrations WHERE id = $1', [h.backups[0]!.id]);
    expect(rows[0]).toEqual({ wrapped_blob: '', cancel_credential: null });
    expect((await findRecoveryWindowById(pool, rec.id))!.status).toBe('cancelled');
    expect(await removeBackup(h, 0)).toMatchObject({ ok: false, statusCode: 404 });
    // a removed backup cannot cancel anything any more
    const { challenge, assertion } = await h.backupAssertion(1, forDevice(h.devices[0]!.id, 'restore'));
    expect(challenge).toBeTruthy();
    expect(assertion.id).toBe(h.backups[1]!.auth!.credentialId);
  });

  it('refuses removal without the primary key signature, from a suspended device, and for another account\'s backup', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{}] });
    const o = await makeHolder(pool, { backups: [{}] });
    const backupId = h.backups[0]!.id;
    expect(await handleBackupRemove({ pool, cardHash: h.cardHash, backupId, authorizationHeader: h.bearer(0), body: {} })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleBackupRemove({ pool, cardHash: h.cardHash, backupId, authorizationHeader: h.bearer(0), body: { challenge: 'x', signature: 'y' } })).toMatchObject({ ok: false, statusCode: 401 });
    const foreign = await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: o.backups[0]!.id });
    expect(await handleBackupRemove({ pool, cardHash: h.cardHash, backupId: o.backups[0]!.id, authorizationHeader: h.bearer(0), body: foreign })).toMatchObject({ ok: false, statusCode: 404 });
    await pool.query(`UPDATE holder_devices SET status = 'suspended' WHERE id = $1`, [h.devices[1]!.id]);
    expect(await removeBackup(h, 0, 1)).toMatchObject({ ok: false, statusCode: 403 });
    expect(await findBackupRegistrationById(pool, backupId)).not.toBeNull();
    expect(await findPendingActionForRef(pool, h.holderId, 'backup_removal', backupId)).toBeNull();
  });
});

describe('backup registration carries cancel_credential (Process 1 steps 13-14)', () => {
  // The initial-setup session (what POST /accounts issues): registration is immediate.
  async function register(h: Holder, body: object) {
    return handleCreateBackup({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: h.setupBearer(0),
      body: { type: 'synced_passkey', wrapped_blob: 'blob', keyring_id: 'kr', notification_channels: { email: 'a@example.com' }, cancellation_pubkey: h.pk, ...body } as never,
    });
  }

  it('stores a valid cancel_credential, which then authorizes a backup-factor assertion', async () => {
    const h = await makeHolder(pool);
    const auth = new FakeAuthenticator();
    const r = await register(h, { cancel_credential: { webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose } });
    if (!r.ok) throw new Error(r.statusMessage);
    expect((await findBackupRegistrationById(pool, r.backup_id))!.cancel_credential).toEqual({ webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose });
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[0]!.id, 'restore') });
    expect(c.ok && c.allowed_credentials).toEqual([auth.credentialId]);
  });

  it('requires one for a synced passkey or YubiKey (review 3: it proves the backup at recovery), none for paper, and rejects malformed ones', async () => {
    const h = await makeHolder(pool);
    // Before review 3 a synced passkey without one was accepted. It could never
    // start a recovery now, so it is refused.
    expect(await register(h, {})).toMatchObject({ ok: false, statusCode: 400 });
    expect(await register(h, { type: 'yubikey' })).toMatchObject({ ok: false, statusCode: 400 });
    const ok = await register(h, { type: 'paper', paper_verifier: paperVerifierOf(Buffer.alloc(32, 3)) });
    if (!ok.ok) throw new Error(ok.statusMessage);
    expect((await findBackupRegistrationById(pool, ok.backup_id))!.cancel_credential).toBeNull();
    expect(await register(h, { cancel_credential: { webauthn_credential_id: 'has space' , webauthn_public_key: 'abc' } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await register(h, { cancel_credential: { webauthn_credential_id: 'abc' } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await register(h, { cancel_credential: 'abc' })).toMatchObject({ ok: false, statusCode: 400 });
  });

  it('is refused for a suspended device\'s session', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    await pool.query(`UPDATE holder_devices SET status = 'suspended' WHERE id = $1`, [h.devices[1]!.id]);
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: { type: 'yubikey', wrapped_blob: 'b', keyring_id: 'k', notification_channels: { email: 'a@example.com' }, cancellation_pubkey: h.pk } });
    expect(r).toMatchObject({ ok: false, statusCode: 403 });
  });
});

describe('security challenge', () => {
  it('is issued without limit (review 2, H3: replaces the per-IP and per-card limits), and 404s for unknown accounts', async () => {
    // The old limits counted the OHTTP relay's IP, so anyone could block every
    // holder's backup factors. A challenge is now stateless and costs nothing.
    const h = await makeHolder(pool, { backups: [{}] });
    const bind = forDevice(h.devices[0]!.id, 'restore');
    for (let i = 0; i < 120; i++) expect((await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: bind })).ok).toBe(true);
    expect(await handleSecurityChallenge({ pool, cardHash: `ghost-${crypto.randomUUID()}`, body: bind })).toMatchObject({ ok: false, statusCode: 404 });
  });

  it('a device challenge must name its action, and the action is bound: a restore challenge cannot reverse', async () => {
    const h = await makeHolder(pool, { backups: [{}] });
    expect(await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'device', target_id: h.devices[0]!.id } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'device', target_id: h.devices[0]!.id, action: 'remove' } })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'security_action', target_id: h.devices[0]!.id, action: 'restore' } })).toMatchObject({ ok: false, statusCode: 400 });
  });
});

describe('restoreSuspendedDevice guard rails', () => {
  it('refuses to restore a device that is not suspended or whose removal is due', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{}] });
    const account = await pool.query('SELECT * FROM holder_accounts WHERE card_hash = $1', [h.cardHash]);
    const device = (await findDeviceById(pool, h.devices[1]!.id))!;
    expect(await restoreSuspendedDevice({ pool, account: account.rows[0], device, backup: (await findBackupRegistrationById(pool, h.backups[0]!.id))! })).toMatchObject({ ok: false, statusCode: 403 });
  });
});


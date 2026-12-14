/**
 * Fourth 1.10 review, approved parts (plans/wallet-site/spec-change-1.10-review4.md,
 * approved by David as drafted, 2026-12-14). The reviewer's scratch exploits
 * S1, S3 and S4 are kept here as permanent regressions: each runs the exploit
 * as written and asserts it is now blocked.
 *
 *  1. Early approval adds a device; it never evicts. A recovery approved early
 *     (Process 2d) can't rotate `service_secret` (403 recovery_approved_early);
 *     it is spent by POST /accounts/{card_hash}/devices with recovery_id, which
 *     adds the recovering device and changes nothing else.
 *  2. The synced passkey can't cancel a YubiKey recovery, restore a device a
 *     YubiKey restore suspended, or reverse a device a YubiKey restored.
 *  3. The 3-a-day recovery limit counts per backup; a same-device retry uses
 *     no slot.
 *  4. A backup's id can be chosen by the client (it goes into the synced
 *     passkey's user handle and onto the paper sheet before registration).
 *  5. The paper verifier is an Ed25519 public key and the proof a signature;
 *     paper backups registered under the MAC rule are flagged and refused.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { handleRecoveryInitiate, RECOVERY_RATE_LIMIT } from '../src/routes/recovery-initiate.js';
import { handleRecoveryApprove, handleRecoveryCancel, handleRecoveryRelease, recoveryApprovalMessage } from '../src/routes/recovery-actions.js';
import { handleTransferWindowOpen, handleDeviceRegister } from '../src/routes/transfer.js';
import { handleKeyringUpdate, RECOVERY_APPROVED_EARLY } from '../src/routes/keyring-put.js';
import { handleDeviceDelete, handleSecurityActionCancel, handleServiceSecretGet } from '../src/routes/devices.js';
import { handleCreateBackup } from '../src/routes/create-backup.js';
import { dispatch } from '../src/ohttp-router.js';
import { findDeviceById } from '../server/db/devices.js';
import { findRecoveryWindowById } from '../server/db/recovery.js';
import { createSecurityAction, findPendingActionForRef, findSecurityAction } from '../server/db/security-actions.js';
import { findKeyringBlob, insertKeyringBlob } from '../server/db/keyrings.js';
import { keccak256OfBase64Url } from '../src/crypto.js';
import { kvKeys } from '../src/kv.js';
import {
  DATABASE_URL,
  FakeAuthenticator,
  forAction,
  forDevice,
  iso,
  makeHolder,
  mlSign,
  paperProof,
  paperVerifierOf,
  signedKeyringBody,
  type Holder,
} from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const blob = () => randomBytes(96).toString('base64url');
const channels = { email: 'h@example.com' };
const devBody = (a: FakeAuthenticator) => ({
  webauthn_credential_id: a.credentialId,
  webauthn_public_key: a.publicKeyCose,
  device_wrapper: randomBytes(60).toString('base64url'),
  description: 'x',
});
const status = async (id: string) => (await findDeviceById(pool, id))!.status;
const secretEnc = async (h: Holder) =>
  (await pool.query<{ s: string }>('SELECT service_secret_enc AS s FROM holder_accounts WHERE id = $1', [h.holderId])).rows[0]!.s;

/** Opens a transfer window from device `i` and approves `recoveryId` with it (Process 2d). */
async function approveEarly(h: Holder, recoveryId: string, i = 0) {
  const tw = { card_hash: h.cardHash, opened_at: iso(), expires_at: iso(10 * 60_000) };
  const win = await handleTransferWindowOpen({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(i), body: { ...(await h.sign('transfer-window', tw)), transfer_window: tw } });
  if (!win.ok) throw new Error(JSON.stringify(win));
  const approval = { recovery_id: recoveryId, card_hash: h.cardHash, transfer_window_id: (win as { transfer_window_id: string }).transfer_window_id, approved_at: iso() };
  return handleRecoveryApprove({ pool, recoveryId, body: { approval, signature: mlSign(h.sk, recoveryApprovalMessage(approval)) } });
}

/** POST /accounts/{c}/devices with recovery_id, signed (purpose recovery-device-register). */
async function registerByRecovery(h: Holder, recoveryId: string, a: FakeAuthenticator, over: Record<string, unknown> = {}) {
  const payload = { card_hash: h.cardHash, recovery_id: recoveryId, webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose, description: 'Recovered phone', ...over };
  const signed = await h.sign('recovery-device-register', payload);
  const { card_hash: _c, ...body } = payload;
  return handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...signed, ...body } });
}

async function startRecovery(h: Holder, backupIdx: number, a: FakeAuthenticator) {
  const r = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(backupIdx, a) });
  if (!r.ok) throw new Error(r.statusMessage);
  return r.recovery_id;
}

// ===========================================================================

describe('part 1: an early-approved recovery adds a device and never evicts', () => {
  it('S1 (scratch exploit): the thief with one unlocked phone and its synced passkey can no longer start, approve early and evict', async () => {
    // devices[0] = stolen phone (where setupWallet created the synced passkey); devices[1] = holder's other device.
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const thief = new FakeAuthenticator();
    const recoveryId = await startRecovery(h, 0, thief);
    expect((await approveEarly(h, recoveryId)).ok).toBe(true);
    const released = await handleRecoveryRelease({ pool, recoveryId });
    expect(released).toMatchObject({ ok: true, approved_early: true });
    const before = await secretEnc(h);
    const r = await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: recoveryId, device: devBody(thief) })) as never });
    expect(r).toMatchObject({ ok: false, statusCode: 403 });
    if (r.ok) throw new Error('unreachable');
    expect(r.statusMessage.startsWith(RECOVERY_APPROVED_EARLY)).toBe(true);
    // Nothing changed: the holder's device stays, the secret is the same, the recovery is unspent.
    expect(await status(h.devices[1]!.id)).toBe('active');
    expect(await secretEnc(h)).toBe(before);
    expect((await findRecoveryWindowById(pool, recoveryId))!.rotation_used_at).toBeNull();
  });

  it('spending it adds the recovering device only: no rotation, no device removed, no pending action cancelled, no session voided', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const pendingAction = await createSecurityAction(pool, { holderId: h.holderId, kind: 'notification_channels_change', ref: h.backups[1]!.id, payload: { notification_channels: channels } });
    // A real current keyring blob (the fixture's keyring_id names none).
    const currentBlob = blob();
    const keyringBefore = keccak256OfBase64Url(currentBlob);
    await insertKeyringBlob(pool, keyringBefore, h.cardHash, currentBlob);
    await pool.query('UPDATE holder_accounts SET keyring_id = $2 WHERE id = $1', [h.holderId, keyringBefore]);
    const recovering = new FakeAuthenticator();
    const recoveryId = await startRecovery(h, 0, recovering);
    expect((await approveEarly(h, recoveryId)).ok).toBe(true);
    const secretBefore = await secretEnc(h);

    const reg = await registerByRecovery(h, recoveryId, recovering);
    if (!reg.ok) throw new Error(reg.statusMessage);
    const added = (await findDeviceById(pool, reg.device_id))!;
    expect(added).toMatchObject({ status: 'active', device_wrapper: null, added_via_recovery_id: recoveryId, added_via_transfer_id: null, webauthn_credential_id: recovering.credentialId });
    expect(await status(h.devices[0]!.id)).toBe('active');
    expect(await status(h.devices[1]!.id)).toBe('active');
    expect(await secretEnc(h)).toBe(secretBefore);
    expect((await findSecurityAction(pool, pendingAction.id))!.status).toBe('pending');
    expect(await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1) })).toMatchObject({ ok: true });
    expect((await findRecoveryWindowById(pool, recoveryId))!).toMatchObject({ status: 'released' });
    expect((await findRecoveryWindowById(pool, recoveryId))!.rotation_used_at).not.toBeNull();
    expect((await h.jobs('device_added')).length).toBeGreaterThan(0);

    // The new device fetches service_secret with its session and installs its own wrapper; the keyring stays the same.
    const bearer = `Bearer ${reg.session_token}`;
    const secret = await handleServiceSecretGet({ pool, cardHash: h.cardHash, authorizationHeader: bearer });
    expect(secret).toMatchObject({ ok: true, device_wrapper: null, keyring_id: keyringBefore });
    const current = await findKeyringBlob(pool, keyringBefore);
    const wrapper = randomBytes(60).toString('base64url');
    const put = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: bearer,
      body: (await signedKeyringBody(h, {
        new_encrypted_keyring_blob: current!.encrypted_blob,
        rotate_service_secret: false,
        device: { webauthn_credential_id: recovering.credentialId, device_wrapper: wrapper },
      })) as never,
    });
    expect(put).toMatchObject({ ok: true, keyring_id: keyringBefore });
    expect((await findDeviceById(pool, reg.device_id))!.device_wrapper).toBe(wrapper);
    expect(await secretEnc(h)).toBe(secretBefore);
    expect(await status(h.devices[1]!.id)).toBe('active');

    // Spent once: neither a second add nor a rotation can use it.
    expect(await registerByRecovery(h, recoveryId, recovering)).toMatchObject({ ok: false, statusCode: 409 });
    expect(
      await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: recoveryId, device: devBody(recovering) })) as never })
    ).toMatchObject({ ok: false, statusCode: 403 });
  });

  it('the flag outlives the 72 hours: an early-approved window whose time also ran out still cannot rotate', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const a = new FakeAuthenticator();
    const recoveryId = await startRecovery(h, 0, a);
    expect((await approveEarly(h, recoveryId)).ok).toBe(true);
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [recoveryId]);
    expect(await handleRecoveryRelease({ pool, recoveryId })).toMatchObject({ ok: true, approved_early: true });
    expect(
      await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: recoveryId, device: devBody(a) })) as never })
    ).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(h.devices[1]!.id)).toBe('active');
  });

  it('a recovery whose 72 hours ran without approval still rotates and evicts, and cannot be spent as an add', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'yubikey', channels }] });
    const a = new FakeAuthenticator();
    const recoveryId = await startRecovery(h, 0, a);
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [recoveryId]);
    expect(await handleRecoveryRelease({ pool, recoveryId })).toMatchObject({ ok: true, approved_early: false });
    expect(await registerByRecovery(h, recoveryId, a)).toMatchObject({ ok: false, statusCode: 403 });
    const r = await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: recoveryId, device: devBody(a) })) as never });
    expect(r).toMatchObject({ ok: true });
    expect(await status(h.devices[1]!.id)).toBe('removed');
  });

  it('the add is bound to the recovering device, its key and this account; it takes no wrapper; it needs the primary card key', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }] });
    const other = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }] });
    const a = new FakeAuthenticator();
    const recoveryId = await startRecovery(h, 0, a);
    // Not approved yet.
    expect(await registerByRecovery(h, recoveryId, a)).toMatchObject({ ok: false, statusCode: 403 });
    expect((await approveEarly(h, recoveryId)).ok).toBe(true);
    // Another device, the right credential with another key, another account, a wrapper, a bad signature.
    expect(await registerByRecovery(h, recoveryId, new FakeAuthenticator())).toMatchObject({ ok: false, statusCode: 403 });
    expect(await registerByRecovery(h, recoveryId, a, { webauthn_public_key: new FakeAuthenticator().publicKeyCose })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await registerByRecovery(other, recoveryId, a)).toMatchObject({ ok: false, statusCode: 404 });
    expect(await registerByRecovery(h, recoveryId, a, { device_wrapper: 'AAAA' })).toMatchObject({ ok: false, statusCode: 400 });
    const payload = { card_hash: h.cardHash, recovery_id: recoveryId, webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose, description: 'x' };
    const signed = await other.sign('recovery-device-register', payload); // signed by another card's key
    expect((await handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...signed, ...payload } })).ok).toBe(false);
    // A signature for the transfer purpose does not do: the purposes are separate.
    const asTransfer = await h.sign('device-register', payload);
    expect((await handleDeviceRegister({ pool, cardHash: h.cardHash, body: { ...asTransfer, ...payload } })).ok).toBe(false);
    expect((await findRecoveryWindowById(pool, recoveryId))!.rotation_used_at).toBeNull();
    // And the right one works, through the OHTTP router too.
    const good = { ...(await h.sign('recovery-device-register', payload)), ...payload };
    const res = await dispatch({ method: 'POST', path: `/accounts/${h.cardHash}/devices`, body: new TextEncoder().encode(JSON.stringify(good)) } as never, { pool, ip: '192.0.2.4' });
    expect(res.status).toBe(200);
  });

  it('a device added by an early-approved recovery can be reversed by a backup factor for 7 days, like a transfer add', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const a = new FakeAuthenticator();
    const recoveryId = await startRecovery(h, 0, a);
    expect((await approveEarly(h, recoveryId)).ok).toBe(true);
    const reg = await registerByRecovery(h, recoveryId, a);
    if (!reg.ok) throw new Error(reg.statusMessage);
    const { challenge, assertion } = await h.backupAssertion(1, forDevice(reg.device_id, 'reverse'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: reg.device_id, authorizationHeader: undefined, body: { challenge, assertion, action: 'reverse' } })).toMatchObject({
      ok: true,
      status: 'removed',
    });
  });
});

// ===========================================================================

describe('part 2: the synced passkey never undoes a YubiKey', () => {
  it("S4 (scratch exploit): the synced passkey on the stolen phone can no longer cancel the holder's YubiKey recovery", async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey' }, { type: 'yubikey' }] });
    const r = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(1, new FakeAuthenticator()) });
    if (!r.ok) throw new Error(r.statusMessage);
    const ch = Buffer.from(r.recovery_id, 'utf8').toString('base64url');
    const c = await handleRecoveryCancel({ pool, recoveryId: r.recovery_id, body: { assertion: h.backups[0]!.auth!.assert(ch) } });
    expect(c).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findRecoveryWindowById(pool, r.recovery_id))!.status).toBe('pending');
    // The primary card key can't either (OQ-DEVICE-2); the YubiKey's recovery runs.
    expect((await handleRecoveryCancel({ pool, recoveryId: r.recovery_id, body: { challenge: ch, signature: mlSign(h.sk, Buffer.from(r.recovery_id)) } })).ok).toBe(false);
  });

  it("the YubiKey still cancels a synced-passkey recovery, and a second YubiKey cancels the first's", async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey' }, { type: 'yubikey' }, { type: 'yubikey' }] });
    const fromSynced = await startRecovery(h, 0, new FakeAuthenticator());
    const ch = (id: string) => Buffer.from(id, 'utf8').toString('base64url');
    expect(await handleRecoveryCancel({ pool, recoveryId: fromSynced, body: { assertion: h.backups[1]!.auth!.assert(ch(fromSynced)) } })).toEqual({ ok: true, cancelled: true });
    const fromYubi = await startRecovery(h, 1, new FakeAuthenticator());
    expect(await handleRecoveryCancel({ pool, recoveryId: fromYubi, body: { assertion: h.backups[2]!.auth!.assert(ch(fromYubi)) } })).toEqual({ ok: true, cancelled: true });
  });

  /** Thief's phone (device 0) suspends the holder's device 1; the YubiKey restores it, which suspends the phone. */
  async function yubikeyRestoresAfterThiefRemoval() {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const removal = { card_hash: h.cardHash, device_id: h.devices[1]!.id, reason: 'not_mine' as const, signed_at: iso() };
    const suspended = await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: h.bearer(0), body: { ...(await h.sign('device-removal', removal)), removal } });
    expect(suspended).toMatchObject({ ok: true, status: 'suspended' });
    const y = await h.backupAssertion(1, forDevice(h.devices[1]!.id, 'restore'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { ...y, action: 'restore' } })).toMatchObject({ ok: true, status: 'active' });
    expect(await status(h.devices[0]!.id)).toBe('suspended');
    return h;
  }

  it("the synced passkey cannot restore the thief's phone that a YubiKey restore suspended, by either path; the YubiKey can", async () => {
    const h = await yubikeyRestoresAfterThiefRemoval();
    const phone = h.devices[0]!.id;
    const action = (await findPendingActionForRef(pool, h.holderId, 'device_removal_final', phone))!;
    expect(action.payload).toEqual({ caused_by_backup_id: h.backups[1]!.id });
    // DELETE …/devices/{id} with action restore
    const s = await h.backupAssertion(0, forDevice(phone, 'restore'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: phone, authorizationHeader: undefined, body: { ...s, action: 'restore' } })).toMatchObject({ ok: false, statusCode: 403 });
    // POST /security-actions/{id}/cancel
    const s2 = await h.backupAssertion(0, forAction(action.id));
    expect(await handleSecurityActionCancel({ pool, actionId: action.id, body: s2 })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(phone)).toBe('suspended');
    expect((await findSecurityAction(pool, action.id))!.status).toBe('pending');
    // A YubiKey may undo a YubiKey's action.
    const y = await h.backupAssertion(1, forAction(action.id));
    expect(await handleSecurityActionCancel({ pool, actionId: action.id, body: y })).toMatchObject({ ok: true, status: 'cancelled' });
    expect(await status(phone)).toBe('active');
  });

  it('a suspension caused by a synced-passkey restore can still be undone by the synced passkey (no new restriction there)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'synced_passkey', channels }] });
    const removal = { card_hash: h.cardHash, device_id: h.devices[1]!.id, reason: 'lost' as const, signed_at: iso() };
    await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: h.bearer(0), body: { ...(await h.sign('device-removal', removal)), removal } });
    const a = await h.backupAssertion(0, forDevice(h.devices[1]!.id, 'restore'));
    expect((await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { ...a, action: 'restore' } })).ok).toBe(true);
    const b = await h.backupAssertion(1, forDevice(h.devices[0]!.id, 'restore'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[0]!.id, authorizationHeader: undefined, body: { ...b, action: 'restore' } })).toMatchObject({ ok: true, status: 'active' });
  });

  it('the synced passkey cannot reverse a recently added device that a YubiKey restored; the YubiKey can', async () => {
    // The holder's recently added device (here: added through an early-approved recovery) is suspended by the thief's phone and restored by the YubiKey.
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const a = new FakeAuthenticator();
    const recoveryId = await startRecovery(h, 1, a);
    expect((await approveEarly(h, recoveryId)).ok).toBe(true);
    const reg = await registerByRecovery(h, recoveryId, a);
    if (!reg.ok) throw new Error(reg.statusMessage);
    const added = reg.device_id;
    const removal = { card_hash: h.cardHash, device_id: added, reason: 'not_mine' as const, signed_at: iso() };
    await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: added, authorizationHeader: h.bearer(0), body: { ...(await h.sign('device-removal', removal)), removal } });
    const y = await h.backupAssertion(1, forDevice(added, 'restore'));
    expect((await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: added, authorizationHeader: undefined, body: { ...y, action: 'restore' } })).ok).toBe(true);
    const s = await h.backupAssertion(0, forDevice(added, 'reverse'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: added, authorizationHeader: undefined, body: { ...s, action: 'reverse' } })).toMatchObject({ ok: false, statusCode: 403 });
    expect(await status(added)).toBe('active');
    const y2 = await h.backupAssertion(1, forDevice(added, 'reverse'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: added, authorizationHeader: undefined, body: { ...y2, action: 'reverse' } })).toMatchObject({ ok: true, status: 'removed' });
  });
});

// ===========================================================================

describe('part 3: the daily recovery limit counts per backup', () => {
  const clear = (h: Holder) => pool.query('DELETE FROM kv_store WHERE key LIKE $1', [kvKeys.recoveryInitiationRate(h.cardHash, '') + '%']);

  it('S3 (scratch exploit): whoever holds one backup factor (a paper finder) can no longer burn the limit and block the YubiKey recovery', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'paper', channels }, { type: 'yubikey', channels }] });
    await clear(h);
    for (let i = 0; i < 3; i++) {
      const r = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, new FakeAuthenticator()) });
      expect(r.ok).toBe(true);
    }
    const yk = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(1, new FakeAuthenticator()) });
    expect(yk).toMatchObject({ ok: true });
    // The paper backup's own allowance is used up.
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, new FakeAuthenticator()) })).toMatchObject({ ok: false, statusCode: 429 });
  });

  it('a same-device retry gets its window back without using a slot', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    await clear(h);
    const dev = new FakeAuthenticator();
    const first = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, dev) });
    if (!first.ok) throw new Error(first.statusMessage);
    for (let i = 0; i < RECOVERY_RATE_LIMIT + 2; i++) {
      expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, dev) })).toEqual({
        ok: true,
        recovery_id: first.recovery_id,
        expires_at: first.expires_at,
      });
    }
    // Two slots are still free for other devices, then the limit holds.
    for (let i = 1; i < RECOVERY_RATE_LIMIT; i++) {
      expect((await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, new FakeAuthenticator()) })).ok).toBe(true);
    }
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, new FakeAuthenticator()) })).toMatchObject({ ok: false, statusCode: 429 });
  });
});

// ===========================================================================

describe('part 4: the client may choose the backup_id', () => {
  const reg = (over: object) => ({
    type: 'paper',
    wrapped_blob: blob(),
    keyring_id: 'kr',
    notification_channels: { email: 'factor@example.com' },
    cancellation_pubkey: 'pk',
    paper_verifier: paperVerifierOf(Buffer.alloc(32, 4)),
    ...over,
  });
  const uuid = () => {
    const b = randomBytes(16);
    b[6] = (b[6]! & 0x0f) | 0x40;
    b[8] = (b[8]! & 0x3f) | 0x80;
    const x = b.toString('hex');
    return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
  };

  it('uses a chosen lowercase UUID at setup; refuses a taken one (409) or a malformed one (400)', async () => {
    const h = await makeHolder(pool);
    const create = (body: object) => handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: body as never });
    const id = uuid();
    expect(await create(reg({ backup_id: id }))).toEqual({ ok: true, backup_id: id, status: 'active' });
    expect(await create(reg({ backup_id: id }))).toMatchObject({ ok: false, statusCode: 409 });
    expect(await create(reg({ backup_id: id.toUpperCase() }))).toMatchObject({ ok: false, statusCode: 400 });
    expect(await create(reg({ backup_id: 'not-a-uuid' }))).toMatchObject({ ok: false, statusCode: 400 });
  });

  it('a delayed backup add keeps the chosen id, which is then taken', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const id = uuid();
    const body = reg({ backup_id: id });
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...body, ...(await h.sign('backup-add', body)) } as never });
    expect(r).toMatchObject({ ok: true, status: 'pending', backup_id: id });
    const again = reg({ backup_id: id });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...again, ...(await h.sign('backup-add', again)) } as never })).toMatchObject({
      ok: false,
      statusCode: 409,
    });
  });
});

// ===========================================================================

describe('part 5: the paper verifier is an Ed25519 public key', () => {
  const migration = createRequire(import.meta.url)('../server/db/migrations/1772402000000_review4-early-approval-and-paper-ed25519.cjs') as {
    FLAG_SQL: string;
    up: (pgm: { sql: (q: string) => void; addColumns: (t: string, c: Record<string, unknown>) => void }) => void;
  };

  it('a registration whose verifier is not a valid Ed25519 public key, or is of small order, is refused', async () => {
    const h = await makeHolder(pool);
    const create = (v: string) =>
      handleCreateBackup({
        pool,
        cardHash: h.cardHash,
        authorizationHeader: h.setupBearer(0),
        body: { type: 'paper', wrapped_blob: blob(), keyring_id: 'kr', notification_channels: channels, cancellation_pubkey: 'pk', paper_verifier: v } as never,
      });
    const identity = Buffer.alloc(32);
    identity[0] = 1; // the neutral point: small order
    expect(await create(identity.toString('base64url'))).toMatchObject({ ok: false, statusCode: 400 });
    // y = 2 is not on the curve (no square root for x^2): fixed bytes, not random.
    const offCurve = Buffer.alloc(32);
    offCurve[0] = 2;
    expect(await create(offCurve.toString('base64url'))).toMatchObject({ ok: false, statusCode: 400 });
    expect(await create(paperVerifierOf(Buffer.alloc(32, 8)))).toMatchObject({ ok: true });
  });

  it('a signature by another key, a MAC-sized proof, or a proof for another device is refused; the right signature opens a window', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'paper', channels }] });
    const a = new FakeAuthenticator();
    const challengeFor = async (cred: string) => {
      const { handleSecurityChallenge } = await import('../src/routes/devices.js');
      const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: { kind: 'recovery', target_id: h.backups[0]!.id, webauthn_credential_id: cred } });
      if (!c.ok) throw new Error(c.statusMessage);
      return c.challenge;
    };
    const bare = { backup_id: h.backups[0]!.id, webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose };
    let c = await challengeFor(a.credentialId);
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: { ...bare, challenge: c, paper_proof: paperProof(Buffer.alloc(32, 1), h.cardHash, h.backups[0]!.id, a.credentialId, c) } })).toMatchObject({ ok: false, statusCode: 401 });
    c = await challengeFor(a.credentialId);
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: { ...bare, challenge: c, paper_proof: Buffer.alloc(32, 1).toString('base64url') } })).toMatchObject({ ok: false, statusCode: 401 });
    c = await challengeFor(a.credentialId);
    const forOther = paperProof(h.backups[0]!.paperKey!, h.cardHash, h.backups[0]!.id, new FakeAuthenticator().credentialId, c);
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: { ...bare, challenge: c, paper_proof: forOther } })).toMatchObject({ ok: false, statusCode: 401 });
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, a) })).toMatchObject({ ok: true });
  });

  it('a paper backup flagged by the migration (registered under the MAC rule) cannot start a recovery even with a valid signature', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'paper', channels }] });
    await pool.query('UPDATE backup_registrations SET needs_reregistration = true WHERE id = $1', [h.backups[0]!.id]);
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, new FakeAuthenticator()) })).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('the migration adds holder_devices.added_via_recovery_id and flags every live paper backup, and nothing else', async () => {
    const statements: string[] = [];
    const columns: Array<[string, Record<string, unknown>]> = [];
    migration.up({ sql: (q) => statements.push(q), addColumns: (t, c) => columns.push([t, c]) });
    expect(columns).toEqual([['holder_devices', { added_via_recovery_id: { type: 'uuid', references: 'recovery_windows(id)', onDelete: 'SET NULL' } }]]);
    expect(statements).toEqual([migration.FLAG_SQL]);

    const h = await makeHolder(pool, { backups: [{ type: 'paper', channels }, { type: 'yubikey', channels }, { type: 'paper', channels }] });
    await pool.query('UPDATE backup_registrations SET removed_at = now() WHERE id = $1', [h.backups[2]!.id]);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(migration.FLAG_SQL);
      const { rows } = await client.query<{ id: string; f: boolean }>('SELECT id, needs_reregistration AS f FROM backup_registrations WHERE holder_id = $1', [h.holderId]);
      const flag = new Map(rows.map((r) => [r.id, r.f]));
      expect(flag.get(h.backups[0]!.id)).toBe(true);
      expect(flag.get(h.backups[1]!.id)).toBe(false);
      expect(flag.get(h.backups[2]!.id)).toBe(false);
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });
});

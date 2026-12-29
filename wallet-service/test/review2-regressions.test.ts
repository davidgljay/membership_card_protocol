/**
 * Regression tests for the second 1.10 review (plans/wallet-site/
 * spec-change-1.10-review2.md, approved by David as drafted, 2026-12-13).
 *
 * The reviewer's scratch exploits A, B and C (a thief holding one unlocked
 * device: the primary card key and that device's session) are reproduced here
 * and must now be blocked, together with the other approved changes: H2
 * (a rotation cancels every pending security action), H3 (stateless security
 * challenges; only failed assertions are limited; X-Forwarded-For only from a
 * configured relay), H4 (keyring-only PUTs) and L3 (an expired, unreleased
 * recovery no longer blocks a backup's removal).
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { handleKeyringUpdate, planKeyringDeletes } from '../src/routes/keyring-put.js';
import { handleCreateBackup } from '../src/routes/create-backup.js';
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
import {
  handleBackupRemove,
  handleDeviceDelete,
  handleNotificationChannelsChange,
  handleSecurityChallenge,
} from '../src/routes/devices.js';
import { dispatch } from '../src/ohttp-router.js';
import { executeDueActions } from '../src/security/execute.js';
import { checkSecurityChallenge, issueSecurityChallenge } from '../src/auth/security-challenge.js';
import { SECURITY_ASSERTION_FAILURES_PER_CARD } from '../src/auth/backup-factor.js';
import { resolveClientIp, parseTrustedRelayIps } from '../src/client-ip.js';
import { findAccountByCardHash } from '../server/db/accounts.js';
import { findDeviceById, listDevicesForHolder } from '../server/db/devices.js';
import { createRecoveryWindow, findRecoveryWindowById, findPendingRecoveryForBackup } from '../server/db/recovery.js';
import { createSecurityAction, findSecurityAction } from '../server/db/security-actions.js';
import {
  DATABASE_URL,
  FakeAuthenticator,
  makeHolder,
  releasedRecovery,
  recoveringDevice,
  signedKeyringBody,
  elapseAction,
  forDevice,
  iso,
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
const wrapper = () => randomBytes(60).toString('base64url');
const channels = { email: 'holder@example.com', sms: '+15550002222', webhook: 'https://hooks.example.com/h' };
const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

const deviceBody = (a: FakeAuthenticator, description = 'device') => ({
  webauthn_credential_id: a.credentialId,
  webauthn_public_key: a.publicKeyCose,
  device_wrapper: wrapper(),
  description,
});

async function rotate(h: Holder, body: Record<string, unknown>) {
  return handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), ...body })) as never });
}

/** Removes device `target` from device `by`'s session: suspended now, a device_removal_final at +72h. */
async function removeOther(h: Holder, by: number, target: number) {
  const removal = { card_hash: h.cardHash, device_id: h.devices[target]!.id, reason: 'lost', signed_at: iso() };
  return handleDeviceDelete({
    pool,
    cardHash: h.cardHash,
    deviceId: h.devices[target]!.id,
    authorizationHeader: h.bearer(by),
    body: { removal, ...(await h.sign('device-removal', removal)) },
  });
}

/** A backup factor's own credential: a synced passkey or YubiKey backup must have one (review 3). */
const cancelCred = () => {
  const a = new FakeAuthenticator();
  return { webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose };
};
const statusOf = async (id: string) => (await findSecurityAction(pool, id))!.status;

// ===========================================================================

describe('H1: a recovery is bound to the device that started it', () => {
  it('B (exploit): the thief cannot spend the holder\'s released YubiKey recovery on his own device; the holder still can', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'yubikey', channels }] });
    const holderNew = new FakeAuthenticator();
    const rid = await releasedRecovery(pool, h, 0, holderNew);
    const before = (await findAccountByCardHash(pool, h.cardHash))!;

    // The thief has the primary key and learned the recovery_id (the cancellation code every notice carries).
    const thief = new FakeAuthenticator();
    expect(await rotate(h, { recovery_id: rid, device: deviceBody(thief, 'thief') })).toMatchObject({ ok: false, statusCode: 403 });
    // ...nor with the holder's credential id and his own key
    expect(
      await rotate(h, { recovery_id: rid, device: { ...deviceBody(thief), webauthn_credential_id: holderNew.credentialId } })
    ).toMatchObject({ ok: false, statusCode: 403 });

    // Nothing changed and the recovery is unspent.
    const after = (await findAccountByCardHash(pool, h.cardHash))!;
    expect([after.keyring_id, after.service_secret_enc]).toEqual([before.keyring_id, before.service_secret_enc]);
    expect((await findRecoveryWindowById(pool, rid))!.rotation_used_at).toBeNull();
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.status).toBe('active');

    // The holder's own rotation goes through and keeps only the holder's new device.
    const r = await rotate(h, { recovery_id: rid, device: deviceBody(holderNew, 'Recovered') });
    expect(r.ok).toBe(true);
    const live = await listDevicesForHolder(pool, h.holderId);
    expect(live.map((d) => d.webauthn_credential_id)).toEqual([holderNew.credentialId]);
    expect(live[0]!.webauthn_public_key).toBe(holderNew.publicKeyCose);
  });

  it('a window opened before the binding existed (no recorded device) authorizes no rotation', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const rid = await releasedRecovery(pool, h);
    expect(await rotate(h, { recovery_id: rid, device: deviceBody(new FakeAuthenticator()) })).toMatchObject({ ok: false, statusCode: 403 });
  });

  it('POST recovery requires and records the recovering credential; the same credential gets the same window back; another device, with a fresh proof, replaces it (review 3)', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const dev = new FakeAuthenticator();
    expect(
      await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: { backup_id: h.backups[0]!.id, ...(await h.recoveryProof(0, dev)) } })
    ).toMatchObject({ ok: false, statusCode: 400 });
    const first = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, dev) });
    if (!first.ok) throw new Error(first.statusMessage);
    const row = (await findRecoveryWindowById(pool, first.recovery_id))!;
    expect([row.recovering_credential_id, row.recovering_public_key]).toEqual([dev.credentialId, dev.publicKeyCose]);
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, dev) })).toMatchObject({
      ok: true,
      recovery_id: first.recovery_id,
    });
    // Review 3 (part 3): before, another device got 409 here. Now a fresh proof of
    // the backup factor replaces the pending window: it is cancelled, and the new
    // one is bound to the new device.
    const other = new FakeAuthenticator();
    const replaced = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, other) });
    if (!replaced.ok) throw new Error(replaced.statusMessage);
    expect(replaced.recovery_id).not.toBe(first.recovery_id);
    expect(replaced.replaced_recovery_ids).toEqual([first.recovery_id]);
    expect((await findRecoveryWindowById(pool, first.recovery_id))!.status).toBe('cancelled');
    expect((await findRecoveryWindowById(pool, replaced.recovery_id))!.recovering_credential_id).toBe(other.credentialId);
  });

  it('POST recovery refuses at once a credential the rotation could never keep (another account\'s, a removed one)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'yubikey', channels }] });
    const o = await makeHolder(pool);
    const start = async (a: { credentialId: string; publicKeyCose: string }) =>
      handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, a) });
    expect(await start(o.devices[0]!.auth)).toMatchObject({ ok: false, statusCode: 409 });
    await pool.query(`UPDATE holder_devices SET status = 'removed' WHERE id = $1`, [h.devices[1]!.id]);
    expect(await start(h.devices[1]!.auth)).toMatchObject({ ok: false, statusCode: 409 });
  });

  it('POST recovery is reachable through the OHTTP router', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const dev = new FakeAuthenticator();
    const res = await dispatch(
      { method: 'POST', path: `/accounts/${h.cardHash}/recovery`, body: enc(await h.recoveryBody(0, dev)) } as never,
      { pool, ip: '192.0.2.1' }
    );
    expect(res.status).toBe(200);
    const id = JSON.parse(Buffer.from(res.body!, 'base64url').toString()).recovery_id as string;
    expect((await findRecoveryWindowById(pool, id))!.recovering_credential_id).toBe(dev.credentialId);
  });
});

// ===========================================================================

describe('H2: a rotation cancels every pending security action and keeps only its device', () => {
  it('C (exploit): a thief-planted pending backup_add does not survive the holder\'s recovery', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'yubikey', channels }] });
    const body = { type: 'yubikey' as const, wrapped_blob: 'w', keyring_id: 'kr', notification_channels: { email: 'thief@example.com' }, cancellation_pubkey: h.pk, cancel_credential: cancelCred() };
    const add = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...body, ...(await h.sign('backup-add', body)) } as never });
    if (!add.ok || add.status !== 'pending') throw new Error('expected a pending backup_add');

    const rec = await recoveringDevice(pool, h);
    expect((await rotate(h, { recovery_id: rec.recoveryId, device: rec.device })).ok).toBe(true);
    expect(await findSecurityAction(pool, add.security_action_id)).toMatchObject({ status: 'cancelled', cancelled_by: 'service_secret_rotation' });

    // 72 hours later the thief's backup still never comes into existence.
    await elapseAction(pool, add.security_action_id);
    await executeDueActions(pool, h.holderId);
    const b = await pool.query('SELECT id FROM backup_registrations WHERE id = $1', [add.backup_id]);
    expect(b.rows).toHaveLength(0);
  });

  it('cancels backup adds and removals, channel changes, device adds and removals; removes every other device; notifies every channel', async () => {
    const h = await makeHolder(pool, { extraDevices: 2, backups: [{ channels }, { type: 'yubikey', channels: { email: 'second@example.com' } }] });
    const b0 = h.backups[0]!.id;
    const newChannels = { email: 'thief@example.com' };
    const ch = await handleNotificationChannelsChange({
      pool,
      cardHash: h.cardHash,
      backupId: b0,
      authorizationHeader: h.bearer(0),
      body: { notification_channels: newChannels, ...(await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: b0, notification_channels: newChannels })) },
    });
    const rm = await handleBackupRemove({
      pool,
      cardHash: h.cardHash,
      backupId: h.backups[1]!.id,
      authorizationHeader: h.bearer(0),
      body: await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: h.backups[1]!.id }),
    });
    const susp = await removeOther(h, 0, 2);
    const addBody = { type: 'synced_passkey' as const, wrapped_blob: 'w', keyring_id: 'kr', notification_channels: { email: 'x@example.com' }, cancellation_pubkey: h.pk, cancel_credential: cancelCred() };
    const badd = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...addBody, ...(await h.sign('backup-add', addBody)) } as never });
    const dadd = await createSecurityAction(pool, { holderId: h.holderId, kind: 'device_add', ref: 'transfer-ref' });
    if (!ch.ok || !rm.ok || !susp.ok || !susp.security_action_id || !badd.ok || badd.status !== 'pending') throw new Error('setup failed');
    const ids = [ch.security_action_id, rm.security_action_id, susp.security_action_id, badd.security_action_id, dadd.id];

    const before = (await h.jobs('service_secret_rotated')).length;
    const rec = await recoveringDevice(pool, h);
    expect((await rotate(h, { recovery_id: rec.recoveryId, device: rec.device })).ok).toBe(true);

    for (const id of ids) expect(await statusOf(id)).toBe('cancelled');
    const all = await listDevicesForHolder(pool, h.holderId);
    expect(all.filter((d) => d.status !== 'removed').map((d) => d.webauthn_credential_id)).toEqual([rec.auth.credentialId]);
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.status).toBe('removed');
    // the original channels, not the thief's: the change never happened
    const told = (await h.jobs('service_secret_rotated')).slice(before);
    expect(new Set(told.map((j) => j.to))).toEqual(new Set(['holder@example.com', '+15550002222', 'https://hooks.example.com/h', 'second@example.com']));
  });

  it('a rotation without a device is refused (400) and spends nothing', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const rec = await recoveringDevice(pool, h);
    expect(await rotate(h, { recovery_id: rec.recoveryId })).toMatchObject({ ok: false, statusCode: 400 });
    expect((await findRecoveryWindowById(pool, rec.recoveryId))!.rotation_used_at).toBeNull();
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.status).toBe('active');
  });
});

// ===========================================================================

describe('H4: replacing only the keyring', () => {
  it('A (exploit): the primary key alone, with no session, cannot replace the keyring', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const r = await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), rotate_service_secret: false })) as never });
    expect(r).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findAccountByCardHash(pool, h.cardHash))!.keyring_id).toBe(before.keyring_id);
  });

  it('from a device session it is accepted, keeps every wrapper, and notifies every channel', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const wrappers = await Promise.all(h.devices.map(async (d) => (await findDeviceById(pool, d.id))!.device_wrapper));
    const r = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: h.bearer(1),
      body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), rotate_service_secret: false })) as never,
    });
    expect(r.ok).toBe(true);
    for (const [i, d] of h.devices.entries()) expect((await findDeviceById(pool, d.id))!.device_wrapper).toBe(wrappers[i]);
    expect(new Set((await h.jobs('keyring_replaced')).map((j) => j.channel))).toEqual(new Set(['email', 'sms', 'webhook']));
  });

  it('a suspended device\'s session is refused', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    expect((await removeOther(h, 0, 1)).ok).toBe(true);
    const r = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: h.bearer(1),
      body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), rotate_service_secret: false })) as never,
    });
    expect(r.ok).toBe(false);
  });

  it('peers are never told to delete a keyring a live backup (or a pending backup add) still references', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const referenced = (await findAccountByCardHash(pool, h.cardHash))!.keyring_id; // makeHolder's backup unwraps to it
    expect(await planKeyringDeletes(pool, h.cardHash, { rotate: false, previousKeyringId: referenced, newKeyringId: 'kr-new' })).toEqual([]);
    expect(await planKeyringDeletes(pool, h.cardHash, { rotate: false, previousKeyringId: 'kr-unreferenced', newKeyringId: 'kr-new' })).toEqual(['kr-unreferenced']);
    const body = { type: 'yubikey' as const, wrapped_blob: 'w', keyring_id: 'kr-pending', notification_channels: { email: 'n@example.com' }, cancellation_pubkey: h.pk, cancel_credential: cancelCred() };
    const add = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...body, ...(await h.sign('backup-add', body)) } as never });
    expect(add).toMatchObject({ ok: true, status: 'pending' });
    expect(await planKeyringDeletes(pool, h.cardHash, { rotate: false, previousKeyringId: 'kr-pending', newKeyringId: 'kr-new' })).toEqual([]);
  });
});

// ===========================================================================

describe('H3: security challenges cannot be used to block the holder', () => {
  it('a valid assertion is never refused, even after challenge spam and failed-assertion spam from the relay IP', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    expect((await removeOther(h, 0, 1)).ok).toBe(true);
    const target = h.devices[1]!.id;
    const relay = `203.0.113.7-${crypto.randomUUID()}`;
    const challengeVia = async () => {
      const res = await dispatch(
        { method: 'POST', path: `/accounts/${h.cardHash}/security-challenge`, body: enc({ kind: 'device', target_id: target, action: 'restore' }) } as never,
        { pool, ip: relay }
      );
      expect(res.status).toBe(200);
      return JSON.parse(Buffer.from(res.body!, 'base64url').toString()).challenge as string;
    };
    // An attacker behind the relay asks for many challenges...
    for (let i = 0; i < 40; i++) await challengeVia();
    // ...and burns the per-card failure budget with assertions from a credential that is not a backup factor.
    const stranger = new FakeAuthenticator();
    const statuses: number[] = [];
    for (let i = 0; i < SECURITY_ASSERTION_FAILURES_PER_CARD + 5; i++) {
      const c = await challengeVia();
      const r = await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: target, authorizationHeader: undefined, body: { action: 'restore', challenge: c, assertion: stranger.assert(c) } });
      statuses.push(r.ok ? 200 : r.statusCode);
    }
    expect(statuses.slice(0, SECURITY_ASSERTION_FAILURES_PER_CARD).every((s) => s === 401)).toBe(true);
    expect(statuses.slice(SECURITY_ASSERTION_FAILURES_PER_CARD).every((s) => s === 429)).toBe(true);

    // The holder, through the same relay, still restores the device.
    const c = await challengeVia();
    const ok = await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: target, authorizationHeader: undefined, body: { action: 'restore', challenge: c, assertion: h.backups[0]!.auth!.assert(c) } });
    expect(ok).toMatchObject({ ok: true, status: 'active' });
  });

  it('challenges are stateless and bound: another card, another action, a forged or expired one, and a second use are refused', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    expect((await removeOther(h, 0, 1)).ok).toBe(true);
    const target = h.devices[1]!.id;
    const bind = forDevice(target, 'restore');
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: bind });
    if (!c.ok) throw new Error('challenge');
    expect(await pool.query('SELECT 1 FROM auth_challenges WHERE challenge = $1', [c.challenge]).then((r) => r.rows)).toHaveLength(0); // nothing stored
    expect(checkSecurityChallenge(c.challenge, h.cardHash, `device:restore:${target}`)).toMatchObject({ ok: true });
    expect(checkSecurityChallenge(c.challenge, 'another-card', `device:restore:${target}`)).toMatchObject({ ok: false, reason: 'mac' });
    expect(checkSecurityChallenge(c.challenge, h.cardHash, `device:reverse:${target}`)).toMatchObject({ ok: false, reason: 'mac' });
    const raw = Buffer.from(c.challenge, 'base64url');
    raw[1] = raw[1]! ^ 0xff; // move the expiry
    expect(checkSecurityChallenge(raw.toString('base64url'), h.cardHash, `device:restore:${target}`)).toMatchObject({ ok: false, reason: 'mac' });
    const old = issueSecurityChallenge(h.cardHash, `device:restore:${target}`, Date.now() - 10 * 60_000);
    expect(checkSecurityChallenge(old.challenge, h.cardHash, `device:restore:${target}`)).toMatchObject({ ok: false, reason: 'expired' });

    const call = (challenge: string) =>
      handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: target, authorizationHeader: undefined, body: { action: 'restore', challenge, assertion: h.backups[0]!.auth!.assert(challenge) } });
    expect(await call(old.challenge)).toMatchObject({ ok: false, statusCode: 401 });
    expect(await call(c.challenge)).toMatchObject({ ok: true, status: 'active' });
    expect(await call(c.challenge)).toMatchObject({ ok: false, statusCode: 401 }); // single use
  });
});

describe('H3: X-Forwarded-For is honoured only from the configured relay', () => {
  const relays = parseTrustedRelayIps(' 10.0.0.5, ::ffff:10.0.0.6 ,');

  it('parses the configured list', () => {
    expect(relays).toEqual(['10.0.0.5', '10.0.0.6']);
    expect(parseTrustedRelayIps(undefined)).toEqual([]);
  });

  it('ignores the header from any other peer, so a client cannot choose its own IP', () => {
    expect(resolveClientIp({ socketIp: '198.51.100.9', forwardedFor: '1.2.3.4', trustedRelays: relays })).toBe('198.51.100.9');
    expect(resolveClientIp({ socketIp: '198.51.100.9', forwardedFor: '1.2.3.4', trustedRelays: [] })).toBe('198.51.100.9');
    expect(resolveClientIp({ socketIp: undefined, forwardedFor: '1.2.3.4', trustedRelays: relays })).toBe('unknown');
  });

  it('from the relay, uses the address the relay appended (the rightmost), and falls back to the relay on garbage', () => {
    expect(resolveClientIp({ socketIp: '10.0.0.5', forwardedFor: '6.6.6.6, 203.0.113.4', trustedRelays: relays })).toBe('203.0.113.4');
    expect(resolveClientIp({ socketIp: '::ffff:10.0.0.6', forwardedFor: '203.0.113.5', trustedRelays: relays })).toBe('203.0.113.5');
    expect(resolveClientIp({ socketIp: '10.0.0.5', forwardedFor: 'not-an-ip', trustedRelays: relays })).toBe('10.0.0.5');
    expect(resolveClientIp({ socketIp: '10.0.0.5', forwardedFor: undefined, trustedRelays: relays })).toBe('10.0.0.5');
  });
});

// ===========================================================================

describe('L3: an expired, unreleased recovery counts as ended', () => {
  it('no longer blocks removing its backup; a running one still does', async () => {
    // Review 5 (part 1): only a YubiKey's recovery blocks its removal, so both are YubiKeys.
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }, { type: 'yubikey', channels }] });
    const remove = async (i: number) =>
      handleBackupRemove({
        pool,
        cardHash: h.cardHash,
        backupId: h.backups[i]!.id,
        authorizationHeader: h.bearer(0),
        body: await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: h.backups[i]!.id }),
      });
    const running = await createRecoveryWindow(pool, h.backups[0]!.id);
    expect(await remove(0)).toMatchObject({ ok: false, statusCode: 409 });

    const abandoned = await createRecoveryWindow(pool, h.backups[1]!.id);
    await pool.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 minute' WHERE id = $1`, [abandoned.id]);
    expect(await findPendingRecoveryForBackup(pool, h.backups[1]!.id)).toBeNull();
    const r = await remove(1);
    expect(r).toMatchObject({ ok: true });
    // and the removal executes when due
    if (!r.ok) throw new Error('unreachable');
    await elapseAction(pool, r.security_action_id);
    await executeDueActions(pool, h.holderId);
    expect(await statusOf(r.security_action_id)).toBe('executed');
    expect((await pool.query('SELECT removed_at FROM backup_registrations WHERE id = $1', [h.backups[1]!.id])).rows[0].removed_at).not.toBeNull();
    void running;
  });
});

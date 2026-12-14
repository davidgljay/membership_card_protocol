/**
 * Step 1.10 security change (approved 2026-12-13,
 * plans/wallet-site/spec-change-1.10-security.md): the behaviours the spec
 * change adds, tested directly. The attacks they close are in
 * adversarial-multidevice.test.ts (block B and H).
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { handleCreateBackup } from '../src/routes/create-backup.js';
import { handleDeviceDelete, handleSecurityChallenge, handleSecurityActionCancel } from '../src/routes/devices.js';
import { handleTransferCreate } from '../src/routes/transfer.js';
import { executeDueActions } from '../src/security/execute.js';
import { dispatch } from '../src/ohttp-router.js';
import { findAccountByCardHash } from '../server/db/accounts.js';
import { findBackupRegistrationById } from '../server/db/backups.js';
import { findDeviceById, insertDevice } from '../server/db/devices.js';
import { consumeRecoveryForDeviceAdd, consumeRecoveryForRotation, createRecoveryWindow, findRecoveryWindowById } from '../server/db/recovery.js';
import { findPendingActionForRef } from '../server/db/security-actions.js';
import { issueChallenge } from '../server/db/challenges.js';
import { getSecretsService } from '../server/utils/secrets.js';
import {
  DATABASE_URL,
  FakeAuthenticator,
  makeHolder,
  mlSign,
  iso,
  elapseAction,
  forDevice,
  forAction,
  releasedRecovery,
  signedKeyringBody,
  currentKeyringId,
  type Holder,
} from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const HOUR = 3_600_000;
const channels = { email: 'holder@example.com', sms: '+15550001111' };
const blob = () => randomBytes(96).toString('base64url');
const wrapper = () => randomBytes(60).toString('base64url');

async function rotate(h: Holder, body: Record<string, unknown>) {
  return handleKeyringUpdate({ pool, cardHash: h.cardHash, body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), ...body })) as never });
}

function freshDevice() {
  const a = new FakeAuthenticator();
  return { auth: a, device: { webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose, device_wrapper: wrapper(), description: 'Recovered' } };
}

describe('PUT keyring: a service_secret rotation needs a released recovery of this account, once', () => {
  it('refuses a missing, pending, cancelled, foreign, early-approved (review 4) or already used recovery, and accepts a released one', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }, { type: 'yubikey', channels }] });
    const o = await makeHolder(pool, { backups: [{ channels }] });
    const secretBefore = (await findAccountByCardHash(pool, h.cardHash))!.service_secret_enc;

    expect(await rotate(h, { device: freshDevice().device })).toMatchObject({ ok: false, statusCode: 400 });
    expect(await rotate(h, { recovery_id: 'not-a-uuid', device: freshDevice().device })).toMatchObject({ ok: false, statusCode: 400 });
    // Each window records the device that started it (H1): the rotations below keep that device.
    const starter = freshDevice();
    const startedBy = { credentialId: starter.auth.credentialId, publicKey: starter.auth.publicKeyCose };
    const pending = await createRecoveryWindow(pool, h.backups[0]!.id, startedBy);
    expect(await rotate(h, { recovery_id: pending.id, device: starter.device })).toMatchObject({ ok: false, statusCode: 403 });
    const cancelledBy = freshDevice();
    const cancelled = await createRecoveryWindow(pool, h.backups[1]!.id, { credentialId: cancelledBy.auth.credentialId, publicKey: cancelledBy.auth.publicKeyCose });
    await pool.query(`UPDATE recovery_windows SET status = 'cancelled', cancelled_at = now() WHERE id = $1`, [cancelled.id]);
    expect(await rotate(h, { recovery_id: cancelled.id, device: cancelledBy.device })).toMatchObject({ ok: false, statusCode: 403 });
    const foreign = freshDevice();
    expect(await rotate(h, { recovery_id: await releasedRecovery(pool, o, 0, foreign.auth), device: foreign.device })).toMatchObject({ ok: false, statusCode: 403 });
    // nothing changed so far
    expect((await findAccountByCardHash(pool, h.cardHash))!.service_secret_enc).toBe(secretBefore);
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.status).toBe('active');

    // approved early (Process 2d): refused since review 4 (part 1), it only adds its device; nothing changes
    await pool.query(`UPDATE recovery_windows SET approved_at = now() WHERE id = $1`, [pending.id]);
    expect(await rotate(h, { recovery_id: pending.id, device: starter.device })).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findRecoveryWindowById(pool, pending.id))!.rotation_used_at).toBeNull();
    expect((await findAccountByCardHash(pool, h.cardHash))!.service_secret_enc).toBe(secretBefore);
    for (const d of h.devices) expect((await findDeviceById(pool, d.id))!.status).toBe('active');
    // released: accepted
    const next = freshDevice();
    const releasedId = await releasedRecovery(pool, h, 0, next.auth);
    const first = await rotate(h, { recovery_id: releasedId, device: next.device });
    expect(first.ok).toBe(true);
    expect((await findRecoveryWindowById(pool, releasedId))!.rotation_used_at).not.toBeNull();
    // single use
    expect(await rotate(h, { recovery_id: releasedId, device: { ...next.device, device_wrapper: wrapper() } })).toMatchObject({ ok: false, statusCode: 403 });
  });

  it('two concurrent rotations naming the same recovery: exactly one happens', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const { auth, device } = freshDevice();
    const rid = await releasedRecovery(pool, h, 0, auth);
    const rs = await Promise.all([0, 1, 2].map(() => rotate(h, { recovery_id: rid, device: { ...device, device_wrapper: wrapper() } })));
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
    const live = await pool.query(`SELECT count(*)::int AS n FROM holder_devices WHERE holder_id = $1 AND status = 'active'`, [h.holderId]);
    expect(live.rows[0].n).toBe(1);
  });

  it('the signature covers the whole body: any field changed after signing, the old challenge-only signature, or another purpose is refused', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const rid = await releasedRecovery(pool, h);
    const d = freshDevice().device;
    const signed = await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: rid, device: d });
    const tampered = [
      { ...signed, device: { ...d, device_wrapper: wrapper() } },
      { ...signed, new_encrypted_keyring_blob: blob() },
      { ...signed, rotate_service_secret: true },
      { ...signed, extra: 1 },
    ];
    for (const body of tampered) {
      expect(await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: body as never })).toMatchObject({ ok: false, statusCode: 401 });
    }
    const { challenge } = await issueChallenge(pool, 'keyring_rotation', h.cardHash);
    const old = { new_encrypted_keyring_blob: blob(), expected_keyring_id: await currentKeyringId(h), recovery_id: rid, device: d, challenge, signature: mlSign(h.sk, new Uint8Array(Buffer.from(challenge, 'base64url'))) };
    expect(await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: old as never })).toMatchObject({ ok: false, statusCode: 401 });
    const asOther = { new_encrypted_keyring_blob: blob(), expected_keyring_id: await currentKeyringId(h), recovery_id: rid, device: d };
    const other = await h.sign('device-add', asOther);
    expect(await handleKeyringUpdate({ pool, cardHash: h.cardHash, body: { ...asOther, ...other } as never })).toMatchObject({ ok: false, statusCode: 401 });
    // the recovery was never spent by any of those
    expect((await findRecoveryWindowById(pool, rid))!.rotation_used_at).toBeNull();
  });

  it('notifies every channel, and returns a session for the device it keeps', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels: { ...channels, webhook: 'https://hooks.example.com/w' } }] });
    const { auth, device } = freshDevice();
    const r = await rotate(h, { recovery_id: await releasedRecovery(pool, h, 0, auth), device });
    if (!r.ok) throw new Error(r.statusMessage);
    expect(new Set((await h.jobs('service_secret_rotated')).map((j) => j.channel))).toEqual(new Set(['email', 'sms', 'webhook']));
    expect(r.session_token).toBeTruthy();
    // the session is the kept device's, and it can finalize its own wrapper
    const kept = await pool.query(`SELECT id FROM holder_devices WHERE webauthn_credential_id = $1`, [auth.credentialId]);
    const fin = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      authorizationHeader: `Bearer ${r.session_token}`,
      body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), rotate_service_secret: false, device: { webauthn_credential_id: auth.credentialId, device_wrapper: wrapper() } })) as never,
    });
    expect(fin.ok).toBe(true);
    expect(kept.rows).toHaveLength(1);
    // Review 2 (H2): a rotation without a device is refused, and changes and announces nothing.
    const before = (await h.jobs('service_secret_rotated')).length;
    const unbound = await releasedRecovery(pool, h);
    expect(await rotate(h, { recovery_id: unbound })).toMatchObject({ ok: false, statusCode: 400 });
    expect((await h.jobs('service_secret_rotated')).length).toBe(before);
    expect((await findRecoveryWindowById(pool, unbound))!.rotation_used_at).toBeNull();
  });

  it('rotate_service_secret:false refuses a recovery_id; a keyring-only update (no device) needs a device session (review 2, H4)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    expect(await rotate(h, { rotate_service_secret: false, recovery_id: await releasedRecovery(pool, h) })).toMatchObject({ ok: false, statusCode: 400 });
    const onlyKeyring = async (authorizationHeader?: string) =>
      handleKeyringUpdate({
        pool,
        cardHash: h.cardHash,
        ...(authorizationHeader ? { authorizationHeader } : {}),
        body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), rotate_service_secret: false })) as never,
      });
    expect(await onlyKeyring()).toMatchObject({ ok: false, statusCode: 401 });
    expect((await onlyKeyring(h.bearer(0))).ok).toBe(true);
    expect(await rotate(h, { rotate_service_secret: 'no' })).toMatchObject({ ok: false, statusCode: 400 });
  });
});

describe('POST backups: immediate only during initial setup, otherwise a 72-hour delayed security action', () => {
  const regBody = (auth: FakeAuthenticator | null, over: object = {}) => ({
    type: 'yubikey' as const,
    wrapped_blob: 'wrapped',
    keyring_id: 'kr',
    notification_channels: { email: 'new-factor@example.com' },
    cancellation_pubkey: 'pk',
    ...(auth ? { cancel_credential: { webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose } } : {}),
    ...over,
  });

  it('the setup session of a one-device account registers at once', async () => {
    const h = await makeHolder(pool);
    const a = new FakeAuthenticator();
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: regBody(a) });
    expect(r).toMatchObject({ ok: true, status: 'active' });
    if (!r.ok) return;
    expect(await findBackupRegistrationById(pool, r.backup_id)).not.toBeNull();
    // a second initial-setup backup (synced passkey + YubiKey in one setup) is immediate too
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: regBody(new FakeAuthenticator()) })).toMatchObject({ ok: true, status: 'active' });
  });

  it('once a second device has existed (even if removed), the setup session no longer registers at once', async () => {
    const h = await makeHolder(pool);
    const extra = await insertDevice(pool, { holderId: h.holderId, credentialId: new FakeAuthenticator().credentialId, publicKey: 'pk', deviceWrapper: null, description: 'x', addedViaTransferId: null });
    await pool.query(`UPDATE holder_devices SET status = 'removed' WHERE id = $1`, [extra.id]);
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: regBody(null) })).toMatchObject({ ok: false, statusCode: 400 });
  });

  it('after setup: needs the primary key over the whole body, waits 72 hours, tells only the existing channels, and the factor does nothing until then', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const a = new FakeAuthenticator();
    const body = regBody(a);
    // no signature, a signature over a different body, or another purpose: refused
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body })).toMatchObject({ ok: false, statusCode: 400 });
    const s1 = await h.sign('backup-add', { ...body, notification_channels: { email: 'other@example.com' } });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...body, ...s1 } })).toMatchObject({ ok: false, statusCode: 401 });
    const s2 = await h.sign('backup-removal', body);
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...body, ...s2 } })).toMatchObject({ ok: false, statusCode: 401 });
    // a suspended device's session: refused
    await pool.query(`UPDATE holder_devices SET status = 'suspended' WHERE id = $1`, [h.devices[1]!.id]);
    const s3 = await h.sign('backup-add', body);
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: { ...body, ...s3 } })).toMatchObject({ ok: false, statusCode: 403 });

    const s = await h.sign('backup-add', body);
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(0), body: { ...body, ...s } });
    if (!r.ok || r.status !== 'pending') throw new Error(JSON.stringify(r));
    expect(new Date(r.execute_at).getTime() - Date.now()).toBeGreaterThan(72 * HOUR - 60_000);
    expect(await findBackupRegistrationById(pool, r.backup_id)).toBeNull();
    const pendingJobs = await h.jobs('security_action_pending');
    expect(pendingJobs.some((j) => j.to === channels.email)).toBe(true);
    expect(pendingJobs.some((j) => j.to === 'new-factor@example.com')).toBe(false);
    const c = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[0]!.id, 'restore') });
    expect(c.ok && c.allowed_credentials).not.toContain(a.credentialId);

    // it executes after 72 hours: now it exists, with the promised id, and acts as a factor
    await elapseAction(pool, r.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect((await findBackupRegistrationById(pool, r.backup_id))!.cancel_credential).toEqual({ webauthn_credential_id: a.credentialId, webauthn_public_key: a.publicKeyCose });
    const c2 = await handleSecurityChallenge({ pool, cardHash: h.cardHash, body: forDevice(h.devices[0]!.id, 'restore') });
    expect(c2.ok && c2.allowed_credentials).toContain(a.credentialId);
    const executed = await h.jobs('security_action_executed');
    expect(executed.some((j) => j.to === channels.email)).toBe(true);
    expect(executed.some((j) => j.to === 'new-factor@example.com')).toBe(true);
  });

  it('a pending backup add is cancellable like a device add: by the primary key from any device, or by an existing backup factor', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const add = async () => {
      const body = regBody(new FakeAuthenticator());
      const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: { ...body, ...(await h.sign('backup-add', body)) } });
      if (!r.ok || r.status !== 'pending') throw new Error('expected pending');
      return r;
    };
    const a = await add();
    const s = await h.sign('security-action-cancel', { security_action_id: a.security_action_id });
    expect(await handleSecurityActionCancel({ pool, actionId: a.security_action_id, authorizationHeader: h.bearer(0), body: s })).toMatchObject({ ok: true, status: 'cancelled' });
    const b = await add();
    const { challenge, assertion } = await h.backupAssertion(0, forAction(b.security_action_id));
    expect(await handleSecurityActionCancel({ pool, actionId: b.security_action_id, body: { challenge, assertion } })).toMatchObject({ ok: true });
    for (const x of [a, b]) await elapseAction(pool, x.security_action_id).catch(() => {});
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE holder_id = $1`, [h.holderId]);
    await executeDueActions(pool, h.holderId);
    expect(await findBackupRegistrationById(pool, a.backup_id)).toBeNull();
    expect(await findBackupRegistrationById(pool, b.backup_id)).toBeNull();
    expect((await h.jobs('security_action_cancelled')).length).toBeGreaterThan(0);
  });
});

describe('backup-factor reversal and restore name their action', () => {
  async function addedByTransfer(h: Holder, idx: number) {
    const t = await handleTransferCreate({ pool, ip: `t-${crypto.randomUUID()}`, body: { target_entry: { x: 1 } } });
    if (!t.ok) throw new Error(t.statusMessage);
    await pool.query(`UPDATE holder_devices SET added_via_transfer_id = $2, added_at = now() - interval '1 day' WHERE id = $1`, [h.devices[idx]!.id, t.transfer_id]);
  }
  async function removeOther(h: Holder, actor: number, target: number) {
    const removal = { card_hash: h.cardHash, device_id: h.devices[target]!.id, reason: 'not_mine', signed_at: iso() };
    return handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[target]!.id, authorizationHeader: h.bearer(actor), body: { ...(await h.sign('device-removal', removal)), removal } });
  }

  it('a device added in the last 7 days can be reversed even while it is suspended; its pending removal is cancelled and nothing else changes', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    await addedByTransfer(h, 1);
    expect((await removeOther(h, 0, 1)).ok).toBe(true);
    expect((await findDeviceById(pool, h.devices[1]!.id))!.status).toBe('suspended');
    const { challenge, assertion } = await h.backupAssertion(0, forDevice(h.devices[1]!.id, 'reverse'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { challenge, assertion, action: 'reverse' } })).toMatchObject({ ok: true, status: 'removed' });
    expect((await findDeviceById(pool, h.devices[1]!.id))!.status).toBe('removed');
    expect(await findPendingActionForRef(pool, h.holderId, 'device_removal_final', h.devices[1]!.id)).toBeNull();
    // the device that removed it is NOT suspended (a reversal is not a restore)
    expect((await findDeviceById(pool, h.devices[0]!.id))!.status).toBe('active');
    expect((await h.jobs('device_add_reversed')).length).toBeGreaterThan(0);
  });

  it('a challenge issued to restore cannot reverse (and the reverse body cannot ride a restore challenge), nor the other way round', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    await addedByTransfer(h, 1);
    expect((await removeOther(h, 0, 1)).ok).toBe(true);
    const r1 = await h.backupAssertion(0, forDevice(h.devices[1]!.id, 'restore'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { ...r1, action: 'reverse' } })).toMatchObject({ ok: false, statusCode: 401 });
    const r2 = await h.backupAssertion(0, forDevice(h.devices[1]!.id, 'reverse'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { ...r2, action: 'restore' } })).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findDeviceById(pool, h.devices[1]!.id))!.status).toBe('suspended');
    const r3 = await h.backupAssertion(0, forDevice(h.devices[1]!.id, 'restore'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: r3 as never })).toMatchObject({ ok: false, statusCode: 400 });
    // restoring (named) works, and suspends the issuer (OQ-DEVICE-4)
    const r4 = await h.backupAssertion(0, forDevice(h.devices[1]!.id, 'restore'));
    expect(await handleDeviceDelete({ pool, cardHash: h.cardHash, deviceId: h.devices[1]!.id, authorizationHeader: undefined, body: { ...r4, action: 'restore' } })).toMatchObject({ ok: true, status: 'active' });
    expect((await findDeviceById(pool, h.devices[0]!.id))!.status).toBe('suspended');
  });
});

describe('security-challenge through the OHTTP router is not limited (review 2, H3: replaces the per-IP limit)', () => {
  it('one IP (the relay) gets a challenge every time, well past the old 10 per hour', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const ip = `203.0.113.${Math.floor(Math.random() * 250)}:${crypto.randomUUID()}`;
    const call = (from: string) =>
      dispatch({ method: 'POST', path: `/accounts/${h.cardHash}/security-challenge`, body: enc({ kind: 'device', target_id: h.devices[0]!.id, action: 'restore' }) } as never, { pool, ip: from });
    for (let i = 0; i < 30; i++) expect((await call(ip)).status).toBe(200);
  });
});

describe('migration 1772401600000: recoveries released before rotation_used_at existed are spent', () => {
  const migration = createRequire(import.meta.url)('../server/db/migrations/1772401600000_spent-released-recoveries.cjs') as {
    up: (pgm: { sql: (q: string) => void }) => void;
  };

  it('backfills released rows (released_at, else now()) so they cannot authorize a rotation; approved-pending and spent rows are untouched', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }, { type: 'yubikey', channels }] });
    // Every window was started by the same device, so only the backfill decides which can still be spent.
    const starter = new FakeAuthenticator();
    const released = await releasedRecovery(pool, h, 0, starter);
    await pool.query(`UPDATE recovery_windows SET released_at = now() - interval '5 days' WHERE id = $1`, [released]);
    const releasedNoTime = await releasedRecovery(pool, h, 1, starter);
    await pool.query(`UPDATE recovery_windows SET released_at = NULL WHERE id = $1`, [releasedNoTime]);
    const approved = await createRecoveryWindow(pool, h.backups[0]!.id, { credentialId: starter.credentialId, publicKey: starter.publicKeyCose });
    await pool.query(`UPDATE recovery_windows SET approved_at = now() WHERE id = $1`, [approved.id]);
    const spentAt = new Date(Date.now() - 10 * HOUR);
    const alreadySpent = await releasedRecovery(pool, h, 0, starter);
    await pool.query(`UPDATE recovery_windows SET rotation_used_at = $2 WHERE id = $1`, [alreadySpent, spentAt]);

    const statements: string[] = [];
    migration.up({ sql: (q) => statements.push(q) });
    expect(statements).toHaveLength(1);

    // Run the backfill in a transaction that is rolled back, so the shared
    // test database (and test files running in parallel) never see it.
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(statements[0]!);
      const get = async (id: string) =>
        (await client.query<{ rotation_used_at: Date | null; released_at: Date | null }>(
          'SELECT rotation_used_at, released_at FROM recovery_windows WHERE id = $1',
          [id]
        )).rows[0]!;
      const r1 = await get(released);
      expect(r1.rotation_used_at?.getTime()).toBe(r1.released_at!.getTime());
      expect((await get(releasedNoTime)).rotation_used_at).not.toBeNull();
      expect((await get(approved.id)).rotation_used_at).toBeNull();
      expect((await get(alreadySpent)).rotation_used_at?.getTime()).toBe(spentAt.getTime());
      // the backfilled recoveries can no longer authorize a rotation; the in-flight approved one is still
      // unspent: since review 4 (part 1) it can add its device, never rotate
      expect(await consumeRecoveryForRotation(client, released, h.holderId, starter.credentialId)).toBeNull();
      expect(await consumeRecoveryForRotation(client, releasedNoTime, h.holderId, starter.credentialId)).toBeNull();
      expect(await consumeRecoveryForRotation(client, approved.id, h.holderId, starter.credentialId)).toBeNull();
      expect(await consumeRecoveryForDeviceAdd(client, approved.id, h.holderId, { credentialId: starter.credentialId, publicKey: starter.publicKeyCose })).not.toBeNull();
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
    expect((await findRecoveryWindowById(pool, released))!.rotation_used_at).toBeNull();
  });
});

describe('PUT keyring: the new service_secret leaves no unzeroed copy behind (review 2 L4)', () => {
  it('the buffer handed to encryptSecret is the one zeroed after the response is built', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const seen: Buffer[] = [];
    const secrets = getSecretsService();
    const encrypt = secrets.encryptSecret.bind(secrets);
    const spy = vi.spyOn(secrets, 'encryptSecret').mockImplementation(async (plaintext: Buffer) => {
      seen.push(plaintext);
      expect(plaintext.some((b) => b !== 0)).toBe(true); // a real secret while it is being encrypted
      return encrypt(plaintext);
    });
    try {
      const fd = freshDevice();
      const r = await rotate(h, { recovery_id: await releasedRecovery(pool, h, 0, fd.auth), device: fd.device });
      if (!r.ok) throw new Error(r.statusMessage);
      expect(seen).toHaveLength(1);
      expect(seen[0]!.length).toBe(32);
      expect(seen[0]!.every((b) => b === 0)).toBe(true);
      // the response still carries the secret (encoded before the wipe), and the service stored it
      const sent = Buffer.from((r as unknown as { service_secret: string }).service_secret, 'base64url');
      expect(sent.length).toBe(32);
      const row = (await findAccountByCardHash(pool, h.cardHash))!;
      expect(Buffer.compare(await secrets.decryptSecret(row.service_secret_enc, row.service_secret_dek_enc), sent)).toBe(0);
    } finally {
      spy.mockRestore();
    }
  });
});

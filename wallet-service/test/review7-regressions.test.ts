/**
 * Regression tests for the seventh 1.10 review's spec change (approved by
 * David, 2026-12-14):
 *
 *  X1. Only the primary card key together with the session of an active
 *      device cancels a pending `backup_removal`. No backup factor (synced
 *      passkey, YubiKey or paper) cancels any backup's removal. The reviewer's
 *      scratch exploit, two synced passkeys a thief holds each cancelling the
 *      other's removal, is here, now refused.
 *  X2. A `cancel_credential` whose webauthn_credential_id is already on a live
 *      backup registration of the same account, or on its pending
 *      `backup_add`, is refused with 409 on both registration paths; a
 *      delayed `backup_add` whose credential became live meanwhile fails when
 *      it executes; migration 1772402300000 dedupes and adds partial unique
 *      indexes.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool, type PoolClient } from 'pg';
import { createRequire } from 'node:module';
import { randomUUID } from 'node:crypto';
import {
  BACKUP_REMOVAL_CANCEL_REFUSED,
  handleBackupRemove,
  handleNotificationChannelsChange,
  handleSecurityActionCancel,
} from '../src/routes/devices.js';
import { CANCEL_CREDENTIAL_TAKEN_MESSAGE, handleCreateBackup, type CreateBackupBody } from '../src/routes/create-backup.js';
import { dispatch } from '../src/ohttp-router.js';
import { CANCEL_CREDENTIAL_TAKEN_FAILURE, executeDueActions } from '../src/security/execute.js';
import { signedBodyPayload } from '../src/auth/signed-action.js';
import { createBackupRegistration, findBackupRegistrationById } from '../server/db/backups.js';
import { findSecurityAction } from '../server/db/security-actions.js';
import { DATABASE_URL, FakeAuthenticator, elapseAction, forAction, makeHolder, type Holder } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const channels = { email: 'h@example.com' };

async function requestBackupRemoval(h: Holder, backupIdx: number, actor: number): Promise<string> {
  const backupId = h.backups[backupIdx]!.id;
  const r = await handleBackupRemove({
    pool,
    cardHash: h.cardHash,
    backupId,
    authorizationHeader: h.bearer(actor),
    body: await h.sign('backup-removal', { card_hash: h.cardHash, backup_id: backupId }),
  });
  if (!r.ok) throw new Error(r.statusMessage);
  return r.security_action_id;
}

const keyCancel = async (h: Holder, id: string, authorizationHeader: string | undefined) =>
  handleSecurityActionCancel({ pool, actionId: id, authorizationHeader, body: await h.sign('security-action-cancel', { security_action_id: id }) });

const backupCancel = async (h: Holder, backupIdx: number, id: string) =>
  handleSecurityActionCancel({ pool, actionId: id, body: await h.backupAssertion(backupIdx, forAction(id)) });

async function removeDevice(id: string): Promise<void> {
  await pool.query("UPDATE holder_devices SET status = 'removed', removed_at = now(), device_wrapper = NULL WHERE id = $1", [id]);
}

// ===========================================================================

describe('X1: only the primary card key with an active device session cancels a backup removal', () => {
  it("the reviewer's exploit: two synced passkeys cannot cancel each other's removal; both removals execute", async () => {
    const h = await makeHolder(pool, {
      extraDevices: 1,
      backups: [{ type: 'synced_passkey', channels }, { type: 'synced_passkey', channels }, { type: 'yubikey', channels }],
    });
    const a = await requestBackupRemoval(h, 0, 0);
    const b = await requestBackupRemoval(h, 1, 0);
    const r1 = await backupCancel(h, 1, a);
    const r2 = await backupCancel(h, 0, b);
    expect(r1).toEqual({ ok: false, statusCode: 403, statusMessage: BACKUP_REMOVAL_CANCEL_REFUSED });
    expect(r2).toEqual({ ok: false, statusCode: 403, statusMessage: BACKUP_REMOVAL_CANCEL_REFUSED });
    expect((await findSecurityAction(pool, a))!.status).toBe('pending');
    expect((await findSecurityAction(pool, b))!.status).toBe('pending');

    await elapseAction(pool, a);
    await elapseAction(pool, b);
    expect(await executeDueActions(pool, h.holderId)).toBe(2);
    expect(await findBackupRegistrationById(pool, h.backups[0]!.id)).toBeNull();
    expect(await findBackupRegistrationById(pool, h.backups[1]!.id)).toBeNull();
    expect(await findBackupRegistrationById(pool, h.backups[2]!.id)).not.toBeNull();
  });

  it("no backup factor cancels any backup's removal: not the YubiKey, not the synced passkey, not its own", async () => {
    const h = await makeHolder(pool, {
      extraDevices: 1,
      backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }, { type: 'paper', channels }],
    });
    const passkeyRemoval = await requestBackupRemoval(h, 0, 1);
    const yubikeyRemoval = await requestBackupRemoval(h, 1, 1);
    const paperRemoval = await requestBackupRemoval(h, 2, 1);
    for (const [factor, action] of [
      [1, passkeyRemoval],
      [0, passkeyRemoval],
      [0, yubikeyRemoval],
      [1, yubikeyRemoval],
      [0, paperRemoval],
      [1, paperRemoval],
    ] as const) {
      expect(await backupCancel(h, factor, action)).toMatchObject({ ok: false, statusCode: 403 });
      expect((await findSecurityAction(pool, action))!.status).toBe('pending');
    }
    // A paper backup has no WebAuthn credential: it has no assertion to offer at all.
    expect(h.backups[2]!.auth).toBeNull();
  });

  it('a backup factor is refused before the status is answered: a cancelled removal is still 403 to it, never 200', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const id = await requestBackupRemoval(h, 0, 0);
    expect(await keyCancel(h, id, h.bearer(0))).toMatchObject({ ok: true, status: 'cancelled' });
    expect(await backupCancel(h, 1, id)).toMatchObject({ ok: false, statusCode: 403 });
    expect((await findSecurityAction(pool, id))!.cancelled_by).toBe('primary_card_key');
  });

  it('the holder (primary card key plus an active device session) cancels a removal; without the session, or from a removed device, it is 401', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const id = await requestBackupRemoval(h, 1, 0);
    expect(await keyCancel(h, id, undefined)).toMatchObject({ ok: false, statusCode: 401 });
    await removeDevice(h.devices[1]!.id);
    expect(await keyCancel(h, id, h.bearer(1))).toMatchObject({ ok: false, statusCode: 401 });
    expect((await findSecurityAction(pool, id))!.status).toBe('pending');

    expect(await keyCancel(h, id, h.bearer(0))).toEqual({ ok: true, security_action_id: id, status: 'cancelled' });
    const row = (await findSecurityAction(pool, id))!;
    expect(row).toMatchObject({ status: 'cancelled', cancelled_by: 'primary_card_key' });
    // The backup stays.
    await elapseAction(pool, id);
    await executeDueActions(pool, h.holderId);
    expect(await findBackupRegistrationById(pool, h.backups[1]!.id)).not.toBeNull();
  });

  it('through the OHTTP router a backup factor is refused (403) and the holder with a session cancels (200)', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'synced_passkey', channels }] });
    const id = await requestBackupRemoval(h, 0, 1);
    const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const path = `/security-actions/${id}/cancel`;
    const byOther = await dispatch({ method: 'POST', path, body: enc(await h.backupAssertion(1, forAction(id))) } as never, { pool, ip: '10.77.0.1' });
    expect(byOther.status).toBe(403);
    expect((await findSecurityAction(pool, id))!.status).toBe('pending');
    const sig = await h.sign('security-action-cancel', { security_action_id: id });
    const byHolder = await dispatch({ method: 'POST', path, headers: { authorization: h.bearer(0) }, body: enc(sig) } as never, { pool, ip: '10.77.0.1' });
    expect(byHolder.status).toBe(200);
    expect((await findSecurityAction(pool, id))!.status).toBe('cancelled');
  });

  it('a backup factor still cancels the other kinds: a channel change and a backup add', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const backupId = h.backups[0]!.id;
    const notification_channels = { email: 'new@example.com' };
    const ch = await handleNotificationChannelsChange({
      pool,
      cardHash: h.cardHash,
      backupId,
      authorizationHeader: h.bearer(1),
      body: { notification_channels, ...(await h.sign('notification-channels-change', { card_hash: h.cardHash, backup_id: backupId, notification_channels })) },
    });
    if (!ch.ok) throw new Error(ch.statusMessage);
    expect(await backupCancel(h, 0, ch.security_action_id)).toMatchObject({ ok: true, status: 'cancelled' });

    const add = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(new FakeAuthenticator())) });
    if (!add.ok || add.status !== 'pending') throw new Error(JSON.stringify(add));
    expect(await backupCancel(h, 1, add.security_action_id)).toMatchObject({ ok: true, status: 'cancelled' });
  });
});

// ===========================================================================

const yubikeyBody = (auth: FakeAuthenticator, over: object = {}): CreateBackupBody =>
  ({
    type: 'yubikey',
    wrapped_blob: `wrapped-${randomUUID()}`,
    keyring_id: 'kr',
    notification_channels: { email: 'new-factor@example.com' },
    cancellation_pubkey: 'pk',
    cancel_credential: { webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose },
    ...over,
  }) as CreateBackupBody;

/** A synced-passkey body reusing backup `i`'s own cancel credential. */
const reusing = (h: Holder, i: number, over: object = {}): CreateBackupBody =>
  ({ ...yubikeyBody(h.backups[i]!.auth!, over), type: 'synced_passkey' }) as CreateBackupBody;

async function signed(h: Holder, body: CreateBackupBody): Promise<CreateBackupBody> {
  return { ...body, ...(await h.sign('backup-add', signedBodyPayload(body as Record<string, unknown>))) };
}

const taken = { ok: false, statusCode: 409, statusMessage: CANCEL_CREDENTIAL_TAKEN_MESSAGE };

async function pendingAddsOf(holderId: string) {
  const { rows } = await pool.query<{ id: string; status: string }>(
    `SELECT id, status FROM pending_security_actions WHERE holder_id = $1 AND kind = 'backup_add' AND status = 'pending'`,
    [holderId]
  );
  return rows;
}

describe('X2: a cancel credential is unique per account', () => {
  it('setup path: a credential already on a live registration of the account is 409, and nothing is registered', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }] });
    const before = (await pool.query('SELECT count(*)::int AS n FROM backup_registrations WHERE holder_id = $1', [h.holderId])).rows[0].n;
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: reusing(h, 0) })).toEqual(taken);
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: reusing(h, 0, { backup_id: randomUUID() }) })).toEqual(taken);
    const after = (await pool.query('SELECT count(*)::int AS n FROM backup_registrations WHERE holder_id = $1', [h.holderId])).rows[0].n;
    expect(after).toBe(before);
  });

  it('delayed path: a credential on a live registration, or on a pending backup_add, is 409 and queues nothing', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, reusing(h, 0)) })).toEqual(taken);
    expect(await pendingAddsOf(h.holderId)).toHaveLength(0);

    const fresh = new FakeAuthenticator();
    const first = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(fresh)) });
    expect(first).toMatchObject({ ok: true, status: 'pending' });
    // Another body (another blob), the same credential: refused while the first add is pending.
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(fresh)) })).toEqual(taken);
    expect(await pendingAddsOf(h.holderId)).toHaveLength(1);
  });

  it('concurrent delayed adds with one credential queue exactly one; the others get 409', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const auth = new FakeAuthenticator();
    const bodies = await Promise.all([0, 1, 2, 3].map(() => signed(h, yubikeyBody(auth))));
    const rs = await Promise.all(bodies.map((body) => handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body })));
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
    expect(rs.filter((r) => !r.ok)).toEqual([taken, taken, taken]);
    expect(await pendingAddsOf(h.holderId)).toHaveLength(1);
  });

  it("an identical retry under a chosen backup_id still gets its original success, not the credential's 409", async () => {
    const setup = await makeHolder(pool);
    const body = yubikeyBody(new FakeAuthenticator(), { backup_id: randomUUID() });
    const r1 = await handleCreateBackup({ pool, cardHash: setup.cardHash, authorizationHeader: setup.setupBearer(0), body });
    expect(r1).toMatchObject({ ok: true, status: 'active' });
    expect(await handleCreateBackup({ pool, cardHash: setup.cardHash, authorizationHeader: setup.setupBearer(0), body })).toEqual(r1);

    const h = await makeHolder(pool, { extraDevices: 1 });
    const delayed = await signed(h, yubikeyBody(new FakeAuthenticator(), { backup_id: randomUUID() }));
    const d1 = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: delayed });
    expect(d1).toMatchObject({ ok: true, status: 'pending' });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: delayed })).toEqual(d1);
  });

  it("another account may use the same credential; a removed backup's or a cancelled add's credential is free again", async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }, { type: 'yubikey', channels }] });
    const other = await makeHolder(pool);
    expect(await handleCreateBackup({ pool, cardHash: other.cardHash, authorizationHeader: other.setupBearer(0), body: reusing(h, 0) })).toMatchObject({
      ok: true,
      status: 'active',
    });

    // The removed backup's credential.
    const rm = await requestBackupRemoval(h, 0, 0);
    await elapseAction(pool, rm);
    await executeDueActions(pool, h.holderId);
    expect(await findBackupRegistrationById(pool, h.backups[0]!.id)).toBeNull();
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, reusing(h, 0)) })).toMatchObject({
      ok: true,
      status: 'pending',
    });

    // A cancelled add's credential.
    const auth = new FakeAuthenticator();
    const add = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(auth)) });
    if (!add.ok || add.status !== 'pending') throw new Error(JSON.stringify(add));
    expect(await keyCancel(h, add.security_action_id, h.bearer(0))).toMatchObject({ ok: true });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(auth)) })).toMatchObject({
      ok: true,
      status: 'pending',
    });
  });

  it('a delayed backup_add whose credential became a live registration meanwhile is marked failed when due, and registers nothing', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const auth = new FakeAuthenticator();
    const add = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(auth)) });
    if (!add.ok || add.status !== 'pending') throw new Error(JSON.stringify(add));
    // A registration with the same credential, written past the request path
    // (as one queued before this rule could be).
    await createBackupRegistration(pool, {
      holderId: h.holderId,
      type: 'yubikey',
      wrappedBlob: 'w',
      keyringId: 'kr',
      notificationChannels: channels,
      cancellationPubkey: 'pk',
      cancelCredential: { webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose },
    });
    await elapseAction(pool, add.security_action_id);
    expect(await executeDueActions(pool, h.holderId)).toBe(0);
    const row = (await pool.query('SELECT status, failure_reason FROM pending_security_actions WHERE id = $1', [add.security_action_id])).rows[0];
    expect(row).toEqual({ status: 'failed', failure_reason: CANCEL_CREDENTIAL_TAKEN_FAILURE });
    expect(await findBackupRegistrationById(pool, add.backup_id)).toBeNull();
  });

  it('the database refuses a second live registration, or a second pending backup_add, with one credential in one account', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'synced_passkey', channels }] });
    const cred = { webauthn_credential_id: h.backups[0]!.auth!.credentialId, webauthn_public_key: h.backups[0]!.auth!.publicKeyCose };
    const reg = { holderId: h.holderId, type: 'yubikey' as const, wrappedBlob: 'w', keyringId: 'kr', notificationChannels: channels, cancellationPubkey: 'pk' };
    await expect(createBackupRegistration(pool, { ...reg, cancelCredential: cred })).rejects.toMatchObject({
      code: '23505',
      constraint: 'backup_registrations_cancel_credential_key',
    });
    const insertAdd = () =>
      pool.query(
        `INSERT INTO pending_security_actions (holder_id, kind, ref, payload, execute_at)
         VALUES ($1, 'backup_add', $2, $3, now() + interval '1 hour')`,
        [h.holderId, randomUUID(), JSON.stringify({ backup: { type: 'yubikey', cancel_credential: { webauthn_credential_id: 'c2FtZQ', webauthn_public_key: 'a2V5' } } })]
      );
    await insertAdd();
    await expect(insertAdd()).rejects.toMatchObject({ code: '23505', constraint: 'pending_security_actions_backup_add_cancel_credential_key' });
  });
});

// ===========================================================================

describe('X2: migration 1772402300000', () => {
  const migration = createRequire(import.meta.url)('../server/db/migrations/1772402300000_cancel-credential-unique.cjs') as {
    REGISTRATION_DEDUPE_SQL: string;
    PENDING_DEDUPE_SQL: string;
    REGISTRATION_INDEX: string;
    PENDING_INDEX: string;
    REGISTRATION_INDEX_SQL: string;
    PENDING_INDEX_SQL: string;
    up: (pgm: { sql: (q: string) => void }) => void;
  };

  it('dedupes registrations, then pending adds, then adds both partial unique indexes', () => {
    const statements: string[] = [];
    migration.up({ sql: (q) => statements.push(q) });
    expect(statements).toEqual([migration.REGISTRATION_DEDUPE_SQL, migration.PENDING_DEDUPE_SQL, migration.REGISTRATION_INDEX_SQL, migration.PENDING_INDEX_SQL]);
    expect(migration.REGISTRATION_INDEX_SQL).toContain('WHERE removed_at IS NULL');
    expect(migration.PENDING_INDEX_SQL).toContain("WHERE kind = 'backup_add' AND status = 'pending'");
  });

  it('the dedupe keeps the oldest registration of a credential, flags the newer, and cancels adds that duplicate a registration or an older add', async () => {
    const h = await makeHolder(pool);
    const other = await makeHolder(pool);
    const client: PoolClient = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`DROP INDEX ${migration.REGISTRATION_INDEX}`);
      await client.query(`DROP INDEX ${migration.PENDING_INDEX}`);
      const cred = (id: string) => JSON.stringify({ webauthn_credential_id: id, webauthn_public_key: 'a2V5' });
      const reg = async (holderId: string, credId: string, createdAgo: string, removed = false) =>
        (
          await client.query<{ id: string }>(
            `INSERT INTO backup_registrations (holder_id, type, wrapped_blob, keyring_id, notification_channels, cancellation_pubkey, cancel_credential, created_at, removed_at)
             VALUES ($1, 'synced_passkey', 'w', 'kr', '{"email":"x@example.com"}'::jsonb, 'pk', $2::jsonb, now() - $3::interval, CASE WHEN $4 THEN now() END) RETURNING id`,
            [holderId, cred(credId), createdAgo, removed]
          )
        ).rows[0]!.id;
      const add = async (holderId: string, credId: string, createdAgo: string) =>
        (
          await client.query<{ id: string }>(
            `INSERT INTO pending_security_actions (holder_id, kind, ref, payload, execute_at, created_at)
             VALUES ($1, 'backup_add', $2, $3::jsonb, now() + interval '1 hour', now() - $4::interval) RETURNING id`,
            [holderId, randomUUID(), JSON.stringify({ backup: { type: 'yubikey', cancel_credential: JSON.parse(cred(credId)) } }), createdAgo]
          )
        ).rows[0]!.id;

      const oldest = await reg(h.holderId, 'QQ', '3 hours');
      const newer = await reg(h.holderId, 'QQ', '2 hours');
      const removedDup = await reg(h.holderId, 'QQ', '1 hour', true);
      const otherAccount = await reg(other.holderId, 'QQ', '1 hour');
      const addDupOfReg = await add(h.holderId, 'QQ', '5 minutes');
      const addFirst = await add(h.holderId, 'Qg', '4 minutes');
      const addSecond = await add(h.holderId, 'Qg', '3 minutes');
      const addOtherAccount = await add(other.holderId, 'Qg', '2 minutes');

      await client.query(migration.REGISTRATION_DEDUPE_SQL);
      await client.query(migration.PENDING_DEDUPE_SQL);
      const regs = await client.query<{ id: string; has_cred: boolean; needs_reregistration: boolean }>(
        'SELECT id, cancel_credential IS NOT NULL AS has_cred, needs_reregistration FROM backup_registrations WHERE id = ANY($1::uuid[])',
        [[oldest, newer, removedDup, otherAccount]]
      );
      const byId = new Map(regs.rows.map((r) => [r.id, r]));
      expect(byId.get(oldest)).toMatchObject({ has_cred: true, needs_reregistration: false });
      expect(byId.get(newer)).toMatchObject({ has_cred: false, needs_reregistration: true });
      expect(byId.get(removedDup)).toMatchObject({ has_cred: true, needs_reregistration: false });
      expect(byId.get(otherAccount)).toMatchObject({ has_cred: true, needs_reregistration: false });

      const acts = await client.query<{ id: string; status: string; cancelled_by: string | null }>(
        'SELECT id, status, cancelled_by FROM pending_security_actions WHERE id = ANY($1::uuid[])',
        [[addDupOfReg, addFirst, addSecond, addOtherAccount]]
      );
      const act = new Map(acts.rows.map((r) => [r.id, r]));
      expect(act.get(addDupOfReg)).toMatchObject({ status: 'cancelled', cancelled_by: 'duplicate_cancel_credential' });
      expect(act.get(addFirst)).toMatchObject({ status: 'pending' });
      expect(act.get(addSecond)).toMatchObject({ status: 'cancelled', cancelled_by: 'duplicate_cancel_credential' });
      expect(act.get(addOtherAccount)).toMatchObject({ status: 'pending' });

      // The indexes now build over what is left.
      await client.query(migration.REGISTRATION_INDEX_SQL);
      await client.query(migration.PENDING_INDEX_SQL);
    } finally {
      await client.query('ROLLBACK').catch(() => {});
      client.release();
    }
  });
});

/**
 * Regression tests for the fourth 1.10 review's code-only findings:
 *  M1. a `service_secret` rotation voids every other open recovery window of
 *      the account, released-but-unspent ones included (wallet.md §7.3: "no
 *      other recovery stays open after the holder recovers");
 *  L2. the `recovery_initiated` notices of POST /recovery are enqueued in the
 *      new window's own transaction (outbox) and dispatched after COMMIT;
 *  L3. migration 1772401900000 voids recovery windows opened under the old
 *      no-proof rule and flags WebAuthn backups that have no cancel_credential
 *      (surfaced by GET /accounts/{card_hash}/backups/{backup_id}).
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool, type PoolClient } from 'pg';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
import { handleRecoveryRelease } from '../src/routes/recovery-actions.js';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { backupView } from '../src/routes/backup-view.js';
import { findBackupRegistrationById } from '../server/db/backups.js';
import { consumeRecoveryForRotation, createRecoveryWindow, findRecoveryWindowById } from '../server/db/recovery.js';
import { findDueJobs } from '../server/db/notification-jobs.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, releasedRecovery, signedKeyringBody } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const blob = () => randomBytes(96).toString('base64url');
const uniqueChannels = () => ({
  email: `r4-${randomBytes(6).toString('hex')}@example.com`,
  sms: `+1555${String(randomBytes(4).readUInt32BE() % 10_000_000).padStart(7, '0')}`,
});
const devBody = (a: FakeAuthenticator) => ({
  webauthn_credential_id: a.credentialId,
  webauthn_public_key: a.publicKeyCose,
  device_wrapper: randomBytes(60).toString('base64url'),
  description: 'Recovered',
});

// ===========================================================================

describe('M1: a rotation voids every other open recovery, released-but-unspent included', () => {
  it("a second released recovery does not survive the holder's rotation, cannot evict the holder, and is announced", async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels: uniqueChannels() }, { type: 'synced_passkey', channels: uniqueChannels() }] });
    const holderNew = new FakeAuthenticator();
    const thief = new FakeAuthenticator();
    const mine = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, holderNew) });
    const his = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(1, thief) });
    if (!mine.ok || !his.ok) throw new Error('recovery initiation failed');
    await pool.query("UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = ANY($1)", [[mine.recovery_id, his.recovery_id]]);
    expect((await handleRecoveryRelease({ pool, recoveryId: his.recovery_id })).ok).toBe(true);
    expect((await handleRecoveryRelease({ pool, recoveryId: mine.recovery_id })).ok).toBe(true);

    const r1 = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: mine.recovery_id, device: devBody(holderNew) })) as never,
    });
    expect(r1.ok).toBe(true);

    // The other released recovery was voided in the rotation...
    const voided = (await findRecoveryWindowById(pool, his.recovery_id))!;
    expect(voided.status).toBe('cancelled');
    expect(voided.cancelled_at).not.toBeNull();
    // ...no longer hands out the wrapped blob...
    expect(await handleRecoveryRelease({ pool, recoveryId: his.recovery_id })).toMatchObject({ ok: false, statusCode: 410 });
    // ...cannot spend a rotation, so the holder keeps their device...
    const r2 = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: his.recovery_id, device: devBody(thief) })) as never,
    });
    expect(r2).toMatchObject({ ok: false, statusCode: 403 });
    const { rows } = await pool.query('SELECT status FROM holder_devices WHERE webauthn_credential_id = $1', [holderNew.credentialId]);
    expect(rows[0].status).toBe('active');
    // ...and its cancellation went out on every channel (2 backups x email + sms).
    const notices = await pool.query(
      `SELECT 1 FROM notification_jobs WHERE holder_id = $1 AND payload->>'kind' = 'recovery_cancelled' AND payload->'details'->>'recovery_id' = $2`,
      [h.holderId, his.recovery_id]
    );
    expect(notices.rowCount).toBe(4);
  });

  it('the recovery the rotation spent, and recoveries already spent, are left as they are', async () => {
    const h = await makeHolder(pool, { backups: [{ channels: uniqueChannels() }, { type: 'yubikey', channels: uniqueChannels() }] });
    const dev = new FakeAuthenticator();
    const spentBefore = await releasedRecovery(pool, h, 1, new FakeAuthenticator());
    await pool.query('UPDATE recovery_windows SET rotation_used_at = now() WHERE id = $1', [spentBefore]);
    const mine = await releasedRecovery(pool, h, 0, dev);
    const r = await handleKeyringUpdate({
      pool,
      cardHash: h.cardHash,
      body: (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: mine, device: devBody(dev) })) as never,
    });
    expect(r.ok).toBe(true);
    const spent = (await findRecoveryWindowById(pool, mine))!;
    expect([spent.status, spent.rotation_used_at !== null]).toEqual(['released', true]);
    expect((await findRecoveryWindowById(pool, spentBefore))!.status).toBe('released');
  });
});

// ===========================================================================

describe('L2: recovery_initiated notices are enqueued in the initiation transaction (outbox)', () => {
  /**
   * A dedicated pool whose transaction clients (`await pool.connect()`) log
   * every query and can be told to fail the COMMIT that creates the recovery
   * window, or to "crash" (throw) right after it.
   */
  function instrumentedPool(mode: 'normal' | 'fail-commit' | 'crash-after-commit') {
    const p = new Pool({ connectionString: DATABASE_URL, max: 2 });
    const log: string[] = [];
    const origConnect = p.connect.bind(p) as (...a: unknown[]) => Promise<PoolClient> | undefined;
    (p as unknown as { connect: (...a: unknown[]) => unknown }).connect = (...a: unknown[]) => (a.length > 0 ? origConnect(...a) : instrument());
    const instrument = async () => {
      const c = (await origConnect())!;
      const q = c.query.bind(c) as (...a: unknown[]) => Promise<unknown>;
      const rel = c.release.bind(c);
      let opensWindow = false;
      let committed = false;
      (c as unknown as { query: (...a: unknown[]) => Promise<unknown> }).query = async (...args: unknown[]) => {
        const text = typeof args[0] === 'string' ? args[0] : String((args[0] as { text?: string }).text);
        log.push(text.trim().split(/\s+/).slice(0, 3).join(' '));
        if (text.trim().startsWith('INSERT INTO recovery_windows')) opensWindow = true;
        if (text === 'COMMIT' && opensWindow && mode === 'fail-commit') throw new Error('simulated COMMIT failure');
        const r = await q(...args);
        if (text === 'COMMIT' && opensWindow) committed = true;
        return r;
      };
      (c as unknown as { release: (e?: Error) => void }).release = (e?: Error) => {
        (c as unknown as { query: unknown }).query = q;
        (c as unknown as { release: unknown }).release = rel;
        rel(e);
        if (committed && mode === 'crash-after-commit') throw new Error('simulated crash after COMMIT');
      };
      return c;
    };
    return { p, log };
  }

  const initiatedJobs = async (backupId: string) =>
    (
      await pool.query<{ id: string; status: string; attempts: number; recovery_id: string }>(
        `SELECT j.id, j.status, j.attempts, j.recovery_id FROM notification_jobs j JOIN recovery_windows r ON r.id = j.recovery_id
         WHERE r.backup_reg_id = $1 AND j.payload->>'kind' = 'recovery_initiated'`,
        [backupId]
      )
    ).rows;

  it('the recovery_initiated jobs are inserted between BEGIN and COMMIT of the transaction that opens the window', async () => {
    const channels = uniqueChannels();
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const body = await h.recoveryBody(0, new FakeAuthenticator());
    const { p, log } = instrumentedPool('normal');
    let r;
    try {
      r = await handleRecoveryInitiate({ pool: p, cardHash: h.cardHash, body });
    } finally {
      await p.end();
    }
    expect(r).toMatchObject({ ok: true, notified_channels: ['email', 'sms'] });
    const open = log.indexOf('INSERT INTO recovery_windows');
    const begin = log.lastIndexOf('BEGIN', open);
    const commit = log.indexOf('COMMIT', open);
    expect(begin).toBeGreaterThanOrEqual(0);
    const inserts = log.map((l, i) => (l.startsWith('INSERT INTO notification_jobs') ? i : -1)).filter((i) => i >= 0);
    expect(inserts).toHaveLength(2);
    for (const i of inserts) expect(i > begin && i < commit).toBe(true);
    // Dispatched after COMMIT: no longer pending with zero attempts.
    const rows = await initiatedJobs(h.backups[0]!.id);
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row.recovery_id).toBe((r as { recovery_id: string }).recovery_id);
  });

  it('an initiation whose COMMIT fails leaves neither a window nor a notice behind', async () => {
    const channels = uniqueChannels();
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const body = await h.recoveryBody(0, new FakeAuthenticator());
    const { p } = instrumentedPool('fail-commit');
    try {
      await expect(handleRecoveryInitiate({ pool: p, cardHash: h.cardHash, body })).rejects.toThrow('simulated COMMIT failure');
    } finally {
      await p.end();
    }
    const windows = await pool.query('SELECT 1 FROM recovery_windows WHERE backup_reg_id = $1', [h.backups[0]!.id]);
    expect(windows.rowCount).toBe(0);
    const jobs = await pool.query(`SELECT 1 FROM notification_jobs WHERE payload->>'to' IN ($1, $2)`, [channels.email, channels.sms]);
    expect(jobs.rowCount).toBe(0);
  });

  it('a crash right after the COMMIT leaves the window AND its notices pending and due for the retry sweep', async () => {
    const channels = uniqueChannels();
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const body = await h.recoveryBody(0, new FakeAuthenticator());
    const { p } = instrumentedPool('crash-after-commit');
    try {
      await expect(handleRecoveryInitiate({ pool: p, cardHash: h.cardHash, body })).rejects.toThrow('simulated crash after COMMIT');
    } finally {
      await p.end();
    }
    const windows = await pool.query<{ id: string }>("SELECT id FROM recovery_windows WHERE backup_reg_id = $1 AND status = 'pending'", [
      h.backups[0]!.id,
    ]);
    expect(windows.rowCount).toBe(1);
    const rows = await initiatedJobs(h.backups[0]!.id);
    expect(rows).toHaveLength(2);
    for (const r of rows) {
      expect([r.status, r.attempts, r.recovery_id]).toEqual(['pending', 0, windows.rows[0]!.id]);
    }
    const due = new Set((await findDueJobs(pool, 100_000)).map((j) => j.id));
    for (const r of rows) expect(due.has(r.id)).toBe(true);
  });
});

// ===========================================================================

describe('migration 1772401900000: voids no-proof recovery windows, flags WebAuthn backups without a credential', () => {
  const migration = createRequire(import.meta.url)('../server/db/migrations/1772401900000_void-unproven-recoveries.cjs') as {
    up: (pgm: { sql: (q: string) => void; addColumns: (t: string, cols: Record<string, unknown>) => void }) => void;
    VOID_SQL: string;
    FLAG_SQL: string;
  };

  it('adds the flag column, then runs FLAG_SQL and VOID_SQL', () => {
    const statements: string[] = [];
    const columns: Array<[string, Record<string, unknown>]> = [];
    migration.up({ sql: (q) => statements.push(q), addColumns: (t, c) => columns.push([t, c]) });
    expect(columns).toEqual([['backup_registrations', { needs_reregistration: { type: 'boolean', notNull: true, default: false } }]]);
    expect(statements).toEqual([migration.FLAG_SQL, migration.VOID_SQL]);
  });

  it('cancels open windows initiated before the proof rule; leaves later, closed and spent ones alone', async () => {
    const h = await makeHolder(pool, { backups: [{ channels: uniqueChannels() }, { type: 'yubikey', channels: uniqueChannels() }] });
    const dev = new FakeAuthenticator();
    const device = { credentialId: dev.credentialId, publicKey: dev.publicKeyCose };
    const OLD = "'2026-01-01T00:00:00Z'";
    const at = async (id: string, set: string) => pool.query(`UPDATE recovery_windows SET ${set} WHERE id = $1`, [id]);

    const oldPending = (await createRecoveryWindow(pool, h.backups[0]!.id, device)).id;
    await at(oldPending, `initiated_at = ${OLD}`);
    const oldApproved = (await createRecoveryWindow(pool, h.backups[1]!.id, device)).id;
    await at(oldApproved, `initiated_at = ${OLD}, approved_at = ${OLD}`);
    const oldReleased = await releasedRecovery(pool, h, 0, dev);
    await at(oldReleased, `initiated_at = ${OLD}`);
    const oldSpent = await releasedRecovery(pool, h, 1, dev);
    await at(oldSpent, `initiated_at = ${OLD}, rotation_used_at = now()`);
    const oldCancelled = (await createRecoveryWindow(pool, h.backups[0]!.id, device)).id;
    await at(oldCancelled, `initiated_at = ${OLD}, status = 'cancelled', cancelled_at = ${OLD}`);
    const newPending = (await createRecoveryWindow(pool, h.backups[1]!.id, device)).id;
    const newReleased = await releasedRecovery(pool, h, 0, dev);

    // In a transaction that is rolled back: the shared test database never sees it.
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(migration.VOID_SQL);
      const get = async (id: string) =>
        (await client.query<{ status: string; cancelled_at: Date | null; rotation_used_at: Date | null }>(
          'SELECT status, cancelled_at, rotation_used_at FROM recovery_windows WHERE id = $1',
          [id]
        )).rows[0]!;
      for (const id of [oldPending, oldApproved, oldReleased]) {
        const row = await get(id);
        expect([row.status, row.cancelled_at !== null]).toEqual(['cancelled', true]);
      }
      expect((await get(oldSpent)).status).toBe('released');
      expect((await get(oldCancelled)).cancelled_at?.toISOString()).toBe('2026-01-01T00:00:00.000Z');
      expect((await get(newPending)).status).toBe('pending');
      expect((await get(newReleased)).status).toBe('released');
      // The voided windows can no longer spend a rotation; a window under the new rule still can.
      expect(await consumeRecoveryForRotation(client, oldReleased, h.holderId, dev.credentialId)).toBeNull();
      expect(await consumeRecoveryForRotation(client, oldApproved, h.holderId, dev.credentialId)).toBeNull();
      expect(await consumeRecoveryForRotation(client, newReleased, h.holderId, dev.credentialId)).not.toBeNull();
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
    expect((await findRecoveryWindowById(pool, oldPending))!.status).toBe('pending');
  });

  it('flags live synced_passkey and YubiKey backups with no cancel_credential, and GET backup returns the flag', async () => {
    const h = await makeHolder(pool, {
      backups: [
        { type: 'yubikey', cancel: false, channels: uniqueChannels() },
        { type: 'synced_passkey', cancel: false, channels: uniqueChannels() },
        { type: 'yubikey', channels: uniqueChannels() },
        { type: 'paper', channels: uniqueChannels() },
        { type: 'synced_passkey', cancel: false, channels: uniqueChannels() },
      ],
    });
    const [ykBare, spBare, ykOk, paper, removed] = h.backups.map((b) => b.id);
    await pool.query("UPDATE backup_registrations SET removed_at = now(), wrapped_blob = '' WHERE id = $1", [removed]);

    expect(backupView((await findBackupRegistrationById(pool, ykBare!))!).needs_reregistration).toBe(false);

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(migration.FLAG_SQL);
      const flag = async (id: string) =>
        (await client.query<{ needs_reregistration: boolean }>('SELECT needs_reregistration FROM backup_registrations WHERE id = $1', [id])).rows[0]!
          .needs_reregistration;
      expect(await flag(ykBare!)).toBe(true);
      expect(await flag(spBare!)).toBe(true);
      expect(await flag(ykOk!)).toBe(false);
      expect(await flag(paper!)).toBe(false);
      expect(await flag(removed!)).toBe(false);
      // What GET /accounts/{card_hash}/backups/{backup_id} answers.
      const view = backupView((await findBackupRegistrationById(client as unknown as Pool, ykBare!))!);
      expect(view).toMatchObject({ backup_id: ykBare, type: 'yubikey', needs_reregistration: true });
      expect(view).not.toHaveProperty('wrapped_blob');
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });
});

/**
 * Regression tests for the fifth 1.10 review's code-only findings:
 *  M1. a chosen backup_id is checked and inserted under a lock, a partial
 *      unique index holds one live `backup_add` per ref (migration
 *      1772402100000), and the executor applies each due action under its own
 *      savepoint: a failing action is marked `failed` and stalls nothing else;
 *  L1. the same registration sent again under its chosen backup_id (a retry
 *      after a lost response) gets the original success, not 409;
 *  L2. migration 1772402200000 flags paper `backup_add`s queued under the MAC
 *      rule, and the executor registers a flagged add flagged.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool, type PoolClient, type QueryConfig } from 'pg';
import { createRequire } from 'node:module';
import { randomUUID } from 'node:crypto';
import { handleCreateBackup, type CreateBackupBody } from '../src/routes/create-backup.js';
import { handleSecurityActionCancel } from '../src/routes/devices.js';
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
import { executeDueActions } from '../src/security/execute.js';
import { signedBodyPayload } from '../src/auth/signed-action.js';
import { findBackupRegistrationById } from '../server/db/backups.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, paperVerifierOf, type Holder } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const channels = { email: 'h@example.com' };

const yubikeyBody = (auth: FakeAuthenticator, over: object = {}): CreateBackupBody =>
  ({
    type: 'yubikey',
    wrapped_blob: 'wrapped',
    keyring_id: 'kr',
    notification_channels: { email: 'new-factor@example.com' },
    cancellation_pubkey: 'pk',
    cancel_credential: { webauthn_credential_id: auth.credentialId, webauthn_public_key: auth.publicKeyCose },
    ...over,
  }) as CreateBackupBody;

/** A signed (after-setup) backup add body: the primary key signs the body minus challenge and signature. */
async function signed(h: Holder, body: CreateBackupBody): Promise<CreateBackupBody> {
  return { ...body, ...(await h.sign('backup-add', signedBodyPayload(body as Record<string, unknown>))) };
}

async function actionsFor(ref: string) {
  const { rows } = await pool.query<{ id: string; status: string; failure_reason: string | null }>(
    `SELECT id, status, failure_reason FROM pending_security_actions WHERE kind = 'backup_add' AND ref = $1 ORDER BY created_at, id`,
    [ref]
  );
  return rows;
}

/** A `backup_add` written straight to the table, due now: one whose ref is already a registration can only fail. */
async function insertDueBackupAdd(h: Holder, ref: string, executeAgo = '1 minute'): Promise<string> {
  const reg = {
    type: 'yubikey',
    wrapped_blob: 'w',
    keyring_id: 'kr',
    notification_channels: channels,
    cancellation_pubkey: 'pk',
    cancel_credential: { webauthn_credential_id: 'Y3JlZA', webauthn_public_key: 'a2V5' },
  };
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO pending_security_actions (holder_id, kind, ref, payload, execute_at)
     VALUES ($1, 'backup_add', $2, $3, now() - $4::interval) RETURNING id`,
    [h.holderId, ref, JSON.stringify({ backup: reg }), executeAgo]
  );
  return rows[0]!.id;
}

async function queueGoodAdd(h: Holder): Promise<{ backupId: string; actionId: string }> {
  const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(new FakeAuthenticator())) });
  if (!r.ok || r.status !== 'pending') throw new Error(JSON.stringify(r));
  await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [r.security_action_id]);
  return { backupId: r.backup_id, actionId: r.security_action_id };
}

/**
 * A pool whose global claim (`holderId` null) sees only `holderIds`: the sweep
 * runs its real code path, but cannot take due actions of tests running in
 * parallel files. Fails if the claim query no longer has the shape it rewrites.
 */
function sweepScopedTo(holderIds: string[]): { pool: Pool; globalClaims: () => number } {
  let globalClaims = 0;
  const HOLDER_FILTER = '($1::uuid IS NULL OR holder_id = $1::uuid)';
  const connect = async (): Promise<PoolClient> => {
    const client = await pool.connect();
    const query = client.query.bind(client) as (text: string | QueryConfig, params?: unknown[]) => Promise<unknown>;
    const release = client.release.bind(client);
    const patched = client as unknown as { query: unknown; release: unknown };
    patched.query = (text: string | QueryConfig, params?: unknown[]) => {
      if (typeof text === 'string' && text.includes('FOR UPDATE SKIP LOCKED')) {
        if (!text.includes(HOLDER_FILTER)) throw new Error('claimDueActions changed shape; update sweepScopedTo');
        if (params?.[0] === null) {
          globalClaims++;
          return query(text.replace(HOLDER_FILTER, 'holder_id = ANY($1::uuid[])'), [holderIds]);
        }
      }
      return query(text, params);
    };
    patched.release = (err?: Error | boolean) => {
      delete patched.query;
      delete patched.release;
      release(err);
    };
    return client;
  };
  // Everything else the executor does goes to the real pool.
  const scoped = { connect, query: pool.query.bind(pool) } as unknown as Pool;
  return { pool: scoped, globalClaims: () => globalClaims };
}

// ===========================================================================

describe('M1: one live backup_add per backup_id; a failing action stalls nothing', () => {
  const migration = createRequire(import.meta.url)('../server/db/migrations/1772402100000_backup-id-unique-and-action-failures.cjs') as {
    DEDUPE_SQL: string;
    INDEX_NAME: string;
    up: (pgm: { sql: (q: string) => void; addColumns: (t: string, c: Record<string, unknown>) => void }) => void;
  };

  it('concurrent adds with one chosen backup_id queue exactly one pending action; the others get 409', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const chosen = randomUUID();
    const bodies = await Promise.all([0, 1, 2, 3].map(() => signed(h, yubikeyBody(new FakeAuthenticator(), { backup_id: chosen }))));
    const rs = await Promise.all(bodies.map((body) => handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body })));
    expect(rs.filter((r) => r.ok)).toHaveLength(1);
    expect(rs.filter((r) => !r.ok).map((r) => (r.ok ? 0 : r.statusCode))).toEqual([409, 409, 409]);
    const live = (await actionsFor(chosen)).filter((a) => a.status !== 'cancelled');
    expect(live).toHaveLength(1);
    expect(live[0]).toMatchObject({ status: 'pending' });

    // When it comes due it executes, for the holder and nothing throws.
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [live[0]!.id]);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect(await findBackupRegistrationById(pool, chosen)).not.toBeNull();
  });

  it('the database refuses a second live backup_add for one ref; a cancelled one frees it', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const ref = randomUUID();
    const first = await insertDueBackupAdd(h, ref, '-1 hour');
    await expect(insertDueBackupAdd(h, ref, '-1 hour')).rejects.toMatchObject({ code: '23505' });
    await pool.query(`UPDATE pending_security_actions SET status = 'cancelled', cancelled_at = now() WHERE id = $1`, [first]);
    await expect(insertDueBackupAdd(h, ref, '-1 hour')).resolves.toEqual(expect.any(String));
  });

  it("an id held by another account's pending add is 409 on the setup path too", async () => {
    const other = await makeHolder(pool, { extraDevices: 1 });
    const ref = randomUUID();
    await insertDueBackupAdd(other, ref, '-1 hour');
    const h = await makeHolder(pool);
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: yubikeyBody(new FakeAuthenticator(), { backup_id: ref }) });
    expect(r).toMatchObject({ ok: false, statusCode: 409 });
    expect(await findBackupRegistrationById(pool, ref)).toBeNull();
  });

  it('a poisoned due action is marked failed; the holder\'s other actions apply and its handlers do not throw', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const good = await queueGoodAdd(h);
    // Its ref is already a registration: the insert can only raise 23505. Due first.
    const poisoned = await insertDueBackupAdd(h, h.backups[0]!.id, '1 hour');

    // A handler runs executeDueActions for the holder first: it answers normally.
    const next = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, yubikeyBody(new FakeAuthenticator())) });
    expect(next).toMatchObject({ ok: true, status: 'pending' });

    const [p] = (await pool.query<{ status: string; failure_reason: string; failed_at: Date | null; executed_at: Date | null }>(
      'SELECT status, failure_reason, failed_at, executed_at FROM pending_security_actions WHERE id = $1',
      [poisoned]
    )).rows;
    expect(p).toMatchObject({ status: 'failed', executed_at: null });
    expect(p!.failed_at).toBeInstanceOf(Date);
    expect(p!.failure_reason).toMatch(/^23505: /);
    expect((await actionsFor(good.backupId))[0]).toMatchObject({ status: 'executed' });
    expect(await findBackupRegistrationById(pool, good.backupId)).not.toBeNull();

    // A failed action is not claimed again, and can no longer be cancelled.
    expect(await executeDueActions(pool, h.holderId)).toBe(0);
    const s = await h.sign('security-action-cancel', { security_action_id: poisoned });
    expect(await handleSecurityActionCancel({ pool, actionId: poisoned, authorizationHeader: h.bearer(1), body: s })).toMatchObject({ ok: false, statusCode: 410 });
  });

  it("the global sweep applies every other holder's due actions past a poisoned one, and does not throw", async () => {
    const a = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const b = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const poisoned = await insertDueBackupAdd(a, a.backups[0]!.id, '1 hour');
    const goodA = await queueGoodAdd(a);
    const goodB = await queueGoodAdd(b);

    const sweep = sweepScopedTo([a.holderId, b.holderId]);
    expect(await executeDueActions(sweep.pool, null)).toBe(2);
    expect(sweep.globalClaims()).toBe(1);
    expect((await pool.query('SELECT status FROM pending_security_actions WHERE id = $1', [poisoned])).rows[0]).toEqual({ status: 'failed' });
    expect(await findBackupRegistrationById(pool, goodA.backupId)).not.toBeNull();
    expect(await findBackupRegistrationById(pool, goodB.backupId)).not.toBeNull();
    expect(await executeDueActions(sweep.pool, null)).toBe(0);
  });

  it('the migration allows status failed, adds failed_at and failure_reason, dedupes, then adds the partial unique index', () => {
    const statements: string[] = [];
    const columns: Array<[string, Record<string, unknown>]> = [];
    migration.up({ sql: (q) => statements.push(q), addColumns: (t, c) => columns.push([t, c]) });
    expect(columns).toEqual([['pending_security_actions', { failed_at: { type: 'timestamptz' }, failure_reason: { type: 'text' } }]]);
    expect(statements[1]).toContain("'failed'");
    expect(statements[2]).toBe(migration.DEDUPE_SQL);
    expect(statements[3]).toBe(
      `CREATE UNIQUE INDEX ${migration.INDEX_NAME} ON pending_security_actions (ref) WHERE kind = 'backup_add' AND status <> 'cancelled'`
    );
  });

  it('DEDUPE_SQL keeps the executed or first-queued add of a ref and cancels the rest, and any add whose ref is a registration', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const refA = randomUUID();
    const refB = randomUUID();
    const client: PoolClient = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(`DROP INDEX ${migration.INDEX_NAME}`);
      const ins = async (ref: string, status: string, createdAgo: string) =>
        (
          await client.query<{ id: string }>(
            `INSERT INTO pending_security_actions (holder_id, kind, ref, payload, execute_at, status, created_at)
             VALUES ($1, 'backup_add', $2, '{}'::jsonb, now() + interval '1 hour', $3, now() - $4::interval) RETURNING id`,
            [h.holderId, ref, status, createdAgo]
          )
        ).rows[0]!.id;
      const a1 = await ins(refA, 'pending', '3 minutes');
      const a2 = await ins(refA, 'pending', '2 minutes');
      const b1 = await ins(refB, 'pending', '3 minutes');
      const b2 = await ins(refB, 'executed', '2 minutes');
      const c1 = await ins(h.backups[0]!.id, 'pending', '1 minute');
      await client.query(migration.DEDUPE_SQL);
      const { rows } = await client.query<{ id: string; status: string; cancelled_by: string | null }>(
        'SELECT id, status, cancelled_by FROM pending_security_actions WHERE id = ANY($1::uuid[])',
        [[a1, a2, b1, b2, c1]]
      );
      const st = new Map(rows.map((r) => [r.id, `${r.status}/${r.cancelled_by ?? ''}`]));
      expect(st.get(a1)).toBe('pending/');
      expect(st.get(a2)).toBe('cancelled/duplicate_backup_id');
      expect(st.get(b1)).toBe('cancelled/duplicate_backup_id');
      expect(st.get(b2)).toBe('executed/');
      expect(st.get(c1)).toBe('cancelled/duplicate_backup_id');
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });
});

// ===========================================================================

describe('L1: a retried registration under its chosen backup_id gets the original success', () => {
  it('setup path: the same body again is the same active backup; another body under that id is 409', async () => {
    const h = await makeHolder(pool);
    const id = randomUUID();
    const body = yubikeyBody(new FakeAuthenticator(), { backup_id: id });
    const first = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body });
    expect(first).toEqual({ ok: true, backup_id: id, status: 'active' });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: { ...body } })).toEqual(first);
    const { rows } = await pool.query('SELECT count(*)::int AS n FROM backup_registrations WHERE holder_id = $1', [h.holderId]);
    expect(rows[0]).toEqual({ n: 1 });

    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body: { ...body, wrapped_blob: 'other' } })).toMatchObject({ ok: false, statusCode: 409 });
  });

  it('setup path, paper: the same body again is the same active backup', async () => {
    const h = await makeHolder(pool);
    const id = randomUUID();
    const body = { type: 'paper', wrapped_blob: 'w', keyring_id: 'kr', notification_channels: channels, cancellation_pubkey: 'pk', paper_verifier: paperVerifierOf(Buffer.alloc(32, 3)), backup_id: id } as CreateBackupBody;
    const first = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body });
    expect(first).toEqual({ ok: true, backup_id: id, status: 'active' });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body })).toEqual(first);
  });

  it('pending path: the same signed body again (its challenge spent) answers the original action, sequentially and concurrently', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const id = randomUUID();
    const body = await signed(h, yubikeyBody(new FakeAuthenticator(), { backup_id: id }));
    const call = () => handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: { ...body } });
    const first = await call();
    if (!first.ok || first.status !== 'pending') throw new Error(JSON.stringify(first));
    expect(await call()).toEqual(first);
    expect(await Promise.all([call(), call()])).toEqual([first, first]);
    expect((await actionsFor(id)).filter((a) => a.status !== 'cancelled')).toHaveLength(1);
    expect((await h.jobs('security_action_pending')).length).toBe(1);

    // Once it executed, the same body again is the active backup.
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [first.security_action_id]);
    await executeDueActions(pool, h.holderId);
    expect(await call()).toEqual({ ok: true, backup_id: id, status: 'active' });
  });

  it("an identical body from another account is still 409, as is a cancelled or removed holder's own id", async () => {
    const h = await makeHolder(pool);
    const other = await makeHolder(pool);
    const id = randomUUID();
    const body = yubikeyBody(new FakeAuthenticator(), { backup_id: id });
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body })).toMatchObject({ ok: true });
    expect(await handleCreateBackup({ pool, cardHash: other.cardHash, authorizationHeader: other.setupBearer(0), body })).toMatchObject({ ok: false, statusCode: 409 });
    await pool.query('UPDATE backup_registrations SET removed_at = now() WHERE id = $1', [id]);
    expect(await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.setupBearer(0), body })).toMatchObject({ ok: false, statusCode: 409 });
  });
});

// ===========================================================================

describe('L2: paper backup adds queued under the MAC rule register flagged', () => {
  const migration = createRequire(import.meta.url)('../server/db/migrations/1772402200000_flag-queued-mac-paper-adds.cjs') as {
    QUEUED_FLAG_SQL: string;
    EXECUTED_FLAG_SQL: string;
    up: (pgm: { sql: (q: string) => void }) => void;
  };
  const paperReg = (seed: number) => ({
    type: 'paper',
    wrapped_blob: 'w',
    keyring_id: 'kr',
    notification_channels: channels,
    cancellation_pubkey: 'pk',
    cancel_credential: null,
    paper_verifier: paperVerifierOf(Buffer.alloc(32, seed)),
  });

  it('the migration runs QUEUED_FLAG_SQL then EXECUTED_FLAG_SQL, cut at the time review 4 ran', () => {
    const statements: string[] = [];
    migration.up({ sql: (q) => statements.push(q) });
    expect(statements).toEqual([migration.QUEUED_FLAG_SQL, migration.EXECUTED_FLAG_SQL]);
    for (const q of statements) expect(q).toContain("WHERE name = '1772402000000_review4-early-approval-and-paper-ed25519'");
  });

  it('flags old pending paper adds and the registrations old executed ones made; nothing newer, and no other type', async () => {
    const h = await makeHolder(pool, { extraDevices: 1 });
    const client: PoolClient = await pool.connect();
    try {
      await client.query('BEGIN');
      const { rows: cut } = await client.query<{ t: Date }>(
        "SELECT run_on AS t FROM pgmigrations WHERE name = '1772402000000_review4-early-approval-and-paper-ed25519'"
      );
      expect(cut).toHaveLength(1);
      const ins = async (reg: object, status: string, before: boolean) => {
        const ref = randomUUID();
        await client.query(
          `INSERT INTO pending_security_actions (holder_id, kind, ref, payload, execute_at, status, created_at)
           VALUES ($1, 'backup_add', $2, $3, now() + interval '1 hour', $4, $5::timestamptz + $6::interval)`,
          [h.holderId, ref, JSON.stringify({ backup: reg }), status, cut[0]!.t, before ? '-1 hour' : '1 second']
        );
        return ref;
      };
      const oldPaper = await ins(paperReg(1), 'pending', true);
      const newPaper = await ins(paperReg(2), 'pending', false);
      const oldYubikey = await ins({ ...yubikeyBody(new FakeAuthenticator()) }, 'pending', true);
      const oldExecuted = await ins(paperReg(3), 'executed', true);
      const newExecuted = await ins(paperReg(4), 'executed', false);
      for (const [id, seed] of [[oldExecuted, 3], [newExecuted, 4]] as const) {
        await client.query(
          `INSERT INTO backup_registrations (id, holder_id, type, wrapped_blob, keyring_id, notification_channels, cancellation_pubkey, paper_verifier)
           VALUES ($1, $2, 'paper', 'w', 'kr', $3, 'pk', $4)`,
          [id, h.holderId, JSON.stringify(channels), paperVerifierOf(Buffer.alloc(32, seed))]
        );
      }

      await client.query(migration.QUEUED_FLAG_SQL);
      await client.query(migration.EXECUTED_FLAG_SQL);

      const flag = async (ref: string) =>
        (await client.query<{ f: boolean | null }>(
          "SELECT (payload -> 'backup' ->> 'needs_reregistration')::boolean AS f FROM pending_security_actions WHERE ref = $1",
          [ref]
        )).rows[0]!.f;
      expect(await flag(oldPaper)).toBe(true);
      expect(await flag(newPaper)).toBeNull();
      expect(await flag(oldYubikey)).toBeNull();
      const regFlag = async (id: string) =>
        (await client.query<{ f: boolean }>('SELECT needs_reregistration AS f FROM backup_registrations WHERE id = $1', [id])).rows[0]!.f;
      expect(await regFlag(oldExecuted)).toBe(true);
      expect(await regFlag(newExecuted)).toBe(false);
    } finally {
      await client.query('ROLLBACK');
      client.release();
    }
  });

  it('a flagged paper add executes into a flagged registration, which cannot start a recovery', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const seed = Buffer.alloc(32, 9);
    const body = { type: 'paper', wrapped_blob: 'w', keyring_id: 'kr', notification_channels: channels, cancellation_pubkey: 'pk', paper_verifier: paperVerifierOf(seed) } as CreateBackupBody;
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, body) });
    if (!r.ok || r.status !== 'pending') throw new Error(JSON.stringify(r));
    // As QUEUED_FLAG_SQL leaves an add queued under the MAC rule:
    await pool.query(
      `UPDATE pending_security_actions SET payload = jsonb_set(payload, '{backup,needs_reregistration}', 'true'::jsonb), execute_at = now() - interval '1 second' WHERE id = $1`,
      [r.security_action_id]
    );
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    const reg = await findBackupRegistrationById(pool, r.backup_id);
    expect(reg).toMatchObject({ type: 'paper', needs_reregistration: true });

    h.backups.push({ id: r.backup_id, auth: null, channels, paperKey: seed });
    const i = h.backups.length - 1;
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(i, new FakeAuthenticator()) })).toMatchObject({ ok: false, statusCode: 401 });
  });

  it('an unflagged paper add executes unflagged', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ type: 'synced_passkey', channels }] });
    const seed = Buffer.alloc(32, 10);
    const body = { type: 'paper', wrapped_blob: 'w', keyring_id: 'kr', notification_channels: channels, cancellation_pubkey: 'pk', paper_verifier: paperVerifierOf(seed) } as CreateBackupBody;
    const r = await handleCreateBackup({ pool, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body: await signed(h, body) });
    if (!r.ok || r.status !== 'pending') throw new Error(JSON.stringify(r));
    await pool.query(`UPDATE pending_security_actions SET execute_at = now() - interval '1 second' WHERE id = $1`, [r.security_action_id]);
    expect(await executeDueActions(pool, h.holderId)).toBe(1);
    expect(await findBackupRegistrationById(pool, r.backup_id)).toMatchObject({ needs_reregistration: false });
    h.backups.push({ id: r.backup_id, auth: null, channels, paperKey: seed });
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(h.backups.length - 1, new FakeAuthenticator()) })).toMatchObject({ ok: true });
  });
});

/**
 * Regression tests for the third 1.10 review's code-only findings:
 *  1. a same-device repeat of POST /recovery must match the recorded
 *     credential AND public key, or it is another device (review 3: which,
 *     with a fresh backup proof, replaces the window);
 *  2. spent security challenges are pruned by the app clock (with a margin),
 *     never the database's, so a challenge cannot be replayed because of skew;
 *  3. the `service_secret_rotated` / `keyring_replaced` notices of
 *     PUT /keyring are enqueued in the update's own transaction (outbox).
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool, type PoolClient } from 'pg';
import { createHash, randomBytes } from 'node:crypto';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
import {
  checkSecurityChallenge,
  issueSecurityChallenge,
  spendSecurityChallenge,
  SECURITY_CHALLENGE_TTL_MS,
  SPENT_CHALLENGE_RETENTION_MARGIN_MS,
} from '../src/auth/security-challenge.js';
import { findAccountByCardHash } from '../server/db/accounts.js';
import { findRecoveryWindowById } from '../server/db/recovery.js';
import { findDueJobs } from '../server/db/notification-jobs.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder, recoveringDevice, signedKeyringBody, type Holder } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const blob = () => randomBytes(96).toString('base64url');
const channels = { email: 'holder@example.com', sms: '+15550002222', webhook: 'https://hooks.example.com/h' };

// ===========================================================================

describe('1: a same-device recovery retry must match credential and key', () => {
  it('the recorded credential with another public key is another device: never 200 with the window (review 3: with a fresh proof it replaces it)', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const dev = new FakeAuthenticator();
    const first = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, dev) });
    if (!first.ok) throw new Error(first.statusMessage);

    // The genuine retry gets its window back, and the window records the original key.
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: await h.recoveryBody(0, dev) })).toMatchObject({
      ok: true,
      recovery_id: first.recovery_id,
    });
    expect((await findRecoveryWindowById(pool, first.recovery_id))!.recovering_public_key).toBe(dev.publicKeyCose);

    // The same credential id (it is not secret) with another key. Before review
    // 3 this was a 409 with the window; now it needs the backup factor's proof,
    // and with one it is another device that REPLACES the window: it never gets
    // the original window, which is cancelled.
    const other = new FakeAuthenticator();
    const spoof = await handleRecoveryInitiate({
      pool,
      cardHash: h.cardHash,
      body: { ...(await h.recoveryBody(0, dev)), webauthn_public_key: other.publicKeyCose },
    });
    if (!spoof.ok) throw new Error(spoof.statusMessage);
    expect(spoof.recovery_id).not.toBe(first.recovery_id);
    expect((await findRecoveryWindowById(pool, first.recovery_id))!.status).toBe('cancelled');
    expect((await findRecoveryWindowById(pool, spoof.recovery_id))!.recovering_public_key).toBe(other.publicKeyCose);
  });
});

// ===========================================================================

describe('2: spent security challenges are pruned by the app clock, with a margin', () => {
  const hashOf = (c: string) => createHash('sha256').update(c, 'utf8').digest('hex');
  const spentRow = async (c: string) =>
    (await pool.query('SELECT 1 FROM spent_security_challenges WHERE challenge_hash = $1', [hashOf(c)])).rowCount;

  it('an app clock 10 minutes behind the database: a spent, still-valid challenge is never pruned and replayed', async () => {
    // Simulated skew: the app instance's clock is 10 minutes behind the DB's.
    const appNow = Date.now() - 10 * 60_000;
    const card = `card-${randomBytes(8).toString('hex')}`;
    const { challenge } = issueSecurityChallenge(card, 'security_action:x', appNow);
    const checked = checkSecurityChallenge(challenge, card, 'security_action:x', appNow + 60_000);
    if (!checked.ok) throw new Error('challenge should be valid by the app clock');
    // By the DB clock its expiry has already passed; pruning by now() would delete the spent row.
    expect(checked.expiresAt.getTime()).toBeLessThan(Date.now());

    expect(await spendSecurityChallenge(pool, challenge, checked.expiresAt, appNow + 60_000)).toBe(true);
    // A replay while it is still valid by the app clock: the spent row must still be there.
    expect(checkSecurityChallenge(challenge, card, 'security_action:x', appNow + 2 * 60_000)).toMatchObject({ ok: true });
    expect(await spendSecurityChallenge(pool, challenge, checked.expiresAt, appNow + 2 * 60_000)).toBe(false);
    expect(await spentRow(challenge)).toBe(1);
  });

  it('another instance whose clock is ahead (within the margin) does not prune a row an instance behind can still accept', async () => {
    const appNow = Date.now();
    const card = `card-${randomBytes(8).toString('hex')}`;
    const { challenge, expiresAt } = issueSecurityChallenge(card, 'security_action:y', appNow);
    expect(await spendSecurityChallenge(pool, challenge, expiresAt, appNow)).toBe(true);
    // An instance 30 minutes ahead prunes on its own spend of another challenge.
    const ahead = appNow + 30 * 60_000;
    const other = issueSecurityChallenge(card, 'security_action:z', ahead);
    expect(await spendSecurityChallenge(pool, other.challenge, other.expiresAt, ahead)).toBe(true);
    expect(await spentRow(challenge)).toBe(1);
    // The lagging instance still refuses the replay.
    expect(await spendSecurityChallenge(pool, challenge, expiresAt, appNow + 60_000)).toBe(false);
  });

  it('a row is pruned only once its expiry plus the margin has passed by the app clock', async () => {
    const appNow = Date.now();
    const card = `card-${randomBytes(8).toString('hex')}`;
    const { challenge, expiresAt } = issueSecurityChallenge(card, 'security_action:p', appNow);
    expect(await spendSecurityChallenge(pool, challenge, expiresAt, appNow)).toBe(true);
    const spendAnother = async (at: number) => {
      const o = issueSecurityChallenge(card, `security_action:${randomBytes(4).toString('hex')}`, at);
      await spendSecurityChallenge(pool, o.challenge, o.expiresAt, at);
    };
    await spendAnother(expiresAt.getTime() + SPENT_CHALLENGE_RETENTION_MARGIN_MS - 1000);
    expect(await spentRow(challenge)).toBe(1);
    await spendAnother(expiresAt.getTime() + SPENT_CHALLENGE_RETENTION_MARGIN_MS + 1000);
    expect(await spentRow(challenge)).toBe(0);
    expect(SPENT_CHALLENGE_RETENTION_MARGIN_MS).toBeGreaterThan(SECURITY_CHALLENGE_TTL_MS);
  });
});

// ===========================================================================

describe('3: keyring notices are enqueued in the update transaction (outbox)', () => {
  /**
   * A dedicated pool whose clients log every query and can be told to fail
   * COMMIT, or to "crash" (throw) right after COMMIT, before anything else runs.
   */
  function instrumentedPool(mode: 'normal' | 'fail-commit' | 'crash-after-commit') {
    const p = new Pool({ connectionString: DATABASE_URL, max: 2 });
    const log: string[] = [];
    const origConnect = p.connect.bind(p) as (...a: unknown[]) => Promise<PoolClient> | undefined;
    // Only `await pool.connect()` (the handler's transaction) is instrumented;
    // pg's own `pool.query` calls `connect(callback)` and is left alone.
    (p as unknown as { connect: (...a: unknown[]) => unknown }).connect = (...a: unknown[]) =>
      a.length > 0 ? origConnect(...a) : instrument();
    const instrument = async () => {
      const c = (await origConnect())!;
      const q = c.query.bind(c) as (...a: unknown[]) => Promise<unknown>;
      const rel = c.release.bind(c);
      let committed = false;
      (c as unknown as { query: (...a: unknown[]) => Promise<unknown> }).query = async (...args: unknown[]) => {
        const text = typeof args[0] === 'string' ? args[0] : String((args[0] as { text?: string }).text);
        log.push(text.trim().split(/\s+/).slice(0, 3).join(' '));
        if (text === 'COMMIT' && mode === 'fail-commit') throw new Error('simulated COMMIT failure');
        const r = await q(...args);
        if (text === 'COMMIT') committed = true;
        return r;
      };
      (c as unknown as { release: (e?: Error) => void }).release = (e?: Error) => {
        // pg clients are reused: restore them before they go back to the pool.
        (c as unknown as { query: unknown }).query = q;
        (c as unknown as { release: unknown }).release = rel;
        rel(e);
        if (committed && mode === 'crash-after-commit') throw new Error('simulated crash after COMMIT');
      };
      return c;
    };
    return { p, log };
  }

  const rotationOf = async (h: Holder) => {
    const rec = await recoveringDevice(pool, h);
    return (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), recovery_id: rec.recoveryId, device: rec.device })) as never;
  };
  const jobRows = async (h: Holder, kind: string) =>
    (
      await pool.query<{ id: string; status: string; attempts: number }>(
        `SELECT id, status, attempts FROM notification_jobs WHERE holder_id = $1 AND payload->>'kind' = $2`,
        [h.holderId, kind]
      )
    ).rows;

  it('a rotation inserts its service_secret_rotated jobs between BEGIN and COMMIT on the transaction client', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const body = await rotationOf(h);
    const { p, log } = instrumentedPool('normal');
    try {
      expect((await handleKeyringUpdate({ pool: p, cardHash: h.cardHash, body })).ok).toBe(true);
    } finally {
      await p.end();
    }
    const begin = log.indexOf('BEGIN');
    const commit = log.indexOf('COMMIT');
    const inserts = log.map((l, i) => (l.startsWith('INSERT INTO notification_jobs') ? i : -1)).filter((i) => i >= 0);
    expect(inserts).toHaveLength(3);
    for (const i of inserts) expect(i > begin && i < commit).toBe(true);
    expect((await h.jobs('service_secret_rotated')).length).toBe(3);
  });

  it('a rotation whose COMMIT fails leaves no notice behind (the enqueue rolled back with it)', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const body = await rotationOf(h);
    const { p } = instrumentedPool('fail-commit');
    try {
      await expect(handleKeyringUpdate({ pool: p, cardHash: h.cardHash, body })).rejects.toThrow('simulated COMMIT failure');
    } finally {
      await p.end();
    }
    expect((await findAccountByCardHash(pool, h.cardHash))!.keyring_id).toBe(before.keyring_id);
    expect(await jobRows(h, 'service_secret_rotated')).toHaveLength(0);
  });

  it('a crash right after the rotation COMMIT leaves the notices pending and due for the retry sweep', async () => {
    const h = await makeHolder(pool, { backups: [{ channels }] });
    const before = (await findAccountByCardHash(pool, h.cardHash))!;
    const body = await rotationOf(h);
    const { p } = instrumentedPool('crash-after-commit');
    try {
      await expect(handleKeyringUpdate({ pool: p, cardHash: h.cardHash, body })).rejects.toThrow('simulated crash after COMMIT');
    } finally {
      await p.end();
    }
    // The rotation committed...
    expect((await findAccountByCardHash(pool, h.cardHash))!.keyring_id).not.toBe(before.keyring_id);
    // ...and so did its notices, untouched by any dispatch attempt and due now.
    const rows = await jobRows(h, 'service_secret_rotated');
    expect(rows).toHaveLength(3);
    for (const r of rows) expect([r.status, r.attempts]).toEqual(['pending', 0]);
    const due = new Set((await findDueJobs(pool, 100_000)).map((j) => j.id));
    for (const r of rows) expect(due.has(r.id)).toBe(true);
  });

  it('a keyring-only PUT enqueues keyring_replaced inside its transaction, and a crash after COMMIT keeps them pending', async () => {
    const h = await makeHolder(pool, { extraDevices: 1, backups: [{ channels }] });
    const body = (await signedKeyringBody(h, { new_encrypted_keyring_blob: blob(), rotate_service_secret: false })) as never;
    const { p, log } = instrumentedPool('crash-after-commit');
    try {
      await expect(handleKeyringUpdate({ pool: p, cardHash: h.cardHash, authorizationHeader: h.bearer(1), body })).rejects.toThrow(
        'simulated crash after COMMIT'
      );
    } finally {
      await p.end();
    }
    const begin = log.indexOf('BEGIN');
    const commit = log.indexOf('COMMIT');
    const inserts = log.map((l, i) => (l.startsWith('INSERT INTO notification_jobs') ? i : -1)).filter((i) => i >= 0);
    expect(inserts).toHaveLength(3);
    for (const i of inserts) expect(i > begin && i < commit).toBe(true);
    const rows = await jobRows(h, 'keyring_replaced');
    expect(rows).toHaveLength(3);
    for (const r of rows) expect([r.status, r.attempts]).toEqual(['pending', 0]);
  });
});

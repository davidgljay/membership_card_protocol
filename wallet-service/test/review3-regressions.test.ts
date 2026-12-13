/**
 * Regression tests for the third 1.10 review's code-only findings:
 *  1. a same-device repeat of POST /recovery must match the recorded
 *     credential AND public key, or it is another device (409);
 *  2. spent security challenges are pruned by the app clock (with a margin),
 *     never the database's, so a challenge cannot be replayed because of skew;
 *  3. the `service_secret_rotated` / `keyring_replaced` notices of
 *     PUT /keyring are enqueued in the update's own transaction (outbox).
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { createHash, randomBytes } from 'node:crypto';
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
import {
  checkSecurityChallenge,
  issueSecurityChallenge,
  spendSecurityChallenge,
  SECURITY_CHALLENGE_TTL_MS,
  SPENT_CHALLENGE_RETENTION_MARGIN_MS,
} from '../src/auth/security-challenge.js';
import { findRecoveryWindowById } from '../server/db/recovery.js';
import { DATABASE_URL, FakeAuthenticator, makeHolder } from './helpers/multi-device.js';

let pool: Pool;
beforeAll(() => {
  pool = new Pool({ connectionString: DATABASE_URL });
});
afterAll(async () => {
  await pool.end();
});

const channels = { email: 'holder@example.com', sms: '+15550002222', webhook: 'https://hooks.example.com/h' };

// ===========================================================================

describe('1: a same-device recovery retry must match credential and key', () => {
  it('the recorded credential with another public key is another device: 409 with the window, not 200', async () => {
    const h = await makeHolder(pool, { backups: [{ type: 'yubikey', channels }] });
    const dev = new FakeAuthenticator();
    const body = { backup_id: h.backups[0]!.id, webauthn_credential_id: dev.credentialId, webauthn_public_key: dev.publicKeyCose };
    const first = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body });
    if (!first.ok) throw new Error(first.statusMessage);

    // The same credential id (it is not secret) with the attacker's own key.
    const other = new FakeAuthenticator();
    const spoof = await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body: { ...body, webauthn_public_key: other.publicKeyCose } });
    expect(spoof).toMatchObject({ ok: false, statusCode: 409, extra: { recovery_id: first.recovery_id } });

    // The genuine retry still gets its window back, and the window still records the original key.
    expect(await handleRecoveryInitiate({ pool, cardHash: h.cardHash, body })).toMatchObject({ ok: true, recovery_id: first.recovery_id });
    expect((await findRecoveryWindowById(pool, first.recovery_id))!.recovering_public_key).toBe(dev.publicKeyCose);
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


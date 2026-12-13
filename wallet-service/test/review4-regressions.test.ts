/**
 * Regression tests for the fourth 1.10 review's code-only findings:
 *  M1. a `service_secret` rotation voids every other open recovery window of
 *      the account, released-but-unspent ones included (wallet.md §7.3: "no
 *      other recovery stays open after the holder recovers").
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { randomBytes } from 'node:crypto';
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
import { handleRecoveryRelease } from '../src/routes/recovery-actions.js';
import { handleKeyringUpdate } from '../src/routes/keyring-put.js';
import { findRecoveryWindowById } from '../server/db/recovery.js';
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

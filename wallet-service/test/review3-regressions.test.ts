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
import { handleRecoveryInitiate } from '../src/routes/recovery-initiate.js';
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


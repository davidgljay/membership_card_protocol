import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import {
  createAccount,
  findAccountByCardHash,
  updateServiceSecretAndKeyring,
} from '../server/db/accounts.js';
import { insertKeyringBlob } from '../server/db/keyrings.js';
import { findDeviceByCredentialId, listDevicesForHolder, recordDeviceLogin } from '../server/db/devices.js';

const DATABASE_URL =
  process.env['DATABASE_URL'] ?? 'postgres://wallet_service:wallet_service@localhost:5433/wallet_service';

function randomAccountInput() {
  const suffix = crypto.randomUUID();
  return {
    cardHash: `0xtest-card-${suffix}`,
    primaryPubkey: `pubkey-${suffix}`,
    keyringId: `0xtest-keyring-${suffix}`,
    serviceSecretEnc: `enc-${suffix}`,
    serviceSecretDekEnc: `dek-${suffix}`,
    webauthnCredentialId: `cred-${suffix}`,
    webauthnPublicKey: `cose-pubkey-${suffix}`,
  };
}

describe('holder_accounts repository', () => {
  let pool: Pool;

  beforeAll(() => {
    pool = new Pool({ connectionString: DATABASE_URL });
  });

  afterAll(async () => {
    await pool.end();
  });

  it('creates an account and finds it by card_hash', async () => {
    const input = randomAccountInput();
    const created = await createAccount(pool, input);
    expect(created.card_hash).toBe(input.cardHash);
    // v0.5: the first WebAuthn credential is a holder_devices row, registered in the same transaction.
    const device = await findDeviceByCredentialId(pool, input.webauthnCredentialId);
    expect(device?.id).toBe(created.device_id);
    expect(device?.holder_id).toBe(created.id);
    expect(device?.webauthn_sign_count).toBe('0');
    expect(device?.status).toBe('active');
    expect(device?.device_wrapper).toBeNull();

    const found = await findAccountByCardHash(pool, input.cardHash);
    expect(found?.id).toBe(created.id);
    expect((await listDevicesForHolder(pool, created.id)).map((d) => d.id)).toEqual([created.device_id]);
  });

  it('returns null for an unknown card_hash', async () => {
    const found = await findAccountByCardHash(pool, `0xdoes-not-exist-${crypto.randomUUID()}`);
    expect(found).toBeNull();
  });

  it('rejects a duplicate card_hash', async () => {
    const input = randomAccountInput();
    await createAccount(pool, input);
    await expect(createAccount(pool, input)).rejects.toThrow();
  });

  it('rejects a duplicate webauthn_credential_id across different accounts', async () => {
    const inputA = randomAccountInput();
    const inputB = randomAccountInput();
    await createAccount(pool, inputA);
    await expect(
      createAccount(pool, { ...inputB, webauthnCredentialId: inputA.webauthnCredentialId })
    ).rejects.toThrow();
  });

  it('updates the device WebAuthn sign count and last-unlock time after a verified login', async () => {
    const input = randomAccountInput();
    const created = await createAccount(pool, input);

    await recordDeviceLogin(pool, created.device_id, 7);

    const device = await findDeviceByCredentialId(pool, input.webauthnCredentialId);
    expect(device?.webauthn_sign_count).toBe('7');
    expect(device?.last_unlocked_at).toBeInstanceOf(Date);
  });

  it('rolls the account back when the first credential cannot be registered', async () => {
    const inputA = randomAccountInput();
    const inputB = randomAccountInput();
    await createAccount(pool, inputA);
    await expect(
      createAccount(pool, { ...inputB, webauthnCredentialId: inputA.webauthnCredentialId })
    ).rejects.toThrow();
    expect(await findAccountByCardHash(pool, inputB.cardHash)).toBeNull();
  });

  it('replaces service_secret and keyring_id on rotation (Step 2.4)', async () => {
    const input = randomAccountInput();
    await createAccount(pool, input);
    await insertKeyringBlob(pool, input.keyringId, input.cardHash, 'original-blob');

    const newKeyringId = `0xrotated-${crypto.randomUUID()}`;
    await insertKeyringBlob(pool, newKeyringId, input.cardHash, 'rotated-blob');
    await updateServiceSecretAndKeyring(pool, input.cardHash, {
      keyringId: newKeyringId,
      serviceSecretEnc: 'new-enc',
      serviceSecretDekEnc: 'new-dek',
    });

    const found = await findAccountByCardHash(pool, input.cardHash);
    expect(found?.keyring_id).toBe(newKeyringId);
    expect(found?.service_secret_enc).toBe('new-enc');
    expect(found?.service_secret_dek_enc).toBe('new-dek');
  });
});

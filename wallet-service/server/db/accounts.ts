/**
 * holder_accounts repository (implementation-plan.md §Step 1.2, §Step 2.1
 * schema addendum). One row per holder. WebAuthn credentials live in
 * holder_devices (server/db/devices.ts), one per device (v0.5); account
 * creation registers the first one.
 */

import type { Pool } from 'pg';

export interface HolderAccountRow {
  id: string;
  card_hash: string;
  primary_pubkey: string;
  keyring_id: string;
  service_secret_enc: string;
  service_secret_dek_enc: string;
  created_at: Date;
}

export interface CreateAccountInput {
  cardHash: string;
  primaryPubkey: string;
  keyringId: string;
  serviceSecretEnc: string;
  serviceSecretDekEnc: string;
  webauthnCredentialId: string;
  webauthnPublicKey: string;
  deviceDescription?: string;
}

export async function findAccountByCardHash(
  pool: Pool,
  cardHash: string
): Promise<HolderAccountRow | null> {
  const { rows } = await pool.query<HolderAccountRow>(
    'SELECT * FROM holder_accounts WHERE card_hash = $1',
    [cardHash]
  );
  return rows[0] ?? null;
}

/**
 * Creates the account and its first device in one transaction. The returned
 * row carries `device_id` so the caller can issue a device-bound session.
 */
export async function createAccount(
  pool: Pool,
  input: CreateAccountInput
): Promise<HolderAccountRow & { device_id: string }> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query<HolderAccountRow>(
      `INSERT INTO holder_accounts (
         card_hash, primary_pubkey, keyring_id,
         service_secret_enc, service_secret_dek_enc
       )
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [input.cardHash, input.primaryPubkey, input.keyringId, input.serviceSecretEnc, input.serviceSecretDekEnc]
    );
    const row = rows[0];
    if (!row) {
      throw new Error('createAccount: insert returned no row.');
    }
    const device = await client.query<{ id: string }>(
      `INSERT INTO holder_devices (holder_id, webauthn_credential_id, webauthn_public_key, description)
       VALUES ($1, $2, $3, $4)
       RETURNING id`,
      [row.id, input.webauthnCredentialId, input.webauthnPublicKey, input.deviceDescription ?? '']
    );
    await client.query('COMMIT');
    return { ...row, device_id: device.rows[0]!.id };
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/** Replaces service_secret and keyring_id after recovery re-registration (Step 2.4). */
export async function updateServiceSecretAndKeyring(
  pool: Pick<Pool, 'query'>,
  cardHash: string,
  fields: { keyringId: string; serviceSecretEnc: string; serviceSecretDekEnc: string }
): Promise<void> {
  await pool.query(
    `UPDATE holder_accounts
     SET keyring_id = $1, service_secret_enc = $2, service_secret_dek_enc = $3
     WHERE card_hash = $4`,
    [fields.keyringId, fields.serviceSecretEnc, fields.serviceSecretDekEnc, cardHash]
  );
}

/**
 * Replaces `keyring_id` only, leaving `service_secret_enc`/`_dek_enc`
 * untouched (client-sdk implementation plan Step 2.4 fix: `rotate_service_
 * secret: false` on `PUT /accounts/{card_hash}/keyring`). See that route's
 * doc comment for why unconditionally rotating on every call made the
 * account's stored blob permanently undecryptable via any secret the
 * server would later hand back.
 */
export async function updateKeyringOnly(pool: Pick<Pool, 'query'>, cardHash: string, keyringId: string): Promise<void> {
  await pool.query('UPDATE holder_accounts SET keyring_id = $1 WHERE card_hash = $2', [keyringId, cardHash]);
}

export async function findAccountByHolderId(pool: Pool, holderId: string): Promise<HolderAccountRow | null> {
  const { rows } = await pool.query<HolderAccountRow>('SELECT * FROM holder_accounts WHERE id = $1', [holderId]);
  return rows[0] ?? null;
}

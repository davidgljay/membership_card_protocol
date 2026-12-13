/**
 * details_blobs repository (specs/object_specs/wallet.md §5, §7.11). The
 * holder's per-card details profiles as one opaque ciphertext blob per
 * account. This service never sees plaintext (encrypted client-side under the
 * keyring's decryption_key). Replicated across the federation like
 * keyring_blobs, but mutable: a new blob supersedes the previous one.
 */

import type { Pool } from 'pg';

export interface DetailsBlobRow {
  details_blob_id: string;
  card_hash: string;
  encrypted_blob: string;
  received_at: Date;
}

/** Idempotent: re-inserting the same details_blob_id is a no-op. */
export async function insertDetailsBlob(
  pool: Pool,
  detailsBlobId: string,
  cardHash: string,
  encryptedBlob: string
): Promise<void> {
  await pool.query(
    `INSERT INTO details_blobs (details_blob_id, card_hash, encrypted_blob)
     VALUES ($1, $2, $3)
     ON CONFLICT (details_blob_id) DO NOTHING`,
    [detailsBlobId, cardHash, encryptedBlob]
  );
}

/** The newest blob held locally for this account, or null. */
export async function findCurrentDetailsBlob(pool: Pool, cardHash: string): Promise<DetailsBlobRow | null> {
  const { rows } = await pool.query<DetailsBlobRow>(
    'SELECT * FROM details_blobs WHERE card_hash = $1 ORDER BY received_at DESC, details_blob_id DESC LIMIT 1',
    [cardHash]
  );
  return rows[0] ?? null;
}

/** Idempotent: deleting an absent details_blob_id is a no-op. */
export async function deleteDetailsBlob(pool: Pool, detailsBlobId: string): Promise<void> {
  await pool.query('DELETE FROM details_blobs WHERE details_blob_id = $1', [detailsBlobId]);
}

/**
 * Atomically makes `newId` the only blob for the account and returns the ids it
 * superseded (for federation delete instructions), or null if `newId` already
 * belongs to a different account (identical ciphertext; the id is content-
 * addressed, so it must never be re-pointed at another card_hash). Keeps "at most one current
 * blob per card_hash" without a window where a reader sees none.
 */
export async function replaceDetailsBlob(
  pool: Pool,
  cardHash: string,
  newId: string,
  encryptedBlob: string
): Promise<string[] | null> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query(
      `INSERT INTO details_blobs (details_blob_id, card_hash, encrypted_blob)
       VALUES ($1, $2, $3)
       ON CONFLICT (details_blob_id) DO NOTHING`,
      [newId, cardHash, encryptedBlob]
    );
    const owner = await client.query<{ card_hash: string }>(
      'SELECT card_hash FROM details_blobs WHERE details_blob_id = $1',
      [newId]
    );
    if (owner.rows[0]?.card_hash !== cardHash) {
      await client.query('ROLLBACK');
      return null;
    }
    // Re-PUTting the same blob: bump it so it stays the newest.
    await client.query('UPDATE details_blobs SET received_at = now() WHERE details_blob_id = $1', [newId]);
    const { rows } = await client.query<{ details_blob_id: string }>(
      'DELETE FROM details_blobs WHERE card_hash = $1 AND details_blob_id <> $2 RETURNING details_blob_id',
      [cardHash, newId]
    );
    await client.query('COMMIT');
    return rows.map((r) => r.details_blob_id);
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

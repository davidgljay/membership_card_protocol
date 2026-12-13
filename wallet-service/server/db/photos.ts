/**
 * photo_blobs repository (specs/object_specs/wallet.md §5, §7.11). Ciphertext
 * profile photos. blob_id is random (never derived from card_hash); card_hash
 * is used only for quota and deletion and is never returned by a fetch.
 */

import type { Pool } from 'pg';

export async function insertPhotoBlob(
  pool: Pool,
  blobId: string,
  cardHash: string,
  ciphertext: Buffer
): Promise<void> {
  await pool.query('INSERT INTO photo_blobs (blob_id, card_hash, encrypted_blob) VALUES ($1, $2, $3)', [
    blobId,
    cardHash,
    ciphertext,
  ]);
}

/** Ciphertext only. The owning card_hash is deliberately not returned. */
export async function findPhotoCiphertext(pool: Pool, blobId: string): Promise<Buffer | null> {
  const { rows } = await pool.query<{ encrypted_blob: Buffer }>(
    'SELECT encrypted_blob FROM photo_blobs WHERE blob_id = $1',
    [blobId]
  );
  return rows[0]?.encrypted_blob ?? null;
}

export async function countPhotosForCard(pool: Pool, cardHash: string): Promise<number> {
  const { rows } = await pool.query<{ n: string }>('SELECT count(*) AS n FROM photo_blobs WHERE card_hash = $1', [
    cardHash,
  ]);
  return Number(rows[0]!.n);
}

/** Deletes only if `cardHash` owns the blob. Returns whether a row was deleted. */
export async function deletePhotoBlob(pool: Pool, blobId: string, cardHash: string): Promise<boolean> {
  const res = await pool.query('DELETE FROM photo_blobs WHERE blob_id = $1 AND card_hash = $2', [blobId, cardHash]);
  return (res.rowCount ?? 0) > 0;
}

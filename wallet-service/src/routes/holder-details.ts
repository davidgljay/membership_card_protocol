/**
 * Request logic for the holder-details endpoints (specs/object_specs/wallet.md
 * §7.11), factored out of the H3 route files so the OHTTP gateway and plain
 * vitest can call it (same convention as keyring-put.ts / create-backup.ts):
 *
 *   PUT    /accounts/{card_hash}/details
 *   GET    /details/{card_hash}
 *   POST   /accounts/{card_hash}/photos
 *   GET    /photos/{blob_id}
 *   DELETE /accounts/{card_hash}/photos/{blob_id}
 *
 * This service only ever holds ciphertext. Nothing here logs a requester,
 * IP, session, or card_hash alongside a photo blob_id.
 */

import { randomBytes } from 'node:crypto';
import type { Pool } from 'pg';
import { findAccountByCardHash } from '../../server/db/accounts.js';
import { replaceDetailsBlob, findCurrentDetailsBlob } from '../../server/db/details.js';
import { insertPhotoBlob, findPhotoCiphertext, countPhotosForCard, deletePhotoBlob } from '../../server/db/photos.js';
import { keccak256OfBase64Url } from '../crypto.js';
import { requireSessionForCard } from '../auth/session-for-card.js';
import { replicateDetailsBlob, replicateDetailsDelete } from '../../server/utils/federation-self.js';
import { auditLog } from '../../server/utils/audit-log.js';
import { loadConfig } from '../config.js';

/** wallet.md §7.11: photo ciphertext is at most 256 KB. */
export const MAX_PHOTO_CIPHERTEXT_BYTES = 256 * 1024;
/** AES-256-GCM: 12-byte nonce + 16-byte tag is the smallest possible ciphertext. */
export const MIN_PHOTO_CIPHERTEXT_BYTES = 28;
/**
 * The spec gives no cap for the profile blob. It can hold the plaintext photo
 * (holder_details.md §1, last bullet), so allow 1 MiB of ciphertext.
 */
export const MAX_DETAILS_CIPHERTEXT_BYTES = 1024 * 1024;
/** Live photo blobs per account (quota; wallet.md §5 says card_hash is "used only for quota"). */
export const MAX_PHOTOS_PER_ACCOUNT = 16;

const BASE64URL = /^[A-Za-z0-9_-]+$/;

type Fail<C extends number> = { ok: false; statusCode: C; statusMessage: string };

function decodedSizeUpperBound(b64: string): number {
  return Math.ceil((b64.length * 3) / 4);
}

function checkBase64urlCiphertext(
  value: unknown,
  field: string,
  min: number,
  max: number
): { ok: true; bytes: number } | Fail<400 | 413> {
  if (typeof value !== 'string' || value.length === 0) {
    return { ok: false, statusCode: 400, statusMessage: `${field} is required.` };
  }
  // Reject before decoding anything oversized.
  if (decodedSizeUpperBound(value) > max + 3) {
    return { ok: false, statusCode: 413, statusMessage: `${field} exceeds ${max} bytes.` };
  }
  if (!BASE64URL.test(value) || value.length % 4 === 1) {
    return { ok: false, statusCode: 400, statusMessage: `${field} must be base64url.` };
  }
  const bytes = Buffer.from(value, 'base64url').length;
  if (bytes > max) return { ok: false, statusCode: 413, statusMessage: `${field} exceeds ${max} bytes.` };
  if (bytes < min) return { ok: false, statusCode: 400, statusMessage: `${field} is too short to be ciphertext.` };
  return { ok: true, bytes };
}

// ---------------------------------------------------------------- details

export type DetailsPutOutcome =
  | { ok: true; details_blob_id: string }
  | Fail<400 | 401 | 403 | 404 | 409 | 413>;

export async function handleDetailsPut(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
  body: { encrypted_details_blob?: string } | undefined;
  replicate?: {
    put: (id: string, cardHash: string, blob: string) => Promise<void>;
    del: (id: string) => Promise<void>;
  };
}): Promise<DetailsPutOutcome> {
  const { pool, cardHash, authorizationHeader, body } = params;
  if (!cardHash) return { ok: false, statusCode: 400, statusMessage: 'card_hash is required.' };

  const session = await requireSessionForCard(authorizationHeader, cardHash, pool);
  if (!session.ok) return session;

  const blob = body?.encrypted_details_blob;
  const check = checkBase64urlCiphertext(blob, 'encrypted_details_blob', 1, MAX_DETAILS_CIPHERTEXT_BYTES);
  if (!check.ok) return check;
  const encrypted = blob as string;

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return { ok: false, statusCode: 404, statusMessage: 'No account found for this card_hash.' };

  const id = keccak256OfBase64Url(encrypted);
  const superseded = await replaceDetailsBlob(pool, cardHash, id, encrypted);
  if (superseded === null) {
    return { ok: false, statusCode: 409, statusMessage: 'This blob is already stored for another account.' };
  }

  const put = params.replicate?.put ?? replicateDetailsBlob;
  const del = params.replicate?.del ?? replicateDetailsDelete;
  // Best-effort, like keyring rotation: a peer being down does not fail the PUT.
  await Promise.all([put(id, cardHash, encrypted), ...superseded.map((s) => del(s))]);

  auditLog('info', 'details_blob_replaced', { card_hash: cardHash });
  return { ok: true, details_blob_id: id };
}

export type DetailsGetOutcome =
  | { ok: true; details_blob_id: string; encrypted_blob: string }
  | Fail<400 | 404>;

export async function handleDetailsGet(params: {
  pool: Pool;
  cardHash: string | null | undefined;
}): Promise<DetailsGetOutcome> {
  if (!params.cardHash) return { ok: false, statusCode: 400, statusMessage: 'card_hash is required.' };
  const row = await findCurrentDetailsBlob(params.pool, params.cardHash);
  if (!row) return { ok: false, statusCode: 404, statusMessage: 'No details blob held locally for this card_hash.' };
  return { ok: true, details_blob_id: row.details_blob_id, encrypted_blob: row.encrypted_blob };
}

// ----------------------------------------------------------------- photos

export type PhotoPostOutcome =
  | { ok: true; blob_id: string; url: string }
  | Fail<400 | 401 | 403 | 404 | 413 | 429>;

export async function handlePhotoPost(params: {
  pool: Pool;
  cardHash: string | undefined;
  authorizationHeader: string | undefined;
  body: { encrypted_blob?: string } | undefined;
}): Promise<PhotoPostOutcome> {
  const { pool, cardHash, authorizationHeader, body } = params;
  if (!cardHash) return { ok: false, statusCode: 400, statusMessage: 'card_hash is required.' };

  const session = await requireSessionForCard(authorizationHeader, cardHash, pool);
  if (!session.ok) return session;

  const check = checkBase64urlCiphertext(
    body?.encrypted_blob,
    'encrypted_blob',
    MIN_PHOTO_CIPHERTEXT_BYTES,
    MAX_PHOTO_CIPHERTEXT_BYTES
  );
  if (!check.ok) return check;

  const account = await findAccountByCardHash(pool, cardHash);
  if (!account) return { ok: false, statusCode: 404, statusMessage: 'No account found for this card_hash.' };

  if ((await countPhotosForCard(pool, cardHash)) >= MAX_PHOTOS_PER_ACCOUNT) {
    return { ok: false, statusCode: 429, statusMessage: 'Photo quota reached; delete an old photo first.' };
  }

  // 256 random bits from the CSPRNG. Never derived from card_hash or the content.
  const blobId = randomBytes(32).toString('base64url');
  await insertPhotoBlob(pool, blobId, cardHash, Buffer.from(body!.encrypted_blob!, 'base64url'));

  const base = loadConfig().WALLET_SERVICE_ENDPOINT.replace(/\/+$/, '');
  return { ok: true, blob_id: blobId, url: `${base}/photos/${blobId}` };
}

export type PhotoGetOutcome = { ok: true; ciphertext: Buffer } | Fail<400 | 404>;

/** No auth, no logging of the requester. Also reachable through the OHTTP gateway. */
export async function handlePhotoGet(params: {
  pool: Pool;
  blobId: string | null | undefined;
}): Promise<PhotoGetOutcome> {
  const { pool, blobId } = params;
  if (!blobId || !BASE64URL.test(blobId)) return { ok: false, statusCode: 400, statusMessage: 'blob_id is required.' };
  const ciphertext = await findPhotoCiphertext(pool, blobId);
  if (!ciphertext) return { ok: false, statusCode: 404, statusMessage: 'No such photo.' };
  return { ok: true, ciphertext };
}

export type PhotoDeleteOutcome = { ok: true } | Fail<400 | 401 | 403 | 404>;

export async function handlePhotoDelete(params: {
  pool: Pool;
  cardHash: string | undefined;
  blobId: string | undefined;
  authorizationHeader: string | undefined;
}): Promise<PhotoDeleteOutcome> {
  const { pool, cardHash, blobId, authorizationHeader } = params;
  if (!cardHash || !blobId) return { ok: false, statusCode: 400, statusMessage: 'card_hash and blob_id are required.' };

  const session = await requireSessionForCard(authorizationHeader, cardHash, pool);
  if (!session.ok) return session;

  // A blob owned by someone else is indistinguishable from a missing one.
  const deleted = await deletePhotoBlob(pool, blobId, cardHash);
  if (!deleted) return { ok: false, statusCode: 404, statusMessage: 'No such photo for this account.' };
  return { ok: true };
}

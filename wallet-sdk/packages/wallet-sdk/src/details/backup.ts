import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';
import {
  keccak256,
  bytesToBase64Url,
  base64UrlToBytes,
  canonicalize,
  type ObliviousProtocolTransport,
  type StorageProvider,
} from '@membership-card-protocol/app-sdk';
import { requestJson } from '../wallet/httpJson.js';
import { padToBucket } from '../wallet/padBlob.js';
import type { DetailsProfileSet } from './profile.js';

/**
 * Details-profile backup and restore (`wallet_backup_and_recovery.md` §Keyring
 * Storage and Replication, Process 2a step 9a, Process 3; `wallet.md §7.11`).
 *
 * The whole profile set is one blob, AES-256-GCM encrypted under the keyring's
 * `decryption_key` (nonce prepended, as `keyring.ts`). The wallet service and
 * its federation store only that ciphertext. Every edit uploads a whole new
 * blob; the service deletes the superseded one.
 *
 * ## How the multi-device step (1.10, Process 4 step 11) should use this
 *
 * Not built yet. A newly added device, once it holds `decryption_key`, calls
 * {@link restoreDetailsBackup} and saves the result in its
 * `DetailsProfileStore`. Devices keep in step by comparing the service's
 * current `details_blob_id` ({@link fetchDetailsBackup}) with the last one
 * they applied, and calling `uploadDetailsBackup` after every local edit. It
 * is all keyed by `decryption_key`, so nothing here changes when per-device
 * wrappers arrive.
 */

const NONCE_LENGTH = 12;

export function encryptDetailsProfiles(set: DetailsProfileSet, decryptionKey: Uint8Array): Uint8Array {
  const nonce = randomBytes(NONCE_LENGTH);
  const ciphertext = gcm(decryptionKey, nonce).encrypt(padToBucket(canonicalize(set)));
  const blob = new Uint8Array(nonce.length + ciphertext.length);
  blob.set(nonce, 0);
  blob.set(ciphertext, nonce.length);
  return blob;
}

/** Throws if the blob wasn't produced under `decryptionKey` or was altered (GCM authentication). */
export function decryptDetailsProfiles(blob: Uint8Array, decryptionKey: Uint8Array): DetailsProfileSet {
  const plaintext = gcm(decryptionKey, blob.slice(0, NONCE_LENGTH)).decrypt(blob.slice(NONCE_LENGTH));
  const set = JSON.parse(new TextDecoder().decode(plaintext)) as DetailsProfileSet;
  if (set?.version !== 1 || typeof set.profiles !== 'object' || set.profiles === null) {
    throw new Error('decryptDetailsProfiles: not a details profile set');
  }
  return set;
}

/** `details_blob_id = keccak256(encrypted_blob)` (`wallet.md §5`). */
export function computeDetailsBlobId(blob: Uint8Array): string {
  return keccak256(blob);
}

export interface UploadDetailsBackupOptions {
  transport: ObliviousProtocolTransport;
  /** Bearer session token for `cardHash` (`PUT /accounts/{card_hash}/details`). */
  sessionToken: string;
  /** The account's primary card hash. */
  cardHash: string;
  profiles: DetailsProfileSet;
  decryptionKey: Uint8Array;
}

/** Encrypts and replaces the account's backup. Returns the new `details_blob_id`. */
export async function uploadDetailsBackup(options: UploadDetailsBackupOptions): Promise<{ detailsBlobId: string }> {
  const blob = encryptDetailsProfiles(options.profiles, options.decryptionKey);
  return uploadEncryptedDetailsBlob({ ...options, blob });
}

/**
 * Uploads an already-encrypted blob. This is what lets a later session send a
 * blob that recovery encrypted without any session: it needs no key.
 */
export async function uploadEncryptedDetailsBlob(options: {
  transport: ObliviousProtocolTransport;
  sessionToken: string;
  cardHash: string;
  blob: Uint8Array;
}): Promise<{ detailsBlobId: string }> {
  const response = await requestJson<{ details_blob_id: string }>(
    options.transport,
    'PUT',
    `/accounts/${options.cardHash}/details`,
    { encrypted_details_blob: bytesToBase64Url(options.blob) },
    { authorization: `Bearer ${options.sessionToken}` }
  );
  const expected = computeDetailsBlobId(options.blob);
  if (response.details_blob_id !== expected) {
    throw new Error('uploadDetailsBackup: server-reported details_blob_id does not match keccak256(encrypted_blob).');
  }
  return { detailsBlobId: expected };
}

/** `GET /details/{card_hash}`: the current encrypted blob, or null if the holder has none saved. */
export async function fetchDetailsBackup(
  transport: ObliviousProtocolTransport,
  cardHash: string
): Promise<{ detailsBlobId: string; blob: Uint8Array } | null> {
  const response = await transport.request({ kind: 'wallet_service' }, { method: 'GET', path: `/details/${cardHash}` });
  if (response.status === 404) return null;
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`/details/${cardHash}: GET returned status ${response.status}`);
  }
  const body = JSON.parse(new TextDecoder().decode(response.body)) as { details_blob_id: string; encrypted_blob: string };
  const blob = base64UrlToBytes(body.encrypted_blob);
  // The id is content-addressed: a service (or federation member) that serves other bytes is caught.
  if (computeDetailsBlobId(blob) !== body.details_blob_id) throw new Error('fetchDetailsBackup: details_blob_id does not match the blob.');
  return { detailsBlobId: body.details_blob_id, blob };
}

export type RestoreDetailsOutcome =
  | { status: 'restored'; profiles: DetailsProfileSet; detailsBlobId: string }
  | { status: 'none' }
  | { status: 'unavailable'; reason: string }
  | { status: 'undecryptable'; reason: string };

/**
 * Process 2a step 9a: fetch the current blob and decrypt it with the
 * (just unwrapped) `decryption_key`. "This never blocks recovery": every
 * failure is a returned status, never a throw.
 */
export async function restoreDetailsBackup(options: {
  transport: ObliviousProtocolTransport;
  cardHash: string;
  decryptionKey: Uint8Array;
}): Promise<RestoreDetailsOutcome> {
  let fetched: Awaited<ReturnType<typeof fetchDetailsBackup>>;
  try {
    fetched = await fetchDetailsBackup(options.transport, options.cardHash);
  } catch (err) {
    return { status: 'unavailable', reason: err instanceof Error ? err.message : String(err) };
  }
  if (!fetched) return { status: 'none' };
  try {
    return { status: 'restored', profiles: decryptDetailsProfiles(fetched.blob, options.decryptionKey), detailsBlobId: fetched.detailsBlobId };
  } catch (err) {
    return { status: 'undecryptable', reason: err instanceof Error ? err.message : String(err) };
  }
}

// ─── Re-upload after recovery ───────────────────────────────────────────────

const PENDING_KEY = 'holder-details-backup-pending';

/**
 * Recovery rotates `decryption_key` and has no session token (the keyring
 * update is authorized by the primary card key, `PUT .../details` by a
 * session). So `recoverWallet` leaves the restored profiles re-encrypted under
 * the NEW key in local storage, as ciphertext, for the first call made with a
 * session ({@link flushPendingDetailsBackup}). Holding it needs no key.
 */
export async function savePendingDetailsBackup(storage: StorageProvider, blob: Uint8Array): Promise<void> {
  await storage.set(PENDING_KEY, blob);
}

export async function hasPendingDetailsBackup(storage: StorageProvider): Promise<boolean> {
  return (await storage.get(PENDING_KEY)) !== undefined;
}

/** Sends the blob left by recovery, then forgets it. Returns false when nothing was pending. */
export async function flushPendingDetailsBackup(options: {
  transport: ObliviousProtocolTransport;
  storage: StorageProvider;
  sessionToken: string;
  cardHash: string;
}): Promise<boolean> {
  const blob = await options.storage.get(PENDING_KEY);
  if (!blob) return false;
  await uploadEncryptedDetailsBlob({ transport: options.transport, sessionToken: options.sessionToken, cardHash: options.cardHash, blob });
  await options.storage.delete(PENDING_KEY);
  return true;
}

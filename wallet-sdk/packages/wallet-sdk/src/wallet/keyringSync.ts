import { base64UrlToBytes, bytesToBase64Url, mlDsa44GetPublicKey } from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport, StorageProvider } from '@membership-card-protocol/app-sdk';
import { computeKeyringId, decryptKeyring, encryptKeyring, type KeyringEntry } from './keyring.js';
import { isOk, requestOutcome } from './httpJson.js';
import { isStaleKeyringResponse } from './pendingKeyring.js';
import { signedRequestBody } from './deviceSession.js';

/**
 * Keyring growth reaches the wallet service (custody fix, 2026-12-16).
 *
 * Every card key the wallet adds after setup (an accepted card) must be in the
 * service-side keyring before the card is claimed or countersigned, or it is
 * lost with the device: recovery only ever sees the service's copy
 * (`open_offer_acceptance_new_wallet.md` Phase 3 step 11 and its error table,
 * `open_offer_acceptance_existing_wallet.md` step 6, `card_offering_and_
 * acceptance.md` step 15, `wallet_backup_and_recovery.md §Keyring Storage and
 * Replication`).
 *
 * The upload is a keyring-only `PUT /accounts/{wallet_id}/keyring`
 * (`wallet.md §7.3`): `rotate_service_secret: false`, no `device`, the whole
 * body signed by the account key (signed action `keyring-update`), the
 * `expected_keyring_id` it replaces, and `Authorization: Bearer` with a session
 * of an active device of this card. `decryption_key` does not change, so every
 * device wrapper and every backup still opens the new keyring. The service
 * notifies every channel (`keyring_replaced`) and never deletes a keyring that
 * a live backup still references.
 *
 * Stale cache (`409 stale_keyring`): another device (or an earlier attempt of
 * this one whose answer was lost) replaced the keyring since this device cached
 * it. If the service's keyring is already the one being sent, the earlier
 * attempt landed and this one is done. Otherwise the service's current keyring
 * is fetched, decrypted with the same `decryption_key`, merged with the
 * entries being sent (union by card address; an entry from the service is kept
 * only if its private key really belongs to its address), and sent again
 * naming the new `expected_keyring_id`. Nothing is ever dropped from either
 * side.
 */

export interface KeyringSyncTarget {
  /** Transport to the holder's wallet service (the configured oblivious transport). */
  transport: ObliviousProtocolTransport;
  /** The wallet's `wallet_id`. */
  walletId: string;
  /**
   * A session of an active device of this card (`setupWallet`, `passkeyLogin`,
   * `withUnlockedWallet`): the service accepts a keyring-only PUT only with one
   * (`wallet.md §7.3`).
   */
  sessionToken: string;
}

export type KeyringSyncErrorCode =
  /** No keyring is cached on this device. */
  | 'no_keyring'
  /** The cached keyring does not open under `decryption_key`, or has no valid account-key entry. */
  | 'keyring_mismatch'
  /** The service refused the PUT (any status other than the stale-keyring 409), or the request failed. */
  | 'upload_failed'
  /** The keyring kept moving under this device; gave up after a bounded number of merges. */
  | 'stale_keyring'
  /** The service's current keyring does not open under this `decryption_key` (the wallet key was rotated): unlock again. */
  | 'wallet_key_changed'
  /** The service answered with a keyring that is not the one sent or asked for. */
  | 'server_mismatch'
  /**
   * The service's keyring and this device's disagree on a key (same card
   * address, different private key) and this device's own entry is not valid
   * either, so neither copy can be trusted to win. Nothing was changed.
   */
  | 'keyring_conflict';

export class KeyringSyncError extends Error {
  readonly code: KeyringSyncErrorCode;
  readonly status?: number;
  constructor(code: KeyringSyncErrorCode, message: string, status?: number) {
    super(message);
    this.name = 'KeyringSyncError';
    this.code = code;
    if (status !== undefined) this.status = status;
  }
}

/** Stale-keyring merges one upload tries before giving up. */
const MAX_STALE_MERGES = 3;

const ENTRY_ID = /^[0-9a-f]{64}$/;

/**
 * Whether `entry` is well formed: its id is 64 lowercase hex digits (a card id, or the slot's `wallet_id`) and its key is an ML-DSA-44 secret key.
 * Since the private card format a card id is the hash of the DID identifier and a `wallet_id` is random, so no id can be checked against its
 * key from the keyring alone (the old check, `keccak256(public key) === id`, is gone); an entry is trusted because the keyring opened under
 * `decryption_key`, which authenticates it. This only keeps malformed entries out of a merge.
 */
export function keyringEntryIsConsistent(entry: KeyringEntry): boolean {
  if (!ENTRY_ID.test(entry.cardAddress)) return false;
  try {
    mlDsa44GetPublicKey(entry.privateKey);
    return true;
  } catch {
    return false;
  }
}

/**
 * Union of two keyrings by card address. Every entry of `trusted` is kept, in
 * order; an entry of `other` is added only when its address is new and its
 * private key matches the address. Never drops anything from `trusted`.
 */
export function mergeKeyringEntries(trusted: KeyringEntry[], other: KeyringEntry[]): KeyringEntry[] {
  const seen = new Set(trusted.map((e) => e.cardAddress));
  const out = [...trusted];
  for (const e of other) {
    if (seen.has(e.cardAddress) || !keyringEntryIsConsistent(e)) continue;
    seen.add(e.cardAddress);
    out.push(e);
  }
  return out;
}

function authorization(target: KeyringSyncTarget): Record<string, string> {
  return { authorization: `Bearer ${target.sessionToken}` };
}

/**
 * The account's current `keyring_id` (`GET /accounts/{wallet_id}/service-secret`, wallet.md §7.3).
 * The same response carries `service_secret` and this device's `device_wrapper`,
 * which are not needed here: the raw response bytes are zeroed once parsed.
 */
async function currentServiceKeyringId(target: KeyringSyncTarget): Promise<string> {
  const r = await requestOutcome<{ keyring_id?: string }>(
    target.transport,
    'GET',
    `/accounts/${target.walletId}/service-secret`,
    undefined,
    authorization(target),
    true
  );
  if (!isOk(r.status) || typeof r.body.keyring_id !== 'string') {
    throw new KeyringSyncError('upload_failed', `GET service-secret returned status ${r.status}; cannot read the current keyring_id.`, r.status);
  }
  return r.body.keyring_id;
}

/** `GET /keyrings/{keyring_id}`, checked against its id. */
async function fetchServiceKeyring(target: KeyringSyncTarget, keyringId: string): Promise<Uint8Array> {
  const r = await requestOutcome<{ encrypted_blob?: string }>(target.transport, 'GET', `/keyrings/${keyringId}`);
  if (!isOk(r.status) || typeof r.body.encrypted_blob !== 'string') {
    throw new KeyringSyncError('upload_failed', `GET /keyrings/${keyringId} returned status ${r.status}.`, r.status);
  }
  const blob = base64UrlToBytes(r.body.encrypted_blob);
  if (computeKeyringId(blob) !== keyringId) {
    throw new KeyringSyncError('server_mismatch', `The service served a keyring that does not hash to ${keyringId}.`);
  }
  return blob;
}

/** The account key entry of `entries` (the entry named by `walletId`), which must be well formed. */
export function accountKeyringEntry(entries: KeyringEntry[], walletId: string): KeyringEntry {
  const account = entries.find((e) => e.cardAddress === walletId);
  if (!account || !keyringEntryIsConsistent(account)) {
    throw new KeyringSyncError('keyring_mismatch', `The keyring has no valid account key for wallet ${walletId}.`);
  }
  return account;
}

export interface UploadKeyringParams {
  target: KeyringSyncTarget;
  decryptionKey: Uint8Array;
  /** The keyring to install, encrypted under `decryptionKey`. */
  blob: Uint8Array;
  /** The keyring it replaces: the service's current `keyring_id` as this device last saw it. */
  expectedKeyringId: string;
  /**
   * Called before every PUT after the first (a stale-keyring merge built a new
   * blob), so the caller can stage it locally first: a retry then resends the
   * same blob instead of building another.
   */
  onRestage?: (blob: Uint8Array, expectedKeyringId: string) => Promise<void>;
}

export interface UploadKeyringResult {
  /** The keyring the service now holds (the merged one after a stale-keyring merge). */
  blob: Uint8Array;
  keyringId: string;
}

/**
 * Installs `blob` as the account's keyring with a keyring-only PUT (see the
 * module doc), merging with the service's keyring on a stale-keyring 409.
 * Throws {@link KeyringSyncError}; on any throw the service holds either its
 * previous keyring or one that contains every entry of `blob`.
 */
export async function uploadKeyring(p: UploadKeyringParams): Promise<UploadKeyringResult> {
  const { target, decryptionKey } = p;
  let blob = p.blob;
  let expected = p.expectedKeyringId;
  for (let merges = 0; ; merges++) {
    const entries = openOrThrow(blob, decryptionKey, 'keyring_mismatch', 'The keyring to upload does not open under decryption_key.');
    let body: Record<string, unknown>;
    try {
      const account = accountKeyringEntry(entries, target.walletId);
      body = await signedRequestBody(target.transport, target.walletId, account.privateKey, 'keyring-update', {
        new_encrypted_keyring_blob: bytesToBase64Url(blob),
        rotate_service_secret: false,
        expected_keyring_id: expected,
      });
    } catch (err) {
      if (err instanceof KeyringSyncError) throw err;
      throw new KeyringSyncError('upload_failed', `Could not sign the keyring update: ${(err as Error).message}`);
    } finally {
      wipeEntries(entries);
    }
    const blobId = computeKeyringId(blob);
    let r;
    try {
      r = await requestOutcome<{ keyring_id?: string }>(target.transport, 'PUT', `/accounts/${target.walletId}/keyring`, body, authorization(target));
    } catch (err) {
      throw new KeyringSyncError('upload_failed', `PUT keyring failed: ${(err as Error).message}`);
    }
    if (isOk(r.status)) {
      if (r.body.keyring_id !== blobId) {
        throw new KeyringSyncError('server_mismatch', 'The service reported a keyring_id other than keccak256 of the uploaded keyring.');
      }
      return { blob, keyringId: blobId };
    }
    if (!isStaleKeyringResponse(r)) {
      throw new KeyringSyncError('upload_failed', `PUT /accounts/${target.walletId}/keyring returned status ${r.status}${r.body.error ? ` (${r.body.error})` : ''}.`, r.status);
    }

    // 409 stale_keyring.
    const current = await currentServiceKeyringId(target);
    if (current === blobId) return { blob, keyringId: blobId }; // an earlier attempt landed
    if (merges >= MAX_STALE_MERGES) {
      throw new KeyringSyncError('stale_keyring', 'The wallet keyring kept changing on the service; nothing was claimed. Try again.', 409);
    }
    const remoteBlob = await fetchServiceKeyring(target, current);
    const remote = openOrThrow(
      remoteBlob,
      decryptionKey,
      'wallet_key_changed',
      "The service's keyring does not open under this decryption_key (the wallet key changed); unlock the wallet again."
    );
    const ours = openOrThrow(blob, decryptionKey, 'keyring_mismatch', 'The keyring to upload does not open under decryption_key.');
    try {
      blob = encryptKeyring(mergeKeyringEntries(ours, remote), decryptionKey);
    } finally {
      wipeEntries(remote);
      wipeEntries(ours);
    }
    expected = current;
    if (p.onRestage) await p.onRestage(blob, expected);
  }
}

/**
 * Whether the service's keyring can be adopted as is: a valid account-key entry for
 * `walletId`, every entry's private key the key of its address, and byte-equal
 * private keys wherever it shares an address with this device's keyring.
 */
function remoteAgreesWithLocal(remote: KeyringEntry[], local: KeyringEntry[], walletId: string): boolean {
  try {
    accountKeyringEntry(remote, walletId);
  } catch {
    return false;
  }
  if (!remote.every(keyringEntryIsConsistent)) return false;
  const byAddress = new Map(local.map((e) => [e.cardAddress, e.privateKey]));
  return remote.every((e) => {
    const mine = byAddress.get(e.cardAddress);
    return mine === undefined || bytesEqual(mine, e.privateKey);
  });
}

/** Throws `keyring_conflict` when an address holds different keys on each side and this device's entry is not valid. */
function assertNoUnresolvableConflict(remote: KeyringEntry[], local: KeyringEntry[]): void {
  const byAddress = new Map(remote.map((e) => [e.cardAddress, e.privateKey]));
  for (const e of local) {
    const theirs = byAddress.get(e.cardAddress);
    if (theirs !== undefined && !bytesEqual(theirs, e.privateKey) && !keyringEntryIsConsistent(e)) {
      throw new KeyringSyncError('keyring_conflict', `The service's keyring and this device's hold different keys for ${e.cardAddress}, and this device's is not valid either.`);
    }
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function openOrThrow(blob: Uint8Array, key: Uint8Array, code: KeyringSyncErrorCode, message: string): KeyringEntry[] {
  try {
    return decryptKeyring(blob, key);
  } catch {
    throw new KeyringSyncError(code, message);
  }
}

export function wipeEntries(entries: KeyringEntry[]): void {
  for (const e of entries) e.privateKey.fill(0);
}

export interface SyncKeyringOptions extends KeyringSyncTarget {
  storageProvider: StorageProvider;
  /** The wallet's `decryption_key` (from an unlock). */
  decryptionKey: Uint8Array;
  /** Storage key of the cached keyring blob. Defaults to `'keyring'`. */
  storageKey?: string;
}

export interface SyncKeyringResult {
  /**
   * `'in_sync'`: the cached keyring is the service's. `'adopted'`: the service
   * held everything this device has, and more, and every entry of it is valid
   * (a valid account-key entry for this card, each private key the key of its
   * address, and the same bytes as this device's copy for every shared
   * address); the cache now holds the service's keyring. `'uploaded'`: this
   * device held keys the service did not (cards accepted by an SDK version that
   * never uploaded them), or the service's keyring failed one of those checks;
   * this device's entries, kept as they are, were merged with the valid entries
   * of the service's keyring and uploaded.
   */
  outcome: 'in_sync' | 'adopted' | 'uploaded';
  keyringId: string;
  /** Card addresses in the keyring now, the account key's included. */
  cardAddresses: string[];
}

/**
 * Brings this device's cached keyring and the service's keyring together,
 * without dropping anything from either. Run it on unlock to pick up cards
 * another device added, and once after upgrading from an SDK that kept
 * accepted card keys only in local storage: those keys were never backed up,
 * and this uploads them. Changes the service only when this device holds a key
 * the service lacks (then every channel is notified, `keyring_replaced`).
 */
export async function syncKeyringWithService(options: SyncKeyringOptions): Promise<SyncKeyringResult> {
  const storageKey = options.storageKey ?? 'keyring';
  const target: KeyringSyncTarget = { transport: options.transport, walletId: options.walletId, sessionToken: options.sessionToken };
  const local = await options.storageProvider.get(storageKey);
  if (!local) throw new KeyringSyncError('no_keyring', 'No keyring is cached on this device.');
  const localEntries = openOrThrow(local, options.decryptionKey, 'keyring_mismatch', 'The cached keyring does not open under decryption_key.');
  try {
    accountKeyringEntry(localEntries, options.walletId);
    const localId = computeKeyringId(local);
    const current = await currentServiceKeyringId(target);
    if (current === localId) {
      return { outcome: 'in_sync', keyringId: localId, cardAddresses: localEntries.map((e) => e.cardAddress) };
    }
    const remoteBlob = await fetchServiceKeyring(target, current);
    const remote = openOrThrow(
      remoteBlob,
      options.decryptionKey,
      'wallet_key_changed',
      "The service's keyring does not open under this decryption_key (the wallet key changed); unlock the wallet again."
    );
    try {
      const remoteAddresses = new Set(remote.map((e) => e.cardAddress));
      const missing = localEntries.filter((e) => !remoteAddresses.has(e.cardAddress));
      const trustworthy = remoteAgreesWithLocal(remote, localEntries, options.walletId);
      if (missing.length === 0 && trustworthy) {
        await options.storageProvider.set(storageKey, remoteBlob);
        return { outcome: 'adopted', keyringId: current, cardAddresses: remote.map((e) => e.cardAddress) };
      }
      // This device's entries are kept as they are; the service's keyring adds
      // only valid entries at new addresses. When the service's copy failed a
      // check, a shared address whose local entry is not valid either cannot be
      // settled from here.
      if (!trustworthy) assertNoUnresolvableConflict(remote, localEntries);
      const merged = mergeKeyringEntries(localEntries, remote);
      const uploaded = await uploadKeyring({ target, decryptionKey: options.decryptionKey, blob: encryptKeyring(merged, options.decryptionKey), expectedKeyringId: current });
      await options.storageProvider.set(storageKey, uploaded.blob);
      const finalEntries = decryptKeyring(uploaded.blob, options.decryptionKey);
      const cardAddresses = finalEntries.map((e) => e.cardAddress);
      wipeEntries(finalEntries);
      return { outcome: 'uploaded', keyringId: uploaded.keyringId, cardAddresses };
    } finally {
      wipeEntries(remote);
    }
  } finally {
    wipeEntries(localEntries);
  }
}

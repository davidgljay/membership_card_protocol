import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import {
  bytesToBase64Url,
  base64UrlToBytes,
  keccak256,
  mlDsa44GetPublicKey,
  mlDsa44Sign,
} from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport, PasskeyProvider, StorageProvider } from '@membership-card-protocol/app-sdk';
import { passkeyOutputFromPrf } from './kdf.js';
import { encryptKeyring, decryptKeyring, computeKeyringId, type KeyringEntry } from './keyring.js';
import { wrapForDevice, unwrapDeviceWrapper, KEYRING_KEY_LENGTH } from './deviceWrapper.js';
import { requestJson, requestOutcome, isOk } from './httpJson.js';
import { serviceChallengeBytes } from './signingGuards.js';
import {
  passkeyLoginInternal,
  signedRequestBody,
  saveDeviceCredentialId,
  DeviceAccessError,
  type LoginInternal,
} from './deviceSession.js';
import { bytesEqual } from './webauthn.js';

/**
 * Resumable keyring finalization (H3). `setupWallet`, `recoverWallet` and
 * `migrateToDeviceWrappers` each create a new `decryption_key` and then make
 * service calls that cannot be undone (account creation, a `service_secret`
 * rotation, backup registrations, keyring PUTs). Until this module existed the
 * new key lived only in memory: a crash, a closed tab or a dropped connection
 * between those calls lost the wallet for good.
 *
 * Now, BEFORE the first irreversible call, the flow writes a pending record:
 *
 *  - `sealed`: the new `decryption_key`, AES-256-GCM under
 *    `HKDF-SHA3-256(ikm = device_passkey_output, salt = credential_id, info =
 *    "card-protocol-pending-keyring-v1")`, aad = UTF-8(JSON.stringify([1, flow,
 *    card_hash, credential_id, webauthn_public_key])) (base64url fields), with
 *    `recovery_id` appended to that array for a recovery (the rotation it
 *    names, step 1.10), so
 *    none of the record's cleartext fields can be swapped (say, another
 *    public key for resume to register) without the record failing to open.
 *    `device_passkey_output` comes from this device passkey's PRF output, so
 *    only a fresh user-verified assertion with this device's own passkey can
 *    open it; the stored record alone is useless.
 *  - `staged_blob`: the keyring blob (already ciphertext under that key) the
 *    flow is about to submit, re-staged before every keyring PUT, so the local
 *    copy is never behind the service.
 *
 * and deletes it only once the keyring, this device's wrapper and the local
 * cache all agree. {@link resumePendingKeyring} finishes whatever was left: it
 * re-creates the account (setup) or re-runs the rotation (recovery) when the
 * service never saw this device, installs this device's wrapper with a final
 * keyring PUT when the service does not hold it yet, and caches the keyring.
 * Every step is idempotent, so it can itself be interrupted and run again.
 *
 * Steps after finalization (device sub-card, backups, details) are not
 * replayed: the result says so, and `registerDeviceSubCardFromDevice` /
 * `addBackupsFromDevice` finish them from the unlocked wallet.
 */

export const PENDING_KEYRING_STORAGE_KEY = 'pending-keyring';
const PENDING_KEYRING_INFO = new TextEncoder().encode('card-protocol-pending-keyring-v1');
const NONCE = 12;

export type PendingKeyringFlow = 'setup' | 'recovery' | 'migration';

interface PendingKeyringRecord {
  v: 1;
  flow: PendingKeyringFlow;
  card_hash: string;
  credential_id: string;
  /** COSE public key of this device's passkey (setup and recovery register it again if the service never saw it). */
  webauthn_public_key: string | null;
  /** Recovery flow: the released recovery its `service_secret` rotation names (wallet.md §7.3). */
  recovery_id?: string;
  staged_blob: string;
  sealed: string;
  created_at: string;
}

export class PendingKeyringError extends Error {
  readonly code: 'pending_exists' | 'no_pending' | 'unseal_failed' | 'keyring_mismatch' | 'not_registered' | 'finalize_failed';
  constructor(code: PendingKeyringError['code'], message: string) {
    super(message);
    this.name = 'PendingKeyringError';
    this.code = code;
  }
}

function sealKey(devicePasskeyOutput: Uint8Array, credentialId: Uint8Array): Uint8Array {
  return hkdf(sha3_256, devicePasskeyOutput, credentialId, PENDING_KEYRING_INFO, 32);
}

/** Every cleartext field resume acts on, unambiguously (a JSON array of strings). */
function sealAad(h: Pick<PendingKeyringRecord, 'v' | 'flow' | 'card_hash' | 'credential_id' | 'webauthn_public_key' | 'recovery_id'>): Uint8Array {
  const fields: unknown[] = [h.v, h.flow, h.card_hash, h.credential_id, h.webauthn_public_key];
  if (h.recovery_id !== undefined) fields.push(h.recovery_id);
  return new TextEncoder().encode(JSON.stringify(fields));
}

async function load(storage: StorageProvider): Promise<PendingKeyringRecord | null> {
  const raw = await storage.get(PENDING_KEYRING_STORAGE_KEY);
  if (!raw) return null;
  return JSON.parse(new TextDecoder().decode(raw)) as PendingKeyringRecord;
}

async function store(storage: StorageProvider, rec: PendingKeyringRecord): Promise<void> {
  await storage.set(PENDING_KEYRING_STORAGE_KEY, new TextEncoder().encode(JSON.stringify(rec)));
}

/** Refuses to start a flow that would overwrite an unfinished one (and lose its key). */
export async function assertNoPendingKeyring(storage: StorageProvider, fn: string): Promise<void> {
  if (await storage.get(PENDING_KEYRING_STORAGE_KEY)) {
    throw new PendingKeyringError(
      'pending_exists',
      `${fn}: an earlier setup, recovery or migration on this device did not finish. Call resumePendingKeyring first (or discardPendingKeyring to give it up).`
    );
  }
}

/** Seals the new `decryption_key` and stages the first blob. Call before the flow's first irreversible service call. */
export async function savePendingKeyring(
  storage: StorageProvider,
  p: {
    flow: PendingKeyringFlow;
    cardHash: string;
    credentialId: Uint8Array;
    webauthnPublicKey: Uint8Array | null;
    devicePasskeyOutput: Uint8Array;
    decryptionKey: Uint8Array;
    stagedBlob: Uint8Array;
    /** Recovery flow only: the released recovery the rotation names. */
    recoveryId?: string;
  }
): Promise<void> {
  const key = sealKey(p.devicePasskeyOutput, p.credentialId);
  try {
    const header = {
      v: 1 as const,
      flow: p.flow,
      card_hash: p.cardHash,
      credential_id: bytesToBase64Url(p.credentialId),
      webauthn_public_key: p.webauthnPublicKey ? bytesToBase64Url(p.webauthnPublicKey) : null,
      ...(p.recoveryId !== undefined ? { recovery_id: p.recoveryId } : {}),
    };
    const nonce = randomBytes(NONCE);
    const ct = gcm(key, nonce, sealAad(header)).encrypt(p.decryptionKey);
    const sealed = new Uint8Array(NONCE + ct.length);
    sealed.set(nonce, 0);
    sealed.set(ct, NONCE);
    await store(storage, {
      ...header,
      staged_blob: bytesToBase64Url(p.stagedBlob),
      sealed: bytesToBase64Url(sealed),
      created_at: new Date().toISOString(),
    });
  } finally {
    key.fill(0);
  }
}

/** Re-stages the blob about to be PUT (always before the PUT, so the local copy is never behind the service). */
export async function stagePendingBlob(storage: StorageProvider, blob: Uint8Array): Promise<void> {
  const rec = await load(storage);
  if (!rec) throw new PendingKeyringError('no_pending', 'stagePendingBlob: no pending keyring on this device.');
  rec.staged_blob = bytesToBase64Url(blob);
  await store(storage, rec);
}

/** Forgets the pending record (after the keyring and the wrapper are installed and cached). */
export async function clearPendingKeyring(storage: StorageProvider): Promise<void> {
  await storage.delete(PENDING_KEYRING_STORAGE_KEY);
}

export interface PendingKeyringInfo {
  flow: PendingKeyringFlow;
  cardHash: string;
  credentialId: Uint8Array;
  createdAt: string;
}

/** Public facts about an unfinished setup, recovery or migration on this device (nothing secret). */
export async function getPendingKeyring(storage: StorageProvider): Promise<PendingKeyringInfo | null> {
  const rec = await load(storage);
  if (!rec) return null;
  return { flow: rec.flow, cardHash: rec.card_hash, credentialId: base64UrlToBytes(rec.credential_id), createdAt: rec.created_at };
}

/**
 * Gives up an unfinished flow. The sealed key is destroyed: for a setup or a
 * recovery that already reached the service, this device can then only get
 * back in through a backup.
 */
export async function discardPendingKeyring(storage: StorageProvider): Promise<void> {
  await clearPendingKeyring(storage);
}

function unseal(rec: PendingKeyringRecord, devicePasskeyOutput: Uint8Array): Uint8Array {
  const credentialId = base64UrlToBytes(rec.credential_id);
  const key = sealKey(devicePasskeyOutput, credentialId);
  try {
    const sealed = base64UrlToBytes(rec.sealed);
    if (rec.v !== 1) throw new Error('version');
    const dk = gcm(key, sealed.slice(0, NONCE), sealAad(rec)).decrypt(sealed.slice(NONCE));
    if (dk.length !== KEYRING_KEY_LENGTH) throw new Error('length');
    return dk;
  } catch {
    throw new PendingKeyringError('unseal_failed', 'The pending keyring does not open with this device passkey.');
  } finally {
    key.fill(0);
  }
}

export interface ResumePendingKeyringOptions {
  transport: ObliviousProtocolTransport;
  /** This device's passkey provider (the credential the pending record names). */
  passkeyProvider: PasskeyProvider;
  storageProvider: StorageProvider;
  /** Storage key of the cached keyring blob. Defaults to `'keyring'`. */
  storageKey?: string;
}

export interface ResumePendingKeyringResult {
  flow: PendingKeyringFlow;
  cardHash: string;
  keyringId: string;
  credentialId: Uint8Array;
  sessionToken: string;
  sessionExpiresAt: string;
  /** True when the service already held this device's wrapper and keyring (only the local cache was missing). */
  alreadyFinalized: boolean;
}

/**
 * Finishes an interrupted `setupWallet`, `recoverWallet` or
 * `migrateToDeviceWrappers` on this device (see the module doc). Prompts for
 * this device's passkey (twice if the service never registered it).
 *
 * Call it promptly. The service cannot tell this device "you were never
 * registered" apart from "you were dropped since" (both are a 404 at login), so
 * for an interrupted RECOVERY, resuming after a later recovery of the same card
 * finished on another device repeats this device's rotation: that other device
 * is dropped and the keyring rolls back to the entries staged here. Hosts should
 * offer `discardPendingKeyring` instead when the holder has since recovered
 * elsewhere.
 */
export async function resumePendingKeyring(options: ResumePendingKeyringOptions): Promise<ResumePendingKeyringResult> {
  const { transport, passkeyProvider, storageProvider } = options;
  const rec = await load(storageProvider);
  if (!rec) throw new PendingKeyringError('no_pending', 'resumePendingKeyring: nothing to resume on this device.');
  const credentialId = base64UrlToBytes(rec.credential_id);
  const cardHash = rec.card_hash;
  const login = () => passkeyLoginInternal({ transport, passkeyProvider, cardHash, credentialId });

  let session: LoginInternal | null = null;
  let devicePasskeyOutput: Uint8Array | undefined;
  let decryptionKey: Uint8Array | undefined;
  let serviceSecret: Uint8Array | undefined;
  let entries: KeyringEntry[] = [];
  try {
    try {
      session = await login();
    } catch (err) {
      if (!(err instanceof DeviceAccessError) || err.code !== 'not_found') throw err;
    }
    let prf: Uint8Array | undefined;
    if (session) {
      prf = session.prfOutput;
    } else {
      prf = (await passkeyProvider.assert(randomBytes(32), credentialId)).prfOutput;
    }
    if (!prf) throw new DeviceAccessError('prf_unavailable', 'The device passkey returned no PRF output.');
    devicePasskeyOutput = passkeyOutputFromPrf(prf);
    prf.fill(0);
    decryptionKey = unseal(rec, devicePasskeyOutput);

    const staged = base64UrlToBytes(rec.staged_blob);
    try {
      entries = decryptKeyring(staged, decryptionKey);
    } catch {
      throw new PendingKeyringError('keyring_mismatch', 'The staged keyring does not decrypt under the pending key.');
    }
    const primary = entries.find((e) => e.cardAddress === cardHash);
    if (!primary) throw new PendingKeyringError('keyring_mismatch', 'The staged keyring has no entry for card_hash.');
    const primaryPublicKey = mlDsa44GetPublicKey(primary.privateKey);
    if (keccak256(primaryPublicKey) !== cardHash) throw new PendingKeyringError('keyring_mismatch', 'The staged primary key does not match card_hash.');

    if (!session) {
      // The service never registered this device: redo the flow's first call.
      if (rec.flow === 'migration' || !rec.webauthn_public_key) {
        throw new PendingKeyringError('not_registered', 'The wallet service no longer knows this device; it cannot be finalized from here.');
      }
      if (rec.flow === 'setup') {
        const c = await requestJson<{ challenge: string }>(transport, 'POST', '/accounts/challenge');
        const bytes = serviceChallengeBytes(c.challenge, 'resumePendingKeyring');
        await requestJson(transport, 'POST', '/accounts', {
          challenge: c.challenge,
          signature: bytesToBase64Url(mlDsa44Sign(primary.privateKey, bytes)),
          card_hash: cardHash,
          primary_pubkey: bytesToBase64Url(primaryPublicKey),
          webauthn_credential_id: rec.credential_id,
          webauthn_public_key: rec.webauthn_public_key,
          encrypted_keyring_blob: rec.staged_blob,
        });
      } else {
        // recovery: the provisional rotation again, registering this device as
        // the only one. It names the same recovery: the service spends a
        // recovery only on a rotation that happened, so if the first attempt
        // never took effect this one is accepted, and if it did, login above
        // would have found this device.
        if (!rec.recovery_id) {
          throw new PendingKeyringError('not_registered', 'The pending recovery names no recovery_id; start the recovery again.');
        }
        const body = await signedRequestBody(transport, cardHash, primary.privateKey, 'keyring-update', {
          new_encrypted_keyring_blob: rec.staged_blob,
          rotate_service_secret: true,
          recovery_id: rec.recovery_id,
          device: { webauthn_credential_id: rec.credential_id, webauthn_public_key: rec.webauthn_public_key, device_wrapper: bytesToBase64Url(randomBytes(60)) },
        });
        await requestJson(transport, 'PUT', `/accounts/${cardHash}/keyring`, body);
      }
      session = await login();
      session.prfOutput?.fill(0);
    }

    const secret = await requestOutcome<{ service_secret: string; device_wrapper: string | null }>(
      transport,
      'GET',
      `/accounts/${cardHash}/service-secret`,
      undefined,
      { authorization: `Bearer ${session.sessionToken}` }
    );
    if (!isOk(secret.status)) throw new PendingKeyringError('finalize_failed', `GET service-secret returned status ${secret.status}`);
    serviceSecret = base64UrlToBytes(secret.body.service_secret);
    const binding = { cardHash, credentialId };

    // Already finalized on the service (the wrapper opens to our key and the staged blob is served)?
    let finalBlob: Uint8Array | null = null;
    if (secret.body.device_wrapper) {
      let theirs: Uint8Array | undefined;
      try {
        theirs = unwrapDeviceWrapper(devicePasskeyOutput, serviceSecret, base64UrlToBytes(secret.body.device_wrapper), binding);
      } catch {
        theirs = undefined;
      }
      if (theirs && bytesEqual(theirs, decryptionKey)) {
        const served = await requestOutcome<{ encrypted_blob: string }>(transport, 'GET', `/keyrings/${computeKeyringId(staged)}`);
        if (isOk(served.status) && bytesEqual(base64UrlToBytes(served.body.encrypted_blob), staged)) finalBlob = staged;
      }
      theirs?.fill(0);
    }
    const alreadyFinalized = finalBlob !== null;

    if (!finalBlob) {
      const blob = encryptKeyring(entries, decryptionKey);
      await stagePendingBlob(storageProvider, blob);
      const wrapper = wrapForDevice(decryptionKey, devicePasskeyOutput, serviceSecret, binding);
      const body = await signedRequestBody(transport, cardHash, primary.privateKey, 'keyring-update', {
        new_encrypted_keyring_blob: bytesToBase64Url(blob),
        rotate_service_secret: false,
        device: { webauthn_credential_id: rec.credential_id, device_wrapper: bytesToBase64Url(wrapper) },
      });
      // This device installs its own wrapper, from its own session.
      const put = await requestJson<{ keyring_id: string }>(transport, 'PUT', `/accounts/${cardHash}/keyring`, body, {
        authorization: `Bearer ${session.sessionToken}`,
      });
      if (put.keyring_id !== computeKeyringId(blob)) {
        throw new PendingKeyringError('finalize_failed', 'resumePendingKeyring: server keyring_id does not match keccak256(blob).');
      }
      finalBlob = blob;
    }

    await storageProvider.set(options.storageKey ?? 'keyring', finalBlob);
    await saveDeviceCredentialId(storageProvider, credentialId);
    await clearPendingKeyring(storageProvider);
    return {
      flow: rec.flow,
      cardHash,
      keyringId: computeKeyringId(finalBlob),
      credentialId,
      sessionToken: session.sessionToken,
      sessionExpiresAt: session.expiresAt,
      alreadyFinalized,
    };
  } finally {
    session?.prfOutput?.fill(0);
    for (const e of entries) e.privateKey.fill(0);
    decryptionKey?.fill(0);
    serviceSecret?.fill(0);
    devicePasskeyOutput?.fill(0);
  }
}

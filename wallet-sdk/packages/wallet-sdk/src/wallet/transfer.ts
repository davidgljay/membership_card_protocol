import { gcm } from '@noble/ciphers/aes.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import {
  bytesToBase64Url,
  base64UrlToBytes,
  canonicalize,
  keccak256,
  mlDsa44GetPublicKey,
} from '@membership-card-protocol/app-sdk';
import type {
  CardVerifier,
  ObliviousProtocolTransport,
  PasskeyProvider,
  RegisterSubCardFn,
  SecureKeyProvider,
  SignedSubCardDocument,
  StorageProvider,
  WalletAppCardIdentity,
} from '@membership-card-protocol/app-sdk';
import { passkeyOutputFromPrf } from './kdf.js';
import { decryptKeyring, computeKeyringId, type KeyringEntry } from './keyring.js';
import { wrapForDevice, unwrapDeviceWrapper, KEYRING_KEY_LENGTH } from './deviceWrapper.js';
import { coseKeyFromAttestationObject, bytesEqual } from './webauthn.js';
import { entropyToWords, wordsToEntropy } from './bip39.js';
import { requestOutcome, isOk } from './httpJson.js';
import { fetchKeyringBlob } from './recovery.js';
import { registerDeviceSubCard } from './deviceSubCard.js';
import {
  withUnlockedWallet,
  signAction,
  saveDeviceCredentialId,
  passkeyLogin,
  type UnlockOptions,
} from './deviceSession.js';
import { restoreDetailsBackup, type RestoreDetailsOutcome } from '../details/backup.js';
import { DetailsProfileStore } from '../details/profile.js';

/**
 * Process 4: add a device (`wallet_backup_and_recovery.md` v0.5; `wallet.md
 * §7.12`; `wallet_sdk.md §5.8`).
 *
 *   target  beginDeviceAddAsTarget   passkey (PRF checked) + ML-KEM-768 keypair +
 *                                    transfer_secret; POST /transfer with a MACed
 *                                    entry; shows QR / words and the 6-digit code
 *   source  openTransferWindow       optional: Settings → Transfer to a new device
 *   source  previewDeviceAdd         GET the entry, check the MAC, derive the code
 *   source  authorizeDeviceAdd       re-checks all of that, compares the code the
 *                                    holder confirmed, unlocks (fresh passkey
 *                                    assertion), signs DeviceAddAuthorization,
 *                                    encrypts the hand-off to the target's KEM key
 *   target  completeDeviceAddAsTarget waits for release (425 → 'waiting'), opens
 *                                    the hand-off, registers its own wrapper and
 *                                    device, restores holder details, registers
 *                                    its device sub-card
 *
 * The service only ever sees the MACed entry, the KEM ciphertext and the
 * signed authorization: never `decryption_key`, the primary card key,
 * `transfer_secret` or a KEM private key.
 *
 * Byte formats (pinned in `wallet_backup_and_recovery.md §Byte Formats`):
 *  - QR: `mcard-transfer:v1:` + base64url(canonical JSON `{ v, transfer_id,
 *    service_url, transfer_secret }`); `transfer_secret` base64url.
 *  - Word code: 24 BIP-39 words of `transfer_id (16 bytes) || transfer_secret
 *    (16 bytes)` (Process 4 Step 3; 12 words cannot carry both 128-bit
 *    values). No `service_url`: the source uses its own primary service,
 *    which is where the target must have opened the mailbox anyway.
 *  - Entry MAC: HMAC-SHA3-256 under HKDF-SHA3-256(transfer_secret,
 *    info "card-protocol-transfer-entry-mac-v1") over canonical(body).
 *  - Confirmation code: the spec's HKDF (salt = UTF-8 of the transfer_id string),
 *    8 bytes, big-endian, mod 10^6, zero-padded.
 *  - Mailbox blob: `kem_ct (1088) || nonce (12) || AES-256-GCM(k, payload,
 *    aad = UTF-8 transfer_id)`; payload is JSON `{ wallet_id, decryption_key,
 *    service_secret, keyring_id }` with the keys base64url.
 *  - Mailbox read proof: the source uploads `read_key = HKDF-SHA3-256(
 *    transfer_secret, salt = UTF-8 transfer_id, info
 *    "card-protocol-transfer-mailbox-read-v1")` with the blob; every read sends
 *    `Authorization: TransferRead <issued_at ms>.<base64url HMAC-SHA3-256(
 *    read_key, canonical { issued_at, purpose: "transfer-mailbox-read",
 *    transfer_id })>`. The blob stays on the service until the target
 *    registers, so a read whose answer was lost is simply read again.
 */

const QR_PREFIX = 'mcard-transfer:v1:';
const ENTRY_MAC_INFO = new TextEncoder().encode('card-protocol-transfer-entry-mac-v1');
const CONFIRM_INFO = new TextEncoder().encode('card-protocol-transfer-confirm-v1');
const HANDOFF_INFO = new TextEncoder().encode('card-protocol-transfer-v1');
const PENDING_INFO = new TextEncoder().encode('card-protocol-transfer-pending-v1');
const MAILBOX_READ_INFO = new TextEncoder().encode('card-protocol-transfer-mailbox-read-v1');
const PENDING_STORAGE_KEY = 'device-add-pending';
const KEM_PK_LENGTH = 1184;
const KEM_CT_LENGTH = 1088;
const NONCE = 12;
const SECRET_LENGTH = 16;
export const TRANSFER_WINDOW_MAX_MS = 15 * 60 * 1000;
/** Default window: a minute under the 15-minute cap, so clock skew never pushes it over. */
const TRANSFER_WINDOW_DEFAULT_MS = 14 * 60 * 1000;

const utf8 = (s: string) => new TextEncoder().encode(s);

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// ─── Pairing payload (QR / words) ───────────────────────────────────────────

export interface TransferPairing {
  transferId: string;
  /** Present in the QR form; absent when typed as words (the source then uses its own service). */
  serviceUrl?: string;
  transferSecret: Uint8Array;
}

export function encodeTransferQr(p: { transferId: string; serviceUrl: string; transferSecret: Uint8Array }): string {
  const json = canonicalize({ v: 1, transfer_id: p.transferId, service_url: p.serviceUrl, transfer_secret: bytesToBase64Url(p.transferSecret) });
  return QR_PREFIX + bytesToBase64Url(json);
}

/** 24 words. Throws if `transferId` is not 16 bytes of base64url (the service's own format). */
export function encodeTransferWords(p: { transferId: string; transferSecret: Uint8Array }): string[] {
  const id = base64UrlToBytes(p.transferId);
  if (id.length !== 16 || bytesToBase64Url(id) !== p.transferId || p.transferSecret.length !== SECRET_LENGTH) {
    throw new Error('encodeTransferWords: transfer_id must be 16 bytes of base64url and transfer_secret 16 bytes.');
  }
  return entropyToWords(concat(id, p.transferSecret));
}

/**
 * True for anything that looks like a device-add pairing payload. The wallet's
 * general-purpose QR scanner MUST refuse these (Process 4 step 3); only the
 * add-device screens may pass them on.
 */
export function isTransferPairingPayload(input: string): boolean {
  return input.trim().startsWith(QR_PREFIX);
}

export type ParsePairingResult = { ok: true; pairing: TransferPairing } | { ok: false; reason: 'invalid_payload' | 'checksum' };

export function parseTransferPairing(input: string | string[]): ParsePairingResult {
  if (typeof input === 'string' && isTransferPairingPayload(input)) {
    try {
      const raw = JSON.parse(new TextDecoder().decode(base64UrlToBytes(input.trim().slice(QR_PREFIX.length)))) as Record<string, unknown>;
      const secret = typeof raw['transfer_secret'] === 'string' ? base64UrlToBytes(raw['transfer_secret']) : new Uint8Array();
      if (
        raw['v'] !== 1 ||
        typeof raw['transfer_id'] !== 'string' ||
        !/^[A-Za-z0-9_-]{8,64}$/.test(raw['transfer_id']) ||
        typeof raw['service_url'] !== 'string' ||
        secret.length !== SECRET_LENGTH
      ) {
        return { ok: false, reason: 'invalid_payload' };
      }
      return { ok: true, pairing: { transferId: raw['transfer_id'], serviceUrl: raw['service_url'], transferSecret: secret } };
    } catch {
      return { ok: false, reason: 'invalid_payload' };
    }
  }
  const decoded = wordsToEntropy(input);
  if (!decoded.ok) return { ok: false, reason: decoded.reason === 'checksum' ? 'checksum' : 'invalid_payload' };
  if (decoded.entropy.length !== 32) return { ok: false, reason: 'invalid_payload' };
  return {
    ok: true,
    pairing: { transferId: bytesToBase64Url(decoded.entropy.slice(0, 16)), transferSecret: decoded.entropy.slice(16) },
  };
}

// ─── Target entry, MAC and confirmation code ────────────────────────────────

interface TargetEntryBody {
  v: 1;
  kem_pk: string;
  webauthn_credential_id: string;
  webauthn_public_key: string;
  description: string;
  capabilities: { prf: boolean; hardware_key_storage: boolean };
}

interface TargetEntry {
  body: TargetEntryBody;
  mac: string;
}

function entryMac(transferSecret: Uint8Array, body: TargetEntryBody): Uint8Array {
  const key = hkdf(sha3_256, transferSecret, undefined, ENTRY_MAC_INFO, 32);
  try {
    return hmac(sha3_256, key, canonicalize(body));
  } finally {
    key.fill(0);
  }
}

/** `truncate6(HKDF-SHA3-256(ikm=transfer_secret, salt=transfer_id, info="card-protocol-transfer-confirm-v1" || target_kem_pk))`. */
export function deriveConfirmationCode(transferSecret: Uint8Array, transferId: string, targetKemPk: Uint8Array): string {
  const okm = hkdf(sha3_256, transferSecret, utf8(transferId), concat(CONFIRM_INFO, targetKemPk), 8);
  let n = 0n;
  for (const b of okm) n = (n << 8n) | BigInt(b);
  return (n % 1_000_000n).toString().padStart(6, '0');
}

/**
 * The mailbox read verifier key the source uploads with the hand-off
 * (`mailbox_read_key`): `HKDF-SHA3-256(ikm = transfer_secret, salt = UTF-8
 * transfer_id, info = "card-protocol-transfer-mailbox-read-v1", 32 bytes)`. One
 * way: the service holding it learns nothing that opens the entry MAC, the
 * confirmation code or the hand-off. Caller wipes the result.
 */
export function deriveMailboxReadKey(transferSecret: Uint8Array, transferId: string): Uint8Array {
  return hkdf(sha3_256, transferSecret, utf8(transferId), MAILBOX_READ_INFO, 32);
}

/**
 * The `Authorization` header value for `GET /transfer/{transfer_id}/payload`:
 * `TransferRead <issued_at>.<mac>`, with `mac = HMAC-SHA3-256(read_key,
 * canonicalize({ purpose: "transfer-mailbox-read", transfer_id, issued_at }))`
 * and `issued_at` this device's clock in integer milliseconds (the service
 * accepts 5 minutes of skew).
 */
export function mailboxReadAuthorization(transferSecret: Uint8Array, transferId: string, issuedAt: number = Date.now()): string {
  const key = deriveMailboxReadKey(transferSecret, transferId);
  try {
    const mac = hmac(sha3_256, key, canonicalize({ purpose: 'transfer-mailbox-read', transfer_id: transferId, issued_at: issuedAt }));
    return `TransferRead ${issuedAt}.${bytesToBase64Url(mac)}`;
  } finally {
    key.fill(0);
  }
}

function codesMatch(a: string, b: string): boolean {
  const norm = (s: string) => s.replace(/\D/g, '');
  const x = utf8(norm(a));
  const y = utf8(norm(b));
  return x.length === 6 && bytesEqual(x, y);
}

// ─── Hand-off encryption (Process 4 step 8) ─────────────────────────────────

interface HandoffPayload {
  wallet_id: string;
  decryption_key: string;
  service_secret: string;
  keyring_id: string;
}

function handoffKey(shared: Uint8Array, transferSecret: Uint8Array): Uint8Array {
  return hkdf(sha3_256, shared, transferSecret, HANDOFF_INFO, 32);
}

/** Exported for tests: encrypts the hand-off to the target's ML-KEM-768 key. */
export function sealHandoff(targetKemPk: Uint8Array, transferSecret: Uint8Array, transferId: string, payload: Uint8Array): Uint8Array {
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(targetKemPk);
  const k = handoffKey(sharedSecret, transferSecret);
  try {
    const nonce = randomBytes(NONCE);
    return concat(cipherText, nonce, gcm(k, nonce, utf8(transferId)).encrypt(payload));
  } finally {
    k.fill(0);
    sharedSecret.fill(0);
  }
}

/** Inverse of {@link sealHandoff}. Throws on any mismatch (wrong KEM key, wrong secret, wrong transfer, altered blob). */
export function openHandoff(blob: Uint8Array, targetKemSk: Uint8Array, transferSecret: Uint8Array, transferId: string): Uint8Array {
  if (blob.length < KEM_CT_LENGTH + NONCE + 16) throw new Error('openHandoff: mailbox blob too short.');
  const shared = ml_kem768.decapsulate(blob.slice(0, KEM_CT_LENGTH), targetKemSk.slice());
  const k = handoffKey(shared, transferSecret);
  try {
    const nonce = blob.slice(KEM_CT_LENGTH, KEM_CT_LENGTH + NONCE);
    return gcm(k, nonce, utf8(transferId)).decrypt(blob.slice(KEM_CT_LENGTH + NONCE));
  } finally {
    k.fill(0);
    shared.fill(0);
  }
}

// ─── Target: pending state, sealed under the new passkey's PRF output ──────

interface PendingSecretState {
  transfer_id: string;
  transfer_secret: string;
  kem_sk: string;
  kem_pk: string;
  webauthn_public_key: string;
  description: string;
  service_url: string;
}

interface PendingRecord {
  v: 1;
  credential_id: string;
  transfer_id: string;
  expires_at: string;
  sealed: string;
  /**
   * Set once the mailbox was read (H3): the opened hand-off, re-sealed under the
   * same PRF-derived key (aad "handoff:" + credential_id). From then on `sealed`
   * no longer holds the KEM private key or `transfer_secret`. Deleted only after
   * the device registration succeeded.
   */
  handoff?: string;
}

function sealUnder(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): string {
  const nonce = randomBytes(NONCE);
  return bytesToBase64Url(concat(nonce, gcm(key, nonce, aad).encrypt(plaintext)));
}

function openUnder(key: Uint8Array, sealedB64: string, aad: Uint8Array): Uint8Array {
  const sealed = base64UrlToBytes(sealedB64);
  return gcm(key, sealed.slice(0, NONCE), aad).decrypt(sealed.slice(NONCE));
}

function pendingKey(prfOutput: Uint8Array, credentialId: string): Uint8Array {
  const passkeyOutput = passkeyOutputFromPrf(prfOutput);
  try {
    return hkdf(sha3_256, passkeyOutput, utf8(credentialId), PENDING_INFO, 32);
  } finally {
    passkeyOutput.fill(0);
  }
}

export interface PendingDeviceAdd {
  credentialId: Uint8Array;
  transferId: string;
  /** When the source had to pair by (the mailbox's 10-minute pairing deadline). */
  pairingExpiresAt: string;
}

/** Public facts about a device add this target started and has not finished (for resuming after the app was closed). */
export async function getPendingDeviceAdd(storage: StorageProvider): Promise<PendingDeviceAdd | null> {
  const raw = await storage.get(PENDING_STORAGE_KEY);
  if (!raw) return null;
  const rec = JSON.parse(new TextDecoder().decode(raw)) as PendingRecord;
  return { credentialId: base64UrlToBytes(rec.credential_id), transferId: rec.transfer_id, pairingExpiresAt: rec.expires_at };
}

/** Forgets a pending add (destroys the sealed KEM private key). */
export async function abandonDeviceAdd(storage: StorageProvider): Promise<void> {
  await storage.delete(PENDING_STORAGE_KEY);
}

export class DeviceTransferError extends Error {
  readonly code:
    | 'prf_unavailable'
    | 'software_key_storage'
    | 'pending_exists'
    | 'no_pending_add'
    | 'bad_description'
    | 'handoff_invalid'
    | 'keyring_mismatch'
    | 'service_secret_mismatch'
    | 'register_failed'
    | 'mailbox_failed'
    /**
     * The service refused the mailbox read proof as too old or from the
     * future: this device's clock is more than 5 minutes off the service's.
     * `serverTime` / `clockSkewMs` say by how much when the service reports
     * its time. Nothing was discarded: fix the clock and call again.
     */
    | 'mailbox_clock_skew';
  /** True when calling the same function again may succeed: the pending add was kept. */
  readonly retryable: boolean;
  /** `mailbox_clock_skew`: the service clock (ms since the epoch), when it reported one. */
  declare readonly serverTime?: number;
  /** `mailbox_clock_skew`: this device's clock minus the service's, in ms, when known. */
  declare readonly clockSkewMs?: number;
  constructor(code: DeviceTransferError['code'], message: string, extra: { retryable?: boolean; serverTime?: number; clockSkewMs?: number } = {}) {
    super(message);
    this.name = 'DeviceTransferError';
    this.code = code;
    this.retryable = extra.retryable ?? false;
    if (extra.serverTime !== undefined) this.serverTime = extra.serverTime;
    if (extra.clockSkewMs !== undefined) this.clockSkewMs = extra.clockSkewMs;
  }
}

// ─── Target: begin ──────────────────────────────────────────────────────────

export interface BeginDeviceAddOptions {
  transport: ObliviousProtocolTransport;
  /** The target's own device-passkey provider: a platform authenticator, or a security key on a desktop without a PRF-capable one. */
  passkeyProvider: PasskeyProvider;
  storageProvider: StorageProvider;
  /** This wallet service's base URL, carried in the QR so the source can check it is its own primary service. */
  serviceUrl: string;
  /** Shown to the holder on the source and in notifications, e.g. "Chrome on Windows". At most 80 characters. */
  deviceDescription: string;
  /**
   * Whether this device's `SecureKeyProvider` keeps the device sub-card key
   * non-exportable (Secure Enclave, TPM, StrongBox/TEE). Process 4 §Desktop
   * targets: a browser-only wallet has no such storage and MUST NOT act as a
   * target, so `false` is refused here.
   */
  hardwareBackedKeyStorage: boolean;
  /** Replace an earlier unfinished add instead of refusing. */
  replacePending?: boolean;
}

export interface DeviceAddPairing {
  transferId: string;
  /** Pairing deadline (10 minutes). */
  expiresAt: string;
  /** Show as a QR code. */
  qrPayload: string;
  /** The same, typeable, for a source without a camera. */
  words: string[];
  /** Show next to the QR: the holder checks it matches the source's. */
  confirmationCode: string;
  credentialId: Uint8Array;
}

/**
 * Process 4 step 2 on the target. The new passkey must yield a PRF output:
 * feature detection is a real ceremony, not a platform list (§Desktop targets).
 * Some authenticators (security keys in particular) return PRF results only
 * from an assertion, so a registration without one is followed by one
 * assertion before giving up.
 */
export async function beginDeviceAddAsTarget(options: BeginDeviceAddOptions): Promise<DeviceAddPairing> {
  const { transport, passkeyProvider, storageProvider, serviceUrl } = options;
  if (!options.hardwareBackedKeyStorage) {
    throw new DeviceTransferError('software_key_storage', 'This device has no non-exportable key storage and cannot be added as a wallet device.');
  }
  const description = options.deviceDescription.trim();
  if (description.length > 80) throw new DeviceTransferError('bad_description', 'deviceDescription is longer than 80 characters.');
  if (!options.replacePending && (await storageProvider.get(PENDING_STORAGE_KEY))) {
    throw new DeviceTransferError('pending_exists', 'A device add is already pending on this device.');
  }

  const registration = await passkeyProvider.register(randomBytes(32));
  let prf = registration.prfOutput;
  if (!prf) prf = (await passkeyProvider.assert(randomBytes(32), registration.credentialId)).prfOutput;
  if (!prf) {
    throw new DeviceTransferError(
      'prf_unavailable',
      'This authenticator does not return a WebAuthn PRF output; use a security key that supports it as this device\'s passkey.'
    );
  }
  const publicKey = coseKeyFromAttestationObject(registration.attestationObject, registration.credentialId);
  const credentialB64 = bytesToBase64Url(registration.credentialId);

  const kem = ml_kem768.keygen();
  const transferSecret = randomBytes(SECRET_LENGTH);
  const body: TargetEntryBody = {
    v: 1,
    kem_pk: bytesToBase64Url(kem.publicKey),
    webauthn_credential_id: credentialB64,
    webauthn_public_key: bytesToBase64Url(publicKey),
    description,
    capabilities: { prf: true, hardware_key_storage: true },
  };
  const entry: TargetEntry = { body, mac: bytesToBase64Url(entryMac(transferSecret, body)) };

  const created = await requestOutcome<{ transfer_id: string; expires_at: string }>(transport, 'POST', '/transfer', { target_entry: entry });
  if (!isOk(created.status)) {
    kem.secretKey.fill(0);
    prf.fill(0);
    throw new DeviceTransferError('mailbox_failed', `POST /transfer returned status ${created.status}`);
  }
  const transferId = created.body.transfer_id;

  const state: PendingSecretState = {
    transfer_id: transferId,
    transfer_secret: bytesToBase64Url(transferSecret),
    kem_sk: bytesToBase64Url(kem.secretKey),
    kem_pk: body.kem_pk,
    webauthn_public_key: body.webauthn_public_key,
    description,
    service_url: serviceUrl,
  };
  const key = pendingKey(prf, credentialB64);
  const nonce = randomBytes(NONCE);
  const plaintext = utf8(JSON.stringify(state));
  const sealed = concat(nonce, gcm(key, nonce, utf8(credentialB64)).encrypt(plaintext));
  plaintext.fill(0);
  key.fill(0);
  prf.fill(0);
  kem.secretKey.fill(0);
  const record: PendingRecord = { v: 1, credential_id: credentialB64, transfer_id: transferId, expires_at: created.body.expires_at, sealed: bytesToBase64Url(sealed) };
  await storageProvider.set(PENDING_STORAGE_KEY, utf8(JSON.stringify(record)));

  return {
    transferId,
    expiresAt: created.body.expires_at,
    qrPayload: encodeTransferQr({ transferId, serviceUrl, transferSecret }),
    words: encodeTransferWords({ transferId, transferSecret }),
    confirmationCode: deriveConfirmationCode(transferSecret, transferId, kem.publicKey),
    credentialId: registration.credentialId,
  };
}

// ─── Source: preview ────────────────────────────────────────────────────────

export type DeviceAddPreviewFailure =
  | 'invalid_payload'
  | 'checksum'
  | 'wrong_service'
  | 'not_found'
  | 'expired'
  | 'already_authorized'
  | 'mac_mismatch'
  | 'malformed_entry'
  | 'target_unsuitable';

export interface DeviceAddPreview {
  transferId: string;
  confirmationCode: string;
  targetDescription: string;
  targetCapabilities: { prf: boolean; hardwareKeyStorage: boolean };
  targetCredentialId: string;
  /** Pairing deadline. */
  expiresAt: string;
}

export type DeviceAddPreviewOutcome = ({ ok: true } & DeviceAddPreview) | { ok: false; reason: DeviceAddPreviewFailure };

interface VerifiedTarget extends DeviceAddPreview {
  pairing: TransferPairing;
  kemPk: Uint8Array;
  publicKey: string;
}

function normalizeUrl(u: string): string {
  return u.trim().replace(/\/+$/, '').toLowerCase();
}

async function verifyTarget(
  transport: ObliviousProtocolTransport,
  input: string | string[],
  serviceUrl: string | undefined
): Promise<{ ok: true; target: VerifiedTarget } | { ok: false; reason: DeviceAddPreviewFailure }> {
  const parsed = parseTransferPairing(input);
  if (!parsed.ok) return parsed;
  const { pairing } = parsed;
  if (pairing.serviceUrl && serviceUrl && normalizeUrl(pairing.serviceUrl) !== normalizeUrl(serviceUrl)) {
    return { ok: false, reason: 'wrong_service' };
  }
  const res = await requestOutcome<{ target_entry: unknown; status: string; expires_at: string }>(
    transport,
    'GET',
    `/transfer/${encodeURIComponent(pairing.transferId)}/target`
  );
  if (res.status === 404) return { ok: false, reason: 'not_found' };
  if (res.status === 410) return { ok: false, reason: 'expired' };
  if (!isOk(res.status)) return { ok: false, reason: 'not_found' };
  if (res.body.status !== 'open') return { ok: false, reason: 'already_authorized' };

  const entry = res.body.target_entry as Partial<TargetEntry> | null;
  if (!entry || typeof entry !== 'object' || typeof entry.mac !== 'string' || !entry.body || typeof entry.body !== 'object') {
    return { ok: false, reason: 'mac_mismatch' };
  }
  // MAC first, over exactly what the service returned: nothing in an entry is
  // looked at before it is known to come from the holder of transfer_secret.
  let macOk = false;
  try {
    macOk = bytesEqual(entryMac(pairing.transferSecret, entry.body), base64UrlToBytes(entry.mac));
  } catch {
    macOk = false;
  }
  if (!macOk) return { ok: false, reason: 'mac_mismatch' };

  const b = entry.body;
  let kemPk: Uint8Array;
  try {
    kemPk = base64UrlToBytes(b.kem_pk);
    const cred = base64UrlToBytes(b.webauthn_credential_id);
    base64UrlToBytes(b.webauthn_public_key);
    if (b.v !== 1 || kemPk.length !== KEM_PK_LENGTH || cred.length === 0 || typeof b.description !== 'string' || b.description.length > 80) {
      return { ok: false, reason: 'malformed_entry' };
    }
    // ML-KEM encapsulation key validity (FIPS 203 §7.2 modulus check): encapsulate throws on a bad key.
    ml_kem768.encapsulate(kemPk).sharedSecret.fill(0);
  } catch {
    return { ok: false, reason: 'malformed_entry' };
  }
  if (!b.capabilities?.prf || !b.capabilities?.hardware_key_storage) return { ok: false, reason: 'target_unsuitable' };

  return {
    ok: true,
    target: {
      pairing,
      kemPk,
      publicKey: b.webauthn_public_key,
      transferId: pairing.transferId,
      confirmationCode: deriveConfirmationCode(pairing.transferSecret, pairing.transferId, kemPk),
      targetDescription: b.description,
      targetCapabilities: { prf: !!b.capabilities.prf, hardwareKeyStorage: !!b.capabilities.hardware_key_storage },
      targetCredentialId: b.webauthn_credential_id,
      expiresAt: res.body.expires_at,
    },
  };
}

/**
 * Process 4 steps 3–5 on the source: fetches the target's entry, checks its
 * MAC under `transfer_secret` (a mismatch aborts), and derives the code the
 * source shows. `serviceUrl` is this wallet's own service; a QR naming another
 * one is refused.
 */
export async function previewDeviceAdd(options: {
  transport: ObliviousProtocolTransport;
  pairing: string | string[];
  serviceUrl?: string;
}): Promise<DeviceAddPreviewOutcome> {
  const v = await verifyTarget(options.transport, options.pairing, options.serviceUrl);
  if (!v.ok) return v;
  const t = v.target;
  return {
    ok: true,
    transferId: t.transferId,
    confirmationCode: t.confirmationCode,
    targetDescription: t.targetDescription,
    targetCapabilities: t.targetCapabilities,
    targetCredentialId: t.targetCredentialId,
    expiresAt: t.expiresAt,
  };
}

// ─── Source: transfer window ────────────────────────────────────────────────

export interface OpenTransferWindowOptions extends UnlockOptions {
  /** At most 15 minutes; defaults to 14 (a margin for clock skew). */
  durationMs?: number;
}

export interface TransferWindow {
  transferWindowId: string;
  openedAt: string;
  expiresAt: string;
}

/**
 * Settings → Transfer to a new device (§The Device-Add Delay and the Transfer
 * Window). Runs the card-use check itself (a fresh passkey assertion with user
 * verification, through the unlock) and signs `TransferWindow { wallet_id,
 * opened_at, expires_at }` with the primary card key. One device add (or one
 * early recovery approval) completes immediately through it.
 */
export async function openTransferWindow(options: OpenTransferWindowOptions): Promise<TransferWindow> {
  const duration = Math.min(options.durationMs ?? TRANSFER_WINDOW_DEFAULT_MS, TRANSFER_WINDOW_MAX_MS);
  if (!(duration > 0)) throw new Error('openTransferWindow: durationMs must be positive.');
  return withUnlockedWallet(options, async (w) => {
    const openedAt = new Date();
    const transferWindow = {
      wallet_id: w.walletId,
      opened_at: openedAt.toISOString(),
      expires_at: new Date(openedAt.getTime() + duration).toISOString(),
    };
    const signed = await signAction(options.transport, w.walletId, w.primarySecretKey, 'transfer-window', transferWindow);
    const res = await requestOutcome<{ transfer_window_id: string; expires_at: string }>(
      options.transport,
      'POST',
      `/accounts/${w.walletId}/transfer-window`,
      { ...signed, transfer_window: transferWindow },
      { authorization: `Bearer ${w.sessionToken}` }
    );
    if (!isOk(res.status)) throw new Error(`openTransferWindow: the service refused (${res.status}): ${res.body.error ?? ''}`);
    return { transferWindowId: res.body.transfer_window_id, openedAt: transferWindow.opened_at, expiresAt: res.body.expires_at };
  });
}

// ─── Source: authorize and hand off ─────────────────────────────────────────

export interface AuthorizeDeviceAddOptions extends UnlockOptions {
  /** The scanned QR payload or the typed words. Re-verified here; nothing from `previewDeviceAdd` is trusted. */
  pairing: string | string[];
  /**
   * The code the holder confirmed matches the target's screen. Hosts should
   * have the holder type the target's code rather than tap "they match".
   */
  confirmationCode: string;
  /** From `openTransferWindow`. Without one, or with one that is expired or used, the add waits 72 hours. */
  transferWindowId?: string;
  /** This wallet's own service URL; a QR naming another is refused. */
  serviceUrl?: string;
}

export type AuthorizeDeviceAddOutcome =
  | {
      ok: true;
      transferId: string;
      /**
       * 'immediate' only when the response proves it: a transfer window was
       * sent, the service returned no `security_action_id`, and `releasesAt` is
       * now (within clock skew). Anything else is reported 'delayed'.
       */
      path: 'immediate' | 'delayed';
      releasesAt: string;
      /** Delayed path: cancel with `cancelSecurityAction` until `releasesAt`. */
      securityActionId?: string;
      /**
       * Set when the service's answer did not add up (a future `releases_at`
       * without a `security_action_id`, or an unreadable `releases_at`): the
       * add is treated as delayed, but the holder has no cancel handle from
       * this response. Show it; a backup factor can still reverse the add.
       */
      inconsistentResponse?: string;
    }
  | {
      ok: false;
      reason: DeviceAddPreviewFailure | 'confirmation_mismatch' | 'recovery_pending' | 'keyring_stale' | 'rejected' | 'payload_upload_failed';
      status?: number;
      message?: string;
      /** Set when the add was authorized but the hand-off upload failed: cancel it. */
      securityActionId?: string;
    };

/**
 * Process 4 steps 6–8 on the source. Checks, in order, before anything is
 * unlocked or signed: the pairing payload, the target entry's MAC, and that
 * the confirmed code equals the one derived from the target's KEM key (a
 * substituted key changes it). Then the fresh-user-verification unlock,
 * `DeviceAddAuthorization` signed with the primary card key, and the hand-off
 * `{ wallet_id, decryption_key, service_secret, keyring_id }` encrypted to the
 * target's ML-KEM-768 key. Every secret is wiped before this returns.
 */
export async function authorizeDeviceAdd(options: AuthorizeDeviceAddOptions): Promise<AuthorizeDeviceAddOutcome> {
  const { transport } = options;
  const v = await verifyTarget(transport, options.pairing, options.serviceUrl);
  if (!v.ok) return v;
  const target = v.target;
  if (!codesMatch(options.confirmationCode, target.confirmationCode)) return { ok: false, reason: 'confirmation_mismatch' };

  return withUnlockedWallet(options, async (w): Promise<AuthorizeDeviceAddOutcome> => {
    // The target fetches the keyring by id from the federation: refuse to hand
    // over an id the service no longer serves (this device's cache is stale).
    const served = await requestOutcome<{ encrypted_blob: string }>(transport, 'GET', `/keyrings/${w.keyringId}`);
    if (!isOk(served.status) || !bytesEqual(base64UrlToBytes(served.body.encrypted_blob), w.keyringBlob)) {
      return { ok: false, reason: 'keyring_stale', status: served.status };
    }

    const payload = utf8(
      JSON.stringify({
        wallet_id: w.walletId,
        decryption_key: bytesToBase64Url(w.decryptionKey),
        service_secret: bytesToBase64Url(w.serviceSecret),
        keyring_id: w.keyringId,
      } satisfies HandoffPayload)
    );
    let mailboxBlob: Uint8Array;
    try {
      mailboxBlob = sealHandoff(target.kemPk, target.pairing.transferSecret, target.transferId, payload);
    } finally {
      payload.fill(0);
    }

    const authorization = {
      wallet_id: w.walletId,
      transfer_id: target.transferId,
      target_kem_pk_hash: keccak256(target.kemPk),
      target_webauthn_credential_id: target.targetCredentialId,
      ...(options.transferWindowId ? { transfer_window_id: options.transferWindowId } : {}),
      authorized_at: new Date().toISOString(),
    };
    const signed = await signAction(transport, w.walletId, w.primarySecretKey, 'device-add', authorization);
    const auth = await requestOutcome<{ releases_at: string; security_action_id?: string }>(
      transport,
      'POST',
      `/accounts/${w.walletId}/transfer`,
      { ...signed, authorization, target_description: target.targetDescription },
      { authorization: `Bearer ${w.sessionToken}` }
    );
    if (!isOk(auth.status)) {
      const recovery = auth.status === 409 && /recovery/i.test(auth.body.error ?? '');
      return { ok: false, reason: recovery ? 'recovery_pending' : 'rejected', status: auth.status, message: auth.body.error ?? '' };
    }
    const securityActionId = auth.body.security_action_id;

    // The verifier for every later read of the mailbox (never transfer_secret itself).
    const readKey = deriveMailboxReadKey(target.pairing.transferSecret, target.transferId);
    const body = { mailbox_blob: bytesToBase64Url(mailboxBlob), mailbox_read_key: bytesToBase64Url(readKey) };
    readKey.fill(0);
    let put = await requestOutcome(transport, 'PUT', `/transfer/${target.transferId}/payload`, body, { authorization: `Bearer ${w.sessionToken}` }).catch(() => null);
    if (!put || !isOk(put.status)) {
      // One retry with the same bytes (the service accepts an identical re-upload).
      put = await requestOutcome(transport, 'PUT', `/transfer/${target.transferId}/payload`, body, { authorization: `Bearer ${w.sessionToken}` }).catch(() => null);
    }
    if (!put || !isOk(put.status)) {
      return {
        ok: false,
        reason: 'payload_upload_failed',
        ...(put ? { status: put.status } : {}),
        ...(securityActionId ? { securityActionId } : {}),
      };
    }
    const outcome = classifyAuthorization({
      windowSent: Boolean(options.transferWindowId),
      securityActionId,
      releasesAt: auth.body.releases_at,
    });
    return {
      ok: true,
      transferId: target.transferId,
      path: outcome.path,
      releasesAt: auth.body.releases_at,
      ...(securityActionId ? { securityActionId } : {}),
      ...(outcome.inconsistent ? { inconsistentResponse: outcome.inconsistent } : {}),
    };
  });
}

/** Clock skew allowed between this device and the service when judging "released now" (the service's own signed-action skew). */
const RELEASE_SKEW_MS = 5 * 60 * 1000;

/**
 * Never reports 'immediate' unless the service's answer proves it (L-finding):
 * a service that drops `security_action_id` from a delayed add must not make
 * the holder believe the add already happened and lose the cancel handle.
 */
export function classifyAuthorization(r: {
  windowSent: boolean;
  securityActionId: string | undefined;
  releasesAt: unknown;
  now?: number;
}): { path: 'immediate' | 'delayed'; inconsistent?: string } {
  const now = r.now ?? Date.now();
  const at = typeof r.releasesAt === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(r.releasesAt) ? Date.parse(r.releasesAt) : NaN;
  if (r.securityActionId) return { path: 'delayed' };
  if (!Number.isFinite(at)) return { path: 'delayed', inconsistent: 'The service returned no security_action_id and an unreadable releases_at.' };
  if (at > now + RELEASE_SKEW_MS) {
    return { path: 'delayed', inconsistent: 'The service returned no security_action_id, but releases_at is in the future.' };
  }
  if (!r.windowSent) return { path: 'delayed', inconsistent: 'The service reported an immediate add, but no transfer window was used.' };
  return { path: 'immediate' };
}

// ─── Target: complete ───────────────────────────────────────────────────────

export interface CompleteDeviceAddOptions {
  transport: ObliviousProtocolTransport;
  passkeyProvider: PasskeyProvider;
  storageProvider: StorageProvider;
  secureKeyProvider: SecureKeyProvider;
  walletAppCard: WalletAppCardIdentity;
  registerSubCard: RegisterSubCardFn;
  cardVerifier: CardVerifier;
  capabilities: string[];
  storageKey?: string;
  subCardKeyId?: string;
  primaryPolicy?: { subcard_capabilities?: unknown } | null;
}

export type CompleteDeviceAddOutcome =
  /** Not released yet: call again after `retryAfterSeconds`. The app words what the holder sees. */
  | { status: 'waiting'; retryAfterSeconds: number }
  /** The transfer expired, was cancelled or already registered. `message` is the service's own error text, or `''` (for logs, not display). */
  | { status: 'gone'; message: string }
  | {
      status: 'completed';
      walletId: string;
      deviceId: string;
      sessionToken: string;
      sessionExpiresAt: string;
      keyringId: string;
      credentialId: Uint8Array;
      detailsRestore: RestoreDetailsOutcome['status'];
      /** The device sub-card (Process 4 step 12). A failure here leaves the device added; retry with `registerDeviceSubCardFromDevice`. */
      subCard:
        | { ok: true; subCardPublicKey: Uint8Array; subCardKeyId: string; subCardDocument: SignedSubCardDocument; registered: boolean }
        | { ok: false; error: string };
    };

/**
 * Process 4 steps 10–13 on the target. Safe to call repeatedly: until the
 * service releases the hand-off it returns `'waiting'` (425, with Retry-After).
 * The passkey prompt here unlocks the sealed KEM key (step 10).
 *
 * Every mailbox read carries a proof of knowing `transfer_secret`
 * ({@link mailboxReadAuthorization}), and the service keeps the blob until this
 * device registers, so a read whose answer was lost (crash, closed tab,
 * dropped connection) is simply made again on the next call. Once read, the
 * hand-off is also re-sealed locally (H3): under the same key derived from
 * this device passkey's PRF output, with the KEM private key and
 * `transfer_secret` dropped from the record. If anything after that fails (the
 * keyring fetch, the device registration, the app closing), calling this again
 * finishes from the re-sealed hand-off. The record is deleted only after the
 * device registration succeeded, or when the transfer is gone.
 *
 * A mailbox blob that does not open for this device throws
 * {@link DeviceTransferError} `handoff_invalid` with `retryable: true`: the add
 * is kept and the next call reads the mailbox again (a blob corrupted on the
 * way then succeeds; a substituted one keeps failing and never registers
 * anything). A read proof refused as stale throws `mailbox_clock_skew` (also
 * retryable), with the service's time when it reports it.
 */
export async function completeDeviceAddAsTarget(options: CompleteDeviceAddOptions): Promise<CompleteDeviceAddOutcome> {
  const { transport, passkeyProvider, storageProvider } = options;
  const raw = await storageProvider.get(PENDING_STORAGE_KEY);
  if (!raw) throw new DeviceTransferError('no_pending_add', 'No device add is pending on this device.');
  const record = JSON.parse(new TextDecoder().decode(raw)) as PendingRecord;
  const credentialId = base64UrlToBytes(record.credential_id);
  const stateAad = utf8(record.credential_id);
  const handoffAad = utf8(`handoff:${record.credential_id}`);

  if (!record.handoff) {
    // Cheap check first: no biometric prompt while the source has not finished.
    const probe = await requestOutcome<{ status: string }>(transport, 'GET', `/transfer/${record.transfer_id}/target`);
    if (probe.status === 410 || probe.status === 404) {
      await abandonDeviceAdd(storageProvider);
      return { status: 'gone', message: probe.body.error ?? '' };
    }
    if (isOk(probe.status) && probe.body.status === 'open') {
      return { status: 'waiting', retryAfterSeconds: 5 };
    }
  }

  const assertion = await passkeyProvider.assert(randomBytes(32), credentialId);
  if (!assertion.prfOutput) throw new DeviceTransferError('prf_unavailable', 'The device passkey returned no PRF output.');
  const prf = assertion.prfOutput;
  let state: PendingSecretState;
  let payloadBytes: Uint8Array;
  const key = pendingKey(prf, record.credential_id);
  try {
    try {
      const plain = openUnder(key, record.sealed, stateAad);
      state = JSON.parse(new TextDecoder().decode(plain)) as PendingSecretState;
      plain.fill(0);
    } catch {
      prf.fill(0);
      throw new DeviceTransferError('handoff_invalid', 'The pending device add could not be opened with this passkey.');
    }

    if (record.handoff) {
      // Resuming after the mailbox was read.
      try {
        payloadBytes = openUnder(key, record.handoff, handoffAad);
      } catch {
        prf.fill(0);
        throw new DeviceTransferError('handoff_invalid', 'The saved hand-off could not be opened with this passkey.');
      }
    } else {
      const readSecret = base64UrlToBytes(state.transfer_secret);
      let readAuthorization: string;
      try {
        readAuthorization = mailboxReadAuthorization(readSecret, state.transfer_id);
      } finally {
        readSecret.fill(0);
      }
      const readAt = Date.now();
      const mailbox = await requestOutcome<{ mailbox_blob: string; server_time?: unknown; data?: { server_time?: unknown } }>(
        transport,
        'GET',
        `/transfer/${state.transfer_id}/payload`,
        undefined,
        { authorization: readAuthorization }
      );
      if (mailbox.status === 425 || mailbox.status === 429) {
        prf.fill(0);
        return { status: 'waiting', retryAfterSeconds: mailbox.retryAfterSeconds ?? 5 };
      }
      if (mailbox.status === 410 || mailbox.status === 404) {
        prf.fill(0);
        await abandonDeviceAdd(storageProvider);
        return { status: 'gone', message: mailbox.body.error ?? '' };
      }
      if (mailbox.status === 401) {
        // A stale proof (the service reports its clock) is this device's clock,
        // not a wrong secret: say so, and keep the add for another try.
        const reported = mailbox.body.server_time ?? mailbox.body.data?.server_time;
        const staleText = /too old or from the future/i.test(mailbox.body.error ?? '');
        if (typeof reported === 'number' && Number.isFinite(reported)) {
          prf.fill(0);
          const clockSkewMs = readAt - reported;
          throw new DeviceTransferError(
            'mailbox_clock_skew',
            `The mailbox read was refused: this device's clock is ${Math.round(clockSkewMs / 1000)} s off the wallet service's. Correct the clock and try again.`,
            { retryable: true, serverTime: reported, clockSkewMs }
          );
        }
        if (staleText) {
          prf.fill(0);
          throw new DeviceTransferError('mailbox_clock_skew', "The mailbox read was refused as too old or from the future: check this device's clock and try again.", { retryable: true });
        }
      }
      if (!isOk(mailbox.status)) {
        prf.fill(0);
        throw new DeviceTransferError('mailbox_failed', `GET payload returned status ${mailbox.status}`, { retryable: true });
      }

      const kemSk = base64UrlToBytes(state.kem_sk);
      const transferSecret = base64UrlToBytes(state.transfer_secret);
      try {
        payloadBytes = openHandoff(base64UrlToBytes(mailbox.body.mailbox_blob), kemSk, transferSecret, state.transfer_id);
      } catch {
        prf.fill(0);
        // The blob is not for this device's KEM key and secret (corrupted on the
        // way, or substituted). The service keeps the mailbox until this device
        // registers, so nothing is discarded: the next call reads it again. A
        // substitution that persists fails the same way every time and nothing
        // is ever registered from it; the transfer then expires ('gone'), or the
        // host gives up with abandonDeviceAdd.
        throw new DeviceTransferError(
          'handoff_invalid',
          'The hand-off did not decrypt for this device. Nothing was discarded: call completeDeviceAddAsTarget again to re-read the mailbox, or abandonDeviceAdd to give up.',
          { retryable: true }
        );
      } finally {
        kemSk.fill(0);
        transferSecret.fill(0);
        state.kem_sk = '';
        state.transfer_secret = '';
      }
      // Re-seal before anything else can fail: the KEM key and transfer_secret
      // are gone from the record, the hand-off is kept until registration succeeds.
      const resealedState = utf8(JSON.stringify(state));
      const updated: PendingRecord = { ...record, sealed: sealUnder(key, resealedState, stateAad), handoff: sealUnder(key, payloadBytes, handoffAad) };
      resealedState.fill(0);
      await storageProvider.set(PENDING_STORAGE_KEY, utf8(JSON.stringify(updated)));
    }
  } finally {
    key.fill(0);
  }

  let decryptionKey: Uint8Array | undefined;
  let serviceSecret: Uint8Array | undefined;
  let devicePasskeyOutput: Uint8Array | undefined;
  let entries: KeyringEntry[] = [];
  try {
    let payload: HandoffPayload;
    try {
      payload = JSON.parse(new TextDecoder().decode(payloadBytes)) as HandoffPayload;
      decryptionKey = base64UrlToBytes(payload.decryption_key);
      serviceSecret = base64UrlToBytes(payload.service_secret);
    } catch {
      throw new DeviceTransferError('handoff_invalid', 'The hand-off payload is malformed.');
    } finally {
      payloadBytes.fill(0);
    }
    if (typeof payload.wallet_id !== 'string' || typeof payload.keyring_id !== 'string' || decryptionKey.length !== KEYRING_KEY_LENGTH || serviceSecret.length === 0) {
      throw new DeviceTransferError('handoff_invalid', 'The hand-off payload is malformed.');
    }
    const walletId = payload.wallet_id;
    devicePasskeyOutput = passkeyOutputFromPrf(prf);
    prf.fill(0);

    // Step 11: the keyring, by id from any federation member, checked against its content hash.
    const keyringBlob = await fetchKeyringBlob(transport, payload.keyring_id);
    if (computeKeyringId(keyringBlob) !== payload.keyring_id) {
      throw new DeviceTransferError('keyring_mismatch', 'The fetched keyring does not hash to keyring_id.');
    }
    try {
      entries = decryptKeyring(keyringBlob, decryptionKey);
    } catch {
      throw new DeviceTransferError('keyring_mismatch', 'The keyring does not decrypt under the handed-off key.');
    }
    const primary = entries.find((e) => e.cardAddress === walletId);
    if (!primary) throw new DeviceTransferError('keyring_mismatch', 'The keyring has no entry for wallet_id.');
    const primaryPublicKey = mlDsa44GetPublicKey(primary.privateKey);
    if (keccak256(primaryPublicKey) !== walletId) throw new DeviceTransferError('keyring_mismatch', 'The keyring primary key does not match wallet_id.');

    const deviceWrapper = bytesToBase64Url(wrapForDevice(decryptionKey, devicePasskeyOutput, serviceSecret, { walletId, credentialId }));
    const registration = {
      wallet_id: walletId,
      transfer_id: state.transfer_id,
      webauthn_credential_id: record.credential_id,
      webauthn_public_key: state.webauthn_public_key,
      device_wrapper: deviceWrapper,
      description: state.description,
    };
    const signed = await signAction(transport, walletId, primary.privateKey, 'device-register', registration);
    const fields = {
      transfer_id: registration.transfer_id,
      webauthn_credential_id: registration.webauthn_credential_id,
      webauthn_public_key: registration.webauthn_public_key,
      device_wrapper: registration.device_wrapper,
      description: registration.description,
    };
    const registered = await requestOutcome<{ device_id: string; session_token: string; expires_at: string }>(
      transport,
      'POST',
      `/accounts/${walletId}/devices`,
      { ...signed, ...fields }
    );

    let device: { deviceId: string; sessionToken: string; expiresAt: string; wrapper: string | null };
    if (isOk(registered.status)) {
      device = { deviceId: registered.body.device_id, sessionToken: registered.body.session_token, expiresAt: registered.body.expires_at, wrapper: deviceWrapper };
    } else if (registered.status === 409) {
      // A run interrupted after this very registration succeeded: the device
      // exists. Its stored wrapper is the one that run made, so it is checked
      // by unwrapping below rather than by comparing bytes.
      const resumed = await resumeRegisteredDevice(transport, passkeyProvider, walletId, credentialId).catch(() => null);
      if (!resumed) {
        throw new DeviceTransferError('register_failed', `POST devices returned status ${registered.status}: ${registered.body.error ?? ''}`);
      }
      device = { ...resumed, wrapper: null };
    } else {
      throw new DeviceTransferError('register_failed', `POST devices returned status ${registered.status}: ${registered.body.error ?? ''}`);
    }

    // The wrapper is only useful under the account's CURRENT service_secret:
    // confirm the service hands back the same secret and a wrapper that opens to this key.
    const check = await requestOutcome<{ service_secret: string; device_wrapper: string | null }>(
      transport,
      'GET',
      `/accounts/${walletId}/service-secret`,
      undefined,
      { authorization: `Bearer ${device.sessionToken}` }
    );
    const wrapperMatches = (stored: string | null): boolean => {
      if (!stored) return false;
      if (device.wrapper !== null) return stored === device.wrapper;
      try {
        const k = unwrapDeviceWrapper(devicePasskeyOutput!, serviceSecret!, base64UrlToBytes(stored), { walletId, credentialId });
        const same = bytesEqual(k, decryptionKey!);
        k.fill(0);
        return same;
      } catch {
        return false;
      }
    };
    if (!isOk(check.status) || !bytesEqual(base64UrlToBytes(check.body.service_secret), serviceSecret) || !wrapperMatches(check.body.device_wrapper)) {
      throw new DeviceTransferError(
        'service_secret_mismatch',
        'The service secret changed since the source authorized this add (a recovery completed?): remove this device and add it again.'
      );
    }

    await storageProvider.set(options.storageKey ?? 'keyring', keyringBlob);
    await saveDeviceCredentialId(storageProvider, credentialId);
    // Registered, checked and cached: only now is the hand-off forgotten.
    await abandonDeviceAdd(storageProvider);

    const detailsRestore = await restoreDetailsBackup({ transport, walletId, decryptionKey });
    if (detailsRestore.status === 'restored') await new DetailsProfileStore(storageProvider).save(detailsRestore.profiles);

    let subCard: Extract<CompleteDeviceAddOutcome, { status: 'completed' }>['subCard'];
    try {
      const r = await registerDeviceSubCard({
        secureKeyProvider: options.secureKeyProvider,
        cardHash: walletId,
        primaryPublicKey,
        primarySecretKey: primary.privateKey,
        walletAppCard: options.walletAppCard,
        registerSubCard: options.registerSubCard,
        cardVerifier: options.cardVerifier,
        capabilities: options.capabilities,
        ...(options.subCardKeyId ? { subCardKeyId: options.subCardKeyId } : {}),
        ...(options.primaryPolicy !== undefined ? { primaryPolicy: options.primaryPolicy } : {}),
      });
      subCard = { ok: true, subCardPublicKey: r.subCardPublicKey, subCardKeyId: r.subCardKeyId, subCardDocument: r.document, registered: r.registered };
    } catch (err) {
      subCard = { ok: false, error: err instanceof Error ? err.message : String(err) };
    }

    return {
      status: 'completed',
      walletId,
      deviceId: device.deviceId,
      sessionToken: device.sessionToken,
      sessionExpiresAt: device.expiresAt,
      keyringId: payload.keyring_id,
      credentialId,
      detailsRestore: detailsRestore.status,
      subCard,
    };
  } finally {
    prf.fill(0);
    payloadBytes.fill(0);
    for (const e of entries) e.privateKey.fill(0);
    decryptionKey?.fill(0);
    serviceSecret?.fill(0);
    devicePasskeyOutput?.fill(0);
  }
}

/** After a registration that already succeeded (409 on retry): a passkey login with this device, and its device id. */
async function resumeRegisteredDevice(
  transport: ObliviousProtocolTransport,
  passkeyProvider: PasskeyProvider,
  walletId: string,
  credentialId: Uint8Array
): Promise<{ deviceId: string; sessionToken: string; expiresAt: string }> {
  const login = await passkeyLogin({ transport, passkeyProvider, walletId, credentialId });
  const list = await requestOutcome<{ devices: Array<{ id: string; is_current: boolean }> }>(transport, 'GET', `/accounts/${walletId}/devices`, undefined, {
    authorization: `Bearer ${login.sessionToken}`,
  });
  const me = isOk(list.status) ? list.body.devices.find((d) => d.is_current) : undefined;
  if (!me) throw new Error('resumeRegisteredDevice: the service does not list this device.');
  return { deviceId: me.id, sessionToken: login.sessionToken, expiresAt: login.expiresAt };
}

/** Re-exported for the tests and for hosts that render the add's timing. */
export { TRANSFER_WINDOW_DEFAULT_MS };

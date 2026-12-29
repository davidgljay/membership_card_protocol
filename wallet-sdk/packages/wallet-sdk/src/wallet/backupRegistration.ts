import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { derivePaperWrapKey, paperVerifier as derivePaperVerifier } from './paperRecovery.js';

const GCM_NONCE_LENGTH = 12;

/**
 * `paper` (review 3): a recovery code; it proves itself with a MAC under
 * `paper_verifier` instead of a WebAuthn credential (`paperRecovery.ts`).
 */
export type BackupType = 'synced_passkey' | 'yubikey' | 'paper';

export interface NotificationChannels {
  email?: string;
  sms?: string;
  webhook?: string;
  secondary_contact?: { name: string; email?: string; sms?: string };
}

/**
 * `wrapped_decryption_key = AES-GCM.Encrypt(wrapping_key, decryption_key)`
 * (`wallet_backup_and_recovery.md §Process 1` Steps 12 and 14 — the
 * synced-passkey and YubiKey formulas are structurally identical, differing
 * only in which wrapping key is used, so one function covers both). Nonce
 * is generated fresh and prepended to the ciphertext (`nonce ||
 * ciphertext`), matching this SDK's other self-contained-blob AES-GCM uses
 * (`wallet/keyring.ts`, App SDK's `crypto/hpke.ts`).
 */
export function wrapDecryptionKey(decryptionKey: Uint8Array, wrappingKey: Uint8Array): Uint8Array {
  const nonce = randomBytes(GCM_NONCE_LENGTH);
  const ciphertext = gcm(wrappingKey, nonce).encrypt(decryptionKey);
  const blob = new Uint8Array(nonce.length + ciphertext.length);
  blob.set(nonce, 0);
  blob.set(ciphertext, nonce.length);
  return blob;
}

/**
 * Inverse of {@link wrapDecryptionKey}. Only ever run client-side (by a
 * recovering client that holds the wrapping key) — the wallet/backup
 * service stores `wrapped_blob` opaquely and never calls this.
 */
export function unwrapDecryptionKey(blob: Uint8Array, wrappingKey: Uint8Array): Uint8Array {
  const nonce = blob.slice(0, GCM_NONCE_LENGTH);
  const ciphertext = blob.slice(GCM_NONCE_LENGTH);
  return gcm(wrappingKey, nonce).decrypt(ciphertext);
}

export interface RegisterBackupOptions {
  transport: ObliviousProtocolTransport;
  /** Bearer session token: `setupWallet`'s `POST /accounts` session (initial setup), or any active device's session. */
  sessionToken: string;
  /**
   * After the wallet's first setup (any session other than the one `POST
   * /accounts` issued, or once a second device has existed), registering a
   * backup factor is a 72-hour delayed security action that the primary card
   * key authorizes (wallet.md §7.4, step 1.10): this signs the request body as
   * the signed action `backup-add` (see `signedRequestBody`). Omit it only
   * during initial setup.
   */
  signBody?: (body: Record<string, unknown>) => Promise<Record<string, unknown>>;
  cardHash: string;
  type: BackupType;
  decryptionKey: Uint8Array;
  wrappingKey: Uint8Array;
  keyringId: string;
  notificationChannels: NotificationChannels;
  /** ML-DSA-44 primary public key — `wallet-service/src/routes/recovery/[recovery_id]/cancel.post.ts`'s doc confirms the cancellation credential is the primary card key (OQ-WS-6), not a separately generated keypair. */
  cancellationPubkey: Uint8Array;
  /**
   * v0.5 (`wallet_backup_and_recovery.md` Process 1 steps 13–14, §The
   * Device-Add Delay and the Transfer Window): the backup factor's own WebAuthn
   * credential, which lets it cancel and reverse device adds, restore a removed
   * device and cancel a recovery started with a *different* backup. For the
   * synced passkey it is that passkey; for a YubiKey, a FIDO2 credential on it.
   * Omit only when the factor has none (the registration then cannot do any of
   * those things). It never cancels a backup removal (review 7). It must be
   * this backup's own: one already on a live backup, or a pending backup add,
   * of the account is refused (`409 cancel_credential_taken`; this throws).
   */
  cancelCredential?: CancelCredential;
  /**
   * Paper only: since review 4 (part 5), the Ed25519 public key of the paper
   * signing key, base64url: what the service verifies a paper recovery's
   * signature with. Prefer `registerPaperBackup`, which derives it (and the
   * wrap key) from the paper secret and wipes the secret keys.
   */
  paperVerifier?: string;
  /**
   * Review 4 (part 4): the `backup_id` to register under, chosen by the client
   * (`newBackupId`) so it can go into the synced passkey's user handle or onto
   * the paper sheet first. The service answers 409 if it is taken. Omit to let
   * the service choose.
   */
  backupId?: string;
  /**
   * Review 5 (L1): with a chosen `backupId`, a request whose response is lost
   * (the transport throws, or a gateway answers 502, 503 or 504) is sent again
   * with the identical body, and the service answers the original success.
   * Without `backupId` nothing is retried: the service would pick a second id.
   * Default: 2 more attempts, `delayMs` (250) apart, growing linearly.
   */
  retry?: { attempts?: number; delayMs?: number; sleep?: (ms: number) => Promise<void> };
}

/** A WebAuthn credential: its raw ID and its COSE public key (`coseKeyFromAttestationObject`). */
export interface CancelCredential {
  credentialId: Uint8Array;
  publicKey: Uint8Array;
}

export type BackupRegistrationResult =
  /** Registered at once (initial setup). */
  | { backupId: string; status: 'active' }
  /**
   * A delayed security action: the backup exists, under `backupId`, only from
   * `executeAt` (72 hours), and every existing channel was told. Any active
   * device or backup factor can cancel it with `cancelSecurityAction`.
   */
  | { backupId: string; status: 'pending'; securityActionId: string; executeAt: string };

/** The service's `409` message prefix for a cancel credential the account already has (review 7). */
const CANCEL_CREDENTIAL_TAKEN = /^cancel_credential_taken\b/;

/** The `error` of a JSON error body, or '' when there is none. */
function errorMessageOf(body: Uint8Array | undefined): string {
  if (!body || body.length === 0) return '';
  try {
    const parsed = JSON.parse(new TextDecoder().decode(body)) as { error?: unknown };
    return typeof parsed?.error === 'string' ? parsed.error : '';
  } catch {
    return '';
  }
}

/** Gateway answers that may hide a request the service did process (review 5, L1). */
const RETRYABLE_STATUS = new Set([502, 503, 504]);

interface BackupRegistrationResponseBody {
  backup_id: string;
  status?: 'active' | 'pending';
  security_action_id?: string;
  execute_at?: string;
}

/**
 * `POST /accounts/{card_hash}/backups` (`plans/wallet-service/
 * implementation-plan.md §Step 3.1`; `wallet_backup_and_recovery.md
 * §Process 1` Steps 13 / 14's "sends the encrypted blob to the backup
 * service"). Session-token authenticated — same wallet service as every
 * other call in this module (`{ kind: 'wallet_service' }`); "the backup
 * service" is not a separate destination.
 *
 * The wallet/backup service never sees `decryptionKey` or `wrappingKey` —
 * only `wrapDecryptionKey`'s output, opaque AES-GCM ciphertext.
 */
export async function registerBackup(options: RegisterBackupOptions): Promise<BackupRegistrationResult> {
  // Review 3: a backup proves itself when it starts a recovery, so one that
  // could not is refused here, before anything is sent (the service refuses it too).
  if (options.type === 'paper') {
    if (!options.paperVerifier) throw new Error('registerBackup: a paper backup needs paperVerifier (use registerPaperBackup).');
    if (options.cancelCredential) throw new Error('registerBackup: a paper backup has no cancelCredential.');
  } else {
    if (!options.cancelCredential) {
      throw new Error(`registerBackup: a ${options.type} backup needs cancelCredential, its own WebAuthn credential: it proves the backup when a recovery starts.`);
    }
    if (options.paperVerifier) throw new Error('registerBackup: paperVerifier is only for a paper backup.');
  }
  const wrappedBlob = wrapDecryptionKey(options.decryptionKey, options.wrappingKey);
  const unsigned: Record<string, unknown> = {
    type: options.type,
    wrapped_blob: bytesToBase64Url(wrappedBlob),
    keyring_id: options.keyringId,
    notification_channels: options.notificationChannels,
    cancellation_pubkey: bytesToBase64Url(options.cancellationPubkey),
    ...(options.cancelCredential
      ? {
          cancel_credential: {
            webauthn_credential_id: bytesToBase64Url(options.cancelCredential.credentialId),
            webauthn_public_key: bytesToBase64Url(options.cancelCredential.publicKey),
          },
        }
      : {}),
    ...(options.paperVerifier ? { paper_verifier: options.paperVerifier } : {}),
    ...(options.backupId ? { backup_id: options.backupId } : {}),
  };
  const requestBody = options.signBody ? await options.signBody(unsigned) : unsigned;
  // One body, built once: a retry must send these exact bytes (the wrapped
  // blob's nonce and the signed challenge included) for the service to
  // recognise it as the same registration.
  const encodedBody = new TextEncoder().encode(JSON.stringify(requestBody));
  const send = () =>
    options.transport.request(
      { kind: 'wallet_service' },
      {
        method: 'POST',
        path: `/accounts/${options.cardHash}/backups`,
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${options.sessionToken}`,
        },
        body: encodedBody,
      }
    );

  const retries = options.backupId ? Math.max(0, options.retry?.attempts ?? 2) : 0;
  const delayMs = options.retry?.delayMs ?? 250;
  const sleep = options.retry?.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  let response;
  for (let attempt = 0; ; attempt++) {
    try {
      response = await send();
    } catch (err) {
      if (attempt >= retries) throw err;
      await sleep(delayMs * (attempt + 1));
      continue;
    }
    if (attempt < retries && RETRYABLE_STATUS.has(response.status)) {
      await sleep(delayMs * (attempt + 1));
      continue;
    }
    break;
  }

  if (response.status < 200 || response.status >= 300) {
    if (response.status === 409 && CANCEL_CREDENTIAL_TAKEN.test(errorMessageOf(response.body))) {
      throw new Error(
        'registerBackup: the service refused this cancelCredential (409 cancel_credential_taken): it is already the credential of another live backup, or of a pending backup add, of this account. Each backup needs its own credential.'
      );
    }
    throw new Error(
      `registerBackup: POST /accounts/${options.cardHash}/backups returned status ${response.status}`
    );
  }

  const body = JSON.parse(new TextDecoder().decode(response.body)) as BackupRegistrationResponseBody;
  if (options.backupId && body.backup_id !== options.backupId) {
    throw new Error('registerBackup: the service registered the backup under another backup_id than the one chosen.');
  }
  if (body.status === 'pending') {
    if (typeof body.security_action_id !== 'string' || typeof body.execute_at !== 'string') {
      throw new Error('registerBackup: a pending registration came back without its security action.');
    }
    return { backupId: body.backup_id, status: 'pending', securityActionId: body.security_action_id, executeAt: body.execute_at };
  }
  return { backupId: body.backup_id, status: 'active' };
}

/**
 * Registers a paper backup from its secret (`wallet_backup_and_recovery.md`
 * Process 1 step 14b): derives `wrap_key` and the Ed25519 paper signing key
 * from `paperSecret`, wraps `decryptionKey` under `wrap_key`, and registers
 * the signing key's public key as `paper_verifier` (review 4, part 5). The
 * service never sees the secret, `wrap_key` or the signing key; both keys are
 * wiped before this returns. The caller owns `paperSecret`.
 *
 * Review 4 (part 4): pass `backupId` (`newBackupId`) and print
 * `paperSheet(paperSecret, { cardHash, backupId })`, so the sheet names the
 * account and the backup; then wipe `paperSecret`.
 */
export async function registerPaperBackup(
  options: Omit<RegisterBackupOptions, 'type' | 'wrappingKey' | 'cancelCredential' | 'paperVerifier'> & { paperSecret: Uint8Array }
): Promise<BackupRegistrationResult> {
  const { paperSecret, ...rest } = options;
  const wrappingKey = derivePaperWrapKey(paperSecret);
  try {
    return await registerBackup({ ...rest, type: 'paper', wrappingKey, paperVerifier: derivePaperVerifier(paperSecret) });
  } finally {
    wrappingKey.fill(0);
  }
}

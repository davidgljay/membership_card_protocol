import { gcm } from '@noble/ciphers/aes.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

const GCM_NONCE_LENGTH = 12;

export type BackupType = 'synced_passkey' | 'yubikey';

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
   * those things).
   */
  cancelCredential?: CancelCredential;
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
  };
  const requestBody = options.signBody ? await options.signBody(unsigned) : unsigned;

  const response = await options.transport.request(
    { kind: 'wallet_service' },
    {
      method: 'POST',
      path: `/accounts/${options.cardHash}/backups`,
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${options.sessionToken}`,
      },
      body: new TextEncoder().encode(JSON.stringify(requestBody)),
    }
  );

  if (response.status < 200 || response.status >= 300) {
    throw new Error(
      `registerBackup: POST /accounts/${options.cardHash}/backups returned status ${response.status}`
    );
  }

  const body = JSON.parse(new TextDecoder().decode(response.body)) as BackupRegistrationResponseBody;
  if (body.status === 'pending') {
    if (typeof body.security_action_id !== 'string' || typeof body.execute_at !== 'string') {
      throw new Error('registerBackup: a pending registration came back without its security action.');
    }
    return { backupId: body.backup_id, status: 'pending', securityActionId: body.security_action_id, executeAt: body.execute_at };
  }
  return { backupId: body.backup_id, status: 'active' };
}

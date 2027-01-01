import {
  mlDsa44Sign,
  mlDsa44GetPublicKey,
  keccak256,
} from '@membership-card-protocol/app-sdk';
import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { randomBytes } from '@noble/hashes/utils.js';
import { passkeyOutputFromPrf } from './kdf.js';
import { generateKeyringKey, wrapForDevice } from './deviceWrapper.js';
import { coseKeyFromAttestationObject, bytesEqual, assertionToJson } from './webauthn.js';
import { derivePaperWrapKey, paperRecoveryProof } from './paperRecovery.js';
import { saveDeviceCredentialId, signedRequestBody, signAction, passkeyLogin } from './deviceSession.js';
import { encryptKeyring, decryptKeyring, computeKeyringId, cardKeysOf, type KeyringEntry, type RecoveredCardKey } from './keyring.js';
import { mergeKeyringEntries, wipeEntries } from './keyringSync.js';
import { unwrapDecryptionKey } from './backupRegistration.js';
import { requestJson, requestOutcome, isOk } from './httpJson.js';
import { assertCanonicalRecoveryId } from './signingGuards.js';
import {
  assertNoPendingKeyring,
  savePendingKeyring,
  stagePendingBlob,
  clearPendingKeyring,
  putKeyring,
  PendingKeyringError,
  RECOVERING_DEVICE_STORAGE_PREFIX,
} from './pendingKeyring.js';
import { registerDeviceSubCard } from './deviceSubCard.js';
import {
  restoreDetailsBackup,
  encryptDetailsProfiles,
  savePendingDetailsBackup,
  flushPendingDetailsBackup,
  type RestoreDetailsOutcome,
} from '../details/backup.js';
import { DetailsProfileStore } from '../details/profile.js';
import {
  deregisterSubCardsAfterRecovery,
  type PreviouslyActiveSubCard,
  type SubCardDeregistrationOutcome,
} from './subCardDeregistration.js';
import type {
  PasskeyProvider,
  StorageProvider,
  SecureKeyProvider,
  ObliviousProtocolTransport,
  YubiKeyProvider,
  WalletAppCardIdentity,
  RegisterSubCardFn,
  SignedSubCardDocument,
  CardVerifier,
} from '@membership-card-protocol/app-sdk';

/**
 * Recovery (`wallet_backup_and_recovery.md §Process 2a` synced-passkey,
 * §Process 2b` YubiKey), post-recovery re-registration (`§Process 3`) —
 * and post-recovery sub-card deregistration
 * (`subcards.md §Deregistration After Key Recovery`).
 *
 * Three independent, separately callable primitives cover initiation and
 * the cancellation window (`initiateRecovery`, `cancelRecovery`,
 * `releaseRecoveryKey`) — these don't touch `decryption_key` and have no
 * reason to be bundled with the rest. `fetchKeyringBlob` is a thin,
 * single-purpose fetch. `recoverWallet` is the one large orchestrating
 * function, mirroring `setupWallet.ts`'s own structure and its "keep
 * `decryption_key`/primary secret key function-scoped" invariant: it accepts
 * an already-released `wrappedBlob`/`keyringId` (obtained by polling
 * `releaseRecoveryKey` beforehand — polling/backoff is the caller's
 * concern, not this module's) and performs unwrap → fetch → decrypt →
 * deregister previously-active sub-cards → re-register → device-sub-card-
 * reissue as one continuous flow, exactly as `wallet_backup_and_recovery.md`
 * describes Steps 6–11 with no natural break point.
 *
 * The batch deregistration (`subCardDeregistration.ts`) is folded into this
 * same function, right after the primary key is recovered and before
 * re-registration, rather than exposed as a separately callable step: it
 * needs `primarySecretKey` (the only valid signer,
 * `subcards.md §Authorization for Deregistration`), which — like
 * `decryptionKey` — never crosses this function's return boundary.
 */

export type RecoveryMethod = 'synced_passkey' | 'yubikey' | 'paper';

export interface InitiateRecoveryResult {
  recoveryId: string;
  expiresAt: string;
  notifiedChannels?: string[];
  /**
   * The device-bound passkey created on this device for the recovery (review 2,
   * H1). The service recorded it, and the re-registration (`recoverWallet`)
   * must keep exactly this credential.
   */
  credentialId: Uint8Array;
  /**
   * Review 3: pending recoveries of this backup that this one replaced (another
   * device's, or one whose 72 hours ran out unreleased). The service cancelled
   * them and told every channel.
   */
  replacedRecoveryIds?: string[];
}

/**
 * Review 3 (spec-change-1.10-review3.md part 1): the proof that this caller
 * holds the backup factor, which starting a recovery now requires.
 *
 *  - `webauthn`, for a synced passkey or YubiKey backup: `passkeyProvider`
 *    asserts the backup's own registered credential (the synced passkey, or
 *    the YubiKey as a FIDO2 authenticator). The credential is the one the
 *    service names for this backup; this device's own new passkey is refused.
 *  - `paper`: the 16-byte paper secret (`wordsToPaperSecret`). The proof MAC
 *    is computed here and its key wiped; the secret is never sent. The caller
 *    owns `paperSecret` and wipes it.
 */
export type RecoveryFactorProof =
  | { kind: 'webauthn'; passkeyProvider: PasskeyProvider }
  | { kind: 'paper'; paperSecret: Uint8Array };

/** Why `initiateRecovery` could not start a recovery, with the next step for each. */
export type RecoveryInitiationErrorCode =
  /** 401: the backup factor's proof was refused (wrong passkey or security key, wrong words, or a stale challenge). Try again with the right factor. */
  | 'backup_proof_rejected'
  /** 409: this device's passkey belongs to another account, a removed device or another key. The record was dropped: call again to use a new passkey. */
  | 'recovering_credential_conflict'
  /** 429: too many recoveries (3 a day with a valid proof) or too many failed attempts. Wait `retryAfterSeconds`. */
  | 'rate_limited'
  /** 404: no such account or backup at this service. */
  | 'not_found'
  /** The backup has no WebAuthn credential to assert (a paper backup was given a `webauthn` proof, or the reverse). */
  | 'wrong_factor';

export class RecoveryInitiationError extends Error {
  readonly code: RecoveryInitiationErrorCode;
  readonly status?: number;
  readonly retryAfterSeconds?: number;
  constructor(code: RecoveryInitiationErrorCode, message: string, extra: { status?: number; retryAfterSeconds?: number } = {}) {
    super(message);
    this.name = 'RecoveryInitiationError';
    this.code = code;
    if (extra.status !== undefined) this.status = extra.status;
    if (extra.retryAfterSeconds !== undefined) this.retryAfterSeconds = extra.retryAfterSeconds;
  }
}

/** What `initiateRecovery` needs to create and remember this device's passkey. */
export interface RecoveringDeviceOptions {
  /** Creates this device's new device-bound passkey (the one `recoverWallet` later keeps). */
  passkeyProvider: PasskeyProvider;
  /** Where the credential is remembered until `recoverWallet` completes (public data only: ids and a public key). */
  storageProvider: StorageProvider;
}

/**
 * The recovering device, remembered between `initiateRecovery` and
 * `recoverWallet` (which may be 72 hours apart). Only public facts: the
 * credential id and its COSE public key, never a PRF output or a key. One
 * per card: every recovery of that card started on this device uses the same
 * credential, so starting again never strands a recovery already bound to it.
 */
interface RecoveringDeviceRecord {
  v: 1;
  wallet_id: string;
  backup_id: string;
  credential_id: string;
  webauthn_public_key: string;
  /** The latest recovery the service answered with (informational). */
  recovery_id?: string;
}

/** Storage key prefix of the recovering-device record, one per card (defined in pendingKeyring.ts, which also clears it). */
export { RECOVERING_DEVICE_STORAGE_PREFIX };

async function loadRecoveringDevice(storage: StorageProvider, walletId: string): Promise<RecoveringDeviceRecord | null> {
  const raw = await storage.get(RECOVERING_DEVICE_STORAGE_PREFIX + walletId);
  if (!raw) return null;
  const rec = JSON.parse(new TextDecoder().decode(raw)) as RecoveringDeviceRecord;
  return rec.v === 1 && rec.wallet_id === walletId ? rec : null;
}

async function storeRecoveringDevice(storage: StorageProvider, rec: RecoveringDeviceRecord): Promise<void> {
  await storage.set(RECOVERING_DEVICE_STORAGE_PREFIX + rec.wallet_id, new TextEncoder().encode(JSON.stringify(rec)));
}

interface InitiateRecoveryResponseBody {
  recovery_id: string;
  expires_at: string;
  notified_channels?: string[];
  replaced_recovery_ids?: string[];
}

/**
 * `POST /accounts/{wallet_id}/recovery` (`wallet_backup_and_recovery.md
 * §Process 2a/2b` Steps 1–2; `plans/wallet-service/implementation-
 * plan.md §Step 3.2`). No session token — this is called by someone who
 * may not have their device.
 *
 * Judgment call: the wallet service has no session-less endpoint to
 * enumerate a holder's registered `backup_id`s (`GET .../backups/{id}` is
 * session-token-authenticated, per `backupRegistration.ts`'s doc), so
 * `backupId` must be supplied by the caller — e.g. a host app persisting
 * `WalletSetupResult.syncedPasskeyBackupId`/`yubiKeyBackupId` in its own
 * (non-keyring) local storage at setup time.
 *
 * Review 2 (H1, approved 2026-12-13): the recovery is bound to this device.
 * This creates the new device-bound passkey now (not at re-registration) and
 * sends its credential id and public key with the request; the service records
 * them, and the re-registration rotation must keep exactly that credential
 * (wallet.md §7.3). So a thief who holds the primary card key and learns the
 * `recovery_id` cannot spend the holder's recovery on his own device. The
 * credential is remembered in `storageProvider` (public data only) before the
 * request, and a retry after a lost response reuses it: the service answers a
 * repeat from the same credential with the same window.
 *
 * Review 3 (spec-change-1.10-review3.md, approved by David as drafted,
 * 2026-12-13): the start also proves the backup factor (`factor`). This asks
 * `POST /accounts/{wallet_id}/security-challenge` for a `kind: 'recovery'`
 * challenge bound to the card, `backupId` and this device's credential, then
 * answers it with an assertion by the backup's own credential, or with the
 * paper MAC. Without a valid proof the service opens nothing (401). With one,
 * any pending recovery of this backup started elsewhere (or whose 72 hours ran
 * out unreleased) is replaced: `replacedRecoveryIds` lists them. Failures throw
 * {@link RecoveryInitiationError} with a code that names the next step.
 */
export async function initiateRecovery(
  transport: ObliviousProtocolTransport,
  walletId: string,
  backupId: string,
  device: RecoveringDeviceOptions,
  factor: RecoveryFactorProof
): Promise<InitiateRecoveryResult> {
  if (!factor || (factor.kind !== 'webauthn' && factor.kind !== 'paper')) {
    throw new Error("initiateRecovery: a proof of the backup factor is required ({ kind: 'webauthn', passkeyProvider } or { kind: 'paper', paperSecret }).");
  }
  const { passkeyProvider, storageProvider } = device;
  let rec = await loadRecoveringDevice(storageProvider, walletId);
  // Reuse this device's recorded credential for the card whenever there is one:
  // a retry after a lost response then gets the same window back, and a later
  // call never replaces the credential a pending recovery is bound to.
  if (!rec) {
    const registration = await passkeyProvider.register(randomBytes(32));
    registration.prfOutput?.fill(0); // only the credential is needed now; recoverWallet asserts for PRF later
    const publicKey = coseKeyFromAttestationObject(registration.attestationObject, registration.credentialId);
    rec = {
      v: 1,
      wallet_id: walletId,
      backup_id: backupId,
      credential_id: bytesToBase64Url(registration.credentialId),
      webauthn_public_key: bytesToBase64Url(publicKey),
    };
    await storeRecoveringDevice(storageProvider, rec);
  }

  // The challenge binds the proof to this card, backup and recovering device.
  const c = await requestOutcome<{ challenge: string; allowed_credentials: string[] }>(
    transport,
    'POST',
    `/accounts/${walletId}/security-challenge`,
    { kind: 'recovery', target_id: backupId, webauthn_credential_id: rec.credential_id }
  );
  if (c.status === 404) throw new RecoveryInitiationError('not_found', 'initiateRecovery: no account for this card at this service.', { status: 404 });
  if (c.status < 200 || c.status >= 300) throw new Error(`initiateRecovery: security-challenge returned status ${c.status}`);
  const { challenge, allowed_credentials: allowed } = c.body;

  let proof: Record<string, unknown>;
  if (factor.kind === 'webauthn') {
    // The service names only this backup's own credential (none for paper).
    if (!Array.isArray(allowed) || allowed.length !== 1) {
      throw new RecoveryInitiationError('wrong_factor', 'initiateRecovery: this backup has no passkey or security-key credential to assert (is it a paper backup?).');
    }
    const pinned = base64UrlToBytes(allowed[0]!);
    const assertion = await factor.passkeyProvider.assert(base64UrlToBytes(challenge), pinned);
    assertion.prfOutput?.fill(0); // never needed to start a recovery
    if (bytesEqual(assertion.credentialId, base64UrlToBytes(rec.credential_id)) || !bytesEqual(assertion.credentialId, pinned)) {
      throw new RecoveryInitiationError('backup_proof_rejected', "initiateRecovery: the assertion was not by the backup's own credential; present the synced passkey or the security key.");
    }
    proof = { challenge, assertion: assertionToJson(assertion) };
  } else {
    if (Array.isArray(allowed) && allowed.length > 0) {
      throw new RecoveryInitiationError('wrong_factor', 'initiateRecovery: this backup is a passkey or security key, not a paper code.');
    }
    proof = {
      challenge,
      paper_proof: paperRecoveryProof(factor.paperSecret, { walletId, backupId, credentialId: rec.credential_id, challenge }),
    };
  }

  const response = await requestOutcome<InitiateRecoveryResponseBody & { statusMessage?: string; message?: string }>(
    transport,
    'POST',
    `/accounts/${walletId}/recovery`,
    { backup_id: backupId, webauthn_credential_id: rec.credential_id, webauthn_public_key: rec.webauthn_public_key, ...proof }
  );
  if (response.status < 200 || response.status >= 300) {
    const detail = response.body.error ?? response.body.statusMessage ?? response.body.message ?? '';
    const extra = { status: response.status, ...(response.retryAfterSeconds !== undefined ? { retryAfterSeconds: response.retryAfterSeconds } : {}) };
    if (response.status === 401) throw new RecoveryInitiationError('backup_proof_rejected', `initiateRecovery: the backup factor's proof was refused. ${detail}`.trim(), extra);
    if (response.status === 409) {
      // This passkey can never complete a recovery of this card: forget it, so
      // the next call creates a fresh one.
      await storageProvider.delete(RECOVERING_DEVICE_STORAGE_PREFIX + walletId);
      throw new RecoveryInitiationError(
        'recovering_credential_conflict',
        `initiateRecovery: this device's passkey cannot be the recovering device (it belongs to another account, a removed device or another key); call again to use a new one. ${detail}`.trim(),
        extra
      );
    }
    if (response.status === 429) throw new RecoveryInitiationError('rate_limited', `initiateRecovery: too many recovery attempts for this card; try again later. ${detail}`.trim(), extra);
    if (response.status === 404) throw new RecoveryInitiationError('not_found', `initiateRecovery: no such account or backup at this service. ${detail}`.trim(), extra);
    throw new Error(`/accounts/${walletId}/recovery: POST returned status ${response.status}`);
  }
  const body = response.body;
  await storeRecoveringDevice(storageProvider, { ...rec, backup_id: backupId, recovery_id: body.recovery_id });
  return {
    recoveryId: body.recovery_id,
    expiresAt: body.expires_at,
    ...(body.notified_channels ? { notifiedChannels: body.notified_channels } : {}),
    ...(body.replaced_recovery_ids && body.replaced_recovery_ids.length > 0 ? { replacedRecoveryIds: body.replaced_recovery_ids } : {}),
    credentialId: base64UrlToBytes(rec.credential_id),
  };
}

export interface CancelRecoveryResult {
  cancelled: boolean;
}

interface CancelRecoveryResponseBody {
  cancelled: boolean;
}

/**
 * `POST /recovery/{recovery_id}/cancel` (`wallet_backup_and_recovery.md
 * §Process 2a/2b` Steps 4–5 / 3–4; `plans/wallet-service/implementation-
 * plan.md §Step 3.4`). The cancellation credential is the primary card key
 * (OQ-WS-6, resolved — see `wallet-service/server/routes/recovery/
 * [recovery_id]/cancel.post.ts`'s doc): `challenge` is `recoveryId`'s own
 * UTF-8 bytes, base64url; `signature` is an ML-DSA-44 signature over those
 * bytes, verified server-side against the `cancellation_pubkey` registered
 * with the backup (`primaryPublicKey`, per `backupRegistration.ts`'s doc).
 *
 * Judgment call: `primarySecretKey` is taken as a direct parameter, the same
 * shape `deviceSubCard.ts`'s `registerDeviceSubCard` uses — the caller
 * (the legitimate holder, whose own device/passkey/session is still
 * intact; this is precisely the "attacker initiated recovery, holder still
 * has their device" threat model `wallet_backup_and_recovery.md`'s
 * Security notes describe) is responsible for however it reconstructs its
 * own primary key to authorize this call. Building a general "unlock this
 * wallet's primary key" primitive is out of this step's scope — no prior
 * step has needed one, since routine signing uses the device sub-card key
 * (`deviceSubCard.ts`), never the primary key.
 */
export async function cancelRecovery(
  transport: ObliviousProtocolTransport,
  recoveryId: string,
  primarySecretKey: Uint8Array
): Promise<CancelRecoveryResult> {
  // The primary key signs the id's raw bytes: only ever a canonical UUID (never a crafted message).
  assertCanonicalRecoveryId(recoveryId, 'cancelRecovery');
  const challengeBytes = new TextEncoder().encode(recoveryId);
  const signature = mlDsa44Sign(primarySecretKey, challengeBytes);

  const response = await requestJson<CancelRecoveryResponseBody>(
    transport,
    'POST',
    `/recovery/${recoveryId}/cancel`,
    {
      challenge: bytesToBase64Url(challengeBytes),
      signature: bytesToBase64Url(signature),
    }
  );
  return { cancelled: response.cancelled };
}

export type ReleaseRecoveryKeyOutcome =
  | {
      status: 'released';
      wrappedBlob: Uint8Array;
      /** The keyring the backup unwraps to (may be older than the account's current one). */
      keyringId: string;
      /** The account's keyring now: what the re-registration replaces (wallet.md §7.3). Absent from a service that predates it. */
      currentKeyringId?: string;
      /**
       * Review 4 (part 1): the recovery was approved early from an existing
       * device (Process 2d). It then only adds this device, the same as an
       * immediate device add: `recoverWallet` registers it with its own
       * wrapper and rotates nothing. False when its 72 hours ran.
       */
      approvedEarly: boolean;
    }
  | { status: 'too_early'; retryAfterSeconds: number }
  | { status: 'cancelled' };

/**
 * `GET /recovery/{recovery_id}/release` (`wallet_backup_and_recovery.md
 * §Process 2a/2b` Step 6/5; `plans/wallet-service/implementation-plan.md
 * §Step 3.5`). Unlike every other call in this module, a non-2xx response
 * here (425 before the 72-hour window closes, 410 if cancelled) is an
 * expected outcome, not a failure — so this returns a discriminated union
 * instead of throwing, letting callers poll/backoff on `'too_early'`
 * without try/catch-driven control flow.
 */
export async function releaseRecoveryKey(
  transport: ObliviousProtocolTransport,
  recoveryId: string
): Promise<ReleaseRecoveryKeyOutcome> {
  const response = await transport.request(
    { kind: 'wallet_service' },
    { method: 'GET', path: `/recovery/${recoveryId}/release` }
  );
  const body = JSON.parse(new TextDecoder().decode(response.body)) as {
    wrapped_blob?: string;
    keyring_id?: string;
    current_keyring_id?: string;
    approved_early?: boolean;
    retry_after?: number;
  };

  if (response.status === 200 && body.wrapped_blob && body.keyring_id) {
    return {
      status: 'released',
      wrappedBlob: base64UrlToBytes(body.wrapped_blob),
      keyringId: body.keyring_id,
      ...(typeof body.current_keyring_id === 'string' ? { currentKeyringId: body.current_keyring_id } : {}),
      approvedEarly: body.approved_early === true,
    };
  }
  if (response.status === 425) {
    return { status: 'too_early', retryAfterSeconds: body.retry_after ?? 0 };
  }
  if (response.status === 410) {
    return { status: 'cancelled' };
  }
  throw new Error(`releaseRecoveryKey: GET /recovery/${recoveryId}/release returned status ${response.status}`);
}

interface KeyringGetResponseBody {
  encrypted_blob: string;
}

/**
 * The account's current `keyring_id`, from the released recovery
 * (`GET /recovery/{recovery_id}/release`, idempotent once released): what the
 * re-registration's rotation names as `expected_keyring_id` (wallet.md §7.3);
 * and whether the recovery was approved early (review 4, part 1), which
 * decides how `recoverWallet` finishes.
 */
async function fetchReleaseState(transport: ObliviousProtocolTransport, recoveryId: string): Promise<{ currentKeyringId: string; approvedEarly: boolean }> {
  const released = await releaseRecoveryKey(transport, recoveryId);
  if (released.status !== 'released') {
    throw new Error(`recoverWallet: the recovery is not released (${released.status}); it cannot re-register yet.`);
  }
  if (!released.currentKeyringId) {
    throw new Error('recoverWallet: the service did not report the account\'s current keyring_id; cannot name the keyring this recovery replaces.');
  }
  return { currentKeyringId: released.currentKeyringId, approvedEarly: released.approvedEarly };
}

export type RecoveryKeyringErrorCode =
  /** The account's current keyring could not be fetched (network, 5xx, 404 at this replica). Retryable: call `recoverWallet` again. */
  | 'current_keyring_unavailable'
  /** The keyring served for the account's current keyring_id does not hash to it. Retryable (another replica, or later). */
  | 'current_keyring_mismatch'
  /**
   * The account's current keyring was fetched intact but does not open under
   * this backup's `decryption_key` (the wallet key changed after this backup was
   * registered). Recovering anyway restores only the backup's keyring: every
   * card accepted after the backup was made is lost. Not retryable as is: use a
   * newer backup, or call again with `acceptLossOfCardsSinceBackup: true` once
   * the holder has agreed to that loss.
   */
  | 'current_keyring_unreadable';

/**
 * `recoverWallet` could not merge the account's current keyring into the
 * backup's. Thrown before anything is staged, sent or rotated: the recovery
 * stays released and the call can be repeated.
 */
export class RecoveryKeyringError extends Error {
  readonly code: RecoveryKeyringErrorCode;
  /** True when the same call may succeed later unchanged. */
  readonly retryable: boolean;
  constructor(code: RecoveryKeyringErrorCode, message: string, retryable: boolean) {
    super(message);
    this.name = 'RecoveryKeyringError';
    this.code = code;
    this.retryable = retryable;
  }
}

/**
 * The account's current keyring, opened with the backup's `decryption_key`.
 * A failed fetch or a blob that does not hash to `currentKeyringId` throws a
 * retryable {@link RecoveryKeyringError}: recovery must not rotate past a
 * keyring it could not read, or the cards in it are lost. `'unreadable'` when
 * the intact keyring does not open under this key (the caller decides).
 */
async function openCurrentKeyring(
  transport: ObliviousProtocolTransport,
  currentKeyringId: string,
  decryptionKey: Uint8Array
): Promise<KeyringEntry[] | 'unreadable'> {
  let blob: Uint8Array;
  try {
    blob = await fetchKeyringBlob(transport, currentKeyringId);
  } catch (err) {
    throw new RecoveryKeyringError(
      'current_keyring_unavailable',
      `recoverWallet: could not fetch the account's current keyring ${currentKeyringId} (${(err as Error).message}); nothing was changed, try again.`,
      true
    );
  }
  if (computeKeyringId(blob) !== currentKeyringId) {
    throw new RecoveryKeyringError(
      'current_keyring_mismatch',
      `recoverWallet: the keyring served for ${currentKeyringId} does not hash to it; nothing was changed, try again.`,
      true
    );
  }
  try {
    return decryptKeyring(blob, decryptionKey);
  } catch {
    return 'unreadable';
  }
}

/**
 * `GET /keyrings/{keyring_id}` (`wallet_backup_and_recovery.md §Keyring
 * Storage and Replication`; `plans/wallet-service/implementation-plan.md
 * §Step 4.1a`). Callable against any federation member — not necessarily
 * the holder's original primary service — since the blob is replicated to
 * every instance; this function takes `transport` as a parameter precisely
 * so a caller can point it at a stub "non-primary" instance in tests.
 */
export async function fetchKeyringBlob(transport: ObliviousProtocolTransport, keyringId: string): Promise<Uint8Array> {
  const response = await requestJson<KeyringGetResponseBody>(transport, 'GET', `/keyrings/${keyringId}`);
  return base64UrlToBytes(response.encrypted_blob);
}

interface KeyringUpdateResponseBody {
  service_secret: string;
  keyring_id: string;
  /** A rotation that registered a device returns that device's session (wallet.md §7.3). */
  session_token?: string;
}

export interface RecoverWalletOptions {
  transport: ObliviousProtocolTransport;
  storageProvider: StorageProvider;
  secureKeyProvider: SecureKeyProvider;
  /**
   * Used to `assert()` the synced-passkey credential (if `method ===
   * 'synced_passkey'`) and to `assert()` this device's own device-bound
   * passkey, the one `initiateRecovery` created and the service bound the
   * recovery to (review 2, H1), for its PRF output.
   */
  passkeyProvider: PasskeyProvider;
  walletAppCard: WalletAppCardIdentity;
  registerSubCard: RegisterSubCardFn;
  /** The shared `CardVerifier` instance — see `deviceSubCard.ts`'s doc for why it's needed for device sub-card re-registration. */
  cardVerifier: CardVerifier;
  capabilities: string[];
  walletId: string;
  method: RecoveryMethod;
  /** From `releaseRecoveryKey`'s `'released'` outcome. */
  wrappedBlob: Uint8Array;
  keyringId: string;
  /**
   * The released (or early-approved) recovery this re-registration completes.
   * The `service_secret` rotation names it, and the service accepts each
   * recovery for one rotation only (wallet.md §7.3, step 1.10).
   */
  recoveryId: string;
  /** Required when `method === 'yubikey'`. */
  yubiKeyProvider?: YubiKeyProvider;
  yubiKeyPin?: string;
  /**
   * Required when `method === 'paper'` (review 3): the 16-byte paper secret
   * (`wordsToPaperSecret`). `wrap_key` is derived from it and wiped here; the
   * caller owns and wipes `paperSecret`.
   */
  paperSecret?: Uint8Array;
  storageKey?: string;
  subCardKeyId?: string;
  /**
   * Sub-cards active before the simulated loss (`subcards.md §Deregistration
   * After Key Recovery`) — supplied by the caller (e.g. its own cached card
   * list), since neither the recovered keyring nor anything else this SDK
   * persists tracks sub-card issuance. Omit to skip batch deregistration
   * entirely.
   */
  previouslyActiveSubCards?: PreviouslyActiveSubCard[];
  /** Review 4 (part 1): the description this device is listed under when an early-approved recovery adds it. */
  deviceDescription?: string;
  /**
   * A bearer session token for `walletId`, if the host has one. Recovery
   * itself has none (the keyring update is authorized by the primary card key),
   * so without it the restored holder details are re-encrypted under the new
   * `decryption_key` and held locally until `flushPendingDetailsBackup` is
   * called with a session.
   */
  sessionToken?: string;
  /**
   * When the account's current keyring (newer than the backup's) is intact but
   * does not open under this backup's `decryption_key`, recover anyway from the
   * backup's keyring alone, losing every card accepted after the backup was
   * made. Default false: `recoverWallet` throws {@link RecoveryKeyringError}
   * `current_keyring_unreadable` instead. Set it only after the holder agreed.
   */
  acceptLossOfCardsSinceBackup?: boolean;
}

export type { RecoveredCardKey } from './keyring.js';

export interface RecoverWalletResult {
  /**
   * Review 4 (part 1): how the recovery finished.
   *  - `'rotated'`: its 72 hours ran without approval. Process 3: a new
   *    `service_secret` and `decryption_key`, this device is the account's only
   *    one, every other device was removed and every pending action cancelled.
   *  - `'device_added'`: it was approved early from an existing device
   *    (Process 2d). Like an immediate device add: this device was registered
   *    with its own wrapper; `service_secret`, `decryption_key`, the keyring,
   *    the other devices, the backups and every pending action are unchanged.
   */
  completion: 'rotated' | 'device_added';
  walletId: string;
  primaryPublicKey: Uint8Array;
  /** The account's `keyring_id` now: new after a rotation (Process 3 Step 10), unchanged after a device add. */
  keyringId: string;
  /**
   * Every card key the recovered keyring holds besides the primary card's
   * (cards accepted with this wallet): its address (`keccak256(public key)`,
   * the card's `recipient_pubkey` hashed) and public key, so the host can
   * rebuild its card index. The keyring holds keys only: each card's CID,
   * issuer and policy are not in it and must be looked up from the address.
   */
  cardKeys: RecoveredCardKey[];
  /**
   * How the account's current keyring was used: `'same'`, the backup names
   * the current keyring; `'merged'`, every valid entry of the newer current
   * keyring at a new address was added to the backup's (cards accepted since
   * the backup); `'unreadable_accepted'`, the current keyring did not open
   * under the backup's key and the caller passed
   * `acceptLossOfCardsSinceBackup`: only the backup's keyring was recovered.
   */
  currentKeyring: 'merged' | 'same' | 'unreadable_accepted';
  /** WebAuthn credential ID for the new device-bound passkey created during re-registration. */
  passkeyCredentialId: Uint8Array;
  subCardPublicKey: Uint8Array;
  subCardKeyId: string;
  subCardDocument: SignedSubCardDocument;
  subCardRegistered: boolean;
  /**
   * Per-sub-card outcomes from batch deregistration; present only if
   * `previouslyActiveSubCards` was supplied and the recovery rotated. A device
   * add (`completion: 'device_added'`) deregisters nothing: the holder's other
   * devices, which approved it, keep working.
   */
  subCardDeregistrations?: SubCardDeregistrationOutcome[];
  /**
   * Process 2a step 9a: whether the holder's details profiles were restored
   * ('restored'), there were none saved ('none'), the blob could not be fetched
   * ('unavailable') or not decrypted ('undecryptable'). Never blocks recovery.
   */
  detailsRestore: RestoreDetailsOutcome['status'];
  /**
   * Process 3 / §Keyring Key and Device Wrappers: a rotation replaced
   * `decryption_key`, so every backup registered before it (synced passkey,
   * YubiKey, paper) now wraps a dead key. Register new ones with
   * `addBackupsFromDevice` and prompt the holder for a new paper sheet. True
   * after a rotation; false after a device add (review 4, part 1), which
   * leaves `decryption_key` and every backup as they were.
   */
  backupsNeedReRegistration: boolean;
  /**
   * Process 3: after re-encrypting the restored profiles under the new
   * `decryption_key`, 'uploaded' if they are already backed up again,
   * 'pending' if they wait locally for `flushPendingDetailsBackup` (no session
   * yet, or the upload failed), 'none' if there was nothing to back up.
   * 'unchanged' after a device add: `decryption_key` did not change, so the
   * service's copy is still current.
   */
  detailsBackup: 'uploaded' | 'pending' | 'none' | 'unchanged';
  /**
   * Review 5 (spec-change-1.10-review5.md part 1, approved by David as
   * drafted, 2026-12-14): prompt the holder to migrate the card to a new
   * primary card key (`card_migration.md`). A recovery never changes the
   * primary card key, and a device the holder lost may have exposed it: after
   * a theft the thief keeps it, and with it he can still sign as the card and
   * start the actions the primary card key alone allows. Migration is the only
   * way to retire it. True after a rotation (`completion: 'rotated'`: the
   * holder had no device left, so one was lost or taken); false after a device
   * add, where the holder still had a device and approved this one.
   */
  cardMigrationRecommended: boolean;
}

/**
 * Whether the host app should prompt the holder to migrate the card after this
 * recovery (`RecoverWalletResult.cardMigrationRecommended`). For apps that
 * keep only `completion`.
 */
export function shouldPromptCardMigration(result: Pick<RecoverWalletResult, 'completion'>): boolean {
  return result.completion === 'rotated';
}

/**
 * Recovers the wallet from an already-released backup (`wrappedBlob` +
 * `keyringId`) and immediately re-registers it on this device (`Process 3`),
 * restoring the dual-factor encryption model with a fresh `decryption_key`
 * and `keyring_id`.
 *
 * `decryptionKey` and the recovered primary secret key are local variables
 * scoped to this function's body only, for the same reason `setupWallet`
 * scopes them — see that function's doc comment.
 */
export async function recoverWallet(options: RecoverWalletOptions): Promise<RecoverWalletResult> {
  const {
    transport,
    storageProvider,
    secureKeyProvider,
    passkeyProvider,
    walletAppCard,
    registerSubCard,
    cardVerifier,
    capabilities,
    walletId,
    method,
    wrappedBlob,
    keyringId,
    recoveryId,
    yubiKeyProvider,
    yubiKeyPin,
    previouslyActiveSubCards,
  } = options;
  const storageKey = options.storageKey ?? 'keyring';
  assertCanonicalRecoveryId(recoveryId, 'recoverWallet');
  // An unfinished setup / recovery / migration on this device holds the only
  // copy of its key: never overwrite it (H3).
  await assertNoPendingKeyring(storageProvider, 'recoverWallet');
  // Review 2 (H1): the service completes a recovery only with the device that
  // started it. That device's passkey was created by `initiateRecovery`.
  const recovering = await loadRecoveringDevice(storageProvider, walletId);
  if (!recovering) {
    throw new Error(
      'recoverWallet: this device did not start a recovery of this card (initiateRecovery records the recovering device); the service accepts the re-registration only from the device that started the recovery.'
    );
  }
  const recoveringCredentialId = base64UrlToBytes(recovering.credential_id);

  // --- Steps 7–8 (2a) / 6–7 (2b): derive the wrapping key for whichever
  // method was used, and unwrap decryption_key. ---
  let wrappingKey: Uint8Array;
  if (method === 'synced_passkey') {
    // The synced passkey syncs to this (new) device via iCloud Keychain /
    // Google Password Manager — it is asserted against, never registered
    // again (see `kdf.ts`'s `passkeyOutputFromPrf` doc for why this matters:
    // `attestationObject` isn't reproducible from an assertion, which is
    // exactly why `backupRegistration.ts`'s wrap step requires a PRF output
    // instead). No `credentialId` is supplied — per `PasskeyProvider.
    // assert()`'s own doc, omitting it lets the platform's passkey UI
    // resolve which credential to use. This device's own new passkey (from
    // `initiateRecovery`) is also at this origin, so an answer from it is
    // refused rather than mistaken for the synced passkey.
    const assertion = await passkeyProvider.assert(randomBytes(32));
    if (bytesEqual(assertion.credentialId, recoveringCredentialId)) {
      assertion.prfOutput?.fill(0);
      throw new Error("recoverWallet: the passkey chosen was this device's own new passkey, not the synced recovery passkey; choose the synced passkey.");
    }
    if (!assertion.prfOutput) {
      throw new Error(
        'recoverWallet: synced-passkey assertion did not return a PRF output; cannot reconstruct the wrapping key.'
      );
    }
    wrappingKey = passkeyOutputFromPrf(assertion.prfOutput);
  } else if (method === 'paper') {
    if (!options.paperSecret) throw new Error('recoverWallet: paperSecret is required when method is "paper".');
    wrappingKey = derivePaperWrapKey(options.paperSecret);
  } else {
    if (!yubiKeyProvider || !yubiKeyPin) {
      throw new Error('recoverWallet: yubiKeyProvider and yubiKeyPin are required when method is "yubikey".');
    }
    wrappingKey = await yubiKeyProvider.deriveWrappingKey(yubiKeyPin);
  }

  let decryptionKey: Uint8Array;
  try {
    decryptionKey = unwrapDecryptionKey(wrappedBlob, wrappingKey);
  } finally {
    wrappingKey.fill(0);
  }

  // Every keyring entry decrypted below is wiped on the way out, whatever
  // happens (the merged list shares its entry objects with these two).
  let backupEntries: KeyringEntry[] = [];
  let currentEntries: KeyringEntry[] = [];
  try {
    // --- Step 6 (both): fetch the encrypted keyring blob by keyring_id from
    // whichever federation member `transport` is configured to reach. ---
    const encryptedKeyringBlob = await fetchKeyringBlob(transport, keyringId);

    // --- Step 9 (both): decrypt. The full wallet — primary key and any other
    // keyring entries — is now accessible. ---
    backupEntries = decryptKeyring(encryptedKeyringBlob, decryptionKey);
    const primaryEntry = backupEntries.find((entry) => entry.cardAddress === walletId);
    if (!primaryEntry) {
      throw new Error(`recoverWallet: decrypted keyring has no entry for wallet_id ${walletId}.`);
    }

    // The account's keyring NOW (it may be newer than the backup's): the
    // rotation names it as expected_keyring_id (wallet.md §7.3), and the pending
    // record keeps it, so a resume after a newer recovery finished elsewhere is
    // refused instead of rolling that recovery back.
    const { currentKeyringId: replacesKeyringId, approvedEarly } = await fetchReleaseState(transport, recoveryId);

    // Custody (2026-12-16): the backup names the keyring it was registered with,
    // but every card accepted since was added by a keyring-only update under the
    // SAME decryption_key (keyringSync.ts), so the account's current keyring
    // holds those card keys and the backup's does not. Merge them: every entry
    // of the backup's keyring, kept byte for byte, plus every entry of the
    // current keyring at a new address whose private key matches it. All of
    // this happens before anything is staged or rotated: a current keyring that
    // cannot be fetched intact throws (retryable), and one that does not open
    // under the backup's key (the wallet key changed after this backup was made)
    // throws `current_keyring_unreadable` unless the caller accepted losing the
    // cards accepted since the backup. The backup's keyring is never reduced.
    let entries = backupEntries;
    let currentKeyring: RecoverWalletResult['currentKeyring'] = 'same';
    if (replacesKeyringId !== keyringId) {
      const opened = await openCurrentKeyring(transport, replacesKeyringId, decryptionKey);
      if (opened === 'unreadable') {
        if (options.acceptLossOfCardsSinceBackup !== true) {
          throw new RecoveryKeyringError(
            'current_keyring_unreadable',
            "recoverWallet: the account's current keyring does not open under this backup's key (the wallet key changed after the backup was made); recovering from this backup would lose every card accepted since. Use a newer backup, or pass acceptLossOfCardsSinceBackup: true.",
            false
          );
        }
        currentKeyring = 'unreadable_accepted';
      } else {
        currentEntries = opened;
        entries = mergeKeyringEntries(backupEntries, currentEntries);
        currentKeyring = 'merged';
      }
    }
    // --- Step 9a (both): restore the holder's details profiles with the same
    // decryption_key (`holder_details.md §2`). Never blocks recovery: any failure
    // is a status, and the holder simply has no saved details on this device. ---
    const detailsRestore = await restoreDetailsBackup({ transport, walletId, decryptionKey });
    if (detailsRestore.status === 'restored') {
      await new DetailsProfileStore(storageProvider).save(detailsRestore.profiles);
    }

    let primarySecretKey: Uint8Array | undefined = primaryEntry.privateKey;
    const primaryPublicKey = mlDsa44GetPublicKey(primarySecretKey);
    if (keccak256(primaryPublicKey) !== walletId) {
      throw new Error('recoverWallet: recovered primary key does not match the expected wallet_id.');
    }

    let newDecryptionKey: Uint8Array | undefined;
    let devicePasskeyOutput: Uint8Array | undefined;
    try {
      // --- Process 3, Step 10 (first half): this device's device-bound passkey
      // (created by `initiateRecovery`, which the service bound the recovery
      // to) and a new decryption_key. Ahead of every irreversible service call
      // (H3): the new key is sealed under this passkey's PRF output and the
      // keyring blob staged locally before the sub-card deregistration and the
      // keyring PUTs, so an interruption anywhere until the keyring is
      // finalized is finished by `resumePendingKeyring` instead of losing the
      // wallet. ---
      const deviceAssertion = await passkeyProvider.assert(randomBytes(32), recoveringCredentialId);
      // CP-1 finding: derive from prfOutput, not attestationObject — see
      // setupWallet.ts's identical fix and kdf.ts's passkeyOutputFromPrf doc.
      if (!deviceAssertion.prfOutput) {
        throw new Error(
          "recoverWallet: this device's passkey returned no PRF output; device_passkey_output cannot be derived securely (see CP-1 security review)."
        );
      }
      devicePasskeyOutput = passkeyOutputFromPrf(deviceAssertion.prfOutput);
      deviceAssertion.prfOutput.fill(0);
      const newPasskeyRegistration = { credentialId: recoveringCredentialId };
      const newDevicePublicKey = base64UrlToBytes(recovering.webauthn_public_key);
      const newCredentialB64 = recovering.credential_id;

      // Review 4 (part 1): a recovery approved early (Process 2d) adds this
      // device, the same as an immediate device add, and rotates nothing.
      if (approvedEarly) {
        const added = await addDeviceFromEarlyApprovedRecovery({
          transport,
          passkeyProvider,
          walletId,
          recoveryId,
          decryptionKey,
          devicePasskeyOutput,
          credentialId: newPasskeyRegistration.credentialId,
          credentialB64: newCredentialB64,
          publicKeyB64: bytesToBase64Url(newDevicePublicKey),
          description: options.deviceDescription ?? 'Recovered device',
          primarySecretKey,
          currentKeyringId: replacesKeyringId,
          backupKeyringId: keyringId,
          backupKeyringBlob: encryptedKeyringBlob,
        });
        await storageProvider.set(storageKey, added.keyringBlob);
        await saveDeviceCredentialId(storageProvider, newPasskeyRegistration.credentialId);
        await storageProvider.delete(RECOVERING_DEVICE_STORAGE_PREFIX + walletId);
        const deviceSubCard = await registerDeviceSubCard({
          secureKeyProvider,
          cardHash: walletId,
          primaryPublicKey,
          primarySecretKey,
          walletAppCard,
          registerSubCard,
          cardVerifier,
          capabilities,
          ...(options.subCardKeyId ? { subCardKeyId: options.subCardKeyId } : {}),
        });
        return {
          completion: 'device_added',
          walletId,
          primaryPublicKey,
          keyringId: replacesKeyringId,
          cardKeys: cardKeysOf(entries, walletId),
          currentKeyring,
          passkeyCredentialId: newPasskeyRegistration.credentialId,
          subCardPublicKey: deviceSubCard.subCardPublicKey,
          subCardKeyId: deviceSubCard.subCardKeyId,
          subCardDocument: deviceSubCard.document,
          subCardRegistered: deviceSubCard.registered,
          detailsRestore: detailsRestore.status,
          detailsBackup: 'unchanged',
          backupsNeedReRegistration: false,
          cardMigrationRecommended: false,
        };
      }

      // v0.5: the new keyring key is random (Process 3 step 10).
      newDecryptionKey = generateKeyringKey();
      const provisionalBlob = encryptKeyring(entries, newDecryptionKey);
      await savePendingKeyring(storageProvider, {
        flow: 'recovery',
        walletId,
        credentialId: newPasskeyRegistration.credentialId,
        webauthnPublicKey: newDevicePublicKey,
        devicePasskeyOutput,
        decryptionKey: newDecryptionKey,
        stagedBlob: provisionalBlob,
        recoveryId,
        replacesKeyringId,
      });

      // --- Process 3 postcondition: the restored profiles re-encrypted under
      // the NEW decryption_key, kept locally as ciphertext (it needs no key to
      // send) BEFORE the key rotation, so the old details key dying with the
      // rotation never strands them. Uploaded below when a session is given. ---
      let detailsBackup: RecoverWalletResult['detailsBackup'] = 'none';
      if (detailsRestore.status === 'restored') {
        await savePendingDetailsBackup(storageProvider, encryptDetailsProfiles(detailsRestore.profiles, newDecryptionKey));
        detailsBackup = 'pending';
      }

      // --- Batch-deregister sub-cards active before the loss, signed by the
      // freshly recovered primary key — before re-registration, matching
      // `subcards.md`'s own ordering ("the holder should deregister all
      // existing sub-cards" as the first post-recovery action, ahead of "each
      // app should be prompted to re-request"). Skipped entirely if the
      // caller didn't supply a list. ---
      let subCardDeregistrations: SubCardDeregistrationOutcome[] | undefined;
      if (previouslyActiveSubCards && previouslyActiveSubCards.length > 0) {
        subCardDeregistrations = await deregisterSubCardsAfterRecovery(
          transport,
          primarySecretKey,
          previouslyActiveSubCards
        );
      }

      // --- Process 3, Step 10 (second half): re-registration. The same
      // provisional/final two-step bootstrap `setupWallet.ts` uses for the
      // analogous problem (the client cannot know `service_secret` before
      // encrypting the blob it must submit to obtain it). Unlike `setupWallet`,
      // there is no `POST /accounts/challenge` + `POST /accounts` pair here — the
      // account already exists; `keyring/challenge` + `PUT keyring`,
      // authenticated by the recovered primary key, is the entire
      // re-registration mechanism: the provisional call mints a genuinely new
      // `service_secret` (`rotate_service_secret` defaults to `true`,
      // appropriate here since recovery should invalidate whatever secret the
      // lost/compromised device knew) and registers the new passkey as the
      // account's only device, with a random placeholder wrapper; the final call
      // installs the blob encrypted under *that* secret with
      // `rotate_service_secret: false` so the server doesn't mint a third,
      // mismatched one — see `setupWallet.ts`'s doc comment on this flag. The
      // service keeps the pre-rotation keyring on the federation until that
      // final call (wallet-service keyring-put.ts), so stopping in between still
      // leaves the backup usable. ---
      // Step 1.10 (wallet.md §7.3): the rotation names this released recovery
      // (single use), and the whole body is a `keyring-update` signed action.
      const provisionalBody = await signedRequestBody(transport, walletId, primarySecretKey, 'keyring-update', {
        new_encrypted_keyring_blob: bytesToBase64Url(provisionalBlob),
        rotate_service_secret: true,
        recovery_id: recoveryId,
        expected_keyring_id: replacesKeyringId,
        device: {
          webauthn_credential_id: newCredentialB64,
          webauthn_public_key: bytesToBase64Url(newDevicePublicKey),
          device_wrapper: bytesToBase64Url(randomBytes(60)),
        },
      });
      const provisionalUpdate = await putKeyring<KeyringUpdateResponseBody>(transport, walletId, provisionalBody, undefined, 'recoverWallet');
      const provisionalKeyringId = computeKeyringId(provisionalBlob);
      if (provisionalUpdate.keyring_id !== provisionalKeyringId) {
        throw new Error('recoverWallet: server-reported keyring_id does not match keccak256 of the rotation blob.');
      }
      if (!provisionalUpdate.session_token) {
        throw new Error('recoverWallet: the rotation did not return a session for this device; it cannot install its wrapper.');
      }

      const newServiceSecret = base64UrlToBytes(provisionalUpdate.service_secret);
      let deviceWrapper: Uint8Array;
      try {
        deviceWrapper = wrapForDevice(newDecryptionKey, devicePasskeyOutput, newServiceSecret, {
          walletId,
          credentialId: newPasskeyRegistration.credentialId,
        });
      } finally {
        newServiceSecret.fill(0);
      }

      const finalBlob = encryptKeyring(entries, newDecryptionKey);
      await stagePendingBlob(storageProvider, finalBlob, provisionalKeyringId);
      // Install the blob already encrypted under the provisional call's
      // `service_secret` without the server minting another, mismatched one
      // (`rotate_service_secret: false`), from this device's own session (the
      // one the rotation just returned): a device installs only its own wrapper.
      const finalBody = await signedRequestBody(transport, walletId, primarySecretKey, 'keyring-update', {
        new_encrypted_keyring_blob: bytesToBase64Url(finalBlob),
        rotate_service_secret: false,
        expected_keyring_id: provisionalKeyringId,
        device: { webauthn_credential_id: newCredentialB64, device_wrapper: bytesToBase64Url(deviceWrapper) },
      });
      const finalUpdate = await putKeyring<KeyringUpdateResponseBody>(
        transport,
        walletId,
        finalBody,
        { authorization: `Bearer ${provisionalUpdate.session_token}` },
        'recoverWallet'
      );

      const expectedKeyringId = computeKeyringId(finalBlob);
      if (finalUpdate.keyring_id !== expectedKeyringId) {
        throw new Error(
          'recoverWallet: server-reported keyring_id does not match locally computed keccak256(encrypted_blob).'
        );
      }

      await storageProvider.set(storageKey, finalBlob);
      await saveDeviceCredentialId(storageProvider, newPasskeyRegistration.credentialId);
      await clearPendingKeyring(storageProvider);
      await storageProvider.delete(RECOVERING_DEVICE_STORAGE_PREFIX + walletId);

      // No session exists yet unless the caller has one: without it the details
      // ciphertext waits locally for `flushPendingDetailsBackup`.
      if (detailsBackup === 'pending' && options.sessionToken) {
        try {
          if (await flushPendingDetailsBackup({ transport, storage: storageProvider, sessionToken: options.sessionToken, walletId })) {
            detailsBackup = 'uploaded';
          }
        } catch {
          // keep it pending
        }
      }

      // --- Process 3, Step 11: new device sub-card. ---
      const deviceSubCard = await registerDeviceSubCard({
        secureKeyProvider,
        cardHash: walletId,
        primaryPublicKey,
        primarySecretKey,
        walletAppCard,
        registerSubCard,
        cardVerifier,
        capabilities,
        ...(options.subCardKeyId ? { subCardKeyId: options.subCardKeyId } : {}),
      });

      return {
        completion: 'rotated',
        walletId,
        primaryPublicKey,
        keyringId: finalUpdate.keyring_id,
        cardKeys: cardKeysOf(entries, walletId),
        currentKeyring,
        passkeyCredentialId: newPasskeyRegistration.credentialId,
        subCardPublicKey: deviceSubCard.subCardPublicKey,
        subCardKeyId: deviceSubCard.subCardKeyId,
        subCardDocument: deviceSubCard.document,
        subCardRegistered: deviceSubCard.registered,
        ...(subCardDeregistrations ? { subCardDeregistrations } : {}),
        detailsRestore: detailsRestore.status,
        detailsBackup,
        backupsNeedReRegistration: true,
        cardMigrationRecommended: true,
      };
    } finally {
      if (primarySecretKey) {
        primarySecretKey.fill(0);
      }
      primarySecretKey = undefined;
      for (const entry of entries) entry.privateKey.fill(0);
      decryptionKey.fill(0);
      newDecryptionKey?.fill(0);
      devicePasskeyOutput?.fill(0);
    }
  } finally {
    wipeEntries(backupEntries);
    wipeEntries(currentEntries);
    decryptionKey.fill(0);
  }
}

/**
 * Review 4, part 1 (spec-change-1.10-review4.md, approved by David as
 * drafted, 2026-12-14; wallet_backup_and_recovery.md Process 2d step 5):
 * finishes a recovery approved early as a device add. Nothing about the
 * account changes but the new device:
 *
 *  1. The backup's `decryption_key` must open the account's CURRENT keyring
 *     (no rotation replaces it here, so the new device's wrapper must wrap the
 *     key every other device uses). A backup older than the last change of
 *     `decryption_key` fails here, before anything is sent.
 *  2. `POST /accounts/{wallet_id}/devices` with `recovery_id`, signed by the
 *     primary card key (purpose `recovery-device-register`): the service adds
 *     this device (bound to the recovery at initiation) and returns its
 *     session. A retry after that call succeeded gets 409 and logs in with the
 *     device's passkey instead.
 *  3. `GET /accounts/{wallet_id}/service-secret` with that session.
 *  4. The wrapper, then `PUT /accounts/{wallet_id}/keyring` with
 *     `rotate_service_secret: false`, this device's wrapper and the current
 *     keyring blob unchanged (`expected_keyring_id` = the current keyring).
 *
 * `service_secret` is wiped as soon as the wrapper is made; the caller wipes
 * `decryptionKey`, `devicePasskeyOutput` and `primarySecretKey`.
 */
async function addDeviceFromEarlyApprovedRecovery(p: {
  transport: ObliviousProtocolTransport;
  passkeyProvider: PasskeyProvider;
  walletId: string;
  recoveryId: string;
  decryptionKey: Uint8Array;
  devicePasskeyOutput: Uint8Array;
  credentialId: Uint8Array;
  credentialB64: string;
  publicKeyB64: string;
  description: string;
  primarySecretKey: Uint8Array;
  currentKeyringId: string;
  backupKeyringId: string;
  backupKeyringBlob: Uint8Array;
}): Promise<{ keyringBlob: Uint8Array }> {
  const { transport, walletId } = p;

  // 1. The current keyring, and proof that the backup's key opens it.
  const keyringBlob = p.currentKeyringId === p.backupKeyringId ? p.backupKeyringBlob : await fetchKeyringBlob(transport, p.currentKeyringId);
  if (computeKeyringId(keyringBlob) !== p.currentKeyringId) {
    throw new Error('recoverWallet: the fetched keyring does not match the account\'s current keyring_id.');
  }
  let current: ReturnType<typeof decryptKeyring>;
  try {
    current = decryptKeyring(keyringBlob, p.decryptionKey);
  } catch {
    throw new Error(
      "recoverWallet: this backup's key does not open the account's current keyring (the wallet's key changed since the backup was made); an early-approved recovery cannot add this device with it."
    );
  }
  const hasPrimary = current.some((e) => e.cardAddress === walletId);
  for (const entry of current) entry.privateKey.fill(0);
  if (!hasPrimary) throw new Error(`recoverWallet: the account's current keyring has no entry for wallet_id ${walletId}.`);

  // 2. Register this device by spending the early-approved recovery.
  const fields = {
    recovery_id: p.recoveryId,
    webauthn_credential_id: p.credentialB64,
    webauthn_public_key: p.publicKeyB64,
    description: p.description,
  };
  // The signed payload also names the account; the body carries it in the path.
  const signed = await signAction(transport, walletId, p.primarySecretKey, 'recovery-device-register', { wallet_id: walletId, ...fields });
  const registered = await requestOutcome<{ device_id: string; session_token: string }>(transport, 'POST', `/accounts/${walletId}/devices`, {
    ...signed,
    ...fields,
  });
  let sessionToken: string;
  if (isOk(registered.status)) {
    sessionToken = registered.body.session_token;
  } else if (registered.status === 409) {
    // An earlier run already spent the recovery on this device: log in with it.
    sessionToken = (await passkeyLogin({ transport, passkeyProvider: p.passkeyProvider, walletId, credentialId: p.credentialId }).catch(() => {
      throw new Error(`recoverWallet: POST devices returned 409 and this device cannot log in: ${registered.body.error ?? ''}`);
    })).sessionToken;
  } else {
    throw new Error(`recoverWallet: POST /accounts/${walletId}/devices returned status ${registered.status}${registered.body.error ? ` (${registered.body.error})` : ''}`);
  }
  const authorization = { authorization: `Bearer ${sessionToken}` };

  // 3. service_secret, with this device's own session.
  const secret = await requestOutcome<{ service_secret: string; keyring_id: string }>(transport, 'GET', `/accounts/${walletId}/service-secret`, undefined, authorization);
  if (!isOk(secret.status)) throw new Error(`recoverWallet: GET service-secret returned status ${secret.status}`);
  if (secret.body.keyring_id !== p.currentKeyringId) {
    throw new PendingKeyringError('stale_pending_keyring', 'recoverWallet: the wallet\'s keyring changed while this device was being added; start the recovery again.');
  }

  // 4. This device's wrapper of the unchanged decryption_key.
  const serviceSecret = base64UrlToBytes(secret.body.service_secret);
  let wrapper: Uint8Array;
  try {
    wrapper = wrapForDevice(p.decryptionKey, p.devicePasskeyOutput, serviceSecret, { walletId, credentialId: p.credentialId });
  } finally {
    serviceSecret.fill(0);
  }
  const body = await signedRequestBody(transport, walletId, p.primarySecretKey, 'keyring-update', {
    new_encrypted_keyring_blob: bytesToBase64Url(keyringBlob),
    rotate_service_secret: false,
    expected_keyring_id: p.currentKeyringId,
    device: { webauthn_credential_id: p.credentialB64, device_wrapper: bytesToBase64Url(wrapper) },
  });
  const put = await putKeyring<{ keyring_id: string }>(transport, walletId, body, authorization, 'recoverWallet');
  if (put.keyring_id !== p.currentKeyringId) throw new Error('recoverWallet: installing the wrapper changed the keyring_id.');
  return { keyringBlob };
}

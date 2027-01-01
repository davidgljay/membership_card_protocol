import { derivePaperWrapKey, paperVerifier } from './paperRecovery.js';
import {
  bytesToBase64Url,
  base64UrlToBytes,
  canonicalize,
  mlDsa44Sign,
  deregisterCardUuids,
} from '@membership-card-protocol/app-sdk';
import type {
  StorageProvider,
  CardVerifier,
  ObliviousProtocolTransport,
  PasskeyProvider,
  RegisterSubCardFn,
  SecureKeyProvider,
  SignedSubCardDocument,
  WalletAppCardIdentity,
  YubiKeyProvider,
} from '@membership-card-protocol/app-sdk';
import { randomBytes } from '@noble/hashes/utils.js';
import { passkeyOutputFromPrf } from './kdf.js';
import { encryptKeyring, computeKeyringId } from './keyring.js';
import { generateKeyringKey, wrapForDevice } from './deviceWrapper.js';
import { registerBackup, type NotificationChannels, type CancelCredential, type BackupRegistrationResult } from './backupRegistration.js';
import { registerCancelCredential } from './setupWallet.js';
import { newBackupId, recoveryUserHandle } from './recoveryIds.js';
import { registerDeviceSubCard } from './deviceSubCard.js';
import { assertionToJson, coseKeyFromAttestationObject } from './webauthn.js';
import { requestJson, requestOutcome, isOk } from './httpJson.js';
import {
  withUnlockedWallet,
  withLegacyUnlockedWallet,
  signAction,
  signedRequestBody,
  DEVICE_CREDENTIAL_STORAGE_KEY,
  DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY,
  type UnlockOptions,
  type UnlockedWallet,
} from './deviceSession.js';
import { revokeSubCard, type SubCardRevocationCode } from '../subcards/revocation.js';
import { assertCanonicalRecoveryId } from './signingGuards.js';
import { assertNoPendingKeyring, savePendingKeyring, stagePendingBlob, clearPendingKeyring, putKeyring } from './pendingKeyring.js';
import {
  restoreDetailsBackup,
  encryptDetailsProfiles,
  uploadEncryptedDetailsBlob,
  savePendingDetailsBackup,
} from '../details/backup.js';

/**
 * Settings → Devices, Process 5 (remove a device), Process 2d (early
 * approval), backup-factor cancel / reverse / restore, and the v0.4 → v0.5
 * migration (`wallet_backup_and_recovery.md` v0.5; `wallet.md §7.4`, `§7.12`;
 * `wallet_sdk.md §5.8`).
 *
 * Two kinds of authority, never mixed:
 *  - **an active device**: a fresh passkey assertion unlocks the primary card
 *    key inside `withUnlockedWallet`, which signs the action and is wiped
 *    before the function returns;
 *  - **a backup factor**: a WebAuthn assertion by a backup registration's
 *    `cancel_credential` (the synced passkey, or a FIDO2 credential on the
 *    YubiKey), through any `PasskeyProvider` that can reach it. It can cancel
 *    a pending add, reverse an add from the last 7 days, restore a suspended
 *    device and cancel a recovery another backup started. It never sees, and
 *    this module never asks it for, any key material.
 */

// ─── Settings → Devices ─────────────────────────────────────────────────────

export interface DeviceSummary {
  deviceId: string;
  description: string;
  status: 'active' | 'suspended' | 'removed';
  addedAt: string;
  lastUnlockedAt: string | null;
  /** Suspended devices: when the removal becomes final unless a backup factor restores it. */
  suspendedUntil: string | null;
  /** Added through Process 4 (reversible by a backup factor for 7 days after `addedAt`). */
  addedViaTransfer: boolean;
  isCurrent: boolean;
}

interface DeviceListItemWire {
  id: string;
  description: string;
  status: 'active' | 'suspended' | 'removed';
  suspended_until: string | null;
  added_via_transfer_id: string | null;
  added_at: string;
  last_unlocked_at: string | null;
  is_current: boolean;
}

/** `GET /accounts/{wallet_id}/devices`. `sessionToken` from `passkeyLogin` (or any unlock). Never returns wrappers. */
export async function listDevices(options: {
  transport: ObliviousProtocolTransport;
  walletId: string;
  sessionToken: string;
}): Promise<DeviceSummary[]> {
  const res = await requestJson<{ devices: DeviceListItemWire[] }>(options.transport, 'GET', `/accounts/${options.walletId}/devices`, undefined, {
    authorization: `Bearer ${options.sessionToken}`,
  });
  return res.devices.map((d) => ({
    deviceId: d.id,
    description: d.description,
    status: d.status,
    addedAt: String(d.added_at),
    lastUnlockedAt: d.last_unlocked_at === null ? null : String(d.last_unlocked_at),
    suspendedUntil: d.suspended_until === null ? null : String(d.suspended_until),
    addedViaTransfer: d.added_via_transfer_id !== null,
    isCurrent: d.is_current,
  }));
}

// ─── Backup-factor assertions ───────────────────────────────────────────────

export interface BackupFactorAuth {
  kind: 'backup_factor';
  /** Reaches the backup factor: the synced passkey's platform provider, or a security-key provider for a YubiKey. */
  passkeyProvider: PasskeyProvider;
  /** Pin the credential; otherwise the one allowed credential, or the platform's chooser. */
  credentialId?: Uint8Array;
}

export interface DeviceAuth extends Omit<UnlockOptions, 'transport' | 'walletId'> {
  kind: 'device';
}

/** What a backup factor does to a device (Process 5): it names the action, and the service binds it to the challenge. */
export type BackupFactorDeviceAction = 'reverse' | 'restore';

/**
 * `POST /accounts/{wallet_id}/security-challenge` for ONE action, then an
 * assertion over it. The service binds the challenge to `{ kind, target_id,
 * action }` and only that action accepts it (M4, step 1.10): an assertion
 * obtained to restore one device can never reverse it, cancel a security
 * action or touch another device.
 */
async function securityChallengeAssertion(
  transport: ObliviousProtocolTransport,
  walletId: string,
  auth: BackupFactorAuth,
  binding: { kind: 'device'; target_id: string; action: BackupFactorDeviceAction } | { kind: 'security_action'; target_id: string }
) {
  const c = await requestJson<{ challenge: string; allowed_credentials: string[] }>(transport, 'POST', `/accounts/${walletId}/security-challenge`, binding);
  const pinned =
    auth.credentialId ?? (c.allowed_credentials.length === 1 ? base64UrlToBytes(c.allowed_credentials[0]!) : undefined);
  const assertion = await auth.passkeyProvider.assert(base64UrlToBytes(c.challenge), pinned);
  return { challenge: c.challenge, assertion: assertionToJson(assertion) };
}

// ─── Process 5: remove a device ─────────────────────────────────────────────

export type DeviceRemovalReason = 'retired' | 'lost' | 'not_mine';

export interface SubCardRevocationTarget {
  /** A press in the policy's `approved_presses`. */
  pressBaseUrl: string;
  /** Mutable pointer of the removed device's wallet sub-card. */
  targetSubCard: string;
  /** base64url public key of that sub-card. */
  targetSubCardPublicKey: string;
  /** The holder's primary card pointer (`updater_card`): the primary card key signs the revocation. */
  primaryCardPointer: string;
}

export interface RemoveDeviceOptions {
  transport: ObliviousProtocolTransport;
  walletId: string;
  deviceId: string;
  /** Required for the device path; ignored for a backup factor. */
  reason?: DeviceRemovalReason;
  auth: DeviceAuth | BackupFactorAuth;
  /**
   * Required for a backup factor, which names what it is doing (step 1.10):
   * 'reverse' removes a device added through a transfer in the last 7 days
   * (active or suspended); 'restore' brings back a suspended device (and
   * suspends the device that removed it, OQ-DEVICE-4). Ignored for the device path.
   */
  backupFactorAction?: BackupFactorDeviceAction;
  /**
   * reason 'lost': whether the sub-card key may have been extracted. Defaults
   * to 'suspected' (code 810), as Process 3 step 12 advises for a lost device;
   * 'not_suspected' uses 811.
   */
  lostKeyCompromise?: 'suspected' | 'not_suspected';
  /**
   * The removed device's wallet sub-card, revoked through the card update flow
   * (Process 5 step 3) with the primary card key: 811 retired, 810/811 lost,
   * 810 not_mine. Device path only; a backup factor holds no key to sign it.
   *
   * Revoked here only when the removal is final at once (retiring this
   * device). Removing another device only suspends it for 72 hours, and a
   * suspension can be undone while a revocation cannot: the result then says
   * `subCardRevocationDeferred`, the revocation is stored in `auth.storageProvider`,
   * and every later unlock on this device revokes it once the removal is final
   * (or {@link revokeRemovedDeviceSubCard} / {@link retryDeferredSubCardRevocations}
   * do so explicitly).
   */
  subCardRevocation?: SubCardRevocationTarget;
  /**
   * Retiring THIS device: deregister its UUID pool (signed by its own sub-card
   * key) and delete its local wallet state. Applied only when the service
   * reports this device removed.
   */
  retire?: {
    secureKeyProvider: SecureKeyProvider;
    subCardKeyId?: string;
    /** The `subcard_hash` this device's UUID pool was registered under (same value and format as that registration used). */
    subCardHash?: string;
    storageKey?: string;
  };
}

export type RemoveDeviceOutcome =
  | {
      ok: true;
      deviceId: string;
      /** 'removed': retired (self) or reversed by a backup factor. 'suspended': another device, final at `suspendedUntil`. 'active': restored by a backup factor. */
      status: 'removed' | 'suspended' | 'active';
      suspendedUntil?: string;
      securityActionId?: string;
      revocation?: { code: SubCardRevocationCode; ok: true; logEntryCid: string } | { code: SubCardRevocationCode; ok: false; error: string };
      /** Backup-factor reversal: the device's sub-card is still valid, and only an active device can revoke it. */
      subCardStillActive?: boolean;
      /**
       * Another device was suspended: its sub-card is revoked only when the
       * removal becomes final. The pending revocation is stored on this device
       * ({@link getDeferredSubCardRevocations}) and every later unlock retries it
       * until it succeeds; {@link revokeRemovedDeviceSubCard} also settles it.
       */
      subCardRevocationDeferred?: true;
      uuidPoolDeregistered?: boolean;
      localStateWiped?: boolean;
    }
  | { ok: false; status: number; reason: 'not_found' | 'forbidden' | 'unauthorized' | 'rejected'; message: string };

export function revocationCodeFor(reason: DeviceRemovalReason, lostKeyCompromise: 'suspected' | 'not_suspected' = 'suspected'): 810 | 811 {
  if (reason === 'retired') return 811;
  if (reason === 'not_mine') return 810;
  return lostKeyCompromise === 'not_suspected' ? 811 : 810;
}

function failureFor(status: number, message: string): Extract<RemoveDeviceOutcome, { ok: false }> {
  const reason = status === 404 ? 'not_found' : status === 403 ? 'forbidden' : status === 401 ? 'unauthorized' : 'rejected';
  return { ok: false, status, reason, message };
}

interface DeleteWire {
  device_id: string;
  status: 'removed' | 'suspended' | 'active';
  suspended_until?: string;
  security_action_id?: string;
}

/**
 * `DELETE /accounts/{wallet_id}/devices/{device_id}` (Process 5).
 *
 * Device path (`auth.kind === 'device'`): fresh unlock, primary card key signs
 * `DeviceRemoval { wallet_id, device_id, reason, signed_at }`. Removing this
 * device retires it at once; removing another suspends it for 72 hours (a
 * backup factor can restore it). Then the sub-card revocation, if given.
 *
 * Backup-factor path: reverses an add from the last 7 days, or restores a
 * suspended device (which also suspends the device that removed it,
 * OQ-DEVICE-4). Anything else is refused (403).
 */
export async function removeDevice(options: RemoveDeviceOptions): Promise<RemoveDeviceOutcome> {
  const { transport, walletId, deviceId, auth } = options;
  const path = `/accounts/${walletId}/devices/${encodeURIComponent(deviceId)}`;

  if (auth.kind === 'backup_factor') {
    const action = options.backupFactorAction;
    if (action !== 'reverse' && action !== 'restore') {
      throw new Error("removeDevice: a backup factor must name its action: backupFactorAction 'reverse' or 'restore'.");
    }
    const { challenge, assertion } = await securityChallengeAssertion(transport, walletId, auth, { kind: 'device', target_id: deviceId, action });
    const res = await requestOutcome<DeleteWire>(transport, 'DELETE', path, { challenge, assertion, action });
    if (!isOk(res.status)) return failureFor(res.status, res.body.error ?? '');
    return {
      ok: true,
      deviceId: res.body.device_id,
      status: res.body.status,
      ...(res.body.status === 'removed' ? { subCardStillActive: true } : {}),
    };
  }

  const reason = options.reason;
  if (!reason || !['retired', 'lost', 'not_mine'].includes(reason)) {
    throw new Error("removeDevice: reason must be 'retired', 'lost' or 'not_mine' for the device path.");
  }
  const { kind, ...unlock } = auth;
  void kind;
  return withUnlockedWallet({ ...unlock, transport, walletId }, async (w) => {
    const removal = { wallet_id: walletId, device_id: deviceId, reason, signed_at: new Date().toISOString() };
    const signed = await signAction(transport, walletId, w.primarySecretKey, 'device-removal', removal);
    const res = await requestOutcome<DeleteWire>(transport, 'DELETE', path, { ...signed, removal }, { authorization: `Bearer ${w.sessionToken}` });
    if (!isOk(res.status)) return failureFor(res.status, res.body.error ?? '');

    const outcome: Extract<RemoveDeviceOutcome, { ok: true }> = {
      ok: true,
      deviceId: res.body.device_id,
      status: res.body.status,
      ...(res.body.suspended_until ? { suspendedUntil: res.body.suspended_until } : {}),
      ...(res.body.security_action_id ? { securityActionId: res.body.security_action_id } : {}),
    };

    // Process 5 step 3 (step 1.10): revoke only a removal that is already
    // final. A suspension can still be undone by a backup factor; a sub-card
    // revocation cannot.
    if (options.subCardRevocation) {
      if (res.body.status === 'removed') {
        const code = revocationCodeFor(reason, options.lostKeyCompromise);
        outcome.revocation = await revokeWithPrimaryKey(transport, options.subCardRevocation, code, w.primaryPublicKey, w.primarySecretKey);
      } else {
        outcome.subCardRevocationDeferred = true;
        // Persisted, so the revocation is not lost when the host forgets the
        // result: every later unlock on this device retries it.
        await storeDeferredSubCardRevocation(auth.storageProvider, {
          wallet_id: walletId,
          device_id: res.body.device_id,
          reason,
          ...(options.lostKeyCompromise ? { lost_key_compromise: options.lostKeyCompromise } : {}),
          sub_card_revocation: options.subCardRevocation,
          ...(res.body.security_action_id ? { security_action_id: res.body.security_action_id } : {}),
          deferred_at: new Date().toISOString(),
          attempts: 0,
        });
      }
    }

    // Only the device's own session can retire it, so 'removed' here means "this device".
    if (res.body.status === 'removed' && options.retire) {
      const { secureKeyProvider, subCardHash, storageKey } = options.retire;
      const keyId = options.retire.subCardKeyId ?? 'device-sub-card';
      if (subCardHash) {
        try {
          const d = await deregisterCardUuids({ transport, cardHash: walletId, subCardHash, sign: (m) => secureKeyProvider.sign(keyId, m) });
          outcome.uuidPoolDeregistered = d.deregistered;
        } catch {
          outcome.uuidPoolDeregistered = false;
        }
      }
      await auth.storageProvider.delete(storageKey ?? 'keyring');
      await auth.storageProvider.delete(DEVICE_CREDENTIAL_STORAGE_KEY);
      await auth.storageProvider.delete('holder-details-profiles');
      await auth.storageProvider.delete(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY);
      await secureKeyProvider.delete(keyId);
      outcome.localStateWiped = true;
    }
    return outcome;
  });
}

async function revokeWithPrimaryKey(
  transport: ObliviousProtocolTransport,
  r: SubCardRevocationTarget,
  code: SubCardRevocationCode,
  primaryPublicKey: Uint8Array,
  primarySecretKey: Uint8Array
): Promise<NonNullable<Extract<RemoveDeviceOutcome, { ok: true }>['revocation']>> {
  try {
    const done = await revokeSubCard({
      transport,
      pressBaseUrl: r.pressBaseUrl,
      targetSubCard: r.targetSubCard,
      targetSubCardPublicKey: r.targetSubCardPublicKey,
      code,
      updater: {
        cardPointer: r.primaryCardPointer,
        publicKey: bytesToBase64Url(primaryPublicKey),
        sign: (message) => mlDsa44Sign(primarySecretKey, message),
      },
    });
    return { code, ok: true, logEntryCid: done.logEntryCid };
  } catch (err) {
    return { code, ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export type RevokeRemovedDeviceSubCardOutcome =
  | { ok: true; revocation: NonNullable<Extract<RemoveDeviceOutcome, { ok: true }>['revocation']> }
  | { ok: false; reason: 'removal_not_final'; status: 'active' | 'suspended' };

/**
 * Process 5 step 3, after a removal of another device became final (72 hours
 * after `removeDevice` suspended it, if no backup factor restored it): revokes
 * that device's wallet sub-card with the primary card key, from a fresh
 * unlock. Refuses (`removal_not_final`) while the service still lists the
 * device as active or suspended. The service lists only devices that are not
 * removed, so "not listed" is "removed": pass the `deviceId` that
 * `removeDevice` acted on.
 */
export async function revokeRemovedDeviceSubCard(
  options: UnlockOptions & {
    deviceId: string;
    reason: DeviceRemovalReason;
    lostKeyCompromise?: 'suspected' | 'not_suspected';
    subCardRevocation: SubCardRevocationTarget;
  }
): Promise<RevokeRemovedDeviceSubCardOutcome> {
  const { transport, walletId } = options;
  return withUnlockedWallet(
    options,
    async (w) => {
      const listed = await listDevices({ transport, walletId, sessionToken: w.sessionToken });
      const still = listed.find((d) => d.deviceId === options.deviceId);
      if (still && still.status !== 'removed') return { ok: false, reason: 'removal_not_final', status: still.status };
      const code = revocationCodeFor(options.reason, options.lostKeyCompromise);
      const revocation = await revokeWithPrimaryKey(transport, options.subCardRevocation, code, w.primaryPublicKey, w.primarySecretKey);
      // Settled here: the stored deferral for this device (if any) is done.
      if (revocation.ok) await dropDeferredSubCardRevocation(options.storageProvider, walletId, options.deviceId);
      return { ok: true, revocation };
    },
    // This call settles its own device; retrying the stored records in the
    // same unlock could revoke that sub-card twice.
    { skipDeferredSubCardRevocations: true }
  );
}

// ─── Deferred sub-card revocations (Process 5 step 3) ───────────────────────

/** A sub-card revocation `removeDevice` deferred, as stored on this device. */
export interface DeferredSubCardRevocation {
  wallet_id: string;
  device_id: string;
  reason: DeviceRemovalReason;
  lost_key_compromise?: 'suspected' | 'not_suspected';
  sub_card_revocation: SubCardRevocationTarget;
  security_action_id?: string;
  deferred_at: string;
  /** Revocation attempts made after the removal became final. */
  attempts: number;
  last_error?: string;
}

function parseDeferred(raw: Uint8Array | undefined): DeferredSubCardRevocation[] {
  if (!raw) return [];
  try {
    const v = JSON.parse(new TextDecoder().decode(raw)) as unknown;
    return Array.isArray(v) ? (v as DeferredSubCardRevocation[]) : [];
  } catch {
    return [];
  }
}

async function writeDeferred(storage: StorageProvider, records: DeferredSubCardRevocation[]): Promise<void> {
  if (records.length === 0) await storage.delete(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY);
  else await storage.set(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY, new TextEncoder().encode(JSON.stringify(records)));
}

const sameDeferred = (a: { wallet_id: string; device_id: string }, walletId: string, deviceId: string) => a.wallet_id === walletId && a.device_id === deviceId;

async function storeDeferredSubCardRevocation(storage: StorageProvider, rec: DeferredSubCardRevocation): Promise<void> {
  const records = parseDeferred(await storage.get(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY)).filter((r) => !sameDeferred(r, rec.wallet_id, rec.device_id));
  records.push(rec);
  await writeDeferred(storage, records);
}

async function dropDeferredSubCardRevocation(storage: StorageProvider, walletId: string, deviceId: string): Promise<void> {
  const records = parseDeferred(await storage.get(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY));
  const kept = records.filter((r) => !sameDeferred(r, walletId, deviceId));
  if (kept.length !== records.length) await writeDeferred(storage, kept);
}

async function updateDeferredSubCardRevocation(storage: StorageProvider, walletId: string, deviceId: string, patch: Partial<DeferredSubCardRevocation>): Promise<void> {
  const records = parseDeferred(await storage.get(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY));
  const i = records.findIndex((r) => sameDeferred(r, walletId, deviceId));
  if (i < 0) return;
  records[i] = { ...records[i]!, ...patch };
  await writeDeferred(storage, records);
}

/** The sub-card revocations deferred on this device and not settled yet (nothing secret). */
export async function getDeferredSubCardRevocations(storage: StorageProvider): Promise<DeferredSubCardRevocation[]> {
  return parseDeferred(await storage.get(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY));
}

/** Gives up a deferred revocation (for instance one the press keeps refusing because it is already revoked). */
export async function discardDeferredSubCardRevocation(storage: StorageProvider, walletId: string, deviceId: string): Promise<void> {
  await dropDeferredSubCardRevocation(storage, walletId, deviceId);
}

export interface DeferredSubCardRevocationReport {
  revoked: Array<{ deviceId: string; logEntryCid: string }>;
  /** The removal was undone (the device is active again): the record was dropped, nothing revoked. */
  dropped: string[];
  /** Still suspended: kept for a later unlock. */
  notFinal: string[];
  failed: Array<{ deviceId: string; error: string }>;
}

/**
 * Called by `withUnlockedWallet` after its callback, with the records stored
 * before the unlock (`snapshot`). For each one of this card: a device still
 * suspended is left for later; a device active again (restored by a backup
 * factor) is dropped without revoking; a device no longer listed (the service
 * lists only devices that are not removed) has its sub-card revoked with the
 * primary card key, and the record is cleared only when that succeeds.
 */
export async function retryStoredSubCardRevocations(
  transport: ObliviousProtocolTransport,
  storage: StorageProvider,
  w: Pick<UnlockedWallet, 'walletId' | 'sessionToken' | 'primaryPublicKey' | 'primarySecretKey'>,
  snapshot: Uint8Array
): Promise<DeferredSubCardRevocationReport> {
  const report: DeferredSubCardRevocationReport = { revoked: [], dropped: [], notFinal: [], failed: [] };
  const before = parseDeferred(snapshot).filter((r) => r.wallet_id === w.walletId);
  if (before.length === 0) return report;
  const listed = await listDevices({ transport, walletId: w.walletId, sessionToken: w.sessionToken });
  for (const snap of before) {
    // Re-read: another call may have settled or replaced it meanwhile.
    const rec = parseDeferred(await storage.get(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY)).find((r) => sameDeferred(r, snap.wallet_id, snap.device_id));
    if (!rec) continue;
    const still = listed.find((d) => d.deviceId === rec.device_id);
    if (still?.status === 'suspended') {
      report.notFinal.push(rec.device_id);
      continue;
    }
    if (still?.status === 'active') {
      await dropDeferredSubCardRevocation(storage, rec.wallet_id, rec.device_id);
      report.dropped.push(rec.device_id);
      continue;
    }
    const code = revocationCodeFor(rec.reason, rec.lost_key_compromise);
    const out = await revokeWithPrimaryKey(transport, rec.sub_card_revocation, code, w.primaryPublicKey, w.primarySecretKey);
    if (out.ok) {
      await dropDeferredSubCardRevocation(storage, rec.wallet_id, rec.device_id);
      report.revoked.push({ deviceId: rec.device_id, logEntryCid: out.logEntryCid });
    } else {
      await updateDeferredSubCardRevocation(storage, rec.wallet_id, rec.device_id, { attempts: rec.attempts + 1, last_error: out.error });
      report.failed.push({ deviceId: rec.device_id, error: out.error });
    }
  }
  return report;
}

/**
 * Retries this device's deferred sub-card revocations now (every unlock
 * already does this; this is the explicit form, with a report).
 */
export async function retryDeferredSubCardRevocations(options: UnlockOptions): Promise<DeferredSubCardRevocationReport> {
  return withUnlockedWallet(
    options,
    async (w) => {
      const snapshot = await options.storageProvider.get(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY);
      if (!snapshot) return { revoked: [], dropped: [], notFinal: [], failed: [] };
      return retryStoredSubCardRevocations(options.transport, options.storageProvider, w, snapshot);
    },
    { skipDeferredSubCardRevocations: true }
  );
}

// ─── Delayed security actions ───────────────────────────────────────────────

export type CancelSecurityActionOutcome =
  | { ok: true; securityActionId: string }
  | {
      ok: false;
      status: number;
      /**
       * `backup_removal_needs_primary_key` (`403`, review 7): a backup factor
       * tried to cancel a backup removal. Only the primary card key, from an
       * active device (`DeviceAuth`), cancels one; no backup factor does, its
       * own removal or another's.
       */
      reason: 'already_executed' | 'restore_needs_backup_factor' | 'backup_removal_needs_primary_key' | 'not_found' | 'unauthorized' | 'rejected';
      message: string;
    };

/** The service's `403` message prefix for a backup factor's cancel of a backup removal (review 7). */
const BACKUP_REMOVAL_NEEDS_PRIMARY_KEY = /^backup_removal_needs_primary_key\b/;

type CancelFailureReason = Extract<CancelSecurityActionOutcome, { ok: false }>['reason'];

function cancelFailureReason(status: number, message: string): CancelFailureReason {
  if (status === 410) return 'already_executed';
  // Checked first: its message also mentions a backup factor.
  if (status === 403 && BACKUP_REMOVAL_NEEDS_PRIMARY_KEY.test(message)) return 'backup_removal_needs_primary_key';
  if (status === 403 && /backup factor/i.test(message)) return 'restore_needs_backup_factor';
  if (status === 404) return 'not_found';
  if (status === 401) return 'unauthorized';
  return 'rejected';
}

/**
 * `POST /security-actions/{id}/cancel`: cancels a pending device add (deleting
 * its hand-off), a notification-channel change, a backup add or a backup
 * removal; with a backup factor it also restores a suspended device. From a
 * device, the primary card key signs `{ security_action_id }` and the request
 * carries the unlock's session: the service accepts the primary card key only
 * from an active device (review 5, part 1).
 *
 * A **backup removal** is cancelled only that way (review 7, approved
 * 2026-12-14): with `BackupFactorAuth` (synced passkey or YubiKey; paper has
 * no credential) the service refuses it, its own removal or any other
 * backup's, and this returns `{ ok: false, status: 403, reason:
 * 'backup_removal_needs_primary_key' }`. Otherwise a thief holding two backup
 * factors could cancel each one's removal with the other.
 */
export async function cancelSecurityAction(options: {
  transport: ObliviousProtocolTransport;
  walletId: string;
  securityActionId: string;
  auth: DeviceAuth | BackupFactorAuth;
}): Promise<CancelSecurityActionOutcome> {
  const { transport, walletId, securityActionId, auth } = options;
  const path = `/security-actions/${encodeURIComponent(securityActionId)}/cancel`;
  const send = async (body: unknown, sessionToken?: string): Promise<CancelSecurityActionOutcome> => {
    const res = await requestOutcome<{ status: string }>(
      transport,
      'POST',
      path,
      body,
      sessionToken ? { authorization: `Bearer ${sessionToken}` } : undefined
    );
    if (isOk(res.status)) return { ok: true, securityActionId };
    const message = res.body.error ?? '';
    return { ok: false, status: res.status, reason: cancelFailureReason(res.status, message), message };
  };
  if (auth.kind === 'backup_factor') {
    return send(await securityChallengeAssertion(transport, walletId, auth, { kind: 'security_action', target_id: securityActionId }));
  }
  const { kind, ...unlock } = auth;
  void kind;
  return withUnlockedWallet({ ...unlock, transport, walletId }, async (w) =>
    send(await signAction(transport, walletId, w.primarySecretKey, 'security-action-cancel', { security_action_id: securityActionId }), w.sessionToken)
  );
}

// ─── Recovery: the account's open recoveries ────────────────────────────────

/** One open recovery of the account (review 5, part 1), as `listRecoveries` returns it. */
export interface RecoverySummary {
  recoveryId: string;
  backupId: string;
  backupType: 'synced_passkey' | 'yubikey' | 'paper';
  initiatedAt: string;
  /** When it is (or was) releasable: its approval if approved early, else the end of its 72 hours. */
  releasesAt: string;
  /** `pending`: not released yet. `released`: released and not yet spent. */
  status: 'pending' | 'released';
  /** Approved early from a device (Process 2d): it can only add its recovering device, and can't be cancelled. */
  approved: boolean;
}

interface RecoveryListItemWire {
  recovery_id: string;
  backup_id: string;
  backup_type: RecoverySummary['backupType'];
  initiated_at: string;
  releases_at: string;
  status: RecoverySummary['status'];
  approved: boolean;
}

/**
 * `GET /accounts/{wallet_id}/recoveries` (review 5, part 1): every recovery of
 * the account that can still do something (pending, or released and unspent),
 * so the wallet app can show it, and the holder can cancel it
 * (`cancelRecoveryFromDevice`, `cancelRecoveryWithBackupFactor`), approve it
 * (`approveRecovery`) or remove the backup that started it. Needs the session
 * of an active device (`passkeyLogin`).
 */
export async function listRecoveries(options: {
  transport: ObliviousProtocolTransport;
  walletId: string;
  sessionToken: string;
}): Promise<RecoverySummary[]> {
  const res = await requestJson<{ recoveries: RecoveryListItemWire[] }>(options.transport, 'GET', `/accounts/${options.walletId}/recoveries`, undefined, {
    authorization: `Bearer ${options.sessionToken}`,
  });
  return res.recoveries.map((r) => ({
    recoveryId: r.recovery_id,
    backupId: r.backup_id,
    backupType: r.backup_type,
    initiatedAt: String(r.initiated_at),
    releasesAt: String(r.releases_at),
    status: r.status,
    approved: r.approved,
  }));
}

// ─── Recovery: early approval (Process 2d) and cancellation ─────────────────

export type ApproveRecoveryOutcome =
  | { ok: true; approvedAt: string }
  | { ok: false; status: number; reason: 'window_not_open' | 'recovery_closed' | 'not_found' | 'rejected'; message: string };

/**
 * The bytes the primary card key signs to approve a recovery (L4): the
 * approval under a fixed purpose label, `canonicalize({ purpose:
 * 'recovery-approval', payload: approval })`, the same domain separation as
 * every signed action (wallet-service `recoveryApprovalMessage`).
 */
export function recoveryApprovalMessage(approval: { recovery_id: string; wallet_id: string; transfer_window_id: string; approved_at: string }): Uint8Array {
  return canonicalize({ purpose: 'recovery-approval', payload: approval });
}

/**
 * Process 2d steps 3–4. Needs a transfer window this account opened with
 * `openTransferWindow` (the service consumes it). Unlocks with fresh user
 * verification and signs {@link recoveryApprovalMessage} of `{ recovery_id,
 * wallet_id, transfer_window_id, approved_at }` with the primary card key. Approving
 * hands the recovering device the whole wallet: show the holder the warning
 * first.
 *
 * Deviation from `wallet_sdk.md §5.8`'s proposed signature: the primary card
 * key is not a parameter. The function unlocks it itself, like every other
 * §5.8 function, so a caller cannot skip the fresh user verification.
 */
export async function approveRecovery(
  options: UnlockOptions & { recoveryId: string; transferWindowId: string }
): Promise<ApproveRecoveryOutcome> {
  const { transport, walletId, recoveryId, transferWindowId } = options;
  return withUnlockedWallet(options, async (w) => {
    const approval = { recovery_id: recoveryId, wallet_id: walletId, transfer_window_id: transferWindowId, approved_at: new Date().toISOString() };
    const signature = bytesToBase64Url(mlDsa44Sign(w.primarySecretKey, recoveryApprovalMessage(approval)));
    const res = await requestOutcome<{ approved: boolean; approved_at: string }>(transport, 'POST', `/recovery/${encodeURIComponent(recoveryId)}/approve`, {
      approval,
      signature,
    });
    if (isOk(res.status)) return { ok: true, approvedAt: res.body.approved_at };
    const reason = res.status === 403 ? 'window_not_open' : res.status === 410 ? 'recovery_closed' : res.status === 404 ? 'not_found' : 'rejected';
    return { ok: false, status: res.status, reason, message: res.body.error ?? '' };
  });
}

export type CancelRecoveryOutcome =
  | { ok: true }
  | { ok: false; status: number; reason: 'not_allowed' | 'not_cancellable' | 'not_found' | 'unauthorized' | 'rejected'; message: string };

function recoveryCancelOutcome(res: { status: number; body: { error?: string } }): CancelRecoveryOutcome {
  if (isOk(res.status)) return { ok: true };
  const reason =
    res.status === 403 ? 'not_allowed' : res.status === 410 ? 'not_cancellable' : res.status === 404 ? 'not_found' : res.status === 401 ? 'unauthorized' : 'rejected';
  return { ok: false, status: res.status, reason, message: res.body.error ?? '' };
}

/**
 * Cancels a pending recovery from an active device: the primary card key
 * signs the `recovery_id`'s bytes. Refused (`not_allowed`) for a recovery
 * started with a YubiKey (OQ-DEVICE-2): only a different backup factor can
 * cancel that one.
 *
 * The id usually arrives from a QR code or a notification the holder did not
 * make, and the primary key signs its raw bytes: anything but a canonical
 * lowercase UUID throws before the wallet is unlocked, so the call can never
 * be turned into a signature over a message some other verifier accepts.
 */
export async function cancelRecoveryFromDevice(options: UnlockOptions & { recoveryId: string }): Promise<CancelRecoveryOutcome> {
  const { transport, recoveryId } = options;
  assertCanonicalRecoveryId(recoveryId, 'cancelRecoveryFromDevice');
  return withUnlockedWallet(options, async (w) => {
    const challengeBytes = new TextEncoder().encode(recoveryId);
    const res = await requestOutcome(transport, 'POST', `/recovery/${encodeURIComponent(recoveryId)}/cancel`, {
      challenge: bytesToBase64Url(challengeBytes),
      signature: bytesToBase64Url(mlDsa44Sign(w.primarySecretKey, challengeBytes)),
    });
    return recoveryCancelOutcome(res);
  });
}

/**
 * Cancels a pending recovery with a backup factor (Process 2a step 4, 2b step
 * 3): a WebAuthn assertion against the `cancel_credential` of a backup
 * registration OTHER than the one that started it. The assertion's challenge
 * is the `recovery_id`'s UTF-8 bytes, so it can only ever affect this one
 * recovery (wallet-service `recovery-actions.ts`).
 */
export async function cancelRecoveryWithBackupFactor(options: {
  transport: ObliviousProtocolTransport;
  recoveryId: string;
  passkeyProvider: PasskeyProvider;
  credentialId?: Uint8Array;
}): Promise<CancelRecoveryOutcome> {
  const { transport, recoveryId } = options;
  assertCanonicalRecoveryId(recoveryId, 'cancelRecoveryWithBackupFactor');
  const assertion = await options.passkeyProvider.assert(new TextEncoder().encode(recoveryId), options.credentialId);
  const res = await requestOutcome(transport, 'POST', `/recovery/${encodeURIComponent(recoveryId)}/cancel`, {
    assertion: assertionToJson(assertion),
  });
  return recoveryCancelOutcome(res);
}

// ─── Backups from an unlocked device ────────────────────────────────────────

export interface BackupFactorsInput {
  notificationChannels: NotificationChannels;
  /** Register a new synced passkey backup (default true). Uses `syncedPasskeyProvider`, else the device's `passkeyProvider`. */
  syncedPasskey?: boolean;
  syncedPasskeyProvider?: PasskeyProvider;
  /** `cancelCredentialProvider`: the YubiKey as a FIDO2 authenticator. Its credential proves the YubiKey when a recovery starts (review 3). */
  yubiKey?: { provider: YubiKeyProvider; pin: string; cancelCredentialProvider: PasskeyProvider };
  /**
   * Register a paper backup from `paperSecret` (review 3): `wrap_key` and the
   * `paper_verifier` are derived from it here and wiped; the service never
   * gets the secret. The caller generated it (`generatePaperSecret`), shows
   * the words (`paperSecretToWords`) and wipes it.
   */
  paper?: { paperSecret: Uint8Array };
}

interface PreparedFactors {
  /** `backupId`: chosen here and written into the synced passkey's user handle, as `setupWallet` does (review 4, part 4). */
  synced?: { wrappingKey: Uint8Array; cancelCredential: CancelCredential; backupId: string };
  /** `backupId`: chosen here and written into the YubiKey credential's user handle (review 5, part 2). */
  yubiKey?: { wrappingKey: Uint8Array; cancelCredential: CancelCredential; backupId: string };
  paper?: { wrappingKey: Uint8Array; verifier: string };
}

/**
 * Every user-facing ceremony for the new backups happens here, before the
 * wallet is unlocked. If a later ceremony fails, the wrapping keys already
 * derived are wiped before the error propagates.
 */
async function prepareFactors(defaultProvider: PasskeyProvider, input: BackupFactorsInput & { walletId: string }): Promise<PreparedFactors> {
  const out: PreparedFactors = {};
  try {
    if (input.syncedPasskey !== false) {
      const provider = input.syncedPasskeyProvider ?? defaultProvider;
      // Review 4 (part 4), as in setupWallet: the backup's id first, then the
      // passkey with the user handle `0x02 || wallet_id || backup_id`, so a new
      // device signed into the same platform account finds the account from it.
      const backupId = newBackupId();
      const reg = await provider.register(randomBytes(32), { userHandle: recoveryUserHandle({ walletId: input.walletId, backupId }) });
      if (!reg.prfOutput) {
        throw new Error('The synced passkey returned no PRF output; it could never unwrap this backup during recovery.');
      }
      out.synced = {
        wrappingKey: passkeyOutputFromPrf(reg.prfOutput),
        cancelCredential: { credentialId: reg.credentialId, publicKey: coseKeyFromAttestationObject(reg.attestationObject, reg.credentialId) },
        backupId,
      };
      reg.prfOutput.fill(0);
    }
    if (input.yubiKey) {
      if (!input.yubiKey.cancelCredentialProvider) {
        throw new Error('addBackupsFromDevice: yubiKey.cancelCredentialProvider is required: the YubiKey proves itself with that credential when a recovery starts.');
      }
      // The credential first: if the PIN step then fails, no wrapping key is left behind.
      // Review 5 (part 2): a discoverable credential whose user handle carries
      // the recovery ids, so a holder left with only the YubiKey finds the account.
      const backupId = newBackupId();
      const cancelCredential = await registerCancelCredential(input.yubiKey.cancelCredentialProvider, { recoveryIds: { walletId: input.walletId, backupId } });
      out.yubiKey = { wrappingKey: await input.yubiKey.provider.deriveWrappingKey(input.yubiKey.pin), cancelCredential, backupId };
    }
    if (input.paper) {
      out.paper = { wrappingKey: derivePaperWrapKey(input.paper.paperSecret), verifier: paperVerifier(input.paper.paperSecret) };
    }
    return out;
  } catch (err) {
    wipeFactors(out);
    throw err;
  }
}

/** Backups registered from an unlocked device (not initial setup). */
export interface RegisteredBackups {
  syncedPasskeyBackupId?: string;
  yubiKeyBackupId?: string;
  /**
   * Registrations that are delayed security actions (wallet.md §7.4, step
   * 1.10): each backup exists only from `executeAt` (72 hours), every existing
   * channel was told, and any active device or backup factor can cancel it
   * (`cancelSecurityAction` with `securityActionId`). Until then it cannot
   * recover the wallet.
   */
  paperBackupId?: string;
  pendingBackups: Array<{ type: 'synced_passkey' | 'yubikey' | 'paper'; backupId: string; securityActionId: string; executeAt: string }>;
}

async function registerPrepared(params: {
  transport: ObliviousProtocolTransport;
  sessionToken: string;
  walletId: string;
  decryptionKey: Uint8Array;
  keyringId: string;
  primaryPublicKey: Uint8Array;
  /** Signs each registration as the signed action `backup-add` (required after first setup). */
  primarySecretKey: Uint8Array;
  notificationChannels: NotificationChannels;
  factors: PreparedFactors;
}): Promise<RegisteredBackups> {
  const { factors, transport, walletId, primarySecretKey } = params;
  const common = {
    transport,
    sessionToken: params.sessionToken,
    walletId,
    decryptionKey: params.decryptionKey,
    keyringId: params.keyringId,
    notificationChannels: params.notificationChannels,
    cancellationPubkey: params.primaryPublicKey,
    signBody: (body: Record<string, unknown>) => signedRequestBody(transport, walletId, primarySecretKey, 'backup-add', body),
  };
  const out: RegisteredBackups = { pendingBackups: [] };
  const note = (type: 'synced_passkey' | 'yubikey' | 'paper', r: BackupRegistrationResult) => {
    if (r.status === 'pending') out.pendingBackups.push({ type, backupId: r.backupId, securityActionId: r.securityActionId, executeAt: r.executeAt });
    return r.backupId;
  };
  if (factors.synced) {
    out.syncedPasskeyBackupId = note(
      'synced_passkey',
      await registerBackup({
        ...common,
        type: 'synced_passkey',
        wrappingKey: factors.synced.wrappingKey,
        cancelCredential: factors.synced.cancelCredential,
        backupId: factors.synced.backupId,
      })
    );
  }
  if (factors.yubiKey) {
    out.yubiKeyBackupId = note(
      'yubikey',
      await registerBackup({
        ...common,
        type: 'yubikey',
        wrappingKey: factors.yubiKey.wrappingKey,
        cancelCredential: factors.yubiKey.cancelCredential,
        backupId: factors.yubiKey.backupId,
      })
    );
  }
  if (factors.paper) {
    out.paperBackupId = note(
      'paper',
      await registerBackup({ ...common, type: 'paper', wrappingKey: factors.paper.wrappingKey, paperVerifier: factors.paper.verifier })
    );
  }
  return out;
}

function wipeFactors(f: PreparedFactors): void {
  f.synced?.wrappingKey.fill(0);
  f.yubiKey?.wrappingKey.fill(0);
  f.paper?.wrappingKey.fill(0);
}

/**
 * Registers new backups wrapping this wallet's current `decryption_key`, with
 * their cancel credentials. Needed after `recoverWallet` (which replaces the
 * key, voiding every earlier backup) and to add a YubiKey later.
 *
 * After the wallet's first setup each registration is a delayed security
 * action (step 1.10): the primary card key signs it, it takes effect after 72
 * hours, every existing channel is told, and it can be cancelled like a device
 * add. The result lists those in `pendingBackups`; tell the holder when they
 * will start to protect the wallet.
 */
export async function addBackupsFromDevice(options: UnlockOptions & BackupFactorsInput): Promise<RegisteredBackups> {
  const factors = await prepareFactors(options.passkeyProvider, options);
  try {
    return await withUnlockedWallet(options, (w) =>
      registerPrepared({
        transport: options.transport,
        sessionToken: w.sessionToken,
        walletId: w.walletId,
        decryptionKey: w.decryptionKey,
        keyringId: w.keyringId,
        primaryPublicKey: w.primaryPublicKey,
        primarySecretKey: w.primarySecretKey,
        notificationChannels: options.notificationChannels,
        factors,
      })
    );
  } finally {
    wipeFactors(factors);
  }
}

export type RemoveBackupOutcome =
  /**
   * The removal is a delayed security action (`backup_removal`, wallet.md
   * §7.12): the backup still exists, and can still start a recovery, until
   * `executeAt` (72 hours). Every channel was told, and it can be cancelled
   * only with the primary card key from an active device
   * (`cancelSecurityAction` with `DeviceAuth` and `securityActionId`). No
   * backup factor can cancel it, this backup's or any other's (review 7:
   * `403`, reason `backup_removal_needs_primary_key`). The service has no immediate
   * path, so `removal` is always `'pending'`. A second request while one is
   * pending answers the same action.
   */
  | { ok: true; removal: 'pending'; securityActionId: string; executeAt: string }
  | {
      ok: false;
      status: number;
      /**
       * `recovery_pending` (409): a YubiKey backup that started a recovery still
       * pending; it can be removed once that recovery ends. `not_found` (404):
       * no live registration with that id. `unauthorized` (401/403): the
       * session is not an active device's of this account.
       */
      reason: 'recovery_pending' | 'not_found' | 'unauthorized' | 'rejected';
      message: string;
    };

/**
 * Schedules the removal of a backup registration (`DELETE
 * /accounts/{wallet_id}/backups/{backup_id}`, wallet.md §7.12): the unlock's
 * session as `Authorization: Bearer` plus the primary card key's signed action
 * `backup-removal` over `{ wallet_id, backup_id }`. Use it after a theft to
 * remove the synced passkey the thief still holds
 * (`wallet_backup_and_recovery.md` Process 3, §After a theft): only the
 * primary card key from an active device can cancel the removal, never a
 * backup factor (review 7: not this backup's own credential, and not another
 * backup's, so two synced passkeys a thief holds can't cancel each other's
 * removal), and removing a `synced_passkey` or `paper` backup cancels the
 * recoveries it started. Remove every backup the thief may hold the same way.
 */
export async function removeBackup(options: UnlockOptions & { backupId: string }): Promise<RemoveBackupOutcome> {
  const { transport, backupId } = options;
  if (typeof backupId !== 'string' || backupId.length === 0) throw new Error('removeBackup: backupId is required.');
  return withUnlockedWallet(options, async (w) => {
    const signed = await signAction(transport, w.walletId, w.primarySecretKey, 'backup-removal', { wallet_id: w.walletId, backup_id: backupId });
    const res = await requestOutcome<{ security_action_id: string; execute_at: string }>(
      transport,
      'DELETE',
      `/accounts/${w.walletId}/backups/${encodeURIComponent(backupId)}`,
      signed,
      { authorization: `Bearer ${w.sessionToken}` }
    );
    if (isOk(res.status)) {
      return { ok: true, removal: 'pending', securityActionId: res.body.security_action_id, executeAt: String(res.body.execute_at) };
    }
    const reason =
      res.status === 409 ? 'recovery_pending' : res.status === 404 ? 'not_found' : res.status === 401 || res.status === 403 ? 'unauthorized' : 'rejected';
    return { ok: false, status: res.status, reason, message: res.body.error ?? '' };
  });
}

// ─── v0.4 → v0.5 migration ──────────────────────────────────────────────────

export interface MigrateOptions extends UnlockOptions, BackupFactorsInput {
  /**
   * The account's v0.4 backup registrations. Each is scheduled for removal
   * (`DELETE .../backups/{id}`, 72 hours, notifies every channel). They only
   * wrap the dead v0.4 key, but removing them keeps the backup list honest.
   */
  previousBackupIds?: string[];
}

export interface MigrateResult {
  keyringId: string;
  syncedPasskeyBackupId?: string;
  yubiKeyBackupId?: string;
  /** A new paper backup, if `paper` was given (review 3). */
  paperBackupId?: string;
  /** New backups that wait 72 hours before they exist (a migration is not initial setup; see `addBackupsFromDevice`). */
  pendingBackups: RegisteredBackups['pendingBackups'];
  details: 'migrated' | 'pending' | 'none' | 'unreadable';
  previousBackupRemovals: Array<{ backupId: string; securityActionId?: string; error?: string }>;
  /** Paper backups wrapped the old key and are void: prompt the holder to print a new sheet. */
  paperBackupsVoided: true;
}

/**
 * One-time v0.4 → v0.5 re-key (§Keyring Key and Device Wrappers, "Migration
 * from v0.4"; OQ-DEVICE-5): runs on a device whose service record has no
 * `device_wrapper`. A fresh random `decryption_key`; the keyring and holder
 * details re-encrypted under it; this device's wrapper installed (`PUT keyring`,
 * `rotate_service_secret: false`); new backups registered.
 *
 * Order matters for custody: the new backups are registered BEFORE the keyring
 * is replaced, so there is no moment where the live keyring key has no backup.
 * If the keyring update then fails, those registrations wrap a key that
 * protects nothing, and the account is still fully v0.4.
 */
export async function migrateToDeviceWrappers(options: MigrateOptions): Promise<MigrateResult> {
  const { transport, storageProvider } = options;
  // An unfinished migration holds the only copy of its new key (H3): resume it, never start another.
  await assertNoPendingKeyring(storageProvider, 'migrateToDeviceWrappers');
  const factors = await prepareFactors(options.passkeyProvider, options);
  try {
    return await withLegacyUnlockedWallet(options, async (w) => {
      const newKey = generateKeyringKey();
      try {
        const newBlob = encryptKeyring(w.entries, newKey);
        const newKeyringId = computeKeyringId(newBlob);
        const wrapper = wrapForDevice(newKey, w.devicePasskeyOutput, w.serviceSecret, { walletId: w.walletId, credentialId: w.credentialId });

        const details = await restoreDetailsBackup({ transport, walletId: w.walletId, decryptionKey: w.legacyDecryptionKey });

        // H3: the backup registrations below are the first irreversible calls
        // and they wrap newKey. Seal it (under this passkey's PRF output) and
        // stage the blob first: if the keyring PUT never happens, or its answer
        // is lost, `resumePendingKeyring` installs this same key and wrapper,
        // so the backups just registered stay valid.
        await savePendingKeyring(storageProvider, {
          flow: 'migration',
          walletId: w.walletId,
          credentialId: w.credentialId,
          webauthnPublicKey: null,
          devicePasskeyOutput: w.devicePasskeyOutput,
          decryptionKey: newKey,
          stagedBlob: newBlob,
          // The keyring this device holds and is about to replace (wallet.md §7.3).
          replacesKeyringId: computeKeyringId(w.keyringBlob),
        });

        const backups = await registerPrepared({
          transport,
          sessionToken: w.sessionToken,
          walletId: w.walletId,
          decryptionKey: newKey,
          keyringId: newKeyringId,
          primaryPublicKey: w.primaryPublicKey,
          primarySecretKey: w.primarySecretKey,
          notificationChannels: options.notificationChannels,
          factors,
        });

        const replaces = computeKeyringId(w.keyringBlob);
        await stagePendingBlob(storageProvider, newBlob, replaces);
        // Step 1.10: the whole body is a `keyring-update` signed action, sent
        // from this device's own session (a device installs only its own wrapper).
        // It names the keyring it replaces: if another device changed the
        // keyring since this device cached it, the service refuses (409).
        const putBody = await signedRequestBody(transport, w.walletId, w.primarySecretKey, 'keyring-update', {
          new_encrypted_keyring_blob: bytesToBase64Url(newBlob),
          rotate_service_secret: false,
          expected_keyring_id: replaces,
          device: { webauthn_credential_id: bytesToBase64Url(w.credentialId), device_wrapper: bytesToBase64Url(wrapper) },
        });
        const put = await putKeyring<{ keyring_id: string }>(transport, w.walletId, putBody, { authorization: `Bearer ${w.sessionToken}` }, 'migrateToDeviceWrappers');
        if (put.keyring_id !== newKeyringId) throw new Error('migrateToDeviceWrappers: server keyring_id does not match keccak256(blob).');
        await storageProvider.set(options.storageKey ?? 'keyring', newBlob);
        await clearPendingKeyring(storageProvider);

        let detailsState: MigrateResult['details'] = details.status === 'restored' ? 'pending' : details.status === 'none' ? 'none' : 'unreadable';
        if (details.status === 'restored') {
          const blob = encryptDetailsProfiles(details.profiles, newKey);
          try {
            await uploadEncryptedDetailsBlob({ transport, sessionToken: w.sessionToken, walletId: w.walletId, blob });
            detailsState = 'migrated';
          } catch {
            await savePendingDetailsBackup(storageProvider, blob);
          }
        }

        const previousBackupRemovals: MigrateResult['previousBackupRemovals'] = [];
        for (const backupId of options.previousBackupIds ?? []) {
          try {
            const s = await signAction(transport, w.walletId, w.primarySecretKey, 'backup-removal', { wallet_id: w.walletId, backup_id: backupId });
            const res = await requestOutcome<{ security_action_id: string }>(
              transport,
              'DELETE',
              `/accounts/${w.walletId}/backups/${encodeURIComponent(backupId)}`,
              s,
              { authorization: `Bearer ${w.sessionToken}` }
            );
            previousBackupRemovals.push(
              isOk(res.status) ? { backupId, securityActionId: res.body.security_action_id } : { backupId, error: `status ${res.status}: ${res.body.error ?? ''}` }
            );
          } catch (err) {
            previousBackupRemovals.push({ backupId, error: err instanceof Error ? err.message : String(err) });
          }
        }

        return { keyringId: newKeyringId, ...backups, details: detailsState, previousBackupRemovals, paperBackupsVoided: true as const };
      } finally {
        newKey.fill(0);
      }
    });
  } finally {
    wipeFactors(factors);
  }
}

// ─── Device sub-card retry ──────────────────────────────────────────────────

/**
 * Registers (or re-registers) this device's wallet sub-card with the primary
 * card key from a fresh unlock. For when `completeDeviceAddAsTarget`'s
 * sub-card step failed, or a policy later accepts this device's tier.
 */
export async function registerDeviceSubCardFromDevice(
  options: UnlockOptions & {
    secureKeyProvider: SecureKeyProvider;
    walletAppCard: WalletAppCardIdentity;
    registerSubCard: RegisterSubCardFn;
    cardVerifier: CardVerifier;
    capabilities: string[];
    subCardKeyId?: string;
    primaryPolicy?: { subcard_capabilities?: unknown } | null;
  }
): Promise<{ subCardPublicKey: Uint8Array; subCardKeyId: string; subCardDocument: SignedSubCardDocument; registered: boolean }> {
  return withUnlockedWallet(options, async (w) => {
    const r = await registerDeviceSubCard({
      secureKeyProvider: options.secureKeyProvider,
      cardHash: w.walletId,
      primaryPublicKey: w.primaryPublicKey,
      primarySecretKey: w.primarySecretKey,
      walletAppCard: options.walletAppCard,
      registerSubCard: options.registerSubCard,
      cardVerifier: options.cardVerifier,
      capabilities: options.capabilities,
      ...(options.subCardKeyId ? { subCardKeyId: options.subCardKeyId } : {}),
      ...(options.primaryPolicy !== undefined ? { primaryPolicy: options.primaryPolicy } : {}),
    });
    return { subCardPublicKey: r.subCardPublicKey, subCardKeyId: r.subCardKeyId, subCardDocument: r.document, registered: r.registered };
  });
}


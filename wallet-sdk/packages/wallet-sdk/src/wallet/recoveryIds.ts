import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToBase64Url, base64UrlToBytes, type PasskeyProvider } from '@membership-card-protocol/app-sdk';
import { entropyToWords, wordsToEntropy, type WordsDecodeResult } from './bip39.js';
import type { BackupType } from './backupRegistration.js';

/**
 * The two ids a recovery names, `wallet_id` and `backup_id`, carried by the
 * backup factor itself (`wallet_backup_and_recovery.md §Byte Formats`,
 * "Recovery ids"; spec-change-1.10-review4.md part 4, approved by David as
 * drafted, 2026-12-14). A holder on a new device has neither: they were kept
 * on the lost phone. The synced passkey's WebAuthn user handle and the paper
 * sheet now carry both, so the wallet app finds the account with no server
 * lookup. Since review 5 (spec-change-1.10-review5.md part 2, approved by
 * David as drafted, 2026-12-14) the YubiKey's cancel credential is
 * discoverable and carries the same user handle, with its own `backup_id`.
 *
 *   user handle (49 bytes) = 0x02 || wallet_id (32 bytes) || backup_id (16 bytes)
 *
 * `wallet_id` is written as its 32 raw bytes and read back in its text form,
 * 64 lowercase hex digits with no `0x` (the random id `setupWallet`
 * made; never derived from a key or a card); `backup_id` as the 16 bytes of its UUID,
 * read back as a lowercase UUID. Neither is secret.
 */

export interface RecoveryIds {
  /** 64 lowercase hex digits, no `0x`. */
  walletId: string;
  /** A lowercase UUID. */
  backupId: string;
}

/** Version byte of the user-handle layout. 0x01 was the never-built D19 account locator. */
export const RECOVERY_USER_HANDLE_VERSION = 0x02;
export const RECOVERY_USER_HANDLE_BYTES = 49;
/** WebAuthn's limit on `user.id`. */
export const WEBAUTHN_USER_HANDLE_MAX_BYTES = 64;

const WALLET_ID_RE = /^[0-9a-f]{64}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const bytesToHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function uuidFromBytes(b: Uint8Array): string {
  const x = bytesToHex(b);
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

/** Throws unless `ids` is in the canonical text forms above. */
export function assertRecoveryIds(ids: RecoveryIds, where: string): void {
  if (!WALLET_ID_RE.test(ids.walletId)) {
    throw new Error(`${where}: wallet_id must be 64 lowercase hex digits with no 0x prefix (the random id setupWallet made).`);
  }
  if (!UUID_RE.test(ids.backupId)) throw new Error(`${where}: backup_id must be a lowercase UUID.`);
}

/** wallet_id (32 bytes) || backup_id (16 bytes). */
export function recoveryIdsToBytes(ids: RecoveryIds): Uint8Array {
  assertRecoveryIds(ids, 'recoveryIdsToBytes');
  const out = new Uint8Array(48);
  out.set(hexToBytes(ids.walletId), 0);
  out.set(hexToBytes(ids.backupId.replace(/-/g, '')), 32);
  return out;
}

/** Inverse of {@link recoveryIdsToBytes}. */
export function recoveryIdsFromBytes(bytes: Uint8Array): RecoveryIds {
  if (bytes.length !== 48) throw new Error('recoveryIdsFromBytes: expected 48 bytes.');
  return { walletId: bytesToHex(bytes.subarray(0, 32)), backupId: uuidFromBytes(bytes.subarray(32, 48)) };
}

/** A fresh random backup_id (UUID v4, lowercase), chosen by the client so it can go into the passkey and onto the sheet before registration. */
export function newBackupId(): string {
  const b = randomBytes(16);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  return uuidFromBytes(b);
}

/** The synced passkey's WebAuthn user handle (`user.id`): 49 bytes, within WebAuthn's 64. */
export function recoveryUserHandle(ids: RecoveryIds): Uint8Array {
  const out = new Uint8Array(RECOVERY_USER_HANDLE_BYTES);
  out[0] = RECOVERY_USER_HANDLE_VERSION;
  out.set(recoveryIdsToBytes(ids), 1);
  return out;
}

/**
 * The ids from a synced passkey assertion's `userHandle` (raw bytes, or the
 * base64url string a WebAuthn JSON response carries). Null when the handle is
 * not in this layout (another version, a random handle of an older passkey,
 * or none).
 */
export function recoveryIdsFromUserHandle(userHandle: Uint8Array | string | null | undefined): RecoveryIds | null {
  if (userHandle === null || userHandle === undefined) return null;
  let bytes: Uint8Array;
  try {
    bytes = typeof userHandle === 'string' ? base64UrlToBytes(userHandle) : userHandle;
  } catch {
    return null;
  }
  if (bytes.length !== RECOVERY_USER_HANDLE_BYTES || bytes[0] !== RECOVERY_USER_HANDLE_VERSION) return null;
  return recoveryIdsFromBytes(bytes.subarray(1));
}

export interface PasskeyRecoveryIdsResult {
  /**
   * The ids from the passkey's user handle, or null when it carries none: a
   * passkey created before review 4 or by a provider that ignored
   * `userHandle` (a random handle), another app's passkey for this relying
   * party, or an authenticator that returned no handle. Then the holder needs
   * the paper sheet's ids, or the app's own record.
   */
  ids: RecoveryIds | null;
  /** The credential the platform offered and the holder chose (public). */
  credentialId: Uint8Array;
}

/**
 * Finds the account on a new device from the synced passkey alone
 * (`wallet_backup_and_recovery.md` Process 2a step 2, §Recovery Ids): a
 * discoverable-credential assertion (no `credentialId`, so empty
 * `allowCredentials` and the platform's own passkey picker) over a local
 * random challenge, whose `userHandle` is read with
 * {@link recoveryIdsFromUserHandle}. Nothing is sent anywhere; the result
 * feeds `initiateRecovery(transport, ids.walletId, ids.backupId, ...)`, which
 * asks for its own, server-bound assertion.
 *
 * The assertion's PRF output (the synced backup's wrapping secret) is not
 * needed here and is wiped before returning. Throws whatever the provider
 * throws (for example `NotAllowedError` when the holder cancels or the
 * device has no passkey for this relying party).
 */
export async function findRecoveryIdsWithPasskey(passkeyProvider: PasskeyProvider): Promise<PasskeyRecoveryIdsResult> {
  const assertion = await passkeyProvider.assert(randomBytes(32));
  assertion.prfOutput?.fill(0);
  return { ids: recoveryIdsFromUserHandle(assertion.userHandle), credentialId: assertion.credentialId };
}

/** Options for {@link findRecoveryIdsWithYubiKey}. */
export interface FindRecoveryIdsWithYubiKeyOptions {
  /**
   * The registered type of the backup the ids name, once the host knows it:
   * its own record of the account's backups (`setupWallet`,
   * `addBackupsFromDevice`), or `listRecoveries` run from another device.
   * The service tells a new device nothing about a backup before a recovery
   * starts, so without this the type is not checked. `null` or `undefined`:
   * not known.
   */
  backupTypeOf?: (ids: RecoveryIds) => BackupType | null | undefined | Promise<BackupType | null | undefined>;
}

/**
 * What {@link findRecoveryIdsWithYubiKey} found. `credentialId` is always the
 * credential the provider actually asserted with (public), so the host can
 * compare it with the YubiKey cancel credential it knows of.
 */
export type YubiKeyRecoveryIdsResult =
  | {
      ok: true;
      /** As in {@link PasskeyRecoveryIdsResult}: null for a YubiKey registered before review 5 (a random handle). */
      ids: RecoveryIds | null;
      credentialId: Uint8Array;
      /** `'yubikey'` when `backupTypeOf` confirmed it; null when the type is not known (not checked). */
      backupType: 'yubikey' | null;
    }
  | {
      /**
       * The ids name a backup that is not a YubiKey: the provider reached
       * another credential for this relying party (typically the synced
       * passkey, through a provider that also offers platform passkeys).
       * `ids` is null so they are not used by mistake; recover through
       * `findRecoveryIdsWithPasskey` instead, or present the security key
       * through a roaming-only provider.
       */
      ok: false;
      reason: 'not_yubikey';
      ids: null;
      credentialId: Uint8Array;
      backupType: Exclude<BackupType, 'yubikey'>;
    };

/**
 * Finds the account on a new device from the YubiKey alone (review 5, part 2:
 * "phone lost, YubiKey only"). The YubiKey's cancel credential is a
 * discoverable credential whose user handle is `0x02 || wallet_id ||
 * backup_id`, exactly like the synced passkey's, so this is a credential-less
 * assertion through a `PasskeyProvider` that reaches the security key (the
 * same one passed to `setupWallet` as `yubiKeyCancelCredentialProvider`). The
 * `backupId` found is the YubiKey backup's; recover with
 * `initiateRecovery(..., { kind: 'webauthn', passkeyProvider })` through the
 * same provider, then `recoverWallet` with `method: 'yubikey'`.
 *
 * Review 6 (L3): the assertion names no credential, so a provider that can
 * also reach platform passkeys may let the synced passkey answer, and its
 * handle carries the synced passkey backup's ids. `PasskeyProvider` has no
 * `authenticatorAttachment` or hint to ask for a roaming authenticator, so
 * the host must pass a provider that reaches security keys only (on the web,
 * `authenticatorAttachment: 'cross-platform'` / `hints: ['security-key']`).
 * The result carries the asserted `credentialId`, and once the backup's
 * registration is known (`options.backupTypeOf`) the ids must name a YubiKey
 * backup, or the result is `{ ok: false, reason: 'not_yubikey' }`.
 */
export async function findRecoveryIdsWithYubiKey(
  securityKeyProvider: PasskeyProvider,
  options: FindRecoveryIdsWithYubiKeyOptions = {}
): Promise<YubiKeyRecoveryIdsResult> {
  const { ids, credentialId } = await findRecoveryIdsWithPasskey(securityKeyProvider);
  if (!ids || !options.backupTypeOf) return { ok: true, ids, credentialId, backupType: null };
  const type = (await options.backupTypeOf(ids)) ?? null;
  if (type === null) return { ok: true, ids, credentialId, backupType: null };
  if (type !== 'yubikey') return { ok: false, reason: 'not_yubikey', ids: null, credentialId, backupType: type };
  return { ok: true, ids, credentialId, backupType: 'yubikey' };
}

/**
 * The paper sheet's "account words": `wallet_id` as 24 BIP-39 words, then
 * `backup_id` as 12, each group with BIP-39's own checksum. Not secret; typed
 * only when the QR code can't be scanned.
 */
export function recoveryIdsToAccountWords(ids: RecoveryIds): string[] {
  const bytes = recoveryIdsToBytes(ids);
  return [...entropyToWords(bytes.subarray(0, 32)), ...entropyToWords(bytes.subarray(32, 48))];
}

export type AccountWordsDecodeResult = { ok: true; ids: RecoveryIds } | { ok: false; reason: 'word_count' | 'unknown_word' | 'checksum'; word?: string };

/** Inverse of {@link recoveryIdsToAccountWords}; a mistyped word fails a checksum before anything is sent. */
export function accountWordsToRecoveryIds(input: string | string[]): AccountWordsDecodeResult {
  const words = (Array.isArray(input) ? input.join(' ') : input).trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length !== 36) return { ok: false, reason: 'word_count' };
  const card: WordsDecodeResult = wordsToEntropy(words.slice(0, 24));
  if (!card.ok) return card;
  const backup: WordsDecodeResult = wordsToEntropy(words.slice(24));
  if (!backup.ok) return backup;
  const bytes = new Uint8Array(48);
  bytes.set(card.entropy, 0);
  bytes.set(backup.entropy, 32);
  return { ok: true, ids: recoveryIdsFromBytes(bytes) };
}

/** base64url helper re-exported for hosts that store a handle as text. */
export const recoveryUserHandleBase64Url = (ids: RecoveryIds): string => bytesToBase64Url(recoveryUserHandle(ids));

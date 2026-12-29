import {
  bytesToBase64Url,
  base64UrlToBytes,
  canonicalize,
  keccak256,
  mlDsa44GetPublicKey,
  mlDsa44Sign,
} from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport, PasskeyProvider, StorageProvider } from '@membership-card-protocol/app-sdk';
import { passkeyOutputFromPrf, deriveDecryptionKey } from './kdf.js';
import { decryptKeyring, computeKeyringId, type KeyringEntry } from './keyring.js';
import { unwrapDeviceWrapper } from './deviceWrapper.js';
import { assertionToJson, bytesEqual } from './webauthn.js';
import { requestJson, requestOutcome, isOk } from './httpJson.js';
import { serviceChallengeBytes } from './signingGuards.js';

/**
 * Unlocking the wallet on an active device (`wallet_backup_and_recovery.md`
 * v0.5 §Keyring Key and Device Wrappers):
 *
 *   passkey login with this device's credential (fresh user verification, and
 *   the assertion's PRF output) → `GET service-secret` returns
 *   `service_secret` + this device's `device_wrapper` → unwrap
 *   `decryption_key` → decrypt the locally cached keyring → primary card key.
 *
 * **Nothing in this module is exported from the package**, except the
 * credential-ID storage helpers, `passkeyLogin` (session only) and the error
 * class. {@link withUnlockedWallet} hands the secrets to a callback and wipes
 * them in a `finally` block, so `decryption_key` and the primary card key keep
 * `wallet_sdk.md §10`'s rule: they never cross an exported function's return
 * boundary. Every exported §5.8 function that needs them does its own fresh
 * passkey assertion through this, so a caller cannot skip user verification by
 * handing in an already-unlocked key.
 *
 * The passkey login is the card-use check (`card_login.md` step 19): a new
 * device-bound assertion with user verification. Its session token is less
 * than a second old when the callback runs, which is what the service's
 * 5-minute freshness rule for transfer windows and device adds checks.
 */

export type DeviceAccessCode =
  | 'no_credential'
  | 'not_found'
  | 'suspended'
  | 'removed'
  | 'login_failed'
  | 'prf_unavailable'
  | 'credential_mismatch'
  | 'wrapper_invalid'
  | 'keyring_missing'
  | 'keyring_mismatch';

export class DeviceAccessError extends Error {
  readonly code: DeviceAccessCode;
  constructor(code: DeviceAccessCode, message: string) {
    super(message);
    this.name = 'DeviceAccessError';
    this.code = code;
  }
}

/**
 * The account is still on the v0.4 key model (no `device_wrapper` stored for
 * this device). Call `migrateToDeviceWrappers` (§Keyring Key and Device
 * Wrappers, "Migration from v0.4"); nothing else can unlock it.
 */
export class WalletMigrationRequiredError extends Error {
  constructor() {
    super('This wallet still uses the v0.4 key model; run migrateToDeviceWrappers before using it.');
    this.name = 'WalletMigrationRequiredError';
  }
}

// ─── This device's credential ID (public, not secret) ──────────────────────

export const DEVICE_CREDENTIAL_STORAGE_KEY = 'device-passkey-credential-id';
/**
 * Sub-card revocations of other devices that `removeDevice` deferred because
 * the removal was only a 72-hour suspension (Process 5 step 3). Each unlock
 * retries the ones stored before it (see devices.ts).
 */
export const DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY = 'deferred-subcard-revocations';

export async function saveDeviceCredentialId(storage: StorageProvider, credentialId: Uint8Array): Promise<void> {
  await storage.set(DEVICE_CREDENTIAL_STORAGE_KEY, credentialId);
}

export async function loadDeviceCredentialId(storage: StorageProvider): Promise<Uint8Array | undefined> {
  return storage.get(DEVICE_CREDENTIAL_STORAGE_KEY);
}

// ─── Passkey login ──────────────────────────────────────────────────────────

export interface PasskeyLoginOptions {
  transport: ObliviousProtocolTransport;
  passkeyProvider: PasskeyProvider;
  cardHash: string;
  /** This device's passkey credential. Defaults to the one stored by setup / recovery / device add. */
  credentialId?: Uint8Array;
  storageProvider?: StorageProvider;
}

export interface PasskeyLoginResult {
  sessionToken: string;
  expiresAt: string;
  credentialId: Uint8Array;
}

export interface LoginInternal extends PasskeyLoginResult {
  /** Only ever held inside this module and the unlock callback's scope. */
  prfOutput: Uint8Array | undefined;
}

async function resolveCredentialId(options: PasskeyLoginOptions): Promise<Uint8Array> {
  if (options.credentialId) return options.credentialId;
  const stored = options.storageProvider ? await loadDeviceCredentialId(options.storageProvider) : undefined;
  if (!stored) throw new DeviceAccessError('no_credential', 'No device passkey credential is known on this device.');
  return stored;
}

/**
 * Login that keeps the assertion's PRF output, for this package's own
 * resumable flows (`pendingKeyring.ts`). Not exported from the package; the
 * caller wipes `prfOutput`.
 */
export async function passkeyLoginInternal(options: PasskeyLoginOptions): Promise<LoginInternal> {
  const { transport, passkeyProvider, cardHash } = options;
  const credentialId = await resolveCredentialId(options);
  const credentialB64 = bytesToBase64Url(credentialId);

  const challenge = await requestOutcome<{ challenge: string; credential_id: string }>(
    transport,
    'POST',
    '/auth/passkey/challenge',
    { card_hash: cardHash, credential_id: credentialB64 }
  );
  if (challenge.status === 404) {
    throw new DeviceAccessError('not_found', 'The wallet service has no active device with this passkey for this card.');
  }
  if (!isOk(challenge.status)) {
    throw new DeviceAccessError('login_failed', `/auth/passkey/challenge returned status ${challenge.status}`);
  }

  const assertion = await passkeyProvider.assert(base64UrlToBytes(challenge.body.challenge), credentialId);
  if (!bytesEqual(assertion.credentialId, credentialId)) {
    throw new DeviceAccessError('credential_mismatch', 'The authenticator answered with a different credential.');
  }

  const login = await requestOutcome<{ session_token: string; expires_at: string }>(transport, 'POST', '/auth/passkey/login', {
    card_hash: cardHash,
    challenge: challenge.body.challenge,
    assertion: assertionToJson(assertion),
  });
  if (login.status === 403) throw new DeviceAccessError('suspended', 'This device is suspended.');
  if (login.status === 404) throw new DeviceAccessError('not_found', 'The wallet service does not know this device.');
  if (login.status === 401 && /removed/i.test(login.body.error ?? '')) {
    throw new DeviceAccessError('removed', 'This device was removed from the wallet.');
  }
  if (!isOk(login.status)) {
    throw new DeviceAccessError('login_failed', `/auth/passkey/login returned status ${login.status}`);
  }
  return {
    sessionToken: login.body.session_token,
    expiresAt: login.body.expires_at,
    credentialId,
    prfOutput: assertion.prfOutput,
  };
}

/**
 * Passkey login only: returns a device-bound session token (for `listDevices`,
 * holder details uploads and the like) and nothing secret. The PRF output the
 * assertion carried is discarded here.
 */
export async function passkeyLogin(options: PasskeyLoginOptions): Promise<PasskeyLoginResult> {
  const result = await passkeyLoginInternal(options);
  result.prfOutput?.fill(0);
  return { sessionToken: result.sessionToken, expiresAt: result.expiresAt, credentialId: result.credentialId };
}

// ─── Unlock ────────────────────────────────────────────────────────────────

export interface UnlockOptions extends PasskeyLoginOptions {
  storageProvider: StorageProvider;
  /** Storage key of the cached keyring blob. Defaults to `'keyring'`. */
  storageKey?: string;
}

/** Everything the callback may use. Every byte array here is wiped when the callback settles. */
export interface UnlockedWallet {
  cardHash: string;
  sessionToken: string;
  sessionExpiresAt: string;
  credentialId: Uint8Array;
  devicePasskeyOutput: Uint8Array;
  serviceSecret: Uint8Array;
  decryptionKey: Uint8Array;
  keyringBlob: Uint8Array;
  /** keccak256 of the keyring cached on this device (`keyringBlob`), the keyring `entries` come from. */
  keyringId: string;
  /** The account's current `keyring_id` as `GET service-secret` reported it, when the service sent one. */
  serviceKeyringId?: string;
  /**
   * True when the service reported a current keyring other than the cached one:
   * another device (or an earlier attempt of this one) replaced the keyring and
   * this device's cache is behind (or diverged). Nothing is adopted
   * automatically; `entries` are still the cached keyring's. Run
   * `syncKeyringWithService` to bring the cache up to date (it validates the
   * service's keyring before adopting it). A keyring update from this cache
   * still merges with the service's keyring, so it never drops a card.
   */
  keyringBehindService: boolean;
  entries: KeyringEntry[];
  primarySecretKey: Uint8Array;
  primaryPublicKey: Uint8Array;
}

/** The v0.4 state handed to the migration only (`device_wrapper` is null). */
export interface LegacyUnlocked {
  cardHash: string;
  sessionToken: string;
  credentialId: Uint8Array;
  devicePasskeyOutput: Uint8Array;
  serviceSecret: Uint8Array;
  /** v0.4 `decryption_key = KDF(passkey_output, service_secret)`. */
  legacyDecryptionKey: Uint8Array;
  keyringBlob: Uint8Array;
  entries: KeyringEntry[];
  primarySecretKey: Uint8Array;
  primaryPublicKey: Uint8Array;
}

function wipe(...arrays: Array<Uint8Array | undefined>): void {
  for (const a of arrays) a?.fill(0);
}

function primaryOf(entries: KeyringEntry[], cardHash: string): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const entry = entries.find((e) => e.cardAddress === cardHash);
  if (!entry) throw new DeviceAccessError('keyring_mismatch', `The keyring has no entry for card ${cardHash}.`);
  const publicKey = mlDsa44GetPublicKey(entry.privateKey);
  if (keccak256(publicKey) !== cardHash) {
    throw new DeviceAccessError('keyring_mismatch', 'The keyring primary key does not match card_hash.');
  }
  return { secretKey: entry.privateKey, publicKey };
}

interface Opened {
  login: LoginInternal;
  devicePasskeyOutput: Uint8Array;
  serviceSecret: Uint8Array;
  deviceWrapper: Uint8Array | null;
  keyringBlob: Uint8Array;
  serviceKeyringId?: string;
}

async function open(options: UnlockOptions): Promise<Opened> {
  const login = await passkeyLoginInternal(options);
  if (!login.prfOutput) {
    throw new DeviceAccessError('prf_unavailable', 'The device passkey assertion returned no PRF output; the wallet cannot be unlocked.');
  }
  const devicePasskeyOutput = passkeyOutputFromPrf(login.prfOutput);
  login.prfOutput.fill(0);
  try {
    const secret = await requestOutcome<{ service_secret: string; device_wrapper: string | null; keyring_id?: string }>(
      options.transport,
      'GET',
      `/accounts/${options.cardHash}/service-secret`,
      undefined,
      { authorization: `Bearer ${login.sessionToken}` },
      true
    );
    if (!isOk(secret.status)) {
      throw new DeviceAccessError('login_failed', `GET service-secret returned status ${secret.status}`);
    }
    const keyringBlob = await options.storageProvider.get(options.storageKey ?? 'keyring');
    if (!keyringBlob) throw new DeviceAccessError('keyring_missing', 'No keyring is cached on this device.');
    return {
      login,
      devicePasskeyOutput,
      serviceSecret: base64UrlToBytes(secret.body.service_secret),
      deviceWrapper: secret.body.device_wrapper ? base64UrlToBytes(secret.body.device_wrapper) : null,
      keyringBlob,
      ...(typeof secret.body.keyring_id === 'string' ? { serviceKeyringId: secret.body.keyring_id } : {}),
    };
  } catch (err) {
    devicePasskeyOutput.fill(0);
    throw err;
  }
}

/** Internal knobs of {@link withUnlockedWallet} (not part of the public unlock options). */
export interface UnlockInternals {
  /** Do not retry deferred sub-card revocations on this unlock (the caller settles one itself). */
  skipDeferredSubCardRevocations?: boolean;
}

/**
 * Unlocks with fresh user verification, runs `fn`, then wipes every secret.
 * Throws {@link WalletMigrationRequiredError} for a v0.4 account.
 *
 * After `fn` succeeds, the sub-card revocations of removed devices that an
 * earlier `removeDevice` deferred on this device are retried, best effort:
 * revoked once the removal is final, dropped if the device was restored, kept
 * on any failure. Only records stored before this unlock are retried, and no
 * failure there reaches the caller.
 */
export async function withUnlockedWallet<T>(options: UnlockOptions, fn: (wallet: UnlockedWallet) => Promise<T>, internals: UnlockInternals = {}): Promise<T> {
  const opened = await open(options);
  const deferredBefore = internals.skipDeferredSubCardRevocations ? undefined : await options.storageProvider.get(DEFERRED_SUBCARD_REVOCATIONS_STORAGE_KEY);
  let decryptionKey: Uint8Array | undefined;
  let entries: KeyringEntry[] = [];
  try {
    if (!opened.deviceWrapper) throw new WalletMigrationRequiredError();
    try {
      decryptionKey = unwrapDeviceWrapper(opened.devicePasskeyOutput, opened.serviceSecret, opened.deviceWrapper, {
        cardHash: options.cardHash,
        credentialId: opened.login.credentialId,
      });
    } catch {
      throw new DeviceAccessError('wrapper_invalid', 'This device wrapper does not open with this passkey and service secret.');
    }
    try {
      entries = decryptKeyring(opened.keyringBlob, decryptionKey);
    } catch {
      throw new DeviceAccessError('keyring_mismatch', 'The cached keyring does not decrypt under this wallet key.');
    }
    const primary = primaryOf(entries, options.cardHash);
    const keyringId = computeKeyringId(opened.keyringBlob);
    const wallet: UnlockedWallet = {
      cardHash: options.cardHash,
      sessionToken: opened.login.sessionToken,
      sessionExpiresAt: opened.login.expiresAt,
      credentialId: opened.login.credentialId,
      devicePasskeyOutput: opened.devicePasskeyOutput,
      serviceSecret: opened.serviceSecret,
      decryptionKey,
      keyringBlob: opened.keyringBlob,
      keyringId,
      ...(opened.serviceKeyringId !== undefined ? { serviceKeyringId: opened.serviceKeyringId } : {}),
      keyringBehindService: opened.serviceKeyringId !== undefined && opened.serviceKeyringId !== keyringId,
      entries,
      primarySecretKey: primary.secretKey,
      primaryPublicKey: primary.publicKey,
    };
    const result = await fn(wallet);
    if (deferredBefore) {
      try {
        // Imported lazily: devices.ts depends on this module.
        const { retryStoredSubCardRevocations } = await import('./devices.js');
        await retryStoredSubCardRevocations(options.transport, options.storageProvider, wallet, deferredBefore);
      } catch {
        // best effort: the records stay for the next unlock
      }
    }
    return result;
  } finally {
    for (const e of entries) e.privateKey.fill(0);
    wipe(decryptionKey, opened.devicePasskeyOutput, opened.serviceSecret, opened.deviceWrapper ?? undefined);
  }
}

/** For `migrateToDeviceWrappers` only: unlocks a v0.4 account. Throws if the device already has a wrapper. */
export async function withLegacyUnlockedWallet<T>(options: UnlockOptions, fn: (wallet: LegacyUnlocked) => Promise<T>): Promise<T> {
  const opened = await open(options);
  let legacyKey: Uint8Array | undefined;
  let entries: KeyringEntry[] = [];
  try {
    if (opened.deviceWrapper) {
      throw new Error('migrateToDeviceWrappers: this device already has a v0.5 device wrapper; nothing to migrate.');
    }
    legacyKey = deriveDecryptionKey(opened.devicePasskeyOutput, opened.serviceSecret);
    try {
      entries = decryptKeyring(opened.keyringBlob, legacyKey);
    } catch {
      throw new DeviceAccessError('keyring_mismatch', 'The cached keyring does not decrypt under the v0.4 key.');
    }
    const primary = primaryOf(entries, options.cardHash);
    return await fn({
      cardHash: options.cardHash,
      sessionToken: opened.login.sessionToken,
      credentialId: opened.login.credentialId,
      devicePasskeyOutput: opened.devicePasskeyOutput,
      serviceSecret: opened.serviceSecret,
      legacyDecryptionKey: legacyKey,
      keyringBlob: opened.keyringBlob,
      entries,
      primarySecretKey: primary.secretKey,
      primaryPublicKey: primary.publicKey,
    });
  } finally {
    for (const e of entries) e.privateKey.fill(0);
    wipe(legacyKey, opened.devicePasskeyOutput, opened.serviceSecret);
  }
}

// ─── Primary-card-key signed actions (wallet.md §7.12) ─────────────────────

export type SignedActionPurpose =
  | 'transfer-window'
  | 'device-add'
  | 'device-register'
  | 'recovery-device-register'
  | 'device-removal'
  | 'security-action-cancel'
  | 'notification-channels-change'
  | 'backup-removal'
  | 'backup-add'
  | 'keyring-update';

/**
 * One ML-DSA-44 signature over `canonicalize({ purpose, challenge, payload })`,
 * with a fresh single-use challenge from `POST /accounts/{card_hash}/keyring/
 * challenge` (wallet-service `src/auth/signed-action.ts`). `payload` must be
 * plain JSON with no `undefined` members: the service re-canonicalizes what it
 * parsed, so the signed bytes must survive a JSON round trip unchanged.
 */
export async function signAction(
  transport: ObliviousProtocolTransport,
  cardHash: string,
  primarySecretKey: Uint8Array,
  purpose: SignedActionPurpose,
  payload: unknown
): Promise<{ challenge: string; signature: string }> {
  const { challenge } = await requestJson<{ challenge: string }>(transport, 'POST', `/accounts/${cardHash}/keyring/challenge`);
  const message = canonicalize({ purpose, challenge, payload: JSON.parse(JSON.stringify(payload)) as unknown });
  return { challenge, signature: bytesToBase64Url(mlDsa44Sign(primarySecretKey, message)) };
}

/**
 * A request body signed WHOLE as a signed action (wallet.md §7.3, §7.4; step
 * 1.10): `keyring-update` for `PUT /accounts/{card_hash}/keyring`, `backup-add`
 * for `POST /accounts/{card_hash}/backups` after first setup. The payload is
 * the body itself; the service re-derives it as "the body minus `challenge`
 * and `signature`", so every other field is covered and none can be changed,
 * added or dropped in transit. Returns the body to send.
 */
export async function signedRequestBody(
  transport: ObliviousProtocolTransport,
  cardHash: string,
  primarySecretKey: Uint8Array,
  purpose: 'keyring-update' | 'backup-add',
  body: Record<string, unknown>
): Promise<Record<string, unknown>> {
  const payload = JSON.parse(JSON.stringify(body)) as Record<string, unknown>;
  if ('challenge' in payload || 'signature' in payload) throw new Error('signedRequestBody: the body must not carry challenge or signature.');
  return { ...payload, ...(await signAction(transport, cardHash, primarySecretKey, purpose, payload)) };
}

/**
 * Signs the raw bytes of a fresh keyring challenge. No flow of this package
 * uses it since step 1.10 (`PUT keyring` now signs its whole body,
 * {@link signedRequestBody}); it is kept, with its guard, for callers of the
 * old export. Raw bytes chosen by the service would make the primary key a
 * signing oracle, so only a challenge of exactly the shape the service issues
 * (32 random bytes, canonical base64url) is ever signed; anything else throws
 * before signing.
 */
export async function keyringChallengeSignature(
  transport: ObliviousProtocolTransport,
  cardHash: string,
  primarySecretKey: Uint8Array
): Promise<{ challenge: string; signature: string }> {
  const { challenge } = await requestJson<{ challenge: string }>(transport, 'POST', `/accounts/${cardHash}/keyring/challenge`);
  const bytes = serviceChallengeBytes(challenge, 'keyringChallengeSignature');
  return { challenge, signature: bytesToBase64Url(mlDsa44Sign(primarySecretKey, bytes)) };
}

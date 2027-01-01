import { randomBytes } from '@noble/hashes/utils.js';
import {
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  keccak256,
} from '@membership-card-protocol/app-sdk';
import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { passkeyOutputFromPrf } from './kdf.js';
import { encryptKeyring, computeKeyringId } from './keyring.js';
import { generateKeyringKey, wrapForDevice } from './deviceWrapper.js';
import { serviceChallengeBytes } from './signingGuards.js';
import { assertNoPendingKeyring, savePendingKeyring, stagePendingBlob, clearPendingKeyring, putKeyring } from './pendingKeyring.js';
import { coseKeyFromAttestationObject } from './webauthn.js';
import { newBackupId, recoveryUserHandle, type RecoveryIds } from './recoveryIds.js';
import { saveDeviceCredentialId, signedRequestBody } from './deviceSession.js';
import { requestJson } from './httpJson.js';
import { registerDeviceSubCard } from './deviceSubCard.js';
import { registerBackup, type NotificationChannels } from './backupRegistration.js';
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
 * Initial wallet setup (`wallet_backup_and_recovery.md §Process 1`, Steps
 * 1–14): generate the primary ML-DSA-44 keypair, create the device-bound
 * passkey, exchange with the wallet service to obtain `service_secret`,
 * derive `decryption_key`, initialize + persist the encrypted keyring,
 * register synced-passkey and (opt-in) YubiKey backups (Steps 11–14,
 * `backupRegistration.ts`), and generate + register the device sub-card
 * (Steps 7–9, `deviceSubCard.ts`) that all routine signing operations use
 * from this point on (Step 10).
 *
 * Steps 7–9 and 11–14 are performed inline here, in the same function,
 * rather than as separately callable steps: `decryption_key` and the primary
 * private key are local variables scoped to this function's body
 * specifically so neither is ever exposed via any SDK-facing return value
 * (see the "Security-critical structural note" below) — splitting device
 * sub-card registration or backup registration into their own public entry
 * points would force one of them to cross a function boundary the caller
 * can observe. `wallet_backup_and_recovery.md §Process 1` presents Steps
 * 1–15 as one continuous flow with no natural break point, which this
 * mirrors.
 *
 * ## Ordering judgment call: the `POST /accounts` bootstrap problem
 *
 * `decryption_key = KDF(device_passkey_output, service_secret)` needs
 * `service_secret`, which only exists once the wallet service generates it —
 * and per `plans/wallet-service/implementation-plan.md §Step 2.2`,
 * `service_secret` is returned **only** in `POST /accounts`'s response,
 * while `encrypted_keyring_blob` is a **required field of that same
 * request**. The client cannot encrypt the keyring under the final
 * `decryption_key` before making the one call that discloses
 * `service_secret` — there is no prior endpoint that yields it.
 *
 * v0.5 (`wallet_backup_and_recovery.md` §Keyring Key and Device Wrappers):
 * `decryption_key` is now a random 256-bit key generated before any call, so
 * the keyring blob submitted with `POST /accounts` is already encrypted under
 * it — the old single-factor provisional key is gone. What `service_secret`
 * is still needed for is this device's **wrapper**:
 * `device_wrapper = AES-GCM(KDF(device_passkey_output, service_secret),
 * decryption_key)` (`deviceWrapper.ts`), which cannot be computed until `POST
 * /accounts` returns `service_secret`. So the two-call shape stays:
 *   1. `POST /accounts/challenge` → sign with the primary key → `POST
 *      /accounts`, submitting the keyring encrypted under `decryption_key`
 *      and the device passkey's COSE public key. This yields
 *      `service_secret` plus a `session_token` in the response.
 *   2. Compute `device_wrapper`, re-encrypt the keyring (fresh nonce, so a
 *      new `keyring_id`: the PUT deletes the previous id federation-wide,
 *      which must never be the id it installs), and install both via `POST
 *      /accounts/{wallet_id}/keyring/challenge` + `PUT
 *      /accounts/{wallet_id}/keyring` (Step 2.4's keyring-rotation
 *      endpoint — authenticated the same way, by the primary key signing a
 *      challenge, which this function still holds at this point), passing
 *      `rotate_service_secret: false` and `device: { webauthn_credential_id,
 *      device_wrapper }`. The final `keyring_id` this call returns is what
 *      this function reports; `service_secret` is unchanged from step 1 (the
 *      value the wrapper was made under).
 *
 * Why `rotate_service_secret: false` matters (found while building Step
 * 2.4's recovery flow): this endpoint previously rotated `service_secret`
 * unconditionally on every call. Since the client cannot know a secret
 * before a call that mints it, and the endpoint always minted a *different*
 * one than whatever the client had just encrypted with, no finite chain of
 * calls to it could ever leave the stored blob's true encryption secret
 * matching what `GET /accounts/{wallet_id}/service-secret` would later
 * return — a structural bug, not a client-side mistake, fixed by adding
 * this flag (`wallet-service` `keyring.put.ts`'s doc comment has the full
 * account). This function's step 2 call is exactly the case the flag
 * exists for: it installs a blob already encrypted under the *current*
 * (step 1's) secret, so the server must not mint a different one out from
 * under it.
 *
 * Neither `device_passkey_output` alone nor `service_secret` alone opens the
 * wrapper, and the service stores the wrapper but never the passkey output,
 * so the two-factor property now holds per device. `decryption_key` itself is
 * never sent anywhere except wrapped (this wrapper and the backup wraps).
 *
 * Security-critical structural note: the primary private key is generated
 * inside this function, used only to sign wallet-service challenges and to
 * populate the one keyring entry it initializes, and is never returned,
 * logged, or stored anywhere outside the encrypted keyring blob.
 * `WalletSetupResult` (the only value this function returns) has no field
 * that can carry it.
 */
export interface WalletSetupOptions<T = void> {
  passkeyProvider: PasskeyProvider;
  storageProvider: StorageProvider;
  transport: ObliviousProtocolTransport;
  secureKeyProvider: SecureKeyProvider;
  /** The wallet software's own governance-certified app identity (see `deviceSubCard.ts`'s doc). */
  walletAppCard: WalletAppCardIdentity;
  /** The press-submission callback the device sub-card is registered through (App SDK's `createPressSubCardRegistrar`, `app_sdk.md §7.3`). */
  registerSubCard: RegisterSubCardFn;
  /** The shared `CardVerifier` instance — see `deviceSubCard.ts`'s doc for why it's needed here too. */
  cardVerifier: CardVerifier;
  /** Whitelist of message-type strings the device sub-card may sign. */
  capabilities: string[];
  /** Storage key the encrypted keyring blob is cached under locally. Defaults to `'keyring'`. */
  storageKey?: string;
  /** `SecureKeyProvider` key identifier for the device sub-card. Defaults to `'device-sub-card'`. */
  subCardKeyId?: string;
  /**
   * Where backup-recovery notifications should be sent (`wallet_backup_and_
   * recovery.md §Process 1` Step 13 — "at least one notification channel is
   * required", enforced server-side by `POST /accounts/{wallet_id}/backups`).
   */
  notificationChannels: NotificationChannels;
  /**
   * Opt-in YubiKey backup (Step 14). Omit to skip YubiKey registration
   * entirely — the synced-passkey backup (Steps 11–13) is always performed,
   * since the spec describes it as automatic/default, not opt-in.
   */
  yubiKeyProvider?: YubiKeyProvider;
  /** YubiKey PIN, required only if `yubiKeyProvider` is supplied. */
  yubiKeyPin?: string;
  /**
   * v0.5: a `PasskeyProvider` for the YubiKey as a FIDO2 roaming
   * authenticator, used to register its `cancel_credential`. Required with
   * `yubiKeyProvider` (review 3): that credential's assertion is what starts a
   * YubiKey recovery, so a YubiKey backup without it could never recover.
   */
  yubiKeyCancelCredentialProvider?: PasskeyProvider;
  /**
   * Optional hook run after the keyring, backups, and device sub-card are
   * all established — still inside this function's body, i.e. while
   * `decryptionKey` is still valid, before the `finally` block clears
   * `primarySecretKey`. Exists for flows that need exactly one more
   * keyring-touching operation as part of the *same* continuous wallet
   * creation (open-offer new-wallet acceptance's "invoke wallet setup
   * inline") — without duplicating this entire function's body, and
   * without `decryptionKey` ever crossing this function's own return
   * boundary the way it never has.
   *
   * `wallet` carries what a hook needs to store a keyring change with the
   * wallet service (`wallet/keyringSync.ts`): the card, this setup's device
   * session, and the keyring the service holds now (the one cached locally).
   */
  postSetupHook?: (decryptionKey: Uint8Array, wallet: PostSetupHookContext) => Promise<T>;
}

/**
 * What `postSetupHook` gets besides `decryptionKey`. `sessionToken` is a bearer
 * credential for this device's session (it authorizes keyring updates and other
 * device calls until it expires): keep it in memory, never log or persist it.
 * `walletId` and `keyringId` are public.
 */
export interface PostSetupHookContext {
  walletId: string;
  /** This setup's device session (`POST /accounts`), valid for a keyring-only PUT. */
  sessionToken: string;
  /** The service's (and the local cache's) keyring_id when the hook starts. */
  keyringId: string;
}

export interface WalletSetupResult<T = void> {
  /** keccak256 address of the primary public key — the holder's wallet_id / on-chain identity. */
  walletId: string;
  /** Raw ML-DSA-44 primary public key bytes. Public; safe to expose. */
  primaryPublicKey: Uint8Array;
  accountId: string | number;
  /** The account's keyring now: after `postSetupHook`, the keyring it stored (if it stored one). */
  keyringId: string;
  sessionToken: string;
  expiresAt: string;
  /** WebAuthn credential ID for the device-bound passkey created in Step 2. Public identifier, not secret. */
  passkeyCredentialId: Uint8Array;
  /** Raw ML-DSA-44 public key of the device sub-card generated in Step 7. Public; safe to expose. Routine signing uses `secureKeyProvider.sign(subCardKeyId, ...)`, never the primary key. */
  subCardPublicKey: Uint8Array;
  /** `SecureKeyProvider` key identifier the device sub-card was generated under. */
  subCardKeyId: string;
  /** The signed `SubCardDocument` submitted for on-chain registration. */
  subCardDocument: SignedSubCardDocument;
  /** Whether `registerSubCard` (Step 9) reported the registration as accepted. */
  subCardRegistered: boolean;
  /** `backup_id` for the synced-passkey backup registration (Steps 11–13; always performed). */
  syncedPasskeyBackupId: string;
  /** `backup_id` for the YubiKey backup registration (Step 14), present only if `yubiKeyProvider` was supplied. */
  yubiKeyBackupId?: string;
  /** Return value of `postSetupHook`, if one was supplied. */
  postSetupHookResult: T;
}

interface AccountsChallengeResponseBody {
  challenge: string;
  expires_at: string;
}

interface AccountsCreateResponseBody {
  service_secret: string;
  account_id: string | number;
  keyring_id: string;
  session_token: string;
  expires_at: string;
}


interface KeyringUpdateResponseBody {
  service_secret: string;
  keyring_id: string;
}

export async function setupWallet<T = void>(options: WalletSetupOptions<T>): Promise<WalletSetupResult<T>> {
  const {
    passkeyProvider,
    storageProvider,
    transport,
    secureKeyProvider,
    walletAppCard,
    registerSubCard,
    cardVerifier,
    capabilities,
    notificationChannels,
    yubiKeyProvider,
    yubiKeyPin,
    postSetupHook,
  } = options;
  // Review 3: checked before anything is created, so setup never stops halfway.
  if (yubiKeyProvider && !options.yubiKeyCancelCredentialProvider) {
    throw new Error(
      'setupWallet: yubiKeyCancelCredentialProvider is required with yubiKeyProvider: the YubiKey proves itself with that credential when a recovery starts.'
    );
  }
  const storageKey = options.storageKey ?? 'keyring';

  // --- Step 1: generate the primary ML-DSA-44 keypair (spec Step 1).
  // Private key is held in this local variable only, for the remainder of
  // this function. ---
  const primaryKeypair = mlDsa44GenerateKeypair();
  const primaryPublicKey = primaryKeypair.publicKey;
  const walletId = keccak256(primaryPublicKey);
  let primarySecretKey: Uint8Array | undefined = primaryKeypair.secretKey;
  let decryptionKeyForWipe: Uint8Array | undefined;
  let serviceSecretForWipe: Uint8Array | undefined;
  let devicePasskeyOutputForWipe: Uint8Array | undefined;

  try {
    // An unfinished setup / recovery / migration on this device holds the only
    // copy of its key: never overwrite it (H3).
    await assertNoPendingKeyring(storageProvider, 'setupWallet');

    // --- Step 2: device-bound passkey (spec Step 2). ---
    const accountsChallenge = await requestJson<AccountsChallengeResponseBody>(
      transport,
      'POST',
      '/accounts/challenge'
    );
    // The primary key signs these bytes raw: only ever 32 service-random bytes.
    const accountsChallengeBytes = serviceChallengeBytes(accountsChallenge.challenge, 'setupWallet');

    const registration = await passkeyProvider.register(accountsChallengeBytes);
    // CP-1 finding: device_passkey_output must NOT be derived from
    // `attestationObject` — those exact bytes are submitted below as
    // `webauthn_public_key`, so a KDF input derived from them would let the
    // wallet service (which already holds `service_secret`) recompute
    // `decryption_key` on its own. `prfOutput` is never transmitted
    // anywhere by this SDK. See `kdf.ts`'s `passkeyOutputFromPrf` doc and
    // `plans/client-sdk/milestones/cp1-security-review.md`.
    if (!registration.prfOutput) {
      throw new Error(
        'setupWallet: device-bound passkey registration did not return a PRF output; device_passkey_output cannot be derived securely (see CP-1 security review).'
      );
    }
    const devicePasskeyOutput = passkeyOutputFromPrf(registration.prfOutput);
    devicePasskeyOutputForWipe = devicePasskeyOutput;
    // v0.5: the service verifies every later passkey login (multi-device
    // unlock) against this key, so it must be the credential's real COSE
    // public key, not the whole attestationObject (which the pre-v0.5 code
    // sent here and nothing ever verified against).
    const devicePublicKey = coseKeyFromAttestationObject(registration.attestationObject, registration.credentialId);

    // Primary key signs the wallet-service challenge, proving control of the
    // newly generated primary key (`plans/wallet-service/
    // implementation-plan.md §Step 2.2`).
    const accountSignature = mlDsa44Sign(primarySecretKey, accountsChallengeBytes);

    // --- Step 4 (v0.5): the keyring key is random. The first blob is
    // already encrypted under it; it is replaced in step 2 below only to
    // install this device's wrapper alongside a fresh keyring_id. ---
    const decryptionKey = generateKeyringKey();
    decryptionKeyForWipe = decryptionKey;
    const provisionalKeyringBlob = encryptKeyring(
      [{ cardAddress: walletId, privateKey: primarySecretKey }],
      decryptionKey
    );

    // H3: POST /accounts is the first irreversible call. Before it, seal the
    // new decryption_key under this device passkey's PRF output and stage the
    // blob, so an interruption anywhere until the keyring is finalized can be
    // finished with `resumePendingKeyring` instead of losing the wallet.
    await savePendingKeyring(storageProvider, {
      flow: 'setup',
      walletId,
      credentialId: registration.credentialId,
      webauthnPublicKey: devicePublicKey,
      devicePasskeyOutput,
      decryptionKey,
      stagedBlob: provisionalKeyringBlob,
      // The account does not exist yet: the first keyring change replaces the
      // keyring POST /accounts is about to create from this very blob.
      replacesKeyringId: computeKeyringId(provisionalKeyringBlob),
    });

    const accountsCreateResponse = await requestJson<AccountsCreateResponseBody>(
      transport,
      'POST',
      '/accounts',
      {
        challenge: accountsChallenge.challenge,
        signature: bytesToBase64Url(accountSignature),
        wallet_id: walletId,
        primary_pubkey: bytesToBase64Url(primaryPublicKey),
        webauthn_credential_id: bytesToBase64Url(registration.credentialId),
        // Judgment call: `PasskeyProvider.register()` (Step 1.2, already
        // committed) returns the raw WebAuthn `attestationObject`, not a
        // parsed COSE public key — CBOR/attestation parsing to extract the
        // credential public key is not part of that interface and is out
        // of scope for this step (it matters for WebAuthn *login*
        // assertion verification, `plans/wallet-service/
        // implementation-plan.md §Step 2.1`, not for account creation,
        // which never verifies this field — it only stores it). The
        // wallet service stores `webauthn_public_key` opaquely at account
        // creation (`wallet-service/src/routes/accounts-create.ts`), so
        // this passes `attestationObject` through directly; a real COSE
        // extraction should replace this once routine WebAuthn login
        // needs to verify against it.
        webauthn_public_key: bytesToBase64Url(devicePublicKey),
        encrypted_keyring_blob: bytesToBase64Url(provisionalKeyringBlob),
      }
    );

    // --- Steps 3–4: `service_secret` now known; wrap `decryption_key` for
    // this device. ---
    const serviceSecret = base64UrlToBytes(accountsCreateResponse.service_secret);
    serviceSecretForWipe = serviceSecret;
    const deviceWrapper = wrapForDevice(decryptionKey, devicePasskeyOutput, serviceSecret, {
      walletId,
      credentialId: registration.credentialId,
    });

    // --- Step 5: re-encrypt the keyring under the real `decryption_key`
    // and replace the provisional blob via the keyring-rotation endpoint
    // (Step 2.4), which also mints the `service_secret` this setup
    // ultimately reports and returns a fresh `keyring_id`. ---
    const finalKeyringBlob = encryptKeyring(
      [{ cardAddress: walletId, privateKey: primarySecretKey }],
      decryptionKey
    );

    // Step 1.10 (wallet.md §7.3): the whole PUT body is a `keyring-update`
    // signed action, and installing this device's wrapper needs this device's
    // own session: the one `POST /accounts` just issued.
    // The PUT names the keyring it replaces (wallet.md §7.3): the one POST
    // /accounts just created.
    const createdKeyringId = computeKeyringId(provisionalKeyringBlob);
    if (accountsCreateResponse.keyring_id !== undefined && accountsCreateResponse.keyring_id !== createdKeyringId) {
      throw new Error('setupWallet: server-reported keyring_id does not match keccak256 of the submitted blob.');
    }
    await stagePendingBlob(storageProvider, finalKeyringBlob, createdKeyringId);
    const keyringUpdateBody = await signedRequestBody(transport, walletId, primarySecretKey, 'keyring-update', {
      new_encrypted_keyring_blob: bytesToBase64Url(finalKeyringBlob),
      rotate_service_secret: false,
      expected_keyring_id: createdKeyringId,
      device: {
        webauthn_credential_id: bytesToBase64Url(registration.credentialId),
        device_wrapper: bytesToBase64Url(deviceWrapper),
      },
    });
    const keyringUpdateResponse = await putKeyring<KeyringUpdateResponseBody>(
      transport,
      walletId,
      keyringUpdateBody,
      { authorization: `Bearer ${accountsCreateResponse.session_token}` },
      'setupWallet'
    );

    // Sanity check: the blob we just submitted server-side is the blob
    // whose hash the server reports back as `keyring_id`.
    const expectedKeyringId = computeKeyringId(finalKeyringBlob);
    if (keyringUpdateResponse.keyring_id !== expectedKeyringId) {
      throw new Error(
        'setupWallet: server-reported keyring_id does not match locally computed keccak256(encrypted_blob).'
      );
    }

    // --- Store/cache the final encrypted keyring locally via
    // StorageProvider. ---
    await storageProvider.set(storageKey, finalKeyringBlob);
    await saveDeviceCredentialId(storageProvider, registration.credentialId);
    await clearPendingKeyring(storageProvider);

    // --- Steps 7–9: device sub-card generation and registration
    // (`deviceSubCard.ts`). Uses `primarySecretKey` while it's still in
    // scope, before the `finally` block below clears it — matching Step
    // 8's "accessed from the keyring... cleared after signing" (the key
    // never left this function's scope in the first place, so "accessed
    // from the keyring" is satisfied by construction rather than by an
    // actual decrypt-from-storage round trip).
    //
    // Reordered 2026-07-16 (spec-consistency Phase 3, Tier 1 item 18) to run
    // before backup registration below, matching `wallet_sdk.md §5.3` and
    // `wallet_backup_and_recovery.md §Process 1`'s actual step order
    // (device sub-card = Steps 7–10, backup registration = Steps 11–15) —
    // this code previously ran backup registration first, with in-code
    // comments still carrying the old, pre-correction step numbering. Not a
    // key-exposure issue either way (both keys stay valid for the whole
    // function scope, cleared together in the shared `finally` below); this
    // only affects which partial state a failed setup call leaves behind. ---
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

    // --- Steps 11–13: synced-passkey backup registration
    // (`backupRegistration.ts`; `wallet_backup_and_recovery.md §Process 1`).
    // Always performed — the spec describes this path as automatic/default,
    // unlike the opt-in YubiKey path below. Uses `decryptionKey` while it's
    // still in scope, same rationale as Steps 7–9's use of `primarySecretKey`.
    //
    // Judgment call: `PasskeyProvider` (Step 1.2) has no parameter
    // distinguishing a device-bound credential (Step 2's `register()` call
    // above) from a synced one — synced-vs-device-bound is a platform
    // authenticator attachment setting, not something this SDK's interface
    // models. This calls `register()` a second time for a separate
    // credential. The challenge here is generated locally rather than
    // fetched from the wallet service: unlike Step 2's device passkey, this
    // credential is never submitted to or verified by the wallet service
    // (only the resulting wrapped blob is).
    //
    // Unlike the device-bound passkey (which derives its wrapping input from
    // `attestationObject`, since it is only ever used again within this same
    // `setupWallet` call), this wrapping key MUST be re-derivable later, on
    // a different device, during recovery (`recovery.ts`, Step 2.4,
    // `wallet_backup_and_recovery.md §Process 2a` Step 8) — after the
    // credential syncs via iCloud Keychain / Google Password Manager, the
    // recovering client can only `assert()` against it, never `register()`
    // it again, and a WebAuthn `attestationObject` is registration-ceremony-
    // specific and not reproducible from an assertion. This requires the
    // WebAuthn PRF extension's evaluated output (`prfOutput`, added to
    // `PasskeyProvider` for exactly this reason): a deterministic,
    // credential-bound secret available from both `register()` and `assert()`
    // for the same credential. See `kdf.ts`'s `passkeyOutputFromPrf`.
    //
    // Review 4 (part 4): the backup's id is chosen here, before the passkey
    // exists, and the passkey is created with the user handle
    // `0x02 || wallet_id || backup_id` (`recoveryIds.ts`), so a new device
    // signed into the same Apple or Google account reads both from the
    // passkey's assertion and finds the account with no server lookup. ---
    const syncedPasskeyBackupId = newBackupId();
    const syncedPasskeyChallenge = randomBytes(32);
    const syncedPasskeyRegistration = await passkeyProvider.register(syncedPasskeyChallenge, {
      userHandle: recoveryUserHandle({ walletId, backupId: syncedPasskeyBackupId }),
    });
    if (!syncedPasskeyRegistration.prfOutput) {
      throw new Error(
        'setupWallet: synced-passkey registration did not return a PRF output; this backup would be unrecoverable ' +
          'later (recovery can only assert() against this credential, never register() it again).'
      );
    }
    const syncedPasskeyOutput = passkeyOutputFromPrf(syncedPasskeyRegistration.prfOutput);
    syncedPasskeyRegistration.prfOutput.fill(0);
    // v0.5: the synced passkey is also this backup's cancel credential.
    const syncedCancelCredential = {
      credentialId: syncedPasskeyRegistration.credentialId,
      publicKey: coseKeyFromAttestationObject(
        syncedPasskeyRegistration.attestationObject,
        syncedPasskeyRegistration.credentialId
      ),
    };

    // Review 5 (L1): with the id chosen, registerBackup resends the identical
    // body if the response is lost, and the service answers the original success.
    let syncedPasskeyBackup;
    try {
      syncedPasskeyBackup = await registerBackup({
        transport,
        sessionToken: accountsCreateResponse.session_token,
        walletId,
        type: 'synced_passkey',
        decryptionKey,
        wrappingKey: syncedPasskeyOutput,
        keyringId: keyringUpdateResponse.keyring_id,
        notificationChannels,
        cancellationPubkey: primaryPublicKey,
        cancelCredential: syncedCancelCredential,
        backupId: syncedPasskeyBackupId,
      });
    } finally {
      syncedPasskeyOutput.fill(0);
    }

    // --- Step 14: opt-in YubiKey backup registration, only if a
    // `YubiKeyProvider` was supplied. ---
    let yubiKeyBackupId: string | undefined;
    if (yubiKeyProvider) {
      if (!yubiKeyPin) {
        throw new Error('setupWallet: yubiKeyPin is required when yubiKeyProvider is supplied.');
      }
      const yubiKeyWrappingKey = await yubiKeyProvider.deriveWrappingKey(yubiKeyPin);
      try {
        // Review 5 (part 2): like the synced passkey's, the YubiKey's credential
        // is discoverable and carries `0x02 || wallet_id || backup_id`, so a
        // holder left with only the YubiKey finds the account from it.
        const yubiKeyChosenBackupId = newBackupId();
        const yubiKeyCancelCredential = await registerCancelCredential(options.yubiKeyCancelCredentialProvider!, {
          recoveryIds: { walletId, backupId: yubiKeyChosenBackupId },
        });
        const yubiKeyBackup = await registerBackup({
          transport,
          sessionToken: accountsCreateResponse.session_token,
          walletId,
          type: 'yubikey',
          decryptionKey,
          wrappingKey: yubiKeyWrappingKey,
          keyringId: keyringUpdateResponse.keyring_id,
          notificationChannels,
          cancellationPubkey: primaryPublicKey,
          cancelCredential: yubiKeyCancelCredential,
          backupId: yubiKeyChosenBackupId,
        });
        yubiKeyBackupId = yubiKeyBackup.backupId;
      } finally {
        yubiKeyWrappingKey.fill(0);
      }
    }

    // --- Optional post-setup hook (see WalletSetupOptions' doc) — still
    // runs inside this try block, before the finally clears primarySecretKey,
    // so decryptionKey is valid for the hook's entire execution. ---
    const postSetupHookResult = (
      postSetupHook
        ? await postSetupHook(decryptionKey, {
            walletId,
            sessionToken: accountsCreateResponse.session_token,
            keyringId: keyringUpdateResponse.keyring_id,
          })
        : undefined
    ) as T;
    // A hook that added a card stored a new keyring (service first, then the
    // local cache): report the keyring the account holds now.
    const cachedAfterHook = postSetupHook ? await storageProvider.get(storageKey) : undefined;

    return {
      walletId,
      primaryPublicKey,
      accountId: accountsCreateResponse.account_id,
      keyringId: cachedAfterHook ? computeKeyringId(cachedAfterHook) : keyringUpdateResponse.keyring_id,
      sessionToken: accountsCreateResponse.session_token,
      expiresAt: accountsCreateResponse.expires_at,
      passkeyCredentialId: registration.credentialId,
      subCardPublicKey: deviceSubCard.subCardPublicKey,
      subCardKeyId: deviceSubCard.subCardKeyId,
      subCardDocument: deviceSubCard.document,
      subCardRegistered: deviceSubCard.registered,
      syncedPasskeyBackupId: syncedPasskeyBackup.backupId,
      ...(yubiKeyBackupId ? { yubiKeyBackupId } : {}),
      postSetupHookResult,
    };
  } finally {
    // --- Step 6: clear the primary private key from memory after the
    // keyring is posted, regardless of success or failure. ---
    if (primarySecretKey) {
      primarySecretKey.fill(0);
    }
    primarySecretKey = undefined;
    decryptionKeyForWipe?.fill(0);
    serviceSecretForWipe?.fill(0);
    devicePasskeyOutputForWipe?.fill(0);
  }
}

/**
 * Registers a WebAuthn credential to serve as a backup factor's
 * `cancel_credential` (for a YubiKey: a FIDO2 credential on it, through a
 * `PasskeyProvider` configured for that roaming authenticator). The challenge
 * is local: the service stores the public key and verifies later assertions,
 * it never verifies this registration.
 *
 * Review 5 (spec-change-1.10-review5.md part 2, approved by David as drafted,
 * 2026-12-14): with `recoveryIds`, the credential's user handle is
 * `0x02 || wallet_id || backup_id` (`recoveryUserHandle`), the synced
 * passkey's layout. The shipped providers always create a discoverable
 * (resident) credential, so a new device reads the ids back from the YubiKey
 * alone (`findRecoveryIdsWithYubiKey`). It takes one of the key's resident
 * slots. `backup_id` must then be the one the backup is registered under.
 * Without `recoveryIds` the provider picks a random handle, as before.
 */
export async function registerCancelCredential(
  provider: PasskeyProvider,
  options: { recoveryIds?: RecoveryIds } = {}
): Promise<{ credentialId: Uint8Array; publicKey: Uint8Array }> {
  const reg = await provider.register(
    randomBytes(32),
    options.recoveryIds ? { userHandle: recoveryUserHandle(options.recoveryIds) } : undefined
  );
  reg.prfOutput?.fill(0); // a cancel credential's PRF output is never used
  return { credentialId: reg.credentialId, publicKey: coseKeyFromAttestationObject(reg.attestationObject, reg.credentialId) };
}

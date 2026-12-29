/**
 * `specs/process_specs/wallet_backup_and_recovery.md` end-to-end, against
 * the live dev deployment. Ported from
 * integration_tests/suites/extended/wallet_backup_and_recovery.spec.ts
 * unchanged in test logic -- this suite was already migrated off
 * client-sdk onto wallet-sdk/app-sdk (see
 * plans/deployment/client-sdk-deprecation-plan.md), so only import sources
 * changed: published `wallet-sdk`/`app-sdk`, `InMemorySecureKeyProvider`
 * from `../../support/keys.js`, and `PRESS_BASE_URL`/
 * `WALLET_SERVICE_BASE_URL`/`RELAY_BASE_URL` from `../../support/liveCard.js`
 * instead of `process.env.SUITE_*`.
 *
 * Covers Process 1 (Initial Wallet Setup), Keyring Storage and Replication,
 * Process 2a (Synced Passkey Recovery), OQ-DEVICE-2 (YubiKey-started
 * recoveries), and Process 2d (Early Approval, which since the fourth 1.10
 * security review only adds the recovering device) using wallet-sdk's real
 * orchestrating functions (`setupWallet`, `registerBackup`,
 * `initiateRecovery`, `cancelRecovery`, `releaseRecoveryKey`,
 * `fetchKeyringBlob`, `recoverWallet`) against the live wallet-service.
 * Since the third security review every `initiateRecovery` call proves the
 * backup factor (`RecoveryFactorProof`) from a recovering device
 * (`RecoveringDeviceOptions`), as in integration_tests. Process 3's rotation
 * needs a recovery that ran its full 72 hours unapproved, which a live
 * deployment cannot make elapse; it is covered in-process.
 *
 * Rate-limit and environment-limit notes are unchanged from the original
 * suite (see its equivalent comments): this suite shares exactly ONE
 * `setupWallet()`-created account across (almost) every test to stay under
 * account-creation rate limits, and uses app-sdk's `FakeAuthenticator` since no
 * real WebAuthn authenticator is available in a headless test run.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import {
  setupWallet,
  recoverWallet,
  initiateRecovery,
  cancelRecovery,
  releaseRecoveryKey,
  fetchKeyringBlob,
  registerBackup,
  wrapDecryptionKey,
  openTransferWindow,
  approveRecovery,
  cancelRecoveryWithBackupFactor,
  RecoveryInitiationError,
  type WalletSetupResult,
  type InitiateRecoveryResult,
  type RecoveringDeviceOptions,
  type RecoveryFactorProof,
} from '@membership-card-protocol/wallet-sdk';
import {
  HpkeObliviousProtocolTransport,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  keccak256,
  bytesToBase64Url,
  canonicalize,
  createCardVerifier,
  type PasskeyProvider,
  type StorageProvider,
  type WalletAppCardIdentity,
  type RegisterSubCardFn,
  type CardVerifier,
  type RpcProvider,
} from '@membership-card-protocol/app-sdk';
import { InMemorySecureKeyProvider } from '../../support/keys.js';
import { PRESS_BASE_URL, WALLET_SERVICE_BASE_URL, RELAY_BASE_URL, WEBAUTHN_RP_ID, WEBAUTHN_ORIGIN } from '../../support/liveCard.js';

// --- Test doubles for wallet-sdk's injectable provider interfaces. ---

/**
 * app-sdk's software authenticator (`FakeAuthenticator`, from
 * `@membership-card-protocol/app-sdk/testing`): real P-256 credentials, a
 * valid attestationObject (wallet-sdk extracts the COSE key from it), signed
 * assertions the service verifies, and a stable per-credential PRF output.
 * `assert()` without a `credentialId` resolves to the most recently
 * registered credential. Imported dynamically, like card_login.spec.ts's
 * `createDevSecureKeyProvider`, so this file still typechecks against a
 * published app-sdk that predates the export. The dev wallet service checks
 * every assertion against its WEBAUTHN_RP_ID/WEBAUTHN_ORIGIN, so the fake
 * must claim the same ones (DEV_WEBAUTHN_RP_ID/DEV_WEBAUTHN_ORIGIN).
 */
async function newPasskeyProvider(): Promise<FakePasskeyProvider> {
  if (!WEBAUTHN_RP_ID || !WEBAUTHN_ORIGIN) {
    throw new Error('wallet_backup_and_recovery.spec.ts requires DEV_WEBAUTHN_RP_ID and DEV_WEBAUTHN_ORIGIN (the dev wallet service\'s WEBAUTHN_RP_ID/WEBAUTHN_ORIGIN).');
  }
  const testing = (await import('@membership-card-protocol/app-sdk/testing' as string)) as {
    FakeAuthenticator: new (opts: { rpId: string; origin: string }) => FakePasskeyProvider;
  };
  return new testing.FakeAuthenticator({ rpId: WEBAUTHN_RP_ID, origin: WEBAUTHN_ORIGIN });
}

/**
 * The parts of app-sdk's `FakeAuthenticator` this suite uses beyond
 * `PasskeyProvider`: its credentials (`setupWallet` registers the device-bound
 * passkey first and the synced-passkey backup's credential second), the COSE
 * key a backup's `cancel_credential` registers, passkey sync to a new device,
 * and a forged credential for the adversarial check.
 */
interface FakePasskeyProvider extends PasskeyProvider {
  readonly credentials: ReadonlyArray<{ id: Uint8Array }>;
  coseFor(id: Uint8Array): Uint8Array;
  syncTo(other: FakePasskeyProvider, id?: Uint8Array): void;
  impersonate(id: Uint8Array): void;
}

/**
 * A recovering device (review 2, H1): `initiateRecovery` registers its
 * device-bound passkey and binds it to the recovery window; only that device
 * can later spend the recovery.
 */
async function newRecoveringDevice(): Promise<RecoveringDeviceOptions & { passkeyProvider: FakePasskeyProvider }> {
  return { passkeyProvider: await newPasskeyProvider(), storageProvider: new InMemoryStorageProvider() };
}

/**
 * The proof of the backup factor `initiateRecovery` needs (third security
 * review, 2026-12-13): an assertion by the backup's own WebAuthn credential,
 * which `authenticator` must hold (a synced passkey, or the YubiKey).
 */
const viaPasskey = (authenticator: PasskeyProvider): RecoveryFactorProof => ({ kind: 'webauthn', passkeyProvider: authenticator });

/** Minimal in-memory `StorageProvider`. */
class InMemoryStorageProvider implements StorageProvider {
  private store = new Map<string, Uint8Array>();
  async get(key: string) {
    return this.store.get(key);
  }
  async set(key: string, value: Uint8Array) {
    this.store.set(key, value);
  }
  async delete(key: string) {
    this.store.delete(key);
  }
}

/**
 * Stub wallet-app identity and on-chain sub-card registration: this suite
 * verifies wallet-service's own endpoints, which never inspect the sub-card
 * document's on-chain registration outcome.
 */
function makeStubWalletAppCard(): WalletAppCardIdentity {
  const keypair = mlDsa44GenerateKeypair();
  return {
    cardPointer: keccak256(keypair.publicKey),
    publicKey: keypair.publicKey,
    sign: (message: Uint8Array) => mlDsa44Sign(keypair.secretKey, message),
  };
}

const stubRegisterSubCard: RegisterSubCardFn = async () => ({ registered: true });

/**
 * A `CardVerifier` that trusts any address it's asked about -- needed only
 * because `setupWallet`/`recoverWallet` validate the wallet's own stub app
 * card through the same pipeline any other app's request would go through.
 */
function makeAlwaysTrustingCardVerifier(): CardVerifier {
  const rpc: RpcProvider = {
    getCardEntry: async () => ({
      log_head_cid: 'cid',
      policy_address: 'policy',
      last_press_address: 'press',
      forward_to: null,
      exists: true,
    }),
    isPolicyAuthorizer: async () => true,
    getPressAuthorization: async () => null,
    getSubCardEntry: async () => null,
    getCardEventLog: async () => [],
    getEasAnnotations: async () => {
      throw new Error('getEasAnnotations should never be called — fetchAnnotations is false');
    },
  };
  return createCardVerifier({
    rpc,
    ipfs: { fetch: async () => { throw new Error('not used — fetchAnnotations is false'); } },
    appCertificationRoot: 'ff'.repeat(32),
    loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
    trustedRoots: ['ff'.repeat(32)],
    fetchAnnotations: false,
  });
}

function bypassTransport(): HpkeObliviousProtocolTransport {
  const inner = new HpkeObliviousProtocolTransport({
    relayBaseUrl: RELAY_BASE_URL,
    walletServiceBaseUrl: WALLET_SERVICE_BASE_URL,
  });
  return new Proxy(inner, {
    get(target, prop, receiver) {
      if (prop === 'request') {
        return (
          destination: Parameters<HpkeObliviousProtocolTransport['request']>[0],
          options: Parameters<HpkeObliviousProtocolTransport['request']>[1]
        ) => target.request(destination, { ...options, bypass: true });
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}

describe('wallet_backup_and_recovery.md (live dev deployment)', () => {
  let sharedPasskeyProvider: FakePasskeyProvider;
  let sharedSetup: WalletSetupResult<void>;
  /** The original device's storage (its keyring cache and credential id): Process 2d approves from that device. */
  let sharedStorage: InMemoryStorageProvider;

  beforeAll(async () => {
    const health = await fetch(`${WALLET_SERVICE_BASE_URL}/ohttp/key-config`);
    expect(health.status).toBe(200);

    sharedPasskeyProvider = await newPasskeyProvider();
    sharedStorage = new InMemoryStorageProvider();
    sharedSetup = await setupWallet({
      passkeyProvider: sharedPasskeyProvider,
      storageProvider: sharedStorage,
      transport: bypassTransport(),
      secureKeyProvider: new InMemorySecureKeyProvider(),
      walletAppCard: makeStubWalletAppCard(),
      registerSubCard: stubRegisterSubCard,
      cardVerifier: makeAlwaysTrustingCardVerifier(),
      capabilities: ['text', 'edit'],
      notificationChannels: { email: `holder-${Date.now()}@example.com` },
    });
  }, 30_000);

  /** sharedSetup's synced passkey: the synced backup's own credential (setupWallet registers the device-bound one first). */
  const syncedBackupCredentialId = () => sharedPasskeyProvider.credentials[1]!.id;

  /**
   * The device §Process 2a's first test starts its recovery on, and that
   * §Process 2d later recovers on: its platform offers sharedSetup's synced
   * passkey (cloud sync), and `initiateRecovery` adds its own device-bound
   * passkey, which the recovery is bound to. Built lazily, after `beforeAll`.
   */
  let recoveringDevice: (RecoveringDeviceOptions & { passkeyProvider: FakePasskeyProvider }) | undefined;
  const syncedPasskeyRecoveringDevice = async () => {
    if (!recoveringDevice) {
      const device = await newRecoveringDevice();
      sharedPasskeyProvider.syncTo(device.passkeyProvider, syncedBackupCredentialId());
      recoveringDevice = device;
    }
    return recoveringDevice;
  };
  /** The recovery §Process 2a's first test ends with (on sharedSetup's synced-passkey backup) and §Process 2d spends. */
  let pendingRecovery: InitiateRecoveryResult | undefined;

  /**
   * A backup registered on sharedSetup's account (its setup session still
   * registers at once: the account has had no second device yet) with its
   * own WebAuthn credential (`cancel_credential`), held by the returned
   * authenticator: since the third review that credential's assertion is what
   * starts a recovery of the backup, so the factor the test later proves is
   * exactly the one registered here. As in integration_tests, the wrapped
   * `decryption_key`/`wrappingKey` are random: these recoveries are only
   * started and cancelled, never released or unwrapped. Each backup has its
   * own 3-a-day initiation budget (fourth review), so these don't spend the
   * synced-passkey backup's.
   */
  const registerCancellableBackup = async (type: 'synced_passkey' | 'yubikey', cancellationPubkey: Uint8Array) => {
    const backupFactor = await newPasskeyProvider();
    const reg = await backupFactor.register(crypto.getRandomValues(new Uint8Array(32)));
    const backup = await registerBackup({
      transport: bypassTransport(),
      sessionToken: sharedSetup.sessionToken,
      cardHash: sharedSetup.cardHash,
      type,
      decryptionKey: crypto.getRandomValues(new Uint8Array(32)),
      wrappingKey: crypto.getRandomValues(new Uint8Array(32)),
      keyringId: sharedSetup.keyringId,
      notificationChannels: { email: `holder-cancel-${type}-${Date.now()}@example.com` },
      cancellationPubkey,
      cancelCredential: { credentialId: reg.credentialId, publicKey: backupFactor.coseFor(reg.credentialId) },
    });
    return { ...backup, backupFactor };
  };

  describe('§Process 1: Initial Wallet Setup', () => {
    it('Steps 1-6: two-call service_secret/keyring bootstrap produces a real account, service_secret, and keyring_id', async () => {
      expect(sharedSetup.cardHash).toBeTruthy();
      expect(sharedSetup.accountId).toBeTruthy();
      expect(sharedSetup.keyringId).toBeTruthy();
      expect(sharedSetup.sessionToken).toBeTruthy();
      expect(sharedSetup.expiresAt).toBeTruthy();
      expect(keccak256(sharedSetup.primaryPublicKey)).toBe(sharedSetup.cardHash);

      const blob = await fetchKeyringBlob(bypassTransport(), sharedSetup.keyringId);
      expect(blob.length).toBeGreaterThan(0);
    });

    it('Steps 7-10: registers a device sub-card and reports it as registered', async () => {
      expect(sharedSetup.subCardPublicKey.length).toBeGreaterThan(0);
      expect(sharedSetup.subCardKeyId).toBeTruthy();
      expect(sharedSetup.subCardDocument.holder_primary_card).toBe(sharedSetup.cardHash);
      expect(sharedSetup.subCardDocument.app_signature).toBeTruthy();
      expect(sharedSetup.subCardDocument.holder_signature).toBeTruthy();
      expect(sharedSetup.subCardRegistered).toBe(true);
    });

    it('Steps 11-13: registers a synced-passkey backup (default, automatic) with the holder\'s primary key as cancellation_pubkey', async () => {
      expect(sharedSetup.syncedPasskeyBackupId).toBeTruthy();
      expect(sharedSetup.yubiKeyBackupId).toBeUndefined();

      const res = await fetch(
        `${WALLET_SERVICE_BASE_URL}/accounts/${sharedSetup.cardHash}/backups/${sharedSetup.syncedPasskeyBackupId}`,
        { headers: { authorization: `Bearer ${sharedSetup.sessionToken}` } }
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as { type?: string; keyring_id?: string; cancellation_pubkey?: string };
      expect(body.type).toBe('synced_passkey');
      expect(body.keyring_id).toBe(sharedSetup.keyringId);
      expect(body.cancellation_pubkey).toBe(bytesToBase64Url(sharedSetup.primaryPublicKey));
    });

    it('Error path: POST /accounts/{card_hash}/backups rejects a registration with no notification channel', async () => {
      const wrappedBlob = wrapDecryptionKey(new Uint8Array(32).fill(0x42), new Uint8Array(32).fill(0x24));
      const res = await fetch(`${WALLET_SERVICE_BASE_URL}/accounts/${sharedSetup.cardHash}/backups`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${sharedSetup.sessionToken}` },
        body: JSON.stringify({
          type: 'yubikey',
          wrapped_blob: bytesToBase64Url(wrappedBlob),
          keyring_id: sharedSetup.keyringId,
          notification_channels: {},
          cancellation_pubkey: bytesToBase64Url(sharedSetup.primaryPublicKey),
        }),
      });
      expect(res.status).toBe(400);
      const body = (await res.json()) as { message?: string; statusMessage?: string };
      expect(body.message ?? body.statusMessage).toMatch(/notification channel/i);
    });

    it('Error path: POST /accounts/{card_hash}/backups rejects a request with no bearer token', async () => {
      const res = await fetch(`${WALLET_SERVICE_BASE_URL}/accounts/0xdeadbeef/backups`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          type: 'synced_passkey',
          wrapped_blob: 'AAAA',
          keyring_id: 'AAAA',
          notification_channels: { email: 'a@example.com' },
          cancellation_pubkey: 'AAAA',
        }),
      });
      expect(res.status).toBe(401);
    });
  });

  describe('§Keyring Storage and Replication', () => {
    it('stores the keyring blob locally, fetchable by any caller via GET /keyrings/{keyring_id} (no auth required — replication read path)', async () => {
      const res = await fetch(`${WALLET_SERVICE_BASE_URL}/keyrings/${sharedSetup.keyringId}`);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { encrypted_blob?: string };
      expect(body.encrypted_blob).toBeTruthy();
    });

    it('Error path: GET /keyrings/{keyring_id} returns 404 for a keyring_id no replica is held for', async () => {
      const res = await fetch(`${WALLET_SERVICE_BASE_URL}/keyrings/0x${'ab'.repeat(32)}`);
      expect(res.status).toBe(404);
    });

    it('§Federation broadcast endpoints: POST /federation/keyrings accepts a validly self-signed replica message', async () => {
      const peerKeypair = mlDsa44GenerateKeypair();
      const peerWalletServiceId = '0x' + keccak256(peerKeypair.publicKey);
      const payload = {
        keyring_id: '0x' + keccak256(new TextEncoder().encode(`fake-blob-${Date.now()}`)),
        card_hash: '0x' + keccak256(mlDsa44GenerateKeypair().publicKey),
        encrypted_blob: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(64))),
      };
      const signature = mlDsa44Sign(peerKeypair.secretKey, canonicalize(payload));
      const message = {
        payload,
        wallet_service_id: peerWalletServiceId,
        public_key: bytesToBase64Url(peerKeypair.publicKey),
        signature: bytesToBase64Url(signature),
      };

      const res = await fetch(`${WALLET_SERVICE_BASE_URL}/federation/keyrings`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(message),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { stored?: boolean };
      expect(body.stored).toBe(true);

      const fetchRes = await fetch(`${WALLET_SERVICE_BASE_URL}/keyrings/${payload.keyring_id}`);
      expect(fetchRes.status).toBe(200);
    });

    it('Error path: POST /federation/keyrings rejects a message with an invalid signature', async () => {
      const peerKeypair = mlDsa44GenerateKeypair();
      const payload = {
        keyring_id: '0x' + keccak256(new TextEncoder().encode(`bad-blob-${Date.now()}`)),
        card_hash: '0x' + keccak256(mlDsa44GenerateKeypair().publicKey),
        encrypted_blob: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(64))),
      };
      const message = {
        payload,
        wallet_service_id: '0x' + keccak256(peerKeypair.publicKey),
        public_key: bytesToBase64Url(peerKeypair.publicKey),
        signature: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(64))),
      };

      const res = await fetch(`${WALLET_SERVICE_BASE_URL}/federation/keyrings`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(message),
      });
      expect(res.status).toBe(401);
    });

    it('§Federation broadcast endpoints: POST /federation/keyrings/delete accepts a validly self-signed delete instruction and the blob becomes unfetchable', async () => {
      const peerKeypair = mlDsa44GenerateKeypair();
      const peerWalletServiceId = '0x' + keccak256(peerKeypair.publicKey);
      const syncPayload = {
        keyring_id: '0x' + keccak256(new TextEncoder().encode(`to-delete-${Date.now()}`)),
        card_hash: '0x' + keccak256(mlDsa44GenerateKeypair().publicKey),
        encrypted_blob: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(64))),
      };
      const syncSignature = mlDsa44Sign(peerKeypair.secretKey, canonicalize(syncPayload));
      const syncRes = await fetch(`${WALLET_SERVICE_BASE_URL}/federation/keyrings`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          payload: syncPayload,
          wallet_service_id: peerWalletServiceId,
          public_key: bytesToBase64Url(peerKeypair.publicKey),
          signature: bytesToBase64Url(syncSignature),
        }),
      });
      expect(syncRes.status).toBe(200);

      const deletePayload = { keyring_id: syncPayload.keyring_id };
      const deleteSignature = mlDsa44Sign(peerKeypair.secretKey, canonicalize(deletePayload));
      const deleteRes = await fetch(`${WALLET_SERVICE_BASE_URL}/federation/keyrings/delete`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          payload: deletePayload,
          wallet_service_id: peerWalletServiceId,
          public_key: bytesToBase64Url(peerKeypair.publicKey),
          signature: bytesToBase64Url(deleteSignature),
        }),
      });
      expect(deleteRes.status).toBe(200);
      const deleteBody = (await deleteRes.json()) as { deleted?: boolean };
      expect(deleteBody.deleted).toBe(true);

      const fetchRes = await fetch(`${WALLET_SERVICE_BASE_URL}/keyrings/${syncPayload.keyring_id}`);
      expect(fetchRes.status).toBe(404);
    });

    it.todo(
      'True cross-instance replication: a second wallet-service instance receives a broadcast and independently ' +
        'serves the replica (requires a second wallet-service instance with PEER_LIST configured)'
    );
  });

  describe('§Process 2a: Synced Passkey Recovery — Initiation and Cancellation Window', () => {
    // Recovery-initiation budget (wallet_backup_and_recovery.md, fourth
    // review): 3 valid starts per (card_hash, backup_id) per 24 hours; a
    // same-device retry uses no slot, and a refused proof (401) is counted
    // separately and never uses one. The first test spends 2 of the synced
    // passkey backup's 3 (the initiation and a third device's replacement);
    // §Process 2d spends the replacement window rather than starting another.
    // The cancellation tests start their recoveries on backups of their own.

    it('Steps 1-3 + Step 4 ("too early") + one window per backup: initiates recovery with a proof of the synced passkey, reports ~72h/notified_channels, gates release before the window closes, a retry from the same device gets the same window, a forged passkey is refused, and a fresh proof from another device replaces the window', async () => {
      const before = Date.now();
      const device = await syncedPasskeyRecoveringDevice();
      const initiation = await initiateRecovery(
        bypassTransport(),
        sharedSetup.cardHash,
        sharedSetup.syncedPasskeyBackupId,
        device,
        viaPasskey(device.passkeyProvider)
      );
      expect(initiation.replacedRecoveryIds).toBeUndefined(); // nothing was pending

      expect(initiation.recoveryId).toBeTruthy();
      expect(initiation.expiresAt).toBeTruthy();
      const hoursOut = (new Date(initiation.expiresAt).getTime() - before) / (1000 * 60 * 60);
      expect(hoursOut).toBeGreaterThan(71.9);
      expect(hoursOut).toBeLessThan(72.1);
      expect(initiation.notifiedChannels).toContain('email');

      // Step 4: well before 72h, release is gated.
      const outcome = await releaseRecoveryKey(bypassTransport(), initiation.recoveryId);
      expect(outcome.status).toBe('too_early');
      if (outcome.status === 'too_early') {
        expect(outcome.retryAfterSeconds).toBeGreaterThan(0);
      }

      // A second initiation no longer answers 409. Per
      // specs/process_specs/wallet_backup_and_recovery.md, Process 2a security
      // notes and the third-review changelog (2026-12-13): "a fresh proof from
      // another device replaces a pending window of that backup, restarting
      // the 72 hours and notifying every channel"; and Process 2b step 1: "A
      // retry from the same device gets the same recovery back." Both halves
      // are checked here, so a second initiation still never silently opens a
      // parallel window.

      // A retry from the same device (a client that lost the response) gets
      // the same window back, bound to the same credential.
      const retry = await initiateRecovery(
        bypassTransport(),
        sharedSetup.cardHash,
        sharedSetup.syncedPasskeyBackupId,
        device,
        viaPasskey(device.passkeyProvider)
      );
      expect(retry.recoveryId).toBe(initiation.recoveryId);
      expect(bytesToBase64Url(retry.credentialId)).toBe(bytesToBase64Url(initiation.credentialId));

      // Review 3, part 1: a device that only claims the synced passkey's
      // credential id, signing with its own key, is refused (401) and starts
      // nothing; the pending window is untouched.
      const forger = await newRecoveringDevice();
      forger.passkeyProvider.impersonate(syncedBackupCredentialId());
      const forged = initiateRecovery(
        bypassTransport(),
        sharedSetup.cardHash,
        sharedSetup.syncedPasskeyBackupId,
        forger,
        viaPasskey(forger.passkeyProvider)
      );
      await expect(forged).rejects.toBeInstanceOf(RecoveryInitiationError);
      await expect(forged).rejects.toMatchObject({ code: 'backup_proof_rejected', status: 401 });
      expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('too_early');

      // Review 3, part 3: another device that really holds the synced
      // passkey replaces the pending window (wallet.md §7.4): a new window,
      // bound to that device, with the 72 hours restarted; the old one is
      // cancelled.
      const third = await newRecoveringDevice();
      sharedPasskeyProvider.syncTo(third.passkeyProvider, syncedBackupCredentialId());
      const replacement = await initiateRecovery(
        bypassTransport(),
        sharedSetup.cardHash,
        sharedSetup.syncedPasskeyBackupId,
        third,
        viaPasskey(third.passkeyProvider)
      );
      expect(replacement.recoveryId).not.toBe(initiation.recoveryId);
      expect(replacement.replacedRecoveryIds).toEqual([initiation.recoveryId]);
      expect(bytesToBase64Url(replacement.credentialId)).not.toBe(bytesToBase64Url(initiation.credentialId));
      expect(replacement.notifiedChannels).toContain('email');
      expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('cancelled');
      expect((await releaseRecoveryKey(bypassTransport(), replacement.recoveryId)).status).toBe('too_early');

      // §Process 2d recovers on the device whose window is live.
      pendingRecovery = replacement;
      recoveringDevice = third;
    }, 30_000);

    it('Steps 4-5: a cancellation signed by the registered primary card key aborts a synced-passkey-started recovery; a wrong-key attempt is rejected and leaves the window pending', async () => {
      // A synced-passkey backup, not a YubiKey one: since OQ-DEVICE-2
      // (2026-12-13) the primary card key cannot cancel a YubiKey-started
      // recovery (Process 2b step 3); the next test checks that.
      const primaryKeypair = mlDsa44GenerateKeypair();
      const backup = await registerCancellableBackup('synced_passkey', primaryKeypair.publicKey);
      expect(backup.status).toBe('active');
      const initiation = await initiateRecovery(
        bypassTransport(),
        sharedSetup.cardHash,
        backup.backupId,
        await newRecoveringDevice(),
        viaPasskey(backup.backupFactor)
      );

      // Error path: wrong key rejected (401), window still pending.
      const wrongKeypair = mlDsa44GenerateKeypair();
      await expect(cancelRecovery(bypassTransport(), initiation.recoveryId, wrongKeypair.secretKey)).rejects.toThrow(
        /returned status 401/
      );
      const stillPending = await releaseRecoveryKey(bypassTransport(), initiation.recoveryId);
      expect(stillPending.status).toBe('too_early');

      // Correct key cancels.
      const cancelResult = await cancelRecovery(bypassTransport(), initiation.recoveryId, primaryKeypair.secretKey);
      expect(cancelResult.cancelled).toBe(true);

      // Postcondition (Step 5): release afterward is 'cancelled'.
      const releaseOutcome = await releaseRecoveryKey(bypassTransport(), initiation.recoveryId);
      expect(releaseOutcome.status).toBe('cancelled');
    }, 30_000);

    it('OQ-DEVICE-2: the primary card key cannot cancel a YubiKey-started recovery (403), the window stays pending, and a different YubiKey cancels it', async () => {
      // Process 2b step 3 (OQ-DEVICE-2, 2026-12-13; fourth review,
      // 2026-12-14): only a different YubiKey backup's cancel_credential may
      // cancel a YubiKey-started recovery; neither the primary card key nor
      // the synced passkey can.
      const primaryKeypair = mlDsa44GenerateKeypair();
      const backup = await registerCancellableBackup('yubikey', primaryKeypair.publicKey);
      expect(backup.status).toBe('active');
      // The YubiKey itself proves the backup: a recovery needs it (review 3).
      const initiation = await initiateRecovery(
        bypassTransport(),
        sharedSetup.cardHash,
        backup.backupId,
        await newRecoveringDevice(),
        viaPasskey(backup.backupFactor)
      );

      await expect(cancelRecovery(bypassTransport(), initiation.recoveryId, primaryKeypair.secretKey)).rejects.toThrow(
        /returned status 403/
      );
      expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('too_early');

      const secondYubiKey = await registerCancellableBackup('yubikey', primaryKeypair.publicKey);
      expect(
        await cancelRecoveryWithBackupFactor({ transport: bypassTransport(), recoveryId: initiation.recoveryId, passkeyProvider: secondYubiKey.backupFactor })
      ).toEqual({ ok: true });
      expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('cancelled');
    }, 30_000);

    it('Error path: initiating recovery against an unregistered card_hash returns 404 (no account)', async () => {
      const randomCardHash = '0x' + keccak256(mlDsa44GenerateKeypair().publicKey);
      // A well-formed backup id: the security-challenge route refuses a
      // malformed one with 400 before it looks up the account.
      const device = await newRecoveringDevice();
      await expect(
        initiateRecovery(bypassTransport(), randomCardHash, crypto.randomUUID(), device, viaPasskey(device.passkeyProvider))
      ).rejects.toMatchObject({ code: 'not_found', status: 404 });
    });

    it.todo(
      'Step 6: key release after the 72-hour window genuinely elapses (requires real wall-clock time — ' +
        'recovery_windows.expires_at is a server-side now() comparison with no fast-forward endpoint)'
    );
  });

  describe('§Process 2d / §Process 3: finishing a recovery', () => {
    it('§Process 2d (review 4): a recovery approved early from the original device adds the recovering device — no rotation, no removal, no sub-card deregistration; both devices keep working', async () => {
      // Since the fourth 1.10 review (2026-12-14; wallet_backup_and_recovery.md
      // Process 2d, wallet.md §7.3, §7.12) an early-approved recovery only
      // adds the recovering device and never rotates service_secret: only a
      // recovery that ran its full 72 hours unapproved authorizes Process 3's
      // rotation, which this environment cannot make elapse (it is covered
      // in-process: wallet-service test/review4-spec-change.test.ts,
      // test/security-1-10.test.ts; wallet-sdk test/wallet/recovery.test.ts).
      // This test used to expect a rotation here (new keyring_id, old session
      // 401, the lost sub-card deregistered); that is exactly what review 4
      // forbids, so it now checks the device add, mirroring
      // integration_tests/suites/extended/wallet_backup_and_recovery.spec.ts.
      //
      // The new device is the one whose recovery is live after §Process 2a's
      // first test (the replacement window, bound to its own device-bound
      // passkey); starting another would use up the backup's 3 a day. This is
      // the one test that changes sharedSetup's account (adds a device), so
      // it runs last.
      if (!pendingRecovery || !recoveringDevice) throw new Error('§Process 2a\'s first test did not start the recovery this test spends');
      const initiation = pendingRecovery;
      const { passkeyProvider: newDeviceAuth, storageProvider: newDeviceStorage } = recoveringDevice;
      const originalDevice = {
        transport: bypassTransport(),
        passkeyProvider: sharedPasskeyProvider,
        cardHash: sharedSetup.cardHash,
        storageProvider: sharedStorage,
      };
      const transferWindow = await openTransferWindow(originalDevice);
      const approval = await approveRecovery({ ...originalDevice, recoveryId: initiation.recoveryId, transferWindowId: transferWindow.transferWindowId });
      expect(approval.ok).toBe(true);
      const released = await releaseRecoveryKey(bypassTransport(), initiation.recoveryId);
      if (released.status !== 'released') throw new Error(`recovery not released: ${released.status}`);
      expect(released.approvedEarly).toBe(true);

      // A sub-card "active before the loss": supplied to show that a device
      // add deregisters nothing (the holder's other devices approved it).
      const lostSecureKeyProvider = new InMemorySecureKeyProvider();
      const lostSubCardPubkey = await lostSecureKeyProvider.generateKey('lost-device-sub-card');

      const recovered = await recoverWallet({
        transport: bypassTransport(),
        storageProvider: newDeviceStorage,
        secureKeyProvider: new InMemorySecureKeyProvider(),
        passkeyProvider: newDeviceAuth,
        walletAppCard: makeStubWalletAppCard(),
        registerSubCard: stubRegisterSubCard,
        cardVerifier: makeAlwaysTrustingCardVerifier(),
        capabilities: ['text', 'edit'],
        cardHash: sharedSetup.cardHash,
        method: 'synced_passkey',
        wrappedBlob: released.wrappedBlob,
        keyringId: released.keyringId,
        recoveryId: initiation.recoveryId,
        deviceDescription: 'Recovered phone (dev suite)',
        previouslyActiveSubCards: [{ subCardPublicKey: lostSubCardPubkey, press: { baseUrl: PRESS_BASE_URL } }],
      });

      expect(recovered.completion).toBe('device_added');
      expect(recovered.cardHash).toBe(sharedSetup.cardHash);
      expect(bytesToBase64Url(recovered.primaryPublicKey)).toBe(bytesToBase64Url(sharedSetup.primaryPublicKey));
      // The keyring is the account's current one, unchanged.
      expect(released.currentKeyringId).toBeTruthy();
      expect(recovered.keyringId).toBe(released.currentKeyringId);
      expect(recovered.backupsNeedReRegistration).toBe(false);
      expect(recovered.subCardRegistered).toBe(true);
      expect(recovered.subCardDocument.holder_primary_card).toBe(sharedSetup.cardHash);
      expect(recovered.subCardDeregistrations).toBeUndefined();

      // No rotation: the original device's session is still valid and its
      // keyring unchanged.
      const oldSessionRes = await fetch(`${WALLET_SERVICE_BASE_URL}/accounts/${sharedSetup.cardHash}/service-secret`, {
        headers: { authorization: `Bearer ${sharedSetup.sessionToken}` },
      });
      expect(oldSessionRes.status).toBe(200);
      const oldBody = (await oldSessionRes.json()) as { keyring_id: string };
      expect(oldBody.keyring_id).toBe(recovered.keyringId);

      const blob = await fetchKeyringBlob(bypassTransport(), recovered.keyringId);
      expect(blob.length).toBeGreaterThan(0);
    }, 30_000);

    it.todo(
      'Step 13: updates backup registrations under the new decryption_key and revokes the old ones ' +
        '(recoverWallet re-registers the device sub-card and re-installs the keyring, but does not itself ' +
        'call registerBackup again or revoke the prior backup registration — flagged as a real gap, not fixed here)'
    );
  });
});

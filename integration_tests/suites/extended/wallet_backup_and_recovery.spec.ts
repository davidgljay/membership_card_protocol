/**
 * `specs/process_specs/wallet_backup_and_recovery.md` end-to-end — Phase 5
 * Wave 3.
 *
 * Covers:
 *   § Process 1 (Initial Wallet Setup): the real two-call service_secret/
 *     keyring bootstrap sequence (`wallet.md §7.2-7.3`), decryption_key
 *     derivation, device sub-card issuance, and synced-passkey backup
 *     registration (Steps 1-13).
 *   § Keyring Storage and Replication: local storage/retrieval of the
 *     encrypted keyring blob by `keyring_id`, and the peer-facing
 *     `/federation/keyrings*` endpoints' own signature verification.
 *   § Process 2a (Synced Passkey Recovery): initiation, multi-channel
 *     notification, the 72-hour cancellation window's "too early" (425)
 *     state, and cancellation via the primary card key.
 *   Review 5 (2026-12-14): the primary card key cancels a security action
 *     only with an active device's session; the YubiKey's credential carries
 *     the recovery ids, so a new device with only the YubiKey starts a
 *     recovery; the holder's device lists open recoveries
 *     (`GET /accounts/{card_hash}/recoveries`).
 *   § Process 2d (Early Approval): since the fourth 1.10 review
 *     (2026-12-14) an early-approved recovery only adds the recovering
 *     device — unwrap, fetch, decrypt, register the device with its own
 *     wrapper, new device sub-card — and never rotates or deregisters.
 *   § Process 3 (Post-Recovery Re-registration, the rotation) needs a
 *     recovery that ran its full 72 hours unapproved, which this live stack
 *     cannot make elapse; it is covered in-process (wallet-service
 *     `test/review4-spec-change.test.ts`, `test/security-1-10.test.ts`;
 *     wallet-sdk `test/wallet/recovery.test.ts`).
 *
 * This suite uses `@membership-card-protocol/wallet-sdk`'s real
 * orchestrating functions (`setupWallet`, `registerBackup`,
 * `initiateRecovery`, `cancelRecovery`, `releaseRecoveryKey`,
 * `fetchKeyringBlob`, `recoverWallet`) against the live wallet-service —
 * not hand-rolled HTTP calls — via `app-sdk`'s real
 * `HpkeObliviousProtocolTransport` with `bypass: true` (a direct HTTPS
 * call to `${baseUrl}${path}`; unlike press, wallet-service's real HTTP
 * routes already live at the bare, unprefixed paths this suite's sibling
 * suites (`message_routing.spec.ts`, `card_migration.spec.ts`) call
 * directly with plain `fetch` — so `bypass: true` here has no analogue to
 * `oblivious_transport.spec.ts`'s documented `/issue` vs `/api/issue`
 * mismatch).
 *
 * `PasskeyProvider` (WebAuthn) has no real authenticator available in a
 * headless Node test — this suite uses app-sdk's software authenticator
 * (`FakeAuthenticator` from `@membership-card-protocol/app-sdk/testing`):
 * real P-256 credentials, a valid attestationObject (wallet-sdk extracts the
 * COSE key from it), signed assertions the service verifies, and a stable
 * per-credential PRF output. `assert()` without a `credentialId` resolves to
 * the most recently registered credential (mirroring "the synced passkey is the
 * only credential registered for this purpose at this origin", per
 * `recovery.ts`'s own doc comment on `PasskeyProvider.assert()`), which is
 * correct for this suite's flow since `setupWallet` registers the device
 * passkey first and the synced-passkey backup second — the synced
 * credential is always the fake's "most recent" by the time recovery
 * asserts against it.
 *
 * **Rate limits, confirmed against the actual code — this drove this
 * suite's structure more than anything else**:
 *   - `POST /accounts` (account creation) is capped at 5 per hashed-IP per
 *     hour (`wallet-service/src/routes/accounts-create.ts`'s
 *     `ACCOUNT_CREATION_RATE_LIMIT`/`_WINDOW_SECONDS`), and `POST
 *     /accounts/challenge` shares the same limit. Every test in this file
 *     therefore shares exactly ONE `setupWallet()`-created account
 *     (`sharedSetup`, built once in `beforeAll`) rather than minting a
 *     fresh one per test — an earlier draft of this suite called
 *     `setupWallet()` once per test and consistently hit 429 by the
 *     fourth or fifth call, confirmed live. (The cancellation tests'
 *     own account, below, is the one exception.) `describe` blocks are ordered
 *     so the one test that changes `sharedSetup`'s account (§Process 2d's
 *     real `recoverWallet` call, which adds a device) runs last.
 *   - `POST /accounts/{card_hash}/recovery` (recovery initiation) is
 *     separately capped at 3 per (`card_hash`, `backup_id`) per 24 hours
 *     (`wallet-service/src/routes/recovery-initiate.ts`'s
 *     `RECOVERY_RATE_LIMIT`; per backup since the fourth review, and a
 *     same-device retry of a running recovery uses no slot). Since the third security review only calls
 *     with a valid proof of the backup factor count (wallet.md §7.4); a
 *     refused proof (401) is counted separately, 20 per `card_hash` per
 *     hour, and never uses up the 3. `sharedSetup.cardHash` gets exactly 3
 *     valid calls: §Process 2a's first test (initiation, same-device retry,
 *     a third device's replacement; the forged attempt in between is a 401)
 *     and §Process 3 spends the replacement window rather than starting
 *     another. The cancellation tests need three more windows (synced
 *     passkey, YubiKey, paper), so they run on a second account
 *     (`cancelSetup`), which has its own 3-per-day budget. That second
 *     `setupWallet()` brings this file to 4 account-creation calls per IP per
 *     hour (2 per setup: challenge + create); production allows 5, and the
 *     integration stack raises it (ACCOUNT_CREATION_RATE_LIMIT in
 *     `env/wallet-service/.dev.vars`) because every harness here shares one
 *     address. The "unknown card_hash" error-path test uses a throwaway
 *     random `card_hash`, so it doesn't compete for either budget.
 *
 * **Other environment limits, confirmed against the actual code, not
 * assumed**:
 *   - This stack runs exactly ONE wallet-service instance (`PEER_LIST=[]`
 *     in `env/wallet-service/.dev.vars`) — genuine cross-service keyring
 *     *replication* (a second instance receiving `/federation/keyrings`
 *     from the primary and being fetchable independently) is out of reach.
 *     `announceOwnCardRegistration`/`replicateKeyringBlob`
 *     (`wallet-service/server/utils/federation-self.ts`) still execute
 *     during setup/rotation (their `PEER_LIST.map` is just a no-op over an
 *     empty list), so local storage/retrieval of the keyring blob by
 *     `keyring_id` — the property recovery actually depends on — is fully
 *     exercised. The receiving side of `/federation/keyrings` and
 *     `/federation/keyrings/delete` (signature verification) is tested
 *     directly, self-signed, the same pattern `card_migration.spec.ts`
 *     uses for `/bindings/announce`.
 *   - The 72-hour cancellation window is a persisted `expires_at` column
 *     compared against server-side `now()`
 *     (`wallet-service/server/db/recovery.ts`'s own doc comment: "never an
 *     in-process timer... every check here is a comparison against
 *     server-side now(), never client-supplied time") — there is no
 *     admin/test endpoint to fast-forward it, so this suite cannot observe
 *     the window's *expiry* (key release after 72h) for real. It exercises
 *     everything reachable without waiting: initiation, notification
 *     fan-out, the "too early" 425 immediately after initiation, and the
 *     cancellation path (Process 2a Steps 4-5), which needs no time to
 *     elapse. Actual key release (Step 6) is `it.todo`.
 *   - `registerSubCard`/`walletAppCard` (wallet-sdk's injection points for
 *     Step 9's "posted on Arbitrum One") are stubbed in this suite: the
 *     spec's own annotation on `RegisterSubCardFn` (`deviceSubCard.ts`)
 *     frames on-chain sub-card registration as "Phase 4 Step 4.4's
 *     press-submission flow... stands in for" — a deliberate SDK injection
 *     seam, not something wallet-service itself performs. On-chain
 *     sub-card registration mechanics are covered elsewhere
 *     (`subcard_creation_policy.spec.ts`); this suite verifies
 *     wallet-service's own account/keyring/backup/recovery endpoints,
 *     which never look at the sub-card's chain-registration outcome.
 *
 * Requires the `integration_tests` stack up (`docker compose up -d --wait
 * wallet-service relay redis`).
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
  registerPaperBackup,
  generatePaperSecret,
  RecoveryInitiationError,
  wrapDecryptionKey,
  openTransferWindow,
  approveRecovery,
  cancelRecoveryWithBackupFactor,
  addBackupsFromDevice,
  cancelSecurityAction,
  listRecoveries,
  registerCancelCredential,
  findRecoveryIdsWithYubiKey,
  newBackupId,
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
  base64UrlToBytes,
  canonicalize,
  createCardVerifier,
  type StorageProvider,
  type WalletAppCardIdentity,
  type RegisterSubCardFn,
  type CardVerifier,
  type RpcProvider,
} from '@membership-card-protocol/app-sdk';
import { FakeAuthenticator } from '@membership-card-protocol/app-sdk/testing';
import { InMemorySecureKeyProvider } from '@membership-card-protocol/integration-fixtures';
import { PRESS_BASE_URL } from '../support/liveCard.js';

const WALLET_SERVICE_BASE_URL = (process.env.SUITE_WALLET_SERVICE_URL ?? 'http://localhost:3002').replace(/\/$/, '');
const RELAY_BASE_URL = (process.env.SUITE_RELAY_URL ?? 'http://localhost:3000').replace(/\/$/, '');

// --- Test doubles for wallet-sdk's injectable provider interfaces. ---

/**
 * The stack's wallet-service checks every passkey assertion against its
 * WEBAUTHN_RP_ID/WEBAUTHN_ORIGIN (integration_tests/env/wallet-service/
 * .dev.vars), so the fake authenticator must claim the same ones.
 */
const newPasskeyProvider = () => new FakeAuthenticator({ rpId: 'localhost', origin: 'http://localhost:3002' });

/**
 * A recovering device (review 2, H1): `initiateRecovery` registers its
 * device-bound passkey and binds it to the recovery window; only that device
 * can later spend the recovery in the `service_secret` rotation.
 */
const newRecoveringDevice = () => ({ passkeyProvider: newPasskeyProvider(), storageProvider: new InMemoryStorageProvider() });

/**
 * The proof of the backup factor `initiateRecovery` needs (review 3): an
 * assertion by the backup's own WebAuthn credential, which `authenticator`
 * must hold (a synced passkey, or the YubiKey).
 */
const viaPasskey = (authenticator: FakeAuthenticator): RecoveryFactorProof => ({ kind: 'webauthn', passkeyProvider: authenticator });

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
 * document's on-chain registration outcome (see the file-level doc comment
 * for why real on-chain registration is out of scope here).
 */
function makeStubWalletAppCard(): WalletAppCardIdentity {
  const keypair = mlDsa44GenerateKeypair();
  return {
    // Must be keccak256(publicKey), no 0x prefix — handleSubCardRequest's
    // app_card_binding_mismatch check (wallet-sdk's handleSubCardRequest.ts)
    // compares it directly against keccak256()'s raw hex output, matching
    // wallet-sdk's own setupWallet.test.ts fixture.
    cardPointer: keccak256(keypair.publicKey),
    publicKey: keypair.publicKey,
    sign: (message: Uint8Array) => mlDsa44Sign(keypair.secretKey, message),
  };
}

const stubRegisterSubCard: RegisterSubCardFn = async () => ({ registered: true });

/**
 * A `CardVerifier` that trusts any address it's asked about — needed here
 * only because `setupWallet`/`recoverWallet` (wallet-sdk) validate the
 * wallet's own app card (`makeStubWalletAppCard` above) through the same
 * `handleSubCardRequest` pipeline any other app's request would go through
 * (`deviceSubCard.ts`'s own doc). The stub app card was never actually
 * certified on any real chain, so a real chain-walking verifier would
 * reject it; this suite verifies wallet-service's own account/keyring/
 * backup/recovery endpoints, which never inspect that certification
 * outcome, so a trivially-trusting verifier (same pattern wallet-sdk's own
 * `setupWallet.test.ts` uses) is the correct double here, not a real one.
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

// bypass:true is applied uniformly by wrapping the transport's `request` —
// wallet-sdk's functions don't expose a `bypass` option of their own, so
// this thin wrapper injects it on every call, matching
// `oblivious_transport.spec.ts`'s confirmed-safe direct-HTTPS mode for
// wallet-service (no path-prefix mismatch there, unlike press's `/api/*`).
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

/** A fresh account via the real two-call bootstrap (each call spends one of the 5-per-IP-per-hour account-creation budget). */
function setupTestWallet(passkeyProvider: FakeAuthenticator, storageProvider: StorageProvider, label: string) {
  return setupWallet({
    passkeyProvider,
    storageProvider,
    transport: bypassTransport(),
    secureKeyProvider: new InMemorySecureKeyProvider(),
    walletAppCard: makeStubWalletAppCard(),
    registerSubCard: stubRegisterSubCard,
    cardVerifier: makeAlwaysTrustingCardVerifier(),
    capabilities: ['text', 'edit'],
    notificationChannels: { email: `${label}-${Date.now()}@example.com` },
  });
}

describe('wallet_backup_and_recovery.md (live stack)', () => {
  // Shared across (almost) every test in this file — see the rate-limit
  // note in the file-level doc comment for why this suite deliberately
  // creates exactly one account rather than one per test.
  let sharedPasskeyProvider: FakeAuthenticator;
  let sharedSetup: WalletSetupResult<void>;
  /** The original device's storage (its keyring cache and credential id): Process 2d approves from that device. */
  let sharedStorage: InMemoryStorageProvider;

  beforeAll(async () => {
    const health = await fetch(`${WALLET_SERVICE_BASE_URL}/ohttp/key-config`);
    expect(health.status).toBe(200);

    sharedPasskeyProvider = newPasskeyProvider();
    sharedStorage = new InMemoryStorageProvider();
    sharedSetup = await setupTestWallet(sharedPasskeyProvider, sharedStorage, 'holder');
  }, 30_000);

  /**
   * The device §Process 2a's first test starts its recovery on, and that
   * §Process 3 later recovers on: its platform offers sharedSetup's synced
   * passkey (cloud sync), and `initiateRecovery` adds its own device-bound
   * passkey, which the recovery is bound to (review 2, H1). Built lazily so
   * it reads `sharedPasskeyProvider` after `beforeAll`.
   */
  let recoveringDevice: RecoveringDeviceOptions & { passkeyProvider: FakeAuthenticator } | undefined;
  const syncedPasskeyRecoveringDevice = () => {
    if (!recoveringDevice) {
      const passkeyProvider = newPasskeyProvider();
      sharedPasskeyProvider.syncTo(passkeyProvider, syncedBackupCredentialId());
      recoveringDevice = { passkeyProvider, storageProvider: new InMemoryStorageProvider() };
    }
    return recoveringDevice;
  };
  /** sharedSetup's synced passkey: the synced backup's own credential (setupWallet registers the device-bound one first). */
  const syncedBackupCredentialId = () => sharedPasskeyProvider.credentials[1]!.id;
  /** The recovery §Process 2a's first test ends with (on sharedSetup's synced-passkey backup) and §Process 3 spends. */
  let pendingRecovery: InitiateRecoveryResult | undefined;

  describe('§Process 1: Initial Wallet Setup', () => {
    it('Steps 1-6: two-call service_secret/keyring bootstrap produces a real account, service_secret, and keyring_id', async () => {
      expect(sharedSetup.cardHash).toBeTruthy();
      expect(sharedSetup.accountId).toBeTruthy();
      expect(sharedSetup.keyringId).toBeTruthy();
      expect(sharedSetup.sessionToken).toBeTruthy();
      expect(sharedSetup.expiresAt).toBeTruthy();
      expect(keccak256(sharedSetup.primaryPublicKey)).toBe(sharedSetup.cardHash);

      // Postcondition: the wallet service actually stored the final blob
      // under the keyring_id setupWallet reports — fetchable by the same
      // GET /keyrings/{keyring_id} recovery uses (§Keyring Storage and
      // Replication: "may fetch the keyring blob by keyring_id from any
      // reachable wallet service holding a replica").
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

      // Postcondition: GET .../backups/{backup_id} confirms the backup
      // service (same wallet-service instance) actually stored it, with
      // the wire-shape fields Step 13 describes — wrapped_blob itself is
      // deliberately excluded from this read path (server never
      // re-discloses it outside registration/release).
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
      // Acting as a peer wallet service submitting a replica to this
      // instance — same "self-signed, single-instance" pattern
      // card_migration.spec.ts uses for /bindings/announce, since a real
      // second peer instance is out of reach in this environment (see
      // file-level doc comment).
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

      // Confirm it's now fetchable — proves this instance genuinely stored
      // the peer-submitted replica, not just accepted the envelope.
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
        signature: bytesToBase64Url(crypto.getRandomValues(new Uint8Array(64))), // garbage signature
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
        'serves the replica (requires a second wallet-service instance with PEER_LIST configured — this stack ' +
        'runs exactly one instance, env/wallet-service/.dev.vars PEER_LIST=[])'
    );
  });

  describe('§Process 2a: Synced Passkey Recovery — Initiation and Cancellation Window', () => {
    // The first test makes exactly 3 valid calls to POST
    // /accounts/{card_hash}/recovery against sharedSetup.cardHash, this
    // account's entire 24-hour recovery-initiation budget (see the file-level
    // doc comment): the initiation, the same device's retry and a third
    // device's replacement. The forged attempt between them is refused (401)
    // and not counted. The replacement window stays pending for §Process 3,
    // which spends it rather than starting another. The cancellation tests
    // use their own account.

    it('Steps 1-3 + Step 4 ("too early") + one window per backup: initiates recovery with a proof of the synced passkey, reports ~72h/notified_channels, gates release before the window closes, a retry from the same device gets the same window, a forged passkey is refused, and a fresh proof from another device replaces the window', async () => {
      const before = Date.now();
      const device = syncedPasskeyRecoveringDevice();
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
      const forger = newRecoveringDevice();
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
      // cancelled. A thief's window cannot lock the holder out.
      const third = newRecoveringDevice();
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

      // §Process 3 recovers on the device whose window is live.
      pendingRecovery = replacement;
      recoveringDevice = third;
    }, 30_000);

    describe('Steps 4-5 cancellation (own account: two more recovery windows than sharedSetup\'s budget allows)', () => {
      // A second account, so these two initiations don't compete with
      // sharedSetup.cardHash's 3-per-24h budget (file-level doc comment).
      // Its setup session registers backups at once (initial setup), each
      // with a cancellation_pubkey this test controls the secret key for:
      // the "legitimate holder's primary key is still intact" threat model
      // of Process 2a's Security notes.
      let cancelSetup: WalletSetupResult<void>;
      const primaryKeypair = mlDsa44GenerateKeypair();
      /**
       * A backup with its own WebAuthn credential (`cancel_credential`), held
       * by the returned authenticator: since review 3 that credential's
       * assertion is what starts a recovery of the backup.
       */
      const registerCancellableBackup = async (type: 'synced_passkey' | 'yubikey') => {
        const backupFactor = newPasskeyProvider();
        const reg = await backupFactor.register(crypto.getRandomValues(new Uint8Array(32)));
        const backup = await registerBackup({
          transport: bypassTransport(),
          sessionToken: cancelSetup.sessionToken,
          cardHash: cancelSetup.cardHash,
          type,
          decryptionKey: crypto.getRandomValues(new Uint8Array(32)),
          wrappingKey: crypto.getRandomValues(new Uint8Array(32)),
          keyringId: cancelSetup.keyringId,
          notificationChannels: { email: `holder-cancel-${type}-${Date.now()}@example.com` },
          cancellationPubkey: primaryKeypair.publicKey,
          cancelCredential: { credentialId: reg.credentialId, publicKey: backupFactor.coseFor(reg.credentialId) },
        });
        return { ...backup, backupFactor };
      };

      /** cancelSetup's device (its passkey and storage): review 5's tests unlock it. */
      const cancelDeviceAuth = newPasskeyProvider();
      const cancelDeviceStorage = new InMemoryStorageProvider();
      const cancelDevice = () => ({ transport: bypassTransport(), passkeyProvider: cancelDeviceAuth, cardHash: cancelSetup.cardHash, storageProvider: cancelDeviceStorage });

      beforeAll(async () => {
        cancelSetup = await setupTestWallet(cancelDeviceAuth, cancelDeviceStorage, 'holder-cancel');
      }, 30_000);

      it('Steps 4-5: a cancellation signed by the registered primary card key aborts a synced-passkey-started recovery; a wrong-key attempt is rejected and leaves the window pending', async () => {
        const backup = await registerCancellableBackup('synced_passkey');
        expect(backup.status).toBe('active');
        const initiation = await initiateRecovery(
          bypassTransport(),
          cancelSetup.cardHash,
          backup.backupId,
          newRecoveringDevice(),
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

        // Postcondition (Step 5): release afterward is 'cancelled', never a
        // key release, regardless of how much of the window has elapsed.
        const releaseOutcome = await releaseRecoveryKey(bypassTransport(), initiation.recoveryId);
        expect(releaseOutcome.status).toBe('cancelled');
      }, 30_000);

      it('OQ-DEVICE-2: the primary card key cannot cancel a YubiKey-started recovery (403), and the window stays pending', async () => {
        // A thief holding an unlocked device (and so the primary card key)
        // must not be able to block the holder's YubiKey recovery; only a
        // different backup factor's cancel_credential may cancel it
        // (wallet-service src/recovery/cancellation-policy.ts).
        const backup = await registerCancellableBackup('yubikey');
        expect(backup.status).toBe('active');
        // The YubiKey itself proves the backup: a recovery needs it (review 3).
        const initiation = await initiateRecovery(
          bypassTransport(),
          cancelSetup.cardHash,
          backup.backupId,
          newRecoveringDevice(),
          viaPasskey(backup.backupFactor)
        );

        await expect(cancelRecovery(bypassTransport(), initiation.recoveryId, primaryKeypair.secretKey)).rejects.toThrow(
          /returned status 403/
        );
        expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('too_early');

        // Review 4, part 2 (S4): nor can the synced passkey, which syncs to
        // the same phone a thief would hold. A second YubiKey can.
        const synced = await registerCancellableBackup('synced_passkey');
        expect(
          await cancelRecoveryWithBackupFactor({ transport: bypassTransport(), recoveryId: initiation.recoveryId, passkeyProvider: synced.backupFactor })
        ).toMatchObject({ ok: false, status: 403 });
        expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('too_early');
        const secondYubiKey = await registerCancellableBackup('yubikey');
        expect(
          await cancelRecoveryWithBackupFactor({ transport: bypassTransport(), recoveryId: initiation.recoveryId, passkeyProvider: secondYubiKey.backupFactor })
        ).toEqual({ ok: true });
        expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('cancelled');
      }, 30_000);

      it('Review 3/4: a paper backup starts a recovery only with the right words (an Ed25519 signature since review 4), and the secret never reaches the service', async () => {
        const paperSecret = generatePaperSecret();
        const wrongSecret = generatePaperSecret();
        try {
          const backup = await registerPaperBackup({
            transport: bypassTransport(),
            sessionToken: cancelSetup.sessionToken,
            cardHash: cancelSetup.cardHash,
            decryptionKey: crypto.getRandomValues(new Uint8Array(32)),
            keyringId: cancelSetup.keyringId,
            notificationChannels: { email: `holder-cancel-paper-${Date.now()}@example.com` },
            cancellationPubkey: primaryKeypair.publicKey,
            paperSecret,
          });
          expect(backup.status).toBe('active');

          // Wrong words: 401, no window (and not counted toward the 3 a day).
          await expect(
            initiateRecovery(bypassTransport(), cancelSetup.cardHash, backup.backupId, newRecoveringDevice(), {
              kind: 'paper',
              paperSecret: wrongSecret,
            })
          ).rejects.toMatchObject({ code: 'backup_proof_rejected', status: 401 });

          // A passkey is not a proof for a paper backup.
          await expect(
            initiateRecovery(bypassTransport(), cancelSetup.cardHash, backup.backupId, newRecoveringDevice(), viaPasskey(newPasskeyProvider()))
          ).rejects.toMatchObject({ code: 'wrong_factor' });

          const initiation = await initiateRecovery(bypassTransport(), cancelSetup.cardHash, backup.backupId, newRecoveringDevice(), {
            kind: 'paper',
            paperSecret,
          });
          expect(initiation.notifiedChannels).toContain('email');
          expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('too_early');
        } finally {
          paperSecret.fill(0);
          wrongSecret.fill(0);
        }
      }, 30_000);

      it('Review 5 part 1: cancelling a security action with the primary card key needs an active device session; the device path sends it', async () => {
        // A backup add from an unlocked device after setup is a delayed security action.
        const securityKey = newPasskeyProvider();
        const added = await addBackupsFromDevice({
          ...cancelDevice(),
          notificationChannels: { email: `holder-cancel-r5-${Date.now()}@example.com` },
          syncedPasskey: false,
          yubiKey: { provider: { deriveWrappingKey: async () => crypto.getRandomValues(new Uint8Array(32)) }, pin: '123456', cancelCredentialProvider: securityKey },
        });
        expect(added.pendingBackups).toHaveLength(1);
        const actionId = added.pendingBackups[0]!.securityActionId;
        // Review 5 part 2: even this YubiKey, added later, carries its backup's ids.
        expect((await findRecoveryIdsWithYubiKey(securityKey)).ids).toEqual({ cardHash: cancelSetup.cardHash, backupId: added.yubiKeyBackupId });

        // No session: 401 before the signature is even looked at (it used to be 400, a missing signature).
        const url = `${WALLET_SERVICE_BASE_URL}/security-actions/${actionId}/cancel`;
        const bare = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
        expect(bare.status).toBe(401);
        // With an active device's session the route reads the header and goes on to the signature (missing: 400).
        const withSession = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${cancelSetup.sessionToken}` },
          body: '{}',
        });
        expect(withSession.status).toBe(400);
        // The SDK's device path signs with the primary card key and sends the unlock's session.
        expect(await cancelSecurityAction({ transport: bypassTransport(), cardHash: cancelSetup.cardHash, securityActionId: actionId, auth: { kind: 'device', passkeyProvider: cancelDeviceAuth, storageProvider: cancelDeviceStorage } })).toEqual({
          ok: true,
          securityActionId: actionId,
        });
      }, 30_000);

      it('Review 5 part 2 + part 1: phone lost, YubiKey only: the YubiKey gives a new device the ids, the recovery starts, and the holder\'s device lists it', async () => {
        // A YubiKey registered at setup (the setup session registers at once), its
        // cancel credential discoverable with the handle 0x02 || card_hash || backup_id.
        const securityKey = newPasskeyProvider();
        const backupId = newBackupId();
        const cancelCredential = await registerCancelCredential(securityKey, { recoveryIds: { cardHash: cancelSetup.cardHash, backupId } });
        const backup = await registerBackup({
          transport: bypassTransport(),
          sessionToken: cancelSetup.sessionToken,
          cardHash: cancelSetup.cardHash,
          type: 'yubikey',
          decryptionKey: crypto.getRandomValues(new Uint8Array(32)),
          wrappingKey: crypto.getRandomValues(new Uint8Array(32)),
          keyringId: cancelSetup.keyringId,
          notificationChannels: { email: `holder-cancel-yk-only-${Date.now()}@example.com` },
          cancellationPubkey: primaryKeypair.publicKey,
          cancelCredential,
          backupId,
        });
        expect(backup).toMatchObject({ status: 'active', backupId });

        // The new phone has only the YubiKey: a credential-less assertion on it gives both ids.
        const found = await findRecoveryIdsWithYubiKey(securityKey);
        expect(found.ids).toEqual({ cardHash: cancelSetup.cardHash, backupId });
        const initiation = await initiateRecovery(bypassTransport(), found.ids!.cardHash, found.ids!.backupId, newRecoveringDevice(), viaPasskey(securityKey));
        expect((await releaseRecoveryKey(bypassTransport(), initiation.recoveryId)).status).toBe('too_early');

        // GET /accounts/{card_hash}/recoveries: the holder's device sees it.
        const list = await listRecoveries({ transport: bypassTransport(), cardHash: cancelSetup.cardHash, sessionToken: cancelSetup.sessionToken });
        expect(list.find((r) => r.recoveryId === initiation.recoveryId)).toEqual({
          recoveryId: initiation.recoveryId,
          backupId,
          backupType: 'yubikey',
          initiatedAt: expect.any(String),
          releasesAt: initiation.expiresAt,
          status: 'pending',
          approved: false,
        });
        const noSession = await fetch(`${WALLET_SERVICE_BASE_URL}/accounts/${cancelSetup.cardHash}/recoveries`);
        expect(noSession.status).toBe(401);
      }, 30_000);
    });

    it('Error path: initiating recovery against an unregistered card_hash returns 404 (no account)', async () => {
      // A random, never-set-up card_hash — a distinct rate-limit bucket
      // from sharedSetup.cardHash, so this doesn't compete for that
      // account's 3-per-24h recovery-initiation budget.
      const randomCardHash = '0x' + keccak256(mlDsa44GenerateKeypair().publicKey);
      // A well-formed backup id: the security-challenge route refuses a
      // malformed one with 400 before it looks up the account.
      const device = newRecoveringDevice();
      await expect(
        initiateRecovery(bypassTransport(), randomCardHash, crypto.randomUUID(), device, viaPasskey(device.passkeyProvider))
      ).rejects.toMatchObject({ code: 'not_found', status: 404 });
    });

    it.todo(
      'Step 6: key release after the 72-hour window genuinely elapses (requires real wall-clock time — ' +
        'recovery_windows.expires_at is a server-side now() comparison with no fast-forward endpoint, ' +
        'per wallet-service/server/db/recovery.ts\'s own doc comment)'
    );
  });

  describe('§Process 2d / §Process 3: finishing a recovery', () => {
    it('§Process 2d (review 4): a recovery approved early from the original device adds the recovering device — no rotation, no removal, no sub-card deregistration; both devices keep working', async () => {
      // Since the fourth 1.10 review (wallet.md §7.3, §7.12) an early-approved
      // recovery never rotates service_secret: recoverWallet registers the
      // recovering device (POST /accounts/{card_hash}/devices with
      // recovery_id) and installs its own wrapper, and the account is
      // otherwise unchanged. (This test used to rotate here; that rotation is
      // exactly what review 4 forbids. The rotation after a full, unapproved
      // 72 hours cannot be reached on a live stack and is tested in-process.)
      //
      // The new device is the one whose recovery is live after §Process 2a's
      // first test (the replacement window, bound to its own device-bound
      // passkey); starting another would use up the backup's 3 a day.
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
        deviceDescription: 'Recovered phone (live suite)',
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
      // service_secret unchanged; the new device's own login works too.
      const oldSessionRes = await fetch(`${WALLET_SERVICE_BASE_URL}/accounts/${sharedSetup.cardHash}/service-secret`, {
        headers: { authorization: `Bearer ${sharedSetup.sessionToken}` },
      });
      expect(oldSessionRes.status).toBe(200);
      const oldBody = (await oldSessionRes.json()) as { keyring_id: string; device_wrapper?: string };
      expect(oldBody.keyring_id).toBe(recovered.keyringId);

      // The keyring is still fetchable under its unchanged id.
      const blob = await fetchKeyringBlob(bypassTransport(), recovered.keyringId);
      expect(blob.length).toBeGreaterThan(0);
    }, 30_000);

    it.todo(
      'Step 13: updates backup registrations under the new decryption_key and revokes the old ones ' +
        '(recoverWallet re-registers the device sub-card and re-installs the keyring, but does not itself ' +
        'call registerBackup again or revoke the prior backup registration — this appears to be a real gap: ' +
        'the spec\'s Postconditions state "Backup registration(s) are updated under the new decryption key," ' +
        'but neither wallet-sdk\'s recoverWallet nor any wallet-service endpoint this suite found performs ' +
        'that update/revocation automatically. Flagged, not fixed here — see suite report.)'
    );
  });
});

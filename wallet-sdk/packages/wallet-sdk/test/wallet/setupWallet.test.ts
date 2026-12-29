import { describe, it, expect, vi } from 'vitest';
import { setupWallet } from '../../src/wallet/setupWallet.js';
import { decryptKeyring } from '../../src/wallet/keyring.js';
import { deriveDecryptionKey, passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { unwrapDecryptionKey } from '../../src/wallet/backupRegistration.js';
import { unwrapDeviceWrapper, type DeviceWrapperBinding } from '../../src/wallet/deviceWrapper.js';
import { coseKeyFromAttestationObject } from '../../src/wallet/webauthn.js';
import { fakeAttestationObject, FakeAuthenticator } from '../helpers/webauthn.js';
import type { NotificationChannels } from '../../src/wallet/backupRegistration.js';
import {
  keccak256,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  mlDsa44Verify,
  canonicalize,
  createCardVerifier,
} from '@membership-card-protocol/app-sdk';
import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import type {
  PasskeyProvider,
  StorageProvider,
  SecureKeyProvider,
  YubiKeyProvider,
  WalletAppCardIdentity,
  RegisterSubCardFn,
  SignedSubCardDocument,
  ObliviousProtocolTransport,
  ObliviousDestination,
  RequestOptions,
  ObliviousResponse,
  IpfsProvider,
  RpcProvider,
  CardVerifier,
} from '@membership-card-protocol/app-sdk';

function jsonResponse(status: number, body: unknown): ObliviousResponse {
  return {
    status,
    headers: {},
    body: new TextEncoder().encode(JSON.stringify(body)),
  };
}

function readJsonBody(options: RequestOptions): Record<string, unknown> {
  if (!options.body) return {};
  return JSON.parse(new TextDecoder().decode(options.body)) as Record<string, unknown>;
}

const DEFAULT_SYNCED_PASSKEY_PRF_OUTPUT = new TextEncoder().encode('fixed-synced-passkey-prf-output');

/**
 * A fake PasskeyProvider with deterministic registration output. The first
 * `register()` call (the device-bound passkey, Step 2) returns
 * `attestationObject`/`credentialId` exactly as given, plus `prfOutput`
 * (CP-1 fix: `device_passkey_output` is now derived from `prfOutput`, not
 * `attestationObject` — reusing `attestationObject`'s own bytes as the fake
 * `prfOutput` here keeps every existing test's reconstruction numerically
 * identical, since `passkeyOutputFromPrf` is `keccak256` of whatever's
 * passed in, same as the superseded function was). Subsequent `register()`
 * calls (the synced-passkey backup registration, Step 11) return a
 * distinct-but-still-deterministic attestation plus a fixed `prfOutput`
 * (required for the wrap to be recoverable — see `kdf.ts`'s
 * `passkeyOutputFromPrf`). `assert()` returns that same synced `prfOutput`,
 * standing in for the real WebAuthn PRF extension's property that the same
 * credential yields the same output from either ceremony, including on a
 * different (recovering) device sharing the synced credential.
 */
function makeFakePasskeyProvider(
  attestationObject: Uint8Array,
  credentialId: Uint8Array,
  syncedPasskeyPrfOutput: Uint8Array = DEFAULT_SYNCED_PASSKEY_PRF_OUTPUT,
  devicePrfOutput: Uint8Array = attestationObject
): PasskeyProvider {
  let registerCallCount = 0;
  // v0.5: setupWallet extracts the credential's COSE public key from the
  // attestationObject (the service verifies later passkey logins against it),
  // so the fake returns a well-formed one. The `attestationObject` argument is
  // still the seed of the device PRF output, as before.
  const deviceAttestation = fakeAttestationObject(credentialId);
  return {
    register: vi.fn(async (_challenge: Uint8Array) => {
      registerCallCount += 1;
      if (registerCallCount === 1) {
        return {
          credentialId,
          attestationObject: deviceAttestation,
          clientDataJSON: new TextEncoder().encode('fake-client-data'),
          prfOutput: devicePrfOutput,
        };
      }
      const syncedCredentialId = new TextEncoder().encode(`synced-credential-${registerCallCount}`);
      return {
        credentialId: syncedCredentialId,
        attestationObject: fakeAttestationObject(syncedCredentialId),
        clientDataJSON: new TextEncoder().encode('fake-client-data'),
        prfOutput: syncedPasskeyPrfOutput,
      };
    }),
    assert: vi.fn(async (_challenge: Uint8Array, _credentialId?: Uint8Array) => ({
      credentialId,
      authenticatorData: new TextEncoder().encode('fake-authenticator-data'),
      clientDataJSON: new TextEncoder().encode('fake-client-data'),
      signature: new TextEncoder().encode('fake-signature'),
      prfOutput: syncedPasskeyPrfOutput,
    })),
  };
}

const NOTIFICATION_CHANNELS: NotificationChannels = { email: 'holder@example.com' };

function makeFakeStorageProvider(): StorageProvider & { store: Map<string, Uint8Array> } {
  const store = new Map<string, Uint8Array>();
  return {
    store,
    get: vi.fn(async (key: string) => store.get(key)),
    set: vi.fn(async (key: string, value: Uint8Array) => {
      store.set(key, value);
    }),
    delete: vi.fn(async (key: string) => {
      store.delete(key);
    }),
  };
}

/** A fake SecureKeyProvider — an in-memory, non-persistent stand-in for the real hardware-backed default implementations. */
function makeFakeSecureKeyProvider(): SecureKeyProvider & {
  keys: Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>;
} {
  const keys = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>();
  return {
    keys,
    generateKey: vi.fn(async (keyId: string) => {
      const keypair = mlDsa44GenerateKeypair();
      keys.set(keyId, keypair);
      return keypair.publicKey;
    }),
    sign: vi.fn(async (keyId: string, message: Uint8Array) => {
      const keypair = keys.get(keyId);
      if (!keypair) throw new Error(`no key for keyId ${keyId}`);
      return mlDsa44Sign(keypair.secretKey, message);
    }),
    getPublicKey: vi.fn(async (keyId: string) => keys.get(keyId)?.publicKey),
    delete: vi.fn(async (keyId: string) => {
      keys.delete(keyId);
    }),
  };
}

/**
 * A fake wallet app card identity. `cardPointer` is set to
 * `keccak256(publicKey)` — required now that `registerDeviceSubCard` routes
 * through `handleSubCardRequest`'s binding check, unlike the old parallel
 * self-signing path which never needed `app_card`/`app_card_pubkey` to be
 * self-consistent.
 */
function makeFakeWalletAppCard(): WalletAppCardIdentity {
  const keypair = mlDsa44GenerateKeypair();
  return {
    cardPointer: keccak256(keypair.publicKey),
    publicKey: keypair.publicKey,
    sign: (message: Uint8Array) => mlDsa44Sign(keypair.secretKey, message),
  };
}

/** A fake test registry standing in for the real press-submission flow. */
function makeFakeRegisterSubCard(): { fn: RegisterSubCardFn; documents: SignedSubCardDocument[] } {
  const documents: SignedSubCardDocument[] = [];
  const fn: RegisterSubCardFn = vi.fn(async (doc: SignedSubCardDocument) => {
    documents.push(doc);
    return { registered: true };
  });
  return { fn, documents };
}

const CAPABILITIES = ['auth_response', 'card_offer_accepted'];

const GOVERNANCE_APP_CERT_ROOT = 'ff'.repeat(32);

const fakeIpfs: IpfsProvider = {
  fetch: async () => {
    throw new Error('not used — fetchAnnotations is false');
  },
};

/** A CardVerifier that trusts any address it's asked about — the device sub-card's self-request always validates. */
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
    ipfs: fakeIpfs,
    appCertificationRoot: GOVERNANCE_APP_CERT_ROOT,
    loginServiceCertificationRoot: '5e'.repeat(32), // card login: login service branch node (not on any test chain)
    trustedRoots: [GOVERNANCE_APP_CERT_ROOT],
    fetchAnnotations: false,
  });
}

/**
 * A stubbed wallet service, wired to a fake `ObliviousProtocolTransport`,
 * that implements just enough of `POST /accounts/challenge`, `POST
 * /accounts`, `POST /accounts/{card_hash}/keyring/challenge`, and `PUT
 * /accounts/{card_hash}/keyring` (`plans/wallet-service/
 * implementation-plan.md §Step 2.2, §Step 2.4`) to drive `setupWallet`
 * end-to-end.
 */
function makeStubWalletService(options: { fixedServiceSecret: Uint8Array }) {
  const state = {
    accountsCreateCalls: 0,
    keyringUpdateCalls: 0,
    storedKeyringBlobsByCardHash: new Map<string, string>(),
    lastAccountsCreateBody: undefined as Record<string, unknown> | undefined,
    lastKeyringPutBody: undefined as Record<string, unknown> | undefined,
    backupRegistrations: [] as Array<{ authorization: string | undefined; body: Record<string, unknown> }>,
  };
  let backupIdCounter = 0;

  let challengeCounter = 0;
  const nextChallenge = () => {
    challengeCounter += 1;
    return bytesToBase64Url(new TextEncoder().encode(`challenge-${challengeCounter}`.padEnd(32, '.')));
  };

  const transport: ObliviousProtocolTransport = {
    request: vi.fn(async (destination: ObliviousDestination, requestOptions: RequestOptions) => {
      expect(destination).toEqual({ kind: 'wallet_service' });

      if (requestOptions.method === 'POST' && requestOptions.path === '/accounts/challenge') {
        return jsonResponse(200, {
          challenge: nextChallenge(),
          expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
        });
      }

      if (requestOptions.method === 'POST' && requestOptions.path === '/accounts') {
        const body = readJsonBody(requestOptions);
        state.accountsCreateCalls += 1;
        state.lastAccountsCreateBody = body;
        const cardHash = body.card_hash as string;
        state.storedKeyringBlobsByCardHash.set(cardHash, body.encrypted_keyring_blob as string);
        return jsonResponse(200, {
          service_secret: bytesToBase64Url(options.fixedServiceSecret),
          account_id: 'account-1',
          keyring_id: keccak256(base64UrlToBytes(body.encrypted_keyring_blob as string)),
          session_token: 'session-token-1',
          expires_at: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
        });
      }

      const keyringChallengeMatch = requestOptions.path.match(/^\/accounts\/([^/]+)\/keyring\/challenge$/);
      if (requestOptions.method === 'POST' && keyringChallengeMatch) {
        return jsonResponse(200, {
          challenge: nextChallenge(),
          expires_at: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
        });
      }

      const keyringUpdateMatch = requestOptions.path.match(/^\/accounts\/([^/]+)\/keyring$/);
      if (requestOptions.method === 'PUT' && keyringUpdateMatch) {
        const cardHash = keyringUpdateMatch[1]!;
        const body = readJsonBody(requestOptions);
        state.keyringUpdateCalls += 1;
        state.lastKeyringPutBody = body;
        const newBlob = body.new_encrypted_keyring_blob as string;
        state.storedKeyringBlobsByCardHash.set(cardHash, newBlob);
        return jsonResponse(200, {
          service_secret: bytesToBase64Url(options.fixedServiceSecret),
          keyring_id: keccak256(base64UrlToBytes(newBlob)),
        });
      }

      const backupsMatch = requestOptions.path.match(/^\/accounts\/([^/]+)\/backups$/);
      if (requestOptions.method === 'POST' && backupsMatch) {
        const body = readJsonBody(requestOptions);
        backupIdCounter += 1;
        state.backupRegistrations.push({ authorization: requestOptions.headers?.authorization, body });
        // Review 4 part 4: the service keeps a client-chosen backup_id.
        return jsonResponse(200, { backup_id: typeof body.backup_id === 'string' ? body.backup_id : `backup-${backupIdCounter}` });
      }

      throw new Error(`stub wallet service: unhandled ${requestOptions.method} ${requestOptions.path}`);
    }),
  };

  return { transport, state };
}

/**
 * v0.5: `decryption_key` is random; what the test can reproduce is this
 * device's wrapper (from the PUT body) opened with the device passkey output
 * and service_secret — exactly what a later unlock does.
 */
type PutState = { lastKeyringPutBody?: Record<string, unknown>; lastAccountsCreateBody?: Record<string, unknown> };

/** The AAD binding of the wrapper in the last keyring PUT: this card and this device's credential. */
function bindingOf(state: PutState): DeviceWrapperBinding {
  const device = state.lastKeyringPutBody!.device as { webauthn_credential_id: string };
  return { cardHash: state.lastAccountsCreateBody!.card_hash as string, credentialId: base64UrlToBytes(device.webauthn_credential_id) };
}

function decryptionKeyOf(state: PutState, devicePrfOutput: Uint8Array, serviceSecret: Uint8Array): Uint8Array {
  const device = state.lastKeyringPutBody!.device as { device_wrapper: string };
  return unwrapDeviceWrapper(passkeyOutputFromPrf(devicePrfOutput), serviceSecret, base64UrlToBytes(device.device_wrapper), bindingOf(state));
}

/** Assembles the common set of fixtures every test below needs. */
function makeFixtures(fixedServiceSecret: Uint8Array, attestationObject: Uint8Array, credentialId: Uint8Array) {
  const passkeyProvider = makeFakePasskeyProvider(attestationObject, credentialId);
  const storageProvider = makeFakeStorageProvider();
  const secureKeyProvider = makeFakeSecureKeyProvider();
  const walletAppCard = makeFakeWalletAppCard();
  const registerSubCard = makeFakeRegisterSubCard();
  const cardVerifier = makeAlwaysTrustingCardVerifier();
  const { transport, state } = makeStubWalletService({ fixedServiceSecret });
  return { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport, state };
}

describe('setupWallet', () => {
  it("review 5 (L1): the synced-passkey backup's response is lost; the identical request is sent again and setup completes", async () => {
    const attestationObject = new TextEncoder().encode('lost-response-attestation');
    const credentialId = new TextEncoder().encode('lost-response-credential');
    const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport: stub, state } =
      makeFixtures(new Uint8Array(32).fill(9), attestationObject, credentialId);
    const backupBodies: string[] = [];
    // The service processes the first backup registration, but its response never arrives.
    const transport: ObliviousProtocolTransport = {
      request: async (destination: ObliviousDestination, options: RequestOptions) => {
        const response = await stub.request(destination, options);
        if (options.method === 'POST' && /\/backups$/.test(options.path)) {
          backupBodies.push(new TextDecoder().decode(options.body));
          if (backupBodies.length === 1) throw new Error('connection reset');
        }
        return response;
      },
    };
    const result = await setupWallet({
      passkeyProvider,
      storageProvider,
      transport,
      secureKeyProvider,
      walletAppCard,
      registerSubCard: registerSubCard.fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    });
    expect(backupBodies).toHaveLength(2);
    expect(backupBodies[1]).toBe(backupBodies[0]);
    const chosen = (JSON.parse(backupBodies[0]!) as { backup_id: string }).backup_id;
    expect(result.syncedPasskeyBackupId).toBe(chosen);
    expect(state.backupRegistrations.every((r) => r.body.backup_id === chosen)).toBe(true);
  });

  it('drives full setup against a stubbed wallet service and writes the keyring to StorageProvider', async () => {
    const attestationObject = new TextEncoder().encode('fixed-attestation-object-bytes');
    const credentialId = new TextEncoder().encode('fixed-credential-id');
    const fixedServiceSecret = new Uint8Array(32).fill(7);

    const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport, state } =
      makeFixtures(fixedServiceSecret, attestationObject, credentialId);

    const result = await setupWallet({
      passkeyProvider,
      storageProvider,
      transport,
      secureKeyProvider,
      walletAppCard,
      registerSubCard: registerSubCard.fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    });

    // The flow completed and returned the expected public fields.
    expect(result.cardHash).toMatch(/^[0-9a-f]+$/);
    expect(result.accountId).toBe('account-1');
    expect(result.sessionToken).toBe('session-token-1');
    expect(result.passkeyCredentialId).toEqual(credentialId);
    expect(result.keyringId).toBeTruthy();

    // POST /accounts was called once (with a provisional blob), and the
    // keyring-rotation endpoint was called once to install the final blob
    // encrypted under the real decryption_key — see setupWallet.ts's
    // "Ordering judgment call" doc comment for why two calls are needed.
    expect(state.accountsCreateCalls).toBe(1);
    expect(state.keyringUpdateCalls).toBe(1);

    // The keyring was written to the StorageProvider.
    expect(storageProvider.set).toHaveBeenCalledWith('keyring', expect.any(Uint8Array));
    const stored = storageProvider.store.get('keyring');
    expect(stored).toBeDefined();

    // The stored blob must be exactly the final blob the wallet service
    // reports as authoritative for this card_hash (i.e. it matches the
    // last blob installed via PUT .../keyring, not the provisional one from
    // POST /accounts).
    const finalBlobOnServer = state.storedKeyringBlobsByCardHash.get(result.cardHash);
    expect(finalBlobOnServer).toBeDefined();
    expect(bytesToBase64Url(stored!)).toBe(finalBlobOnServer);

    // v0.5: the final PUT installs this device's wrapper, without rotating
    // service_secret, for this device's credential.
    const put = state.lastKeyringPutBody!;
    expect(put.rotate_service_secret).toBe(false);
    expect((put.device as Record<string, string>).webauthn_credential_id).toBe(bytesToBase64Url(credentialId));

    // The stored blob decrypts under decryption_key as this device recovers
    // it on unlock: its wrapper, opened with the device passkey output AND
    // service_secret. devicePasskeyOutput is derived from the fixed PRF seed,
    // so it's fully reproducible here without setupWallet exposing it.
    const devicePasskeyOutput = passkeyOutputFromPrf(attestationObject);
    const decryptionKey = decryptionKeyOf(state, attestationObject, fixedServiceSecret);
    const entries = decryptKeyring(stored!, decryptionKey);
    expect(entries).toHaveLength(1);
    expect(entries[0]!.cardAddress).toBe(result.cardHash);
    expect(entries[0]!.privateKey.length).toBeGreaterThan(0);

    // Neither factor alone opens the wrapper or decrypts the keyring, and
    // neither does the v0.4 derivation (the wrap key has its own HKDF label).
    const wrapper = base64UrlToBytes((put.device as Record<string, string>).device_wrapper);
    expect(() => unwrapDeviceWrapper(devicePasskeyOutput, new Uint8Array(32), wrapper, bindingOf(state))).toThrow();
    expect(() => unwrapDeviceWrapper(new Uint8Array(32), fixedServiceSecret, wrapper, bindingOf(state))).toThrow();
    // The right factors under another card or another credential do not open it either (AAD).
    expect(() => unwrapDeviceWrapper(devicePasskeyOutput, fixedServiceSecret, wrapper, { ...bindingOf(state), cardHash: '00'.repeat(32) })).toThrow();
    expect(() => unwrapDeviceWrapper(devicePasskeyOutput, fixedServiceSecret, wrapper, { ...bindingOf(state), credentialId: new Uint8Array(16) })).toThrow();
    expect(unwrapDeviceWrapper(devicePasskeyOutput, fixedServiceSecret, wrapper, bindingOf(state))).toHaveLength(32);
    expect(() => decryptKeyring(stored!, devicePasskeyOutput)).toThrow();
    expect(() => decryptKeyring(stored!, deriveDecryptionKey(devicePasskeyOutput, fixedServiceSecret))).toThrow();
    // Both the provisional POST /accounts blob and the final one are under decryption_key, never a single factor.
    expect(decryptKeyring(base64UrlToBytes(state.lastAccountsCreateBody!.encrypted_keyring_blob as string), decryptionKey)).toHaveLength(1);
  });

  it('never persists service_secret in plaintext beyond the derivation step', async () => {
    const attestationObject = new TextEncoder().encode('another-attestation-object');
    const credentialId = new TextEncoder().encode('another-credential-id');
    const fixedServiceSecret = new Uint8Array(32).fill(42);

    const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport } =
      makeFixtures(fixedServiceSecret, attestationObject, credentialId);

    await setupWallet({
      passkeyProvider,
      storageProvider,
      transport,
      secureKeyProvider,
      walletAppCard,
      registerSubCard: registerSubCard.fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    });

    // Nothing written to storage contains the service_secret bytes (as a
    // base64url substring or raw bytes) — the only persisted artifact is
    // the AES-GCM-encrypted keyring blob, which is ciphertext.
    const serviceSecretB64Url = bytesToBase64Url(fixedServiceSecret);
    for (const [, value] of storageProvider.store) {
      const asText = Buffer.from(value).toString('utf8');
      expect(asText).not.toContain(serviceSecretB64Url);
      // Raw-byte containment check too (in case of non-UTF8-safe encoding).
      expect(containsBytes(value, fixedServiceSecret)).toBe(false);
    }
  });

  it('CP-1 regression: the wallet service cannot derive decryption_key from webauthn_public_key + service_secret alone', async () => {
    // Simulates a colluding/breached wallet service: it holds everything
    // POST /accounts's body gives it (including webauthn_public_key, the
    // raw attestationObject) plus service_secret (which it generates
    // itself) — but NOT prfOutput, which this SDK never transmits. Before
    // the CP-1 fix, device_passkey_output was keccak256(attestationObject)
    // — exactly what the server could compute unaided. This test uses a
    // devicePrfOutput distinct from attestationObject (as a real WebAuthn
    // PRF output would be) and confirms the server's best-effort
    // reconstruction fails to decrypt the stored keyring.
    const attestationObject = new TextEncoder().encode('cp1-attestation-object-sent-to-server');
    const credentialId = new TextEncoder().encode('cp1-credential-id');
    const devicePrfOutput = new TextEncoder().encode('cp1-prf-output-never-sent-to-server');
    const fixedServiceSecret = new Uint8Array(32).fill(77);

    const passkeyProvider = makeFakePasskeyProvider(
      attestationObject,
      credentialId,
      DEFAULT_SYNCED_PASSKEY_PRF_OUTPUT,
      devicePrfOutput
    );
    const storageProvider = makeFakeStorageProvider();
    const secureKeyProvider = makeFakeSecureKeyProvider();
    const walletAppCard = makeFakeWalletAppCard();
    const registerSubCard = makeFakeRegisterSubCard();
    const cardVerifier = makeAlwaysTrustingCardVerifier();
    const { transport, state } = makeStubWalletService({ fixedServiceSecret });

    const result = await setupWallet({
      passkeyProvider,
      storageProvider,
      transport,
      secureKeyProvider,
      walletAppCard,
      registerSubCard: registerSubCard.fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    });

    // Everything the server actually received/generated: webauthn_public_key
    // (v0.5: the credential's COSE key, extracted from the attestation) from
    // the account-creation body, this device's wrapper from the PUT, plus
    // service_secret (which the stub, like the real server, generates
    // itself).
    const serverKnownPublicKey = base64UrlToBytes(state.lastAccountsCreateBody!.webauthn_public_key as string);
    const attestation = (await (passkeyProvider.register as ReturnType<typeof vi.fn>).mock.results[0]!.value) as { attestationObject: Uint8Array };
    expect(serverKnownPublicKey).toEqual(coseKeyFromAttestationObject(attestation.attestationObject, credentialId));
    const serverKnownWrapper = base64UrlToBytes((state.lastKeyringPutBody!.device as Record<string, string>).device_wrapper);
    const stored = storageProvider.store.get('keyring')!;
    // The server's best guesses at device_passkey_output: anything derived from what it was sent.
    for (const guess of [serverKnownPublicKey, attestation.attestationObject, attestationObject]) {
      const guessedOutput = passkeyOutputFromPrf(guess);
      expect(() => unwrapDeviceWrapper(guessedOutput, fixedServiceSecret, serverKnownWrapper, bindingOf(state))).toThrow();
      expect(() => decryptKeyring(stored, deriveDecryptionKey(guessedOutput, fixedServiceSecret))).toThrow();
    }
    // The wire bodies never carry the PRF output or anything derived from it.
    const devicePasskeyOutput = passkeyOutputFromPrf(devicePrfOutput);
    for (const body of [state.lastAccountsCreateBody!, state.lastKeyringPutBody!]) {
      const text = JSON.stringify(body);
      expect(text).not.toContain(bytesToBase64Url(devicePrfOutput));
      expect(text).not.toContain(bytesToBase64Url(devicePasskeyOutput));
    }

    // Meanwhile the real path (the never-transmitted prfOutput + service_secret
    // opening the wrapper) does decrypt it.
    const realDecryptionKey = unwrapDeviceWrapper(devicePasskeyOutput, fixedServiceSecret, serverKnownWrapper, bindingOf(state));
    expect(decryptKeyring(stored, realDecryptionKey)[0]!.cardAddress).toBe(result.cardHash);
  });

  it('does not expose the primary private key on the returned result object', async () => {
    const attestationObject = new TextEncoder().encode('yet-another-attestation-object');
    const credentialId = new TextEncoder().encode('yet-another-credential-id');
    const fixedServiceSecret = new Uint8Array(32).fill(99);

    const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport } =
      makeFixtures(fixedServiceSecret, attestationObject, credentialId);

    const result = await setupWallet({
      passkeyProvider,
      storageProvider,
      transport,
      secureKeyProvider,
      walletAppCard,
      registerSubCard: registerSubCard.fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    });

    // Structural check: enumerate every own-property of the result and
    // confirm none of them is (or contains, for nested values) more bytes
    // than the known-public fields should carry. The only Uint8Array-valued
    // fields on WalletSetupResult are `primaryPublicKey`, `passkeyCredentialId`,
    // and `subCardPublicKey` — all public by design — plus `subCardDocument`,
    // a plain object of base64url strings, not raw bytes, so it's excluded
    // from this Uint8Array-specific check entirely (it's covered separately
    // below and by the "no plaintext service_secret" test's shape).
    const allowedBinaryFields = new Set(['primaryPublicKey', 'passkeyCredentialId', 'subCardPublicKey']);
    for (const [key, value] of Object.entries(result)) {
      if (value instanceof Uint8Array) {
        expect(allowedBinaryFields.has(key)).toBe(true);
      }
    }

    // Confirm the module's public exports contain no function that could
    // return or accept a primary secret key.
    const walletModule = await import('../../src/wallet/index.js');
    expect(Object.keys(walletModule)).not.toContain('primarySecretKey');
    expect(Object.keys(walletModule)).not.toContain('getPrimaryPrivateKey');
  });

  describe('device sub-card generation and registration', () => {
    it('generates a device sub-card via SecureKeyProvider and registers it against the test registry', async () => {
      const attestationObject = new TextEncoder().encode('sub-card-attestation-object');
      const credentialId = new TextEncoder().encode('sub-card-credential-id');
      const fixedServiceSecret = new Uint8Array(32).fill(11);

      const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport } =
        makeFixtures(fixedServiceSecret, attestationObject, credentialId);

      const result = await setupWallet({
        passkeyProvider,
        storageProvider,
        transport,
        secureKeyProvider,
        walletAppCard,
        registerSubCard: registerSubCard.fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        notificationChannels: NOTIFICATION_CHANNELS,
      });

      // A sub-card key was generated under SecureKeyProvider (non-exportable
      // by construction — only sign()/getPublicKey() expose anything about
      // it) and reported back.
      expect(secureKeyProvider.generateKey).toHaveBeenCalledTimes(1);
      expect(result.subCardKeyId).toBeTruthy();
      expect(await secureKeyProvider.getPublicKey(result.subCardKeyId)).toEqual(result.subCardPublicKey);

      // It was submitted to (and accepted by) the test registry exactly once.
      expect(registerSubCard.fn).toHaveBeenCalledTimes(1);
      expect(result.subCardRegistered).toBe(true);
      expect(registerSubCard.documents).toHaveLength(1);
      const doc = registerSubCard.documents[0]!;

      // The document's fields are correctly wired.
      expect(doc.holder_primary_card).toBe(result.cardHash);
      expect(doc.holder_primary_card_pubkey).toBe(bytesToBase64Url(result.primaryPublicKey));
      expect(doc.app_card).toBe(walletAppCard.cardPointer);
      expect(doc.app_card_pubkey).toBe(bytesToBase64Url(walletAppCard.publicKey));
      expect(doc.capabilities).toEqual(CAPABILITIES);
      expect(doc.recipient_pubkey).toBe(bytesToBase64Url(result.subCardPublicKey));
      expect(doc.attestation_level).toBe('T1');
      expect(doc).toBe(result.subCardDocument);

      // Both signatures actually verify.
      const { app_signature: appSig, holder_signature: holderSig, ...withoutSignatures } = doc;
      expect(
        mlDsa44Verify(walletAppCard.publicKey, canonicalize(withoutSignatures), base64UrlToBytes(appSig))
      ).toBe(true);
      const withAppSignature = { ...withoutSignatures, app_signature: appSig };
      expect(
        mlDsa44Verify(result.primaryPublicKey, canonicalize(withAppSignature), base64UrlToBytes(holderSig))
      ).toBe(true);
    });

    it('routine signing after setup uses the device sub-card key, not the primary key', async () => {
      const attestationObject = new TextEncoder().encode('routine-signing-attestation-object');
      const credentialId = new TextEncoder().encode('routine-signing-credential-id');
      const fixedServiceSecret = new Uint8Array(32).fill(13);

      const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport } =
        makeFixtures(fixedServiceSecret, attestationObject, credentialId);

      const result = await setupWallet({
        passkeyProvider,
        storageProvider,
        transport,
        secureKeyProvider,
        walletAppCard,
        registerSubCard: registerSubCard.fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        notificationChannels: NOTIFICATION_CHANNELS,
      });

      // A "routine operation" (e.g. signing a message) after setup goes
      // through secureKeyProvider.sign(subCardKeyId, ...) — the only key
      // material this test's harness has any access to at all, since the
      // primary key was cleared inside setupWallet before returning
      // (already proven by the "does not expose the primary private key"
      // test above; this test is about which key routine signing *uses*,
      // not just which key is hidden).
      const message = new TextEncoder().encode('routine operation payload');
      const signature = await secureKeyProvider.sign(result.subCardKeyId, message);
      expect(mlDsa44Verify(result.subCardPublicKey, message, signature)).toBe(true);

      // Exactly one key was ever generated via SecureKeyProvider (the
      // device sub-card) — no other signing key exists for "routine
      // operations" to have used instead.
      expect(secureKeyProvider.keys.size).toBe(1);
      expect(secureKeyProvider.keys.has(result.subCardKeyId)).toBe(true);
    });
  });

  describe('backup registration', () => {
    it('always registers a synced-passkey backup, Bearer-authenticated, whose wrapped blob unwraps to decryption_key', async () => {
      const attestationObject = new TextEncoder().encode('backup-attestation-object');
      const credentialId = new TextEncoder().encode('backup-credential-id');
      const fixedServiceSecret = new Uint8Array(32).fill(21);

      const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport, state } =
        makeFixtures(fixedServiceSecret, attestationObject, credentialId);

      const result = await setupWallet({
        passkeyProvider,
        storageProvider,
        transport,
        secureKeyProvider,
        walletAppCard,
        registerSubCard: registerSubCard.fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        notificationChannels: NOTIFICATION_CHANNELS,
      });

      // register() was called twice: once for the device-bound passkey
      // (Step 2), once for the synced-passkey backup (Step 11).
      expect(passkeyProvider.register).toHaveBeenCalledTimes(2);

      expect(result.syncedPasskeyBackupId).toBeTruthy();
      expect(result.yubiKeyBackupId).toBeUndefined();

      expect(state.backupRegistrations).toHaveLength(1);
      const registration = state.backupRegistrations[0]!;
      expect(registration.authorization).toBe(`Bearer ${result.sessionToken}`);
      expect(registration.body.type).toBe('synced_passkey');
      expect(registration.body.keyring_id).toBe(result.keyringId);
      expect(registration.body.notification_channels).toEqual(NOTIFICATION_CHANNELS);
      expect(registration.body.cancellation_pubkey).toBe(bytesToBase64Url(result.primaryPublicKey));

      // The wallet service never sees decryption_key: the wire body's
      // wrapped_blob is opaque ciphertext, distinct from decryption_key's
      // own bytes.
      const decryptionKey = decryptionKeyOf(state, attestationObject, fixedServiceSecret);
      const wrappedBlob = base64UrlToBytes(registration.body.wrapped_blob as string);
      expect(containsBytes(wrappedBlob, decryptionKey)).toBe(false);
      for (const r of [state.lastAccountsCreateBody!, state.lastKeyringPutBody!, registration.body]) {
        expect(JSON.stringify(r)).not.toContain(bytesToBase64Url(decryptionKey));
      }

      // v0.5: the synced passkey is also this backup's cancel credential (its COSE key).
      const cancel = registration.body.cancel_credential as { webauthn_credential_id: string; webauthn_public_key: string };
      const syncedReg = (await (passkeyProvider.register as ReturnType<typeof vi.fn>).mock.results[1]!.value) as {
        credentialId: Uint8Array;
        attestationObject: Uint8Array;
      };
      expect(cancel.webauthn_credential_id).toBe(bytesToBase64Url(syncedReg.credentialId));
      expect(cancel.webauthn_public_key).toBe(
        bytesToBase64Url(coseKeyFromAttestationObject(syncedReg.attestationObject, syncedReg.credentialId))
      );

      // But it unwraps back to decryption_key using the synced-passkey PRF
      // output the fake PasskeyProvider's second register() call produced —
      // proving the round trip is genuinely reproducible (e.g. by a later
      // assert() against the same credential, as recovery does), not
      // coincidental.
      const syncedPasskeyOutput = passkeyOutputFromPrf(DEFAULT_SYNCED_PASSKEY_PRF_OUTPUT);
      const unwrapped = unwrapDecryptionKey(wrappedBlob, syncedPasskeyOutput);
      expect(unwrapped).toEqual(decryptionKey);
    });

    it('additionally registers a YubiKey backup when a YubiKeyProvider is supplied, requiring a PIN', async () => {
      const attestationObject = new TextEncoder().encode('yubikey-attestation-object');
      const credentialId = new TextEncoder().encode('yubikey-credential-id');
      const fixedServiceSecret = new Uint8Array(32).fill(33);

      const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport, state } =
        makeFixtures(fixedServiceSecret, attestationObject, credentialId);

      const fixedWrappingKey = new Uint8Array(32).fill(55);
      const yubiKeyFido = new FakeAuthenticator();
      const yubiKeyProvider: YubiKeyProvider = {
        deriveWrappingKey: vi.fn(async (pin: string) => {
          expect(pin).toBe('1234');
          // A copy, like a real derivation: setupWallet wipes the key it was handed once it has wrapped with it.
          return fixedWrappingKey.slice();
        }),
      };

      const result = await setupWallet({
        passkeyProvider,
        storageProvider,
        transport,
        secureKeyProvider,
        walletAppCard,
        registerSubCard: registerSubCard.fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        notificationChannels: NOTIFICATION_CHANNELS,
        yubiKeyProvider,
        yubiKeyPin: '1234',
        yubiKeyCancelCredentialProvider: yubiKeyFido,
      });

      expect(yubiKeyProvider.deriveWrappingKey).toHaveBeenCalledTimes(1);
      expect(result.yubiKeyBackupId).toBeTruthy();
      expect(state.backupRegistrations).toHaveLength(2);

      const yubiKeyRegistration = state.backupRegistrations.find((r) => r.body.type === 'yubikey');
      expect(yubiKeyRegistration).toBeDefined();
      expect(yubiKeyRegistration!.authorization).toBe(`Bearer ${result.sessionToken}`);

      const decryptionKey = decryptionKeyOf(state, attestationObject, fixedServiceSecret);
      // Review 3: the YubiKey's FIDO2 credential is registered with it (before, it
      // was optional and this test checked that none was sent); it is what proves
      // the YubiKey when a recovery starts.
      expect((yubiKeyRegistration!.body.cancel_credential as { webauthn_credential_id: string }).webauthn_credential_id).toBe(
        bytesToBase64Url(yubiKeyFido.credentials[0]!.id)
      );
      const wrappedBlob = base64UrlToBytes(yubiKeyRegistration!.body.wrapped_blob as string);
      const unwrapped = unwrapDecryptionKey(wrappedBlob, fixedWrappingKey);
      expect(unwrapped).toEqual(decryptionKey);
    });

    it('G6: registers the device sub-card before any backup (wallet_backup_and_recovery.md Process 1)', async () => {
      const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport } =
        makeFixtures(new Uint8Array(32).fill(44), new TextEncoder().encode('order-attestation'), new TextEncoder().encode('order-credential'));
      const yubiKeyProvider: YubiKeyProvider = { deriveWrappingKey: vi.fn(async () => new Uint8Array(32).fill(66)) };

      await setupWallet({
        passkeyProvider,
        storageProvider,
        transport,
        secureKeyProvider,
        walletAppCard,
        registerSubCard: registerSubCard.fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        notificationChannels: NOTIFICATION_CHANNELS,
        yubiKeyProvider,
        yubiKeyPin: '1234',
        yubiKeyCancelCredentialProvider: new FakeAuthenticator(),
      });

      const request = vi.mocked(transport.request);
      const backupCalls = request.mock.calls
        .map((call, i) => ({ path: call[1].path, method: call[1].method, order: request.mock.invocationCallOrder[i]! }))
        .filter((c) => c.method === 'POST' && /^\/accounts\/[^/]+\/backups$/.test(c.path));
      expect(backupCalls).toHaveLength(2);

      const subCardOrder = vi.mocked(registerSubCard.fn).mock.invocationCallOrder[0]!;
      expect(subCardOrder).toBeDefined();
      for (const backup of backupCalls) expect(subCardOrder).toBeLessThan(backup.order);
      // The second passkey (the synced backup) and the YubiKey are only asked for after the sub-card exists.
      expect(subCardOrder).toBeLessThan(vi.mocked(passkeyProvider.register).mock.invocationCallOrder[1]!);
      expect(subCardOrder).toBeLessThan(vi.mocked(yubiKeyProvider.deriveWrappingKey).mock.invocationCallOrder[0]!);
    });

    it('throws if a YubiKeyProvider is supplied without a PIN', async () => {
      const attestationObject = new TextEncoder().encode('yubikey-no-pin-attestation-object');
      const credentialId = new TextEncoder().encode('yubikey-no-pin-credential-id');
      const fixedServiceSecret = new Uint8Array(32).fill(44);

      const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport } =
        makeFixtures(fixedServiceSecret, attestationObject, credentialId);

      const yubiKeyProvider: YubiKeyProvider = { deriveWrappingKey: vi.fn(async () => new Uint8Array(32)) };

      await expect(
        setupWallet({
          passkeyProvider,
          storageProvider,
          transport,
          secureKeyProvider,
          walletAppCard,
          registerSubCard: registerSubCard.fn,
          cardVerifier,
          capabilities: CAPABILITIES,
          notificationChannels: NOTIFICATION_CHANNELS,
          yubiKeyProvider,
          yubiKeyCancelCredentialProvider: new FakeAuthenticator(),
        })
      ).rejects.toThrow(/yubiKeyPin is required/);
    });

    it('review 3: refuses a YubiKey without its FIDO2 credential provider before creating anything (it could never start a recovery)', async () => {
      const { passkeyProvider, storageProvider, secureKeyProvider, walletAppCard, registerSubCard, cardVerifier, transport } =
        makeFixtures(new Uint8Array(32).fill(45), new TextEncoder().encode('yk-nofido-attestation'), new TextEncoder().encode('yk-nofido-credential'));
      await expect(
        setupWallet({
          passkeyProvider,
          storageProvider,
          transport,
          secureKeyProvider,
          walletAppCard,
          registerSubCard: registerSubCard.fn,
          cardVerifier,
          capabilities: CAPABILITIES,
          notificationChannels: NOTIFICATION_CHANNELS,
          yubiKeyProvider: { deriveWrappingKey: vi.fn(async () => new Uint8Array(32)) },
          yubiKeyPin: '1234',
        })
      ).rejects.toThrow(/yubiKeyCancelCredentialProvider is required/);
      expect(vi.mocked(transport.request)).not.toHaveBeenCalled();
      expect(vi.mocked(passkeyProvider.register)).not.toHaveBeenCalled();
    });
  });
});

function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

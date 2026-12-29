import { describe, it, expect, vi } from 'vitest';
import {
  createCardVerifier,
  assembleAndSignOpenOffer,
  mlDsa44GenerateKeypair,
  mlDsa44Sign,
  mlDsa44Verify,
  canonicalize,
  keccak256,
} from '@membership-card-protocol/app-sdk';
import { bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { acceptOpenOfferForNewWallet, WalletCreatedClaimFailedError } from '../../src/offers/newWalletOpenOfferAcceptance.js';
import { acceptOpenOfferForExistingWallet } from '../../src/offers/existingWalletOpenOfferAcceptance.js';
import { PENDING_CARD_KEY_SUFFIX } from '../../src/offers/countersign.js';
import { decryptKeyring } from '../../src/wallet/keyring.js';
import { passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { unwrapDeviceWrapper } from '../../src/wallet/deviceWrapper.js';
import { fakeAttestationObject } from '../helpers/webauthn.js';
import type {
  IpfsProvider,
  RpcProvider,
  WalletAppCardIdentity,
  RegisterSubCardFn,
  SignedSubCardDocument,
  PasskeyProvider,
  StorageProvider,
  SecureKeyProvider,
  ObliviousProtocolTransport,
  ObliviousDestination,
  RequestOptions,
  ObliviousResponse,
  CardVerifier,
} from '@membership-card-protocol/app-sdk';
import type { NotificationChannels } from '../../src/wallet/backupRegistration.js';

function jsonResponse(status: number, body: unknown): ObliviousResponse {
  return { status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) };
}
function readJsonBody(options: RequestOptions): Record<string, unknown> {
  if (!options.body) return {};
  return JSON.parse(new TextDecoder().decode(options.body)) as Record<string, unknown>;
}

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

function makeFakeSecureKeyProvider(): SecureKeyProvider & { keys: Map<string, Uint8Array> } {
  const keys = new Map<string, Uint8Array>();
  const secretKeys = new Map<string, Uint8Array>();
  return {
    keys,
    generateKey: vi.fn(async (keyId: string) => {
      const keypair = mlDsa44GenerateKeypair();
      keys.set(keyId, keypair.publicKey);
      secretKeys.set(keyId, keypair.secretKey);
      return keypair.publicKey;
    }),
    sign: vi.fn(async (keyId: string, message: Uint8Array) => {
      const secretKey = secretKeys.get(keyId);
      if (!secretKey) throw new Error('no key');
      return mlDsa44Sign(secretKey, message);
    }),
    getPublicKey: vi.fn(async (keyId: string) => keys.get(keyId)),
    delete: vi.fn(),
  };
}

function makeFakeWalletAppCard(): WalletAppCardIdentity {
  const keypair = mlDsa44GenerateKeypair();
  return {
    cardPointer: keccak256(keypair.publicKey),
    publicKey: keypair.publicKey,
    sign: (message: Uint8Array) => mlDsa44Sign(keypair.secretKey, message),
  };
}

function makeFakeRegisterSubCard(): RegisterSubCardFn {
  return vi.fn(async (_doc: SignedSubCardDocument) => ({ registered: true }));
}

function makeFakePasskeyProvider(attestationObject: Uint8Array, credentialId: Uint8Array): PasskeyProvider {
  let registerCallCount = 0;
  return {
    register: vi.fn(async () => {
      registerCallCount += 1;
      if (registerCallCount === 1) {
        // v0.5: a well-formed attestationObject (setupWallet extracts the COSE key); the argument still seeds the PRF output.
        return { credentialId, attestationObject: fakeAttestationObject(credentialId), clientDataJSON: new TextEncoder().encode('x'), prfOutput: attestationObject };
      }
      const syncedCredentialId = new TextEncoder().encode(`synced-credential-${registerCallCount}`);
      return {
        credentialId: syncedCredentialId,
        attestationObject: fakeAttestationObject(syncedCredentialId),
        clientDataJSON: new TextEncoder().encode('x'),
        prfOutput: new TextEncoder().encode('synced-prf-output'),
      };
    }),
    assert: vi.fn(async () => ({
      credentialId,
      authenticatorData: new TextEncoder().encode('x'),
      clientDataJSON: new TextEncoder().encode('x'),
      signature: new TextEncoder().encode('x'),
      prfOutput: new TextEncoder().encode('synced-prf-output'),
    })),
  };
}

const NOTIFICATION_CHANNELS: NotificationChannels = { email: 'holder@example.com' };
const CAPABILITIES = ['auth_response'];
const POLICY_ADDRESS = 'cc'.repeat(32);
const PRESS_CARD = 'dd'.repeat(32);
const PRESS_BASE_URL = 'https://press.example';
const GOVERNANCE_APP_CERT_ROOT = 'ff'.repeat(32);

const fakeIpfs: IpfsProvider = {
  fetch: async () => {
    throw new Error('not used — fetchAnnotations is false');
  },
};

function makeHappyPathRpc(issuerAddress: string, extraTrusted: string[] = []): RpcProvider {
  const trusted = new Set([issuerAddress, ...extraTrusted]);
  return {
    getCardEntry: async () => ({ log_head_cid: 'cid', policy_address: POLICY_ADDRESS, last_press_address: PRESS_CARD, forward_to: null, exists: true }),
    isPolicyAuthorizer: async (address) => trusted.has(address),
    getPressAuthorization: async (policyAddress, pressAddress) =>
      policyAddress === POLICY_ADDRESS && pressAddress === PRESS_CARD
        ? { press_public_key: 'x', mldsa44_key_hash: 'y', active: true, authorized_at: '2026-01-01T00:00:00.000Z', revoked_at: null }
        : null,
    getSubCardEntry: async () => null,
    getCardEventLog: async () => [],
    getEasAnnotations: async () => [],
  };
}

function makeAlwaysTrustingCardVerifier(): CardVerifier {
  const rpc: RpcProvider = {
    getCardEntry: async () => ({ log_head_cid: 'cid', policy_address: 'policy', last_press_address: 'press', forward_to: null, exists: true }),
    isPolicyAuthorizer: async () => true,
    getPressAuthorization: async () => null,
    getSubCardEntry: async () => null,
    getCardEventLog: async () => [],
    getEasAnnotations: async () => {
      throw new Error('getEasAnnotations should never be called');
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

/** Combined stub wallet-service + press transport, matching how a single ObliviousProtocolTransport instance handles both destination kinds. */
function makeCombinedTransport() {
  const state = {
    accounts: new Map<string, { keyringId: string; serviceSecret: Uint8Array; deviceWrapper?: string; deviceCredentialId?: string }>(),
    keyringBlobsById: new Map<string, string>(),
    backupRegistrations: 0,
    openOfferClaims: [] as Array<{ baseUrl: string; body: Record<string, unknown> }>,
    challengeCounter: 0,
  };
  const nextChallenge = () => {
    state.challengeCounter += 1;
    return bytesToBase64Url(new TextEncoder().encode(`challenge-${state.challengeCounter}`.padEnd(32, '.')));
  };

  const transport: ObliviousProtocolTransport = {
    request: vi.fn(async (destination: ObliviousDestination, requestOptions: RequestOptions) => {
      const { method, path } = requestOptions;

      if (destination.kind === 'press') {
        if (method === 'POST' && path === '/api/open-offer/claim') {
          const body = readJsonBody(requestOptions);
          state.openOfferClaims.push({ baseUrl: destination.baseUrl, body });
          return jsonResponse(200, {
            card_cid: 'card-cid-123',
            scip: {
              card_cid: 'card-cid-123',
              policy_log_entry_index: 1,
              policy_log_root_at_inclusion: 'policy-log-root-cid',
              issued_at: new Date().toISOString(),
              press_signature: { public_key: 'press-pubkey', signature: 'press-sig' },
            },
          });
        }
        throw new Error(`stub press: unhandled ${method} ${path}`);
      }

      if (method === 'POST' && path === '/accounts/challenge') {
        return jsonResponse(200, { challenge: nextChallenge(), expires_at: new Date(Date.now() + 300_000).toISOString() });
      }
      if (method === 'POST' && path === '/accounts') {
        const body = readJsonBody(requestOptions);
        const cardHash = body.card_hash as string;
        const serviceSecret = crypto.getRandomValues(new Uint8Array(32));
        const keyringId = keccak256(base64UrlToBytes(body.encrypted_keyring_blob as string));
        state.keyringBlobsById.set(keyringId, body.encrypted_keyring_blob as string);
        state.accounts.set(cardHash, { keyringId, serviceSecret });
        return jsonResponse(200, {
          service_secret: bytesToBase64Url(serviceSecret),
          account_id: 'account-1',
          keyring_id: keyringId,
          session_token: 'session-token-1',
          expires_at: new Date(Date.now() + 900_000).toISOString(),
        });
      }
      const keyringChallengeMatch = path.match(/^\/accounts\/([^/]+)\/keyring\/challenge$/);
      if (method === 'POST' && keyringChallengeMatch) {
        return jsonResponse(200, { challenge: nextChallenge(), expires_at: new Date(Date.now() + 300_000).toISOString() });
      }
      const keyringUpdateMatch = path.match(/^\/accounts\/([^/]+)\/keyring$/);
      if (method === 'PUT' && keyringUpdateMatch) {
        const cardHash = keyringUpdateMatch[1]!;
        const body = readJsonBody(requestOptions);
        const newBlob = body.new_encrypted_keyring_blob as string;
        const newKeyringId = keccak256(base64UrlToBytes(newBlob));
        const rotate = body.rotate_service_secret !== false;
        const existing = state.accounts.get(cardHash);
        const serviceSecret = rotate ? crypto.getRandomValues(new Uint8Array(32)) : existing!.serviceSecret;
        state.keyringBlobsById.set(newKeyringId, newBlob);
        // v0.5: `device` installs this device's wrapper; a PUT without one keeps it (no rotation).
        const device = body.device as { device_wrapper: string; webauthn_credential_id: string } | undefined;
        const deviceWrapper = device ? device.device_wrapper : rotate ? undefined : existing?.deviceWrapper;
        const deviceCredentialId = device ? device.webauthn_credential_id : rotate ? undefined : existing?.deviceCredentialId;
        state.accounts.set(cardHash, { keyringId: newKeyringId, serviceSecret, ...(deviceWrapper ? { deviceWrapper } : {}), ...(deviceCredentialId ? { deviceCredentialId } : {}) });
        return jsonResponse(200, { service_secret: bytesToBase64Url(serviceSecret), keyring_id: newKeyringId });
      }
      const backupsMatch = path.match(/^\/accounts\/([^/]+)\/backups$/);
      if (method === 'POST' && backupsMatch) {
        state.backupRegistrations += 1;
        // Review 4 part 4: the service keeps a client-chosen backup_id.
        const chosen = (readJsonBody(requestOptions) as { backup_id?: unknown }).backup_id;
        return jsonResponse(200, { backup_id: typeof chosen === 'string' ? chosen : `backup-${state.backupRegistrations}` });
      }

      throw new Error(`stub wallet service: unhandled ${method} ${path}`);
    }),
  };

  return { transport, state };
}

describe('acceptOpenOfferForNewWallet', () => {
  it('end-to-end: reviews the offer, sets up a new wallet, countersigns, and submits the claim to the press via ObliviousProtocolTransport', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const issuerAddress = keccak256(issuer.publicKey);
    const issuerSignerProvider: SecureKeyProvider = {
      generateKey: vi.fn(async () => issuer.publicKey),
      sign: vi.fn(async (_id: string, message: Uint8Array) => mlDsa44Sign(issuer.secretKey, message)),
      getPublicKey: vi.fn(async () => issuer.publicKey),
      delete: vi.fn(),
    };

    const { offer } = await assembleAndSignOpenOffer({
      secureKeyProvider: issuerSignerProvider,
      issuerSigningKeyId: 'issuer-key',
      policyId: 'policy-cid',
      pressCard: PRESS_CARD,
      issuerCard: issuerAddress,
      issuerPubkey: issuer.publicKey,
      maxAcceptances: 100,
      proposedFields: { tier: 'silver' },
    });

    const rpc = makeHappyPathRpc(issuerAddress);
    const cardVerifierForReview = createCardVerifier({ rpc, ipfs: fakeIpfs, appCertificationRoot: issuerAddress, loginServiceCertificationRoot: '5e'.repeat(32), trustedRoots: [issuerAddress] });

    const { transport, state } = makeCombinedTransport();
    const attestationObject = new TextEncoder().encode('device-attestation');
    const credentialId = new TextEncoder().encode('device-credential');
    const passkeyProvider = makeFakePasskeyProvider(attestationObject, credentialId);
    const storageProvider = makeFakeStorageProvider();
    const secureKeyProvider = makeFakeSecureKeyProvider();
    const walletAppCard = makeFakeWalletAppCard();
    const registerSubCard = makeFakeRegisterSubCard();
    const cardVerifierForDeviceSubCard = makeAlwaysTrustingCardVerifier();

    const result = await acceptOpenOfferForNewWallet({
      offer,
      chainVerification: { cardVerifier: cardVerifierForReview, rpc, policyAddress: POLICY_ADDRESS, pressAddress: PRESS_CARD },
      pressBaseUrl: PRESS_BASE_URL,
      passkeyProvider,
      storageProvider,
      transport,
      secureKeyProvider,
      walletAppCard,
      registerSubCard,
      cardVerifier: cardVerifierForDeviceSubCard,
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    });

    expect(result.approved).toBe(true);
    if (!result.approved) throw new Error('unreachable');

    // Claim was submitted to the offer's press, via the oblivious transport
    // (never a raw fetch — the only network primitive this function has
    // access to is `transport`).
    expect(state.openOfferClaims).toHaveLength(1);
    expect(state.openOfferClaims[0]!.baseUrl).toBe(PRESS_BASE_URL);
    const claimBody = state.openOfferClaims[0]!.body;
    expect((claimBody.claim_payload as { offer: unknown }).offer).toEqual(offer);
    expect(result.cardCid).toBe('card-cid-123');
    expect(result.scip.card_cid).toBe('card-cid-123');

    // The claim's recipient_signature verifies against the returned new card key.
    const recipientSig = base64UrlToBytes(claimBody.recipient_signature as string);
    expect(
      mlDsa44Verify(result.newCardPublicKey, canonicalize(claimBody.claim_payload), recipientSig)
    ).toBe(true);

    // The keyring now holds both the wallet's primary key and the new card's key.
    const account = state.accounts.get(result.walletSetup.cardHash)!;
    const devicePasskeyOutput = passkeyOutputFromPrf(attestationObject);
    const decryptionKey = unwrapDeviceWrapper(devicePasskeyOutput, account.serviceSecret, base64UrlToBytes(account.deviceWrapper!), { cardHash: result.walletSetup.cardHash, credentialId: base64UrlToBytes(account.deviceCredentialId!) });
    const storedBlob = storageProvider.store.get('keyring')!;
    const entries = decryptKeyring(storedBlob, decryptionKey);
    expect(entries).toHaveLength(2);
    expect(entries[0]!.cardAddress).toBe(result.walletSetup.cardHash);
    expect(entries[1]!.cardAddress).toBe(keccak256(result.newCardPublicKey));

    // Phase 3 step 11 / error table: the wallet service holds that keyring
    // (the copy recovery sees), stored before the claim was submitted, as a
    // keyring-only update replacing the keyring setup installed.
    expect(account.keyringId).toBe(keccak256(storedBlob));
    expect(result.walletSetup.keyringId).toBe(account.keyringId);
    const serviceEntries = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(account.keyringId)!), decryptionKey);
    expect(serviceEntries.map((e) => e.cardAddress)).toEqual([result.walletSetup.cardHash, keccak256(result.newCardPublicKey)]);
    const calls = (transport.request as ReturnType<typeof vi.fn>).mock.calls as Array<[ObliviousDestination, RequestOptions]>;
    const keyringPuts = calls
      .map(([, o], i) => ({ o, i }))
      .filter(({ o }) => o.method === 'PUT' && o.path === `/accounts/${result.walletSetup.cardHash}/keyring`);
    const claimAt = calls.findIndex(([d]) => d.kind === 'press');
    const cardPut = keyringPuts[keyringPuts.length - 1]!;
    expect(cardPut.i).toBeLessThan(claimAt);
    const cardPutBody = readJsonBody(cardPut.o);
    expect(cardPutBody.rotate_service_secret).toBe(false);
    expect(cardPutBody.device).toBeUndefined();
    expect(cardPut.o.headers?.['authorization']).toMatch(/^Bearer /);

    // Wallet setup itself completed normally (sub-card, backups, etc.).
    expect(result.walletSetup.subCardRegistered).toBe(true);
    expect(result.walletSetup.syncedPasskeyBackupId).toBeTruthy();
  });

  it('the wallet service refuses the card keyring: no claim, a WalletCreatedClaimFailedError naming the wallet, and the existing-wallet retry reuses the staged key', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const issuerAddress = keccak256(issuer.publicKey);
    const { offer } = await assembleAndSignOpenOffer({
      secureKeyProvider: {
        generateKey: vi.fn(async () => issuer.publicKey),
        sign: vi.fn(async (_id: string, message: Uint8Array) => mlDsa44Sign(issuer.secretKey, message)),
        getPublicKey: vi.fn(async () => issuer.publicKey),
        delete: vi.fn(),
      },
      issuerSigningKeyId: 'issuer-key',
      policyId: 'policy-cid',
      pressCard: PRESS_CARD,
      issuerCard: issuerAddress,
      issuerPubkey: issuer.publicKey,
      maxAcceptances: 100,
      proposedFields: {},
    });
    const rpc = makeHappyPathRpc(issuerAddress);
    const chainVerification = {
      cardVerifier: createCardVerifier({ rpc, ipfs: fakeIpfs, appCertificationRoot: issuerAddress, loginServiceCertificationRoot: '5e'.repeat(32), trustedRoots: [issuerAddress] }),
      rpc,
      policyAddress: POLICY_ADDRESS,
      pressAddress: PRESS_CARD,
    };
    const { transport, state } = makeCombinedTransport();
    // Keyring-only PUTs (the card's; setup's own PUT carries a device) fail.
    let refuse = true;
    const flaky: ObliviousProtocolTransport = {
      request: async (d, o) => {
        if (refuse && o.method === 'PUT' && o.path?.endsWith('/keyring') && readJsonBody(o).device === undefined) {
          return jsonResponse(503, { error: 'unavailable' });
        }
        return transport.request(d, o);
      },
    };
    const attestationObject = new TextEncoder().encode('device-attestation-flaky');
    const storageProvider = makeFakeStorageProvider();

    const err = await acceptOpenOfferForNewWallet({
      offer,
      chainVerification,
      pressBaseUrl: PRESS_BASE_URL,
      passkeyProvider: makeFakePasskeyProvider(attestationObject, new TextEncoder().encode('device-credential-flaky')),
      storageProvider,
      transport: flaky,
      secureKeyProvider: makeFakeSecureKeyProvider(),
      walletAppCard: makeFakeWalletAppCard(),
      registerSubCard: makeFakeRegisterSubCard(),
      cardVerifier: makeAlwaysTrustingCardVerifier(),
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WalletCreatedClaimFailedError);
    const cardHash = (err as WalletCreatedClaimFailedError).cardHash;
    expect(state.accounts.has(cardHash)).toBe(true);
    expect(state.openOfferClaims).toHaveLength(0);
    // Nothing was signed, so there is no claim to resubmit.
    expect((err as WalletCreatedClaimFailedError).claimSubmission).toBeUndefined();
    const staged = JSON.parse(new TextDecoder().decode(storageProvider.store.get('keyring' + PENDING_CARD_KEY_SUFFIX)!)) as { card_address: string };

    // Retry through the existing-wallet flow once the service is back.
    refuse = false;
    const account = state.accounts.get(cardHash)!;
    const decryptionKey = unwrapDeviceWrapper(passkeyOutputFromPrf(attestationObject), account.serviceSecret, base64UrlToBytes(account.deviceWrapper!), {
      cardHash,
      credentialId: base64UrlToBytes(account.deviceCredentialId!),
    });
    const retried = await acceptOpenOfferForExistingWallet({
      offer,
      chainVerification,
      pressBaseUrl: PRESS_BASE_URL,
      transport: flaky,
      storageProvider,
      decryptionKey,
      cardHash,
      sessionToken: 'session-token-1',
    });
    if (!retried.approved) throw new Error('rejected');
    expect(keccak256(retried.newCardPublicKey)).toBe(staged.card_address);
    expect(state.openOfferClaims).toHaveLength(1);
    const serviceEntries = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(state.accounts.get(cardHash)!.keyringId)!), decryptionKey);
    expect(serviceEntries.map((e) => e.cardAddress)).toEqual([cardHash, staged.card_address]);
  });

  it('the claim submission fails after signing: the error carries the signed claim (public data), resubmitClaim sends it unchanged, and an existing-wallet retry signs with the same key', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const issuerAddress = keccak256(issuer.publicKey);
    const { offer } = await assembleAndSignOpenOffer({
      secureKeyProvider: {
        generateKey: vi.fn(async () => issuer.publicKey),
        sign: vi.fn(async (_id: string, message: Uint8Array) => mlDsa44Sign(issuer.secretKey, message)),
        getPublicKey: vi.fn(async () => issuer.publicKey),
        delete: vi.fn(),
      },
      issuerSigningKeyId: 'issuer-key',
      policyId: 'policy-cid',
      pressCard: PRESS_CARD,
      issuerCard: issuerAddress,
      issuerPubkey: issuer.publicKey,
      maxAcceptances: 100,
      proposedFields: {},
    });
    const rpc = makeHappyPathRpc(issuerAddress);
    const chainVerification = {
      cardVerifier: createCardVerifier({ rpc, ipfs: fakeIpfs, appCertificationRoot: issuerAddress, loginServiceCertificationRoot: '5e'.repeat(32), trustedRoots: [issuerAddress] }),
      rpc,
      policyAddress: POLICY_ADDRESS,
      pressAddress: PRESS_CARD,
    };
    const { transport, state } = makeCombinedTransport();
    // The press is down for the first claim.
    const attempted: string[] = [];
    let pressDown = true;
    const flaky: ObliviousProtocolTransport = {
      request: async (d, o) => {
        if (d.kind === 'press' && o.path === '/api/open-offer/claim') {
          attempted.push(new TextDecoder().decode(o.body));
          if (pressDown) return jsonResponse(502, { error: 'bad gateway' });
        }
        return transport.request(d, o);
      },
    };
    const attestationObject = new TextEncoder().encode('device-attestation-press-down');
    const storageProvider = makeFakeStorageProvider();
    const err = await acceptOpenOfferForNewWallet({
      offer,
      chainVerification,
      pressBaseUrl: PRESS_BASE_URL,
      passkeyProvider: makeFakePasskeyProvider(attestationObject, new TextEncoder().encode('device-credential-press-down')),
      storageProvider,
      transport: flaky,
      secureKeyProvider: makeFakeSecureKeyProvider(),
      walletAppCard: makeFakeWalletAppCard(),
      registerSubCard: makeFakeRegisterSubCard(),
      cardVerifier: makeAlwaysTrustingCardVerifier(),
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WalletCreatedClaimFailedError);
    const failed = err as WalletCreatedClaimFailedError;
    expect(state.openOfferClaims).toHaveLength(0);
    expect(failed.pressBaseUrl).toBe(PRESS_BASE_URL);
    expect(failed.claimSubmission).toBeDefined();
    expect(failed.newCardPublicKey).toBeDefined();
    const claim = failed.claimSubmission!;
    expect(claim.claim_payload.recipient_pubkey).toBe(bytesToBase64Url(failed.newCardPublicKey!));
    expect(mlDsa44Verify(failed.newCardPublicKey!, canonicalize(claim.claim_payload), base64UrlToBytes(claim.recipient_signature))).toBe(true);
    // The key is already stored by the wallet service.
    const cardHash = failed.cardHash;
    const account = state.accounts.get(cardHash)!;
    const decryptionKey = unwrapDeviceWrapper(passkeyOutputFromPrf(attestationObject), account.serviceSecret, base64UrlToBytes(account.deviceWrapper!), {
      cardHash,
      credentialId: base64UrlToBytes(account.deviceCredentialId!),
    });
    const serviceEntries = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(account.keyringId)!), decryptionKey);
    expect(serviceEntries.map((e) => e.cardAddress)).toEqual([cardHash, keccak256(failed.newCardPublicKey!)]);

    // Resubmitting sends exactly the claim that was signed.
    pressDown = false;
    const resubmitted = await failed.resubmitClaim(flaky);
    expect(resubmitted.cardCid).toBeTruthy();
    expect(attempted).toHaveLength(2);
    expect(attempted[1]).toBe(attempted[0]);
    expect(state.openOfferClaims).toHaveLength(1);
    expect(state.openOfferClaims[0]!.body).toEqual(JSON.parse(JSON.stringify(claim)));

    // An existing-wallet acceptance of the same offer on this device signs with the same key, never a new one.
    const again = await acceptOpenOfferForExistingWallet({
      offer,
      chainVerification,
      pressBaseUrl: PRESS_BASE_URL,
      transport: flaky,
      storageProvider,
      decryptionKey,
      cardHash,
      sessionToken: 'session-token-1',
    });
    if (!again.approved) throw new Error('rejected');
    expect(again.newCardPublicKey).toEqual(failed.newCardPublicKey);
  });

  it('WalletCreatedClaimFailedError.resubmitClaim refuses when no claim was signed', async () => {
    const e = new WalletCreatedClaimFailedError('ab'.repeat(32), new Error('keyring refused'), PRESS_BASE_URL);
    expect(e.claimSubmission).toBeUndefined();
    await expect(e.resubmitClaim(makeCombinedTransport().transport)).rejects.toThrow(/no claim was signed/);
  });

  it('rejects the offer before any wallet setup or network side effect when verification fails', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const wrongIssuer = mlDsa44GenerateKeypair();
    const issuerAddress = keccak256(issuer.publicKey);

    const issuerSignerProvider: SecureKeyProvider = {
      generateKey: vi.fn(async () => issuer.publicKey),
      sign: vi.fn(async (_id: string, message: Uint8Array) => mlDsa44Sign(issuer.secretKey, message)),
      getPublicKey: vi.fn(async () => issuer.publicKey),
      delete: vi.fn(),
    };

    const { offer } = await assembleAndSignOpenOffer({
      secureKeyProvider: issuerSignerProvider,
      issuerSigningKeyId: 'issuer-key',
      policyId: 'policy-cid',
      pressCard: PRESS_CARD,
      // issuer_card deliberately does not match issuer_pubkey's derived address.
      issuerCard: keccak256(wrongIssuer.publicKey),
      issuerPubkey: issuer.publicKey,
      maxAcceptances: 100,
      proposedFields: {},
    });

    const rpc = makeHappyPathRpc(issuerAddress);
    const cardVerifierForReview = createCardVerifier({ rpc, ipfs: fakeIpfs, appCertificationRoot: issuerAddress, loginServiceCertificationRoot: '5e'.repeat(32), trustedRoots: [issuerAddress] });
    const { transport, state } = makeCombinedTransport();

    const result = await acceptOpenOfferForNewWallet({
      offer,
      chainVerification: { cardVerifier: cardVerifierForReview, rpc, policyAddress: POLICY_ADDRESS, pressAddress: PRESS_CARD },
      pressBaseUrl: PRESS_BASE_URL,
      passkeyProvider: makeFakePasskeyProvider(new TextEncoder().encode('x'), new TextEncoder().encode('y')),
      storageProvider: makeFakeStorageProvider(),
      transport,
      secureKeyProvider: makeFakeSecureKeyProvider(),
      walletAppCard: makeFakeWalletAppCard(),
      registerSubCard: makeFakeRegisterSubCard(),
      cardVerifier: makeAlwaysTrustingCardVerifier(),
      capabilities: CAPABILITIES,
      notificationChannels: NOTIFICATION_CHANNELS,
    });

    expect(result.approved).toBe(false);
    if (result.approved) throw new Error('unreachable');
    expect(result.code).toBe('issuer_binding_mismatch');

    // No wallet-service or press call was ever made.
    expect(state.accounts.size).toBe(0);
    expect(state.openOfferClaims).toHaveLength(0);
  });
});

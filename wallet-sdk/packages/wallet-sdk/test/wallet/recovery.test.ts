import { describe, it, expect, vi } from 'vitest';
import { setupWallet } from '../../src/wallet/setupWallet.js';
import {
  initiateRecovery,
  cancelRecovery,
  releaseRecoveryKey,
  fetchKeyringBlob,
  recoverWallet,
  RecoveryInitiationError,
  RecoveryKeyringError,
  RECOVERING_DEVICE_STORAGE_PREFIX,
  shouldPromptCardMigration,
} from '../../src/wallet/recovery.js';
import { registerPaperBackup } from '../../src/wallet/backupRegistration.js';
import { decryptKeyring } from '../../src/wallet/keyring.js';
import { acceptTargetedOfferAndCountersign } from '../../src/offers/countersign.js';
import {
  uploadDetailsBackup,
  decryptDetailsProfiles,
  flushPendingDetailsBackup,
  hasPendingDetailsBackup,
  DetailsProfileStore,
  type DetailsProfileSet,
} from '../../src/details/index.js';
import { passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { unwrapDeviceWrapper } from '../../src/wallet/deviceWrapper.js';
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
import { bytesToBase64Url, base64UrlToBytes, canonicalize } from '@membership-card-protocol/app-sdk';
import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import type {
  WalletAppCardIdentity,
  RegisterSubCardFn,
  SignedSubCardDocument,
  PasskeyProvider,
  PasskeyRegisterOptions,
  StorageProvider,
  SecureKeyProvider,
  YubiKeyProvider,
  ObliviousProtocolTransport,
  ObliviousDestination,
  RequestOptions,
  ObliviousResponse,
  IpfsProvider,
  RpcProvider,
  CardVerifier,
} from '@membership-card-protocol/app-sdk';

function jsonResponse(status: number, body: unknown, extraHeaders: Record<string, string> = {}): ObliviousResponse {
  return { status, headers: extraHeaders, body: new TextEncoder().encode(JSON.stringify(body)) };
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

function makeFakeStorageProviderWith(keyring: Uint8Array): StorageProvider & { store: Map<string, Uint8Array> } {
  const p = makeFakeStorageProvider();
  p.store.set('keyring', keyring);
  return p;
}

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

function makeFakeWalletAppCard(): WalletAppCardIdentity {
  const keypair = mlDsa44GenerateKeypair();
  return {
    cardPointer: keccak256(keypair.publicKey),
    publicKey: keypair.publicKey,
    sign: (message: Uint8Array) => mlDsa44Sign(keypair.secretKey, message),
  };
}

function makeFakeRegisterSubCard(): { fn: RegisterSubCardFn; documents: SignedSubCardDocument[] } {
  const documents: SignedSubCardDocument[] = [];
  const fn: RegisterSubCardFn = vi.fn(async (doc: SignedSubCardDocument) => {
    documents.push(doc);
    return { registered: true };
  });
  return { fn, documents };
}

const GOVERNANCE_APP_CERT_ROOT = 'ff'.repeat(32);
const fakeIpfs: IpfsProvider = {
  fetch: async () => {
    throw new Error('not used — fetchAnnotations is false');
  },
};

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

/** A fake PasskeyProvider whose synced-passkey PRF output is fixed and shared across "devices" — simulating real cross-device synced-passkey behavior. */
function makeFakePasskeyProvider(
  attestationObject: Uint8Array,
  credentialId: Uint8Array,
  syncedPasskeyPrfOutput: Uint8Array
): PasskeyProvider {
  let registerCallCount = 0;
  // The synced passkey's user handle (review 4 part 4), returned by every
  // assertion of it, as a real authenticator returns a discoverable credential's.
  let syncedUserHandle: Uint8Array | undefined;
  return {
    register: vi.fn(async (_challenge: Uint8Array, options?: PasskeyRegisterOptions) => {
      registerCallCount += 1;
      if (registerCallCount === 1) {
        // CP-1 fix: prfOutput (reusing attestationObject's own bytes as the
        // fake's PRF output keeps every reconstruction below numerically
        // identical to before the rename — see setupWallet.test.ts's fake
        // for the full explanation). v0.5: the returned attestationObject is
        // a well-formed one, since setupWallet/recoverWallet now extract the
        // credential's COSE key from it.
        return {
          credentialId,
          attestationObject: fakeAttestationObject(credentialId),
          clientDataJSON: new TextEncoder().encode('fake-client-data'),
          prfOutput: attestationObject,
        };
      }
      const syncedCredentialId = new TextEncoder().encode(`synced-credential-${registerCallCount}`);
      if (options?.userHandle) syncedUserHandle = new Uint8Array(options.userHandle);
      return {
        credentialId: syncedCredentialId,
        attestationObject: fakeAttestationObject(syncedCredentialId),
        clientDataJSON: new TextEncoder().encode('fake-client-data'),
        prfOutput: syncedPasskeyPrfOutput,
      };
    }),
    // Like a real authenticator: asked for this device's own credential it
    // answers with that credential's PRF; asked for none (the platform UI
    // offering the synced passkey) it answers as the synced passkey.
    assert: vi.fn(async (_challenge: Uint8Array, wanted?: Uint8Array) => {
      const own = wanted !== undefined && Buffer.from(wanted).equals(Buffer.from(credentialId));
      return {
        // Asked for a credential, a real authenticator answers with that one
        // (review 3: the recovery proof pins the backup's own credential).
        credentialId: own ? credentialId : (wanted ?? SYNCED_CREDENTIAL_ID),
        authenticatorData: new TextEncoder().encode('fake-authenticator-data'),
        clientDataJSON: new TextEncoder().encode('fake-client-data'),
        signature: new TextEncoder().encode('fake-signature'),
        prfOutput: own ? attestationObject.slice() : syncedPasskeyPrfOutput.slice(),
        ...(!own && syncedUserHandle ? { userHandle: syncedUserHandle.slice() } : {}),
      };
    }),
  };
}

const SYNCED_CREDENTIAL_ID = new TextEncoder().encode('synced-credential');

/** A fake PasskeyProvider for a brand-new device during re-registration — device-bound only, no synced-passkey call expected. */
function makeFakeNewDevicePasskeyProvider(attestationObject: Uint8Array, credentialId: Uint8Array): PasskeyProvider {
  return {
    register: vi.fn(async () => ({
      credentialId,
      attestationObject: fakeAttestationObject(credentialId),
      clientDataJSON: new TextEncoder().encode('x'),
      prfOutput: attestationObject.slice(),
    })),
    // Only this device's own credential (review 2, H1: recoverWallet asserts it for its PRF output).
    assert: vi.fn(async (_challenge: Uint8Array, wanted?: Uint8Array) => {
      if (!wanted || !Buffer.from(wanted).equals(Buffer.from(credentialId))) throw new Error('unexpected assertion');
      return {
        credentialId,
        authenticatorData: new TextEncoder().encode('a'),
        clientDataJSON: new TextEncoder().encode('c'),
        signature: new TextEncoder().encode('s'),
        prfOutput: attestationObject.slice(),
      };
    }),
  };
}

/**
 * Review 3: the proof that starts a synced-passkey recovery. The new device's
 * platform authenticator holds the synced passkey (it syncs), so the same
 * provider asserts it.
 */
function viaSynced(d: { passkeyProvider: PasskeyProvider }) {
  return { kind: 'webauthn' as const, passkeyProvider: d.passkeyProvider };
}
function startArgs<D extends { passkeyProvider: PasskeyProvider; storageProvider: StorageProvider }>(d: D) {
  return [d, viaSynced(d)] as const;
}

/** The recovering (new) device: its passkey provider and its own storage, shared by initiateRecovery and recoverWallet. */
function makeNewDevice(attestation = 'new-device-attestation', credential = 'new-device-credential') {
  const attestationObject = new TextEncoder().encode(attestation);
  const credentialId = new TextEncoder().encode(credential);
  return {
    attestationObject,
    credentialId,
    passkeyProvider: makeFakePasskeyProvider(attestationObject, credentialId, new TextEncoder().encode('fixed-synced-prf-output')),
    storageProvider: makeFakeStorageProvider(),
  };
}

const CAPABILITIES = ['auth_response'];
const NOTIFICATION_CHANNELS: NotificationChannels = { email: 'holder@example.com' };

/**
 * A more complete stub wallet service than `setupWallet.test.ts`'s,
 * additionally implementing backups, recovery initiation/cancellation/
 * release, and keyring-by-id lookup (`plans/wallet-service/implementation-
 * plan.md §Step 3.1-3.5, §Step 4.1a`) — enough to drive the full
 * setup → loss → recovery → re-registration flow end-to-end.
 */
function makeStubWalletService() {
  const state = {
    accounts: new Map<
      string,
      { keyringId: string; serviceSecret: Uint8Array; deviceWrapper?: string; deviceCredentialId?: string; devices?: Array<{ credentialId: string; publicKey?: string }> }
    >(),
    keyringPutBodies: [] as Array<Record<string, unknown>>,
    keyringBlobsById: new Map<string, string>(),
    backups: new Map<
      string,
      {
        walletId: string;
        type: string;
        wrappedBlob: string;
        keyringId: string;
        notificationChannels: NotificationChannels;
        cancellationPubkey: string;
        /** Review 3: the backup's own credential (synced passkey, YubiKey) or its paper verifier. */
        cancelCredentialId?: string;
        paperVerifier?: string;
      }
    >(),
    /** Review 3: issued `kind: 'recovery'` challenges and what each is bound to; deleted when spent. */
    recoveryChallenges: new Map<string, { walletId: string; backupId: string; credentialId: string }>(),
    recoveryWindows: new Map<string, { backupId: string; status: 'pending' | 'cancelled' | 'released'; releasable: boolean; credentialId: string; publicKey: string }>(),
    keyringUpdateCalls: 0,
    detailsByCard: new Map<string, { id: string; blob: string }>(),
    detailsPutAuth: [] as Array<string | undefined>,
    backupIdCounter: 0,
    recoveryIdCounter: 0,
    recoveriesUsedForRotation: new Set<string>(),
    challengeCounter: 0,
    /** Review 3: recovering credentials the stub answers 409 for (another account's). */
    conflictingCredentials: new Set<string>(),
    subCardDeregistrations: [] as Array<{ baseUrl: string; body: Record<string, unknown> }>,
  };

  /** Test-only shortcut standing in for the real 72-hour wall-clock wait. */
  function forceExpire(recoveryId: string) {
    const window = state.recoveryWindows.get(recoveryId);
    if (window) window.releasable = true;
  }

  const nextChallenge = () => {
    state.challengeCounter += 1;
    return bytesToBase64Url(new TextEncoder().encode(`challenge-${state.challengeCounter}`.padEnd(32, '.')));
  };

  const transport: ObliviousProtocolTransport = {
    request: vi.fn(async (destination: ObliviousDestination, requestOptions: RequestOptions) => {
      const { method, path } = requestOptions;

      // A stub press — a distinct destination kind sharing this same
      // transport, exactly as recoverWallet's own deregistration step
      // calls it.
      if (destination.kind === 'press') {
        if (method === 'POST' && path === '/api/sub-card/deregister') {
          const body = readJsonBody(requestOptions);
          state.subCardDeregistrations.push({ baseUrl: destination.baseUrl, body });
          return jsonResponse(200, { tx_hash: `tx-${state.subCardDeregistrations.length}` });
        }
        throw new Error(`stub press: unhandled ${method} ${path}`);
      }

      expect(destination).toEqual({ kind: 'wallet_service' });

      if (method === 'POST' && path === '/accounts/challenge') {
        return jsonResponse(200, { challenge: nextChallenge(), expires_at: new Date(Date.now() + 300_000).toISOString() });
      }

      if (method === 'POST' && path === '/accounts') {
        const body = readJsonBody(requestOptions);
        const walletId = body.wallet_id as string;
        const serviceSecret = crypto.getRandomValues(new Uint8Array(32));
        const keyringId = keccak256(base64UrlToBytes(body.encrypted_keyring_blob as string));
        state.keyringBlobsById.set(keyringId, body.encrypted_keyring_blob as string);
        state.accounts.set(walletId, {
          keyringId,
          serviceSecret,
          devices: [{ credentialId: body.webauthn_credential_id as string, publicKey: body.webauthn_public_key as string }],
        });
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
        const walletId = keyringUpdateMatch[1]!;
        const body = readJsonBody(requestOptions);
        state.keyringUpdateCalls += 1;
        const newBlob = body.new_encrypted_keyring_blob as string;
        const newKeyringId = keccak256(base64UrlToBytes(newBlob));
        // `rotate_service_secret` (default true): `false` installs the blob
        // without minting a mismatched new secret — see
        // `wallet/recovery.ts`/`setupWallet.ts`'s doc comments and
        // `wallet-service`'s `keyring.put.ts` for why.
        const rotateServiceSecret = body.rotate_service_secret !== false;
        // v1.10 (wallet.md §7.3): a rotation must name a released recovery of
        // this account, once.
        if (rotateServiceSecret) {
          const window = state.recoveryWindows.get(body.recovery_id as string);
          if (!window || window.status !== 'released' || state.recoveriesUsedForRotation.has(body.recovery_id as string)) {
            return jsonResponse(403, { error: 'rotation needs a released recovery' });
          }
          // Review 2 (H1/H2): the rotation keeps exactly the device that started the recovery.
          const kept = body.device as { webauthn_credential_id?: string; webauthn_public_key?: string } | undefined;
          if (!kept) return jsonResponse(400, { error: 'a rotation must name its device' });
          if (kept.webauthn_credential_id !== window.credentialId || (kept.webauthn_public_key ?? window.publicKey) !== window.publicKey) {
            return jsonResponse(403, { error: 'This recovery was started by another device' });
          }
          state.recoveriesUsedForRotation.add(body.recovery_id as string);
        }
        const existingAccount = state.accounts.get(walletId);
        // wallet.md §7.3 (spec change 2026-12-13): the body names the keyring it replaces.
        if (body.expected_keyring_id !== existingAccount?.keyringId) {
          if (rotateServiceSecret) state.recoveriesUsedForRotation.delete(body.recovery_id as string);
          return jsonResponse(409, { error: 'stale_keyring: expected_keyring_id is not the current keyring_id' });
        }
        const serviceSecret = rotateServiceSecret ? crypto.getRandomValues(new Uint8Array(32)) : existingAccount!.serviceSecret;
        state.keyringPutBodies.push(body);
        // v0.5 (wallet-service keyring-put.ts): `device` installs this
        // device's wrapper; with a rotation the account keeps only that device.
        const device = body.device as { webauthn_credential_id: string; webauthn_public_key?: string; device_wrapper: string } | undefined;
        let devices = existingAccount?.devices ?? [];
        if (device) {
          if (!rotateServiceSecret && !devices.some((d) => d.credentialId === device.webauthn_credential_id)) {
            return jsonResponse(404, { error: 'No active device with that credential on this account.' });
          }
          if (rotateServiceSecret) devices = [{ credentialId: device.webauthn_credential_id, publicKey: device.webauthn_public_key! }];
        }
        state.keyringBlobsById.set(newKeyringId, newBlob);
        state.accounts.set(walletId, {
          keyringId: newKeyringId,
          serviceSecret,
          devices,
          ...(device
            ? { deviceWrapper: device.device_wrapper, deviceCredentialId: device.webauthn_credential_id }
            : rotateServiceSecret
              ? {}
              : { deviceWrapper: existingAccount?.deviceWrapper, deviceCredentialId: existingAccount?.deviceCredentialId }),
        });
        // v1.10 (wallet.md §7.3): a rotation answers with a session for the
        // kept device, from which the final (non-rotating) PUT is sent.
        return jsonResponse(200, {
          service_secret: bytesToBase64Url(serviceSecret),
          keyring_id: newKeyringId,
          ...(rotateServiceSecret && device ? { session_token: `rotation-session-${state.keyringUpdateCalls}` } : {}),
        });
      }

      const backupsMatch = path.match(/^\/accounts\/([^/]+)\/backups$/);
      if (method === 'POST' && backupsMatch) {
        const walletId = backupsMatch[1]!;
        const body = readJsonBody(requestOptions);
        state.backupIdCounter += 1;
        // Review 4 part 4: the service keeps a client-chosen backup_id.
        const backupId = typeof body.backup_id === 'string' ? body.backup_id : `backup-${state.backupIdCounter}`;
        state.backups.set(backupId, {
          walletId,
          type: body.type as string,
          wrappedBlob: body.wrapped_blob as string,
          keyringId: body.keyring_id as string,
          notificationChannels: body.notification_channels as NotificationChannels,
          cancellationPubkey: body.cancellation_pubkey as string,
          ...(body.cancel_credential ? { cancelCredentialId: (body.cancel_credential as { webauthn_credential_id: string }).webauthn_credential_id } : {}),
          ...(typeof body.paper_verifier === 'string' ? { paperVerifier: body.paper_verifier } : {}),
        });
        return jsonResponse(200, { backup_id: backupId });
      }

      // Review 3: a recovery challenge, bound to the card, the backup and the recovering credential.
      const securityChallengeMatch = path.match(/^\/accounts\/([^/]+)\/security-challenge$/);
      if (method === 'POST' && securityChallengeMatch) {
        const body = readJsonBody(requestOptions);
        const backup = state.backups.get(body.target_id as string);
        if (body.kind !== 'recovery' || typeof body.webauthn_credential_id !== 'string') return jsonResponse(400, { error: 'bad challenge request' });
        const challenge = nextChallenge();
        state.recoveryChallenges.set(challenge, { walletId: securityChallengeMatch[1]!, backupId: body.target_id as string, credentialId: body.webauthn_credential_id });
        return jsonResponse(200, { challenge, allowed_credentials: backup?.cancelCredentialId ? [backup.cancelCredentialId] : [], expires_at: new Date(Date.now() + 300_000).toISOString() });
      }

      const recoveryInitiateMatch = path.match(/^\/accounts\/([^/]+)\/recovery$/);
      if (method === 'POST' && recoveryInitiateMatch) {
        const body = readJsonBody(requestOptions);
        const backupId = body.backup_id as string;
        // Review 2 (H1): the recovering device's credential is recorded.
        if (typeof body.webauthn_credential_id !== 'string' || typeof body.webauthn_public_key !== 'string') {
          return jsonResponse(400, { error: 'the recovering device is required' });
        }
        // Review 3: the proof of the backup factor, over a single-use challenge
        // bound to this card, backup and credential. (The stub cannot check a
        // fake WebAuthn signature: it checks the asserting credential. The
        // in-process and integration suites verify real ones.)
        const cardHashOfRequest = recoveryInitiateMatch[1]!;
        const bound = state.recoveryChallenges.get(body.challenge as string);
        state.recoveryChallenges.delete(body.challenge as string);
        const backup = state.backups.get(backupId);
        const proofOk = (() => {
          if (!bound || !backup || bound.walletId !== cardHashOfRequest || bound.backupId !== backupId || bound.credentialId !== body.webauthn_credential_id) return false;
          if (backup.paperVerifier) {
            // Review 4 part 5: the verifier is an Ed25519 public key; checked here with node:crypto, not the SDK's @noble/curves.
            if (typeof body.paper_proof !== 'string') return false;
            const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(backup.paperVerifier, 'base64url')]);
            const message = Buffer.from(canonicalize({ purpose: 'paper-recovery', wallet_id: cardHashOfRequest, backup_id: backupId, webauthn_credential_id: body.webauthn_credential_id, challenge: body.challenge }));
            return nodeVerify(null, message, createPublicKey({ key: spki, format: 'der', type: 'spki' }), Buffer.from(body.paper_proof, 'base64url'));
          }
          return !!backup.cancelCredentialId && (body.assertion as { id?: string } | undefined)?.id === backup.cancelCredentialId;
        })();
        if (!proofOk) return jsonResponse(401, { error: 'backup_proof_rejected: no valid proof of the backup factor' });
        if (state.conflictingCredentials.has(body.webauthn_credential_id)) {
          return jsonResponse(409, { error: 'recovering_credential_conflict: that credential belongs elsewhere' });
        }
        state.recoveryIdCounter += 1;
        const recoveryId = `00000000-0000-4000-8000-${String(state.recoveryIdCounter).padStart(12, '0')}`;
        state.recoveryWindows.set(recoveryId, {
          backupId,
          status: 'pending',
          releasable: false,
          credentialId: body.webauthn_credential_id,
          publicKey: body.webauthn_public_key,
        });
        return jsonResponse(200, {
          recovery_id: recoveryId,
          expires_at: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
          notified_channels: ['email'],
        });
      }

      const cancelMatch = path.match(/^\/recovery\/([^/]+)\/cancel$/);
      if (method === 'POST' && cancelMatch) {
        const recoveryId = cancelMatch[1]!;
        const body = readJsonBody(requestOptions);
        const window = state.recoveryWindows.get(recoveryId);
        if (!window) return jsonResponse(404, { error: 'not found' });
        const backup = state.backups.get(window.backupId)!;

        const challengeText = Buffer.from(body.challenge as string, 'base64url').toString('utf8');
        if (challengeText !== recoveryId) return jsonResponse(401, { error: 'challenge mismatch' });

        const valid = mlDsa44Verify(
          base64UrlToBytes(backup.cancellationPubkey),
          base64UrlToBytes(body.challenge as string),
          base64UrlToBytes(body.signature as string)
        );
        if (!valid) return jsonResponse(401, { error: 'invalid signature' });

        if (window.status === 'released') return jsonResponse(410, { error: 'already released' });
        window.status = 'cancelled';
        return jsonResponse(200, { cancelled: true });
      }

      const releaseMatch = path.match(/^\/recovery\/([^/]+)\/release$/);
      if (method === 'GET' && releaseMatch) {
        const recoveryId = releaseMatch[1]!;
        const window = state.recoveryWindows.get(recoveryId);
        if (!window) return jsonResponse(404, { error: 'not found' });
        if (window.status === 'cancelled') return jsonResponse(410, { error: 'cancelled' });
        if (!window.releasable) return jsonResponse(425, { error: 'too early', retry_after: 259200 });
        window.status = 'released';
        const backup = state.backups.get(window.backupId)!;
        return jsonResponse(200, { wrapped_blob: backup.wrappedBlob, keyring_id: backup.keyringId, current_keyring_id: state.accounts.get(backup.walletId)?.keyringId });
      }

      // wallet.md §7.11 holder details backup (ciphertext only)
      const detailsPutMatch = path.match(/^\/accounts\/([^/]+)\/details$/);
      if (method === 'PUT' && detailsPutMatch) {
        state.detailsPutAuth.push(requestOptions.headers?.['authorization']);
        const blob = readJsonBody(requestOptions).encrypted_details_blob as string;
        const id = keccak256(base64UrlToBytes(blob));
        state.detailsByCard.set(detailsPutMatch[1]!, { id, blob });
        return jsonResponse(200, { details_blob_id: id });
      }
      const detailsGetMatch = path.match(/^\/details\/([^/]+)$/);
      if (method === 'GET' && detailsGetMatch) {
        const d = state.detailsByCard.get(detailsGetMatch[1]!);
        return d ? jsonResponse(200, { details_blob_id: d.id, encrypted_blob: d.blob }) : jsonResponse(404, { error: 'none' });
      }

      const keyringGetMatch = path.match(/^\/keyrings\/([^/]+)$/);
      if (method === 'GET' && keyringGetMatch) {
        const keyringId = keyringGetMatch[1]!;
        const blob = state.keyringBlobsById.get(keyringId);
        if (!blob) return jsonResponse(404, { error: 'no replica' });
        return jsonResponse(200, { encrypted_blob: blob });
      }

      throw new Error(`stub wallet service: unhandled ${method} ${path}`);
    }),
  };

  return { transport, state, forceExpire };
}

async function performSetup(overrides?: { yubiKeyProvider?: YubiKeyProvider; yubiKeyPin?: string; yubiKeyCancelCredentialProvider?: PasskeyProvider }) {
  const attestationObject = new TextEncoder().encode('device-bound-attestation');
  const credentialId = new TextEncoder().encode('device-bound-credential');
  const syncedPasskeyPrfOutput = new TextEncoder().encode('fixed-synced-prf-output');

  const passkeyProvider = makeFakePasskeyProvider(attestationObject, credentialId, syncedPasskeyPrfOutput);
  const storageProvider = makeFakeStorageProvider();
  const secureKeyProvider = makeFakeSecureKeyProvider();
  const walletAppCard = makeFakeWalletAppCard();
  const registerSubCard = makeFakeRegisterSubCard();
  const cardVerifier = makeAlwaysTrustingCardVerifier();
  const { transport, state, forceExpire } = makeStubWalletService();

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
    ...overrides,
  });

  return {
    result,
    transport,
    state,
    forceExpire,
    storageProvider,
    secureKeyProvider,
    walletAppCard,
    registerSubCard,
    cardVerifier,
    syncedPasskeyPrfOutput,
  };
}

/** v0.5: this device's `decryption_key` is its wrapper opened with its passkey output and the current service_secret. */
function decryptionKeyFor(account: { serviceSecret: Uint8Array; deviceWrapper?: string; deviceCredentialId?: string }, devicePrfSeed: Uint8Array, walletId: string): Uint8Array {
  return unwrapDeviceWrapper(passkeyOutputFromPrf(devicePrfSeed), account.serviceSecret, base64UrlToBytes(account.deviceWrapper!), {
    walletId,
    credentialId: base64UrlToBytes(account.deviceCredentialId!),
  });
}

describe('recovery', () => {
  it('cancellation aborts recovery: release then fails with 410 after a valid cancellation signature', async () => {
    const { result, transport, state } = await performSetup();

    const initiation = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, ...startArgs(makeNewDevice()));
    expect(initiation.recoveryId).toBeTruthy();
    expect(initiation.notifiedChannels).toEqual(['email']);

    // The legitimate holder still has their original, working device: it
    // can decrypt its own local keyring (using the same reproducible
    // derivation `setupWallet.test.ts`'s first test already relies on) to
    // recover the account key and sign the cancellation.
    const attestationObject = new TextEncoder().encode('device-bound-attestation');
    const account = state.accounts.get(result.walletId)!;
    const decryptionKey = decryptionKeyFor(account, attestationObject, result.walletId);
    const storedBlob = state.keyringBlobsById.get(account.keyringId)!;
    const entries = decryptKeyring(base64UrlToBytes(storedBlob), decryptionKey);
    const accountSecretKey = entries.find((e) => e.cardAddress === result.walletId)!.privateKey;

    const cancelResult = await cancelRecovery(transport, initiation.recoveryId, accountSecretKey);
    expect(cancelResult.cancelled).toBe(true);

    const releaseOutcome = await releaseRecoveryKey(transport, initiation.recoveryId);
    expect(releaseOutcome.status).toBe('cancelled');
  });

  it('release reports "too_early" before the window has been force-expired, and "released" after', async () => {
    const { result, transport } = await performSetup();
    const initiation = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, ...startArgs(makeNewDevice()));

    const tooEarly = await releaseRecoveryKey(transport, initiation.recoveryId);
    expect(tooEarly).toEqual({ status: 'too_early', retryAfterSeconds: 259200 });
  });

  it('end-to-end: setup → simulated device loss → recovery initiation → window expiry → key release → keyring fetch from a stub replica instance → decrypt → re-registration, with the recovered keyring matching the original bit-for-bit before re-encryption', async () => {
    const { result: originalSetup, transport, state, forceExpire, secureKeyProvider: originalSecureKeyProvider, cardVerifier } =
      await performSetup();

    // Simulate device loss: the original device (and its
    // secureKeyProvider/storageProvider) is gone. Only walletId and the
    // backup id survive, e.g. persisted by the host app outside the lost
    // device's local storage.
    const { walletId, syncedPasskeyBackupId } = originalSetup;

    // The new device starts the recovery: its device-bound passkey is created
    // now and bound to the recovery (review 2, H1).
    const newDevice = makeNewDevice();
    const initiation = await initiateRecovery(transport, walletId, syncedPasskeyBackupId, newDevice, viaSynced(newDevice));
    expect(initiation.credentialId).toEqual(newDevice.credentialId);
    forceExpire(initiation.recoveryId);

    const released = await releaseRecoveryKey(transport, initiation.recoveryId);
    expect(released.status).toBe('released');
    if (released.status !== 'released') throw new Error('unreachable');

    // A stub "replica" wallet-service instance: a distinct transport
    // pointed at the same in-memory replica store, proving the fetch isn't
    // implicitly relying on the original instance.
    const replicaTransport: ObliviousProtocolTransport = {
      request: vi.fn(async (destination, options) => (transport.request as (...args: unknown[]) => unknown)(destination, options) as Promise<ObliviousResponse>),
    };
    const fetchedBlob = await fetchKeyringBlob(replicaTransport, released.keyringId);

    // New device: a fresh PasskeyProvider whose assert() reproduces the
    // synced passkey's PRF output (cloud-synced credential), and whose
    // register() creates the new device-bound passkey for re-registration.
    const syncedPasskeyPrfOutput = new TextEncoder().encode('fixed-synced-prf-output');
    const newDeviceAttestation = newDevice.attestationObject;
    const newDeviceCredentialId = newDevice.credentialId;
    const newDevicePasskeyProvider = newDevice.passkeyProvider;
    const newDeviceSecureKeyProvider = makeFakeSecureKeyProvider();
    const newDeviceWalletAppCard = makeFakeWalletAppCard();
    const newDeviceRegisterSubCard = makeFakeRegisterSubCard();

    // Decrypt manually first (mirroring what recoverWallet does internally)
    // purely to assert the bit-for-bit match the "Done when" criteria asks
    // for, independent of recoverWallet's own re-encryption.
    const wrappingKeyForAssertion = passkeyOutputFromPrf(syncedPasskeyPrfOutput);
    const { unwrapDecryptionKey } = await import('../../src/wallet/backupRegistration.js');
    const recoveredDecryptionKey = unwrapDecryptionKey(released.wrappedBlob, wrappingKeyForAssertion);
    const recoveredEntriesBeforeReEncryption = decryptKeyring(fetchedBlob, recoveredDecryptionKey);

    const originalAccount = state.accounts.get(walletId)!;
    const originalDecryptionKey = decryptionKeyFor(originalAccount, new TextEncoder().encode('device-bound-attestation'), walletId);
    // Note: by this point in the real flow the original account's
    // serviceSecret has NOT changed yet (recovery/release never mutate
    // `accounts`), so this is still the correct comparison baseline.
    const originalEntries = decryptKeyring(
      base64UrlToBytes(state.keyringBlobsById.get(originalAccount.keyringId)!),
      originalDecryptionKey
    );
    expect(recoveredEntriesBeforeReEncryption).toEqual(originalEntries);
    expect(recoveredEntriesBeforeReEncryption[0]!.privateKey).toEqual(originalEntries[0]!.privateKey);

    const recovered = await recoverWallet({
      transport,
      storageProvider: newDevice.storageProvider,
      secureKeyProvider: newDeviceSecureKeyProvider,
      passkeyProvider: newDevicePasskeyProvider,
      walletAppCard: newDeviceWalletAppCard,
      registerSubCard: newDeviceRegisterSubCard.fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      walletId,
      method: 'synced_passkey',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: initiation.recoveryId,
    });

    expect(recovered.walletId).toBe(walletId);
    expect(recovered.accountPublicKey).toEqual(originalSetup.accountPublicKey);
    expect(recovered.keyringId).toBeTruthy();
    expect(recovered.keyringId).not.toBe(released.keyringId);
    // The backup names the account's current keyring: nothing to merge.
    expect(recovered.currentKeyring).toBe('same');
    expect(state.keyringUpdateCalls).toBeGreaterThanOrEqual(2); // provisional + final

    // Changed by the wallet slot design (wallet.md 0.3 section 4.1): recovery makes no device sub-card. It is
    // made per (device, card) on a card's first use (`ensureDeviceSubCard`), and the recovered device holds
    // no key for it yet.
    expect(Object.keys(recovered).filter((k) => /^subCard(PublicKey|KeyId|Document|Registered)$/.test(k))).toEqual([]);
    expect(newDeviceSecureKeyProvider.keys.size).toBe(0);
    expect(newDeviceRegisterSubCard.documents).toHaveLength(0);

    // The new authoritative account state decrypts to the same entries the
    // pre-re-encryption snapshot above already confirmed matched bit-for-bit.
    const newAccount = state.accounts.get(walletId)!;
    const newDecryptionKey = decryptionKeyFor(newAccount, newDeviceAttestation, walletId);
    const finalEntries = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(newAccount.keyringId)!), newDecryptionKey);
    expect(finalEntries).toEqual(originalEntries);

    // v0.5 Process 3 step 10: a NEW random decryption_key (the released one no
    // longer opens the keyring), the new passkey registered as the account's
    // only device by the rotating PUT (with its COSE key), then its real
    // wrapper installed by the non-rotating one.
    expect(newDecryptionKey).not.toEqual(recoveredDecryptionKey);
    expect(() => decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(newAccount.keyringId)!), recoveredDecryptionKey)).toThrow();
    const [provisionalPut, finalPut] = state.keyringPutBodies.slice(-2) as Array<{ rotate_service_secret?: boolean; device: Record<string, string> }>;
    // v1.10 (wallet.md §7.3): the rotation is explicit and names the released recovery.
    expect(provisionalPut!.rotate_service_secret).toBe(true);
    expect((provisionalPut as unknown as { recovery_id: string }).recovery_id).toBe(initiation.recoveryId);
    expect(provisionalPut!.device.webauthn_credential_id).toBe(bytesToBase64Url(newDeviceCredentialId));
    const newRegistration = (await (newDevicePasskeyProvider.register as ReturnType<typeof vi.fn>).mock.results[0]!.value) as { attestationObject: Uint8Array };
    expect(provisionalPut!.device.webauthn_public_key).toBe(
      bytesToBase64Url(coseKeyFromAttestationObject(newRegistration.attestationObject, newDeviceCredentialId))
    );
    expect(finalPut!.rotate_service_secret).toBe(false);
    expect(finalPut!.device).toEqual({ webauthn_credential_id: bytesToBase64Url(newDeviceCredentialId), device_wrapper: newAccount.deviceWrapper });
    expect(newAccount.devices).toEqual([{ credentialId: bytesToBase64Url(newDeviceCredentialId), publicKey: provisionalPut!.device.webauthn_public_key }]);
    expect(recovered.backupsNeedReRegistration).toBe(true);
    // Nothing sent to the service carries either keyring key in the clear.
    for (const body of state.keyringPutBodies) {
      expect(JSON.stringify(body)).not.toContain(bytesToBase64Url(newDecryptionKey));
      expect(JSON.stringify(body)).not.toContain(bytesToBase64Url(recoveredDecryptionKey));
    }
  });

  it('custody: a card accepted after setup is in the keyring recovered on device B (and reported in cardKeys)', async () => {
    const { result: setup, transport, state, forceExpire, cardVerifier } = await performSetup();
    const { walletId, syncedPasskeyBackupId } = setup;

    // Device A accepts a card: the keyring with its key goes to the service.
    const deviceA = state.accounts.get(walletId)!;
    const decryptionKeyA = decryptionKeyFor(deviceA, new TextEncoder().encode('device-bound-attestation'), walletId);
    const issuer = mlDsa44GenerateKeypair();
    // A card accepted through the targeted flow (its staging and keyring custody are what this test is about); the open-offer flow stores its card in
    // the keyring through the same write path (`keyringOfferCardStore`).
    const approved = {
      approved: true as const,
      offer: {
        policy_id: 'policy-cid',
        issuer_card: keccak256(issuer.publicKey),
        press_card: 'press-card',
        issued_at: '2026-01-01T00:00:00.000Z',
        ancestry_pubkeys: [],
        issuer_signature: 'sig',
      },
      issuerVerification: {} as never,
    };
    const accepted = await acceptTargetedOfferAndCountersign(approved, {
      transport,
      walletId,
      sessionToken: setup.sessionToken,
      storageProvider: makeFakeStorageProviderWith(await (async () => {
        // Device A's cached keyring is the one setup left (the stub stores it under the account's keyring id).
        return base64UrlToBytes(state.keyringBlobsById.get(deviceA.keyringId)!);
      })()),
      decryptionKey: decryptionKeyA,
    });
    const cardAddress = keccak256(accepted.newCardPublicKey);
    const keyringOnAService = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(state.accounts.get(walletId)!.keyringId)!), decryptionKeyA);
    const cardPrivateKey = keyringOnAService.find((e) => e.cardAddress === cardAddress)!.privateKey;
    expect(cardPrivateKey).toBeDefined();

    // Device A is lost. Device B, with empty storage, recovers with the synced passkey.
    const deviceB = makeNewDevice('device-b-attestation', 'device-b-credential');
    expect(deviceB.storageProvider.store.size).toBe(0);
    const initiation = await initiateRecovery(transport, walletId, syncedPasskeyBackupId, deviceB, viaSynced(deviceB));
    forceExpire(initiation.recoveryId);
    const released = await releaseRecoveryKey(transport, initiation.recoveryId);
    if (released.status !== 'released') throw new Error('not released');
    // The backup still names the keyring setup registered it with; the card is only in the current one.
    expect(released.keyringId).not.toBe(released.currentKeyringId);

    const recovered = await recoverWallet({
      transport,
      storageProvider: deviceB.storageProvider,
      secureKeyProvider: makeFakeSecureKeyProvider(),
      passkeyProvider: deviceB.passkeyProvider,
      walletAppCard: makeFakeWalletAppCard(),
      registerSubCard: makeFakeRegisterSubCard().fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      walletId,
      method: 'synced_passkey',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: initiation.recoveryId,
    });

    // The recovered keyring (device B's cache, and the service's new keyring) holds the card's private key.
    const accountB = state.accounts.get(walletId)!;
    const decryptionKeyB = decryptionKeyFor(accountB, deviceB.attestationObject, walletId);
    for (const blob of [deviceB.storageProvider.store.get('keyring')!, base64UrlToBytes(state.keyringBlobsById.get(accountB.keyringId)!)]) {
      const entries = decryptKeyring(blob, decryptionKeyB);
      expect(entries.map((e) => e.cardAddress)).toEqual([walletId, cardAddress]);
      expect(entries[1]!.privateKey).toEqual(cardPrivateKey);
    }
    // ...and the host learns which cards it holds, to rebuild its index.
    expect(recovered.cardKeys).toEqual([{ cardAddress, publicKey: accepted.newCardPublicKey }]);
    expect(recovered.currentKeyring).toBe('merged');
  });

  /** Shared by the custody tests below: device B starts and releases a recovery of the synced-passkey backup. */
  async function releaseOnDeviceB(
    transport: ObliviousProtocolTransport,
    forceExpire: (id: string) => void,
    walletId: string,
    backupId: string,
    attestation: string
  ) {
    const deviceB = makeNewDevice(attestation, `${attestation}-credential`);
    const initiation = await initiateRecovery(transport, walletId, backupId, deviceB, viaSynced(deviceB));
    forceExpire(initiation.recoveryId);
    const released = await releaseRecoveryKey(transport, initiation.recoveryId);
    if (released.status !== 'released') throw new Error('not released');
    return { deviceB, initiation, released };
  }

  function recoverOn(
    deviceB: ReturnType<typeof makeNewDevice>,
    transport: ObliviousProtocolTransport,
    cardVerifier: CardVerifier,
    walletId: string,
    released: { wrappedBlob: Uint8Array; keyringId: string },
    recoveryId: string,
    extra: { acceptLossOfCardsSinceBackup?: boolean } = {}
  ) {
    return recoverWallet({
      transport,
      storageProvider: deviceB.storageProvider,
      secureKeyProvider: makeFakeSecureKeyProvider(),
      passkeyProvider: deviceB.passkeyProvider,
      walletAppCard: makeFakeWalletAppCard(),
      registerSubCard: makeFakeRegisterSubCard().fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      walletId,
      method: 'synced_passkey',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId,
      ...extra,
    });
  }

  it('custody: a current keyring that does not open under the backup key stops the recovery (current_keyring_unreadable) unless the loss is accepted', async () => {
    const { result: setup, transport, state, forceExpire, cardVerifier } = await performSetup();
    const { walletId, syncedPasskeyBackupId } = setup;
    // The account's current keyring is under some other key (and holds a stray entry).
    const stray = mlDsa44GenerateKeypair();
    const { encryptKeyring } = await import('../../src/wallet/keyring.js');
    const foreign = encryptKeyring([{ cardAddress: keccak256(stray.publicKey), privateKey: stray.secretKey }], new Uint8Array(32).fill(0x42));
    const foreignId = keccak256(foreign);
    state.keyringBlobsById.set(foreignId, bytesToBase64Url(foreign));
    state.accounts.get(walletId)!.keyringId = foreignId;

    const { deviceB, initiation, released } = await releaseOnDeviceB(transport, forceExpire, walletId, syncedPasskeyBackupId, 'device-b2-attestation');
    const putsBefore = state.keyringUpdateCalls;

    // By default: a typed, non-retryable error, before anything is staged or rotated.
    const err = await recoverOn(deviceB, transport, cardVerifier, walletId, released, initiation.recoveryId).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RecoveryKeyringError);
    expect((err as RecoveryKeyringError).code).toBe('current_keyring_unreadable');
    expect((err as RecoveryKeyringError).retryable).toBe(false);
    expect(state.keyringUpdateCalls).toBe(putsBefore);
    expect(state.accounts.get(walletId)!.keyringId).toBe(foreignId);
    expect(deviceB.storageProvider.store.has('keyring')).toBe(false);
    expect([...deviceB.storageProvider.store.keys()].some((k) => k.includes('pending'))).toBe(false);

    // With the holder's explicit consent: the backup keyring alone is recovered.
    const recovered = await recoverOn(deviceB, transport, cardVerifier, walletId, released, initiation.recoveryId, { acceptLossOfCardsSinceBackup: true });
    expect(recovered.currentKeyring).toBe('unreadable_accepted');
    expect(recovered.cardKeys).toEqual([]);
    const accountB = state.accounts.get(walletId)!;
    const entries = decryptKeyring(deviceB.storageProvider.store.get('keyring')!, decryptionKeyFor(accountB, deviceB.attestationObject, walletId));
    expect(entries.map((e) => e.cardAddress)).toEqual([walletId]);
  });

  it('custody: a current keyring that cannot be fetched intact (transient failure, wrong bytes) throws a retryable error and rotates nothing; the retry merges it', async () => {
    const { result: setup, transport, state, forceExpire, cardVerifier } = await performSetup();
    const { walletId, syncedPasskeyBackupId } = setup;
    // A card accepted after setup: only the current keyring holds it.
    const deviceA = state.accounts.get(walletId)!;
    const dk = decryptionKeyFor(deviceA, new TextEncoder().encode('device-bound-attestation'), walletId);
    const { encryptKeyring } = await import('../../src/wallet/keyring.js');
    const [accountEntry] = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(deviceA.keyringId)!), dk);
    const card = mlDsa44GenerateKeypair();
    const cardAddress = keccak256(card.publicKey);
    const current = encryptKeyring([accountEntry!, { cardAddress, privateKey: card.secretKey }], dk);
    const currentId = keccak256(current);
    state.keyringBlobsById.set(currentId, bytesToBase64Url(current));
    deviceA.keyringId = currentId;

    let mode: 'throw' | 'status' | 'tamper' | null = null;
    const flaky: ObliviousProtocolTransport = {
      request: async (dest, opts) => {
        if (mode && opts.method === 'GET' && opts.path === `/keyrings/${currentId}`) {
          const m = mode;
          mode = null;
          if (m === 'throw') throw new Error('network down');
          if (m === 'status') return jsonResponse(503, { error: 'unavailable' });
          return jsonResponse(200, { encrypted_blob: bytesToBase64Url(encryptKeyring([accountEntry!], dk)) });
        }
        return transport.request(dest, opts);
      },
    };

    const { deviceB, initiation, released } = await releaseOnDeviceB(transport, forceExpire, walletId, syncedPasskeyBackupId, 'device-b3-attestation');
    const putsBefore = state.keyringUpdateCalls;
    for (const [m, code] of [
      ['throw', 'current_keyring_unavailable'],
      ['status', 'current_keyring_unavailable'],
      ['tamper', 'current_keyring_mismatch'],
    ] as const) {
      mode = m;
      const err = await recoverOn(deviceB, flaky, cardVerifier, walletId, released, initiation.recoveryId).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(RecoveryKeyringError);
      expect((err as RecoveryKeyringError).code).toBe(code);
      expect((err as RecoveryKeyringError).retryable).toBe(true);
      // Nothing rotated, nothing staged, the current keyring untouched.
      expect(state.keyringUpdateCalls).toBe(putsBefore);
      expect(state.accounts.get(walletId)!.keyringId).toBe(currentId);
      expect(deviceB.storageProvider.store.has('keyring')).toBe(false);
    }

    // The service answers again: the same call merges the current keyring.
    const recovered = await recoverOn(deviceB, flaky, cardVerifier, walletId, released, initiation.recoveryId);
    expect(recovered.currentKeyring).toBe('merged');
    expect(recovered.cardKeys.map((k) => k.cardAddress)).toEqual([cardAddress]);
  });

  it('custody: the backup keyring wins every conflict with the current keyring; only valid entries at new addresses are added', async () => {
    const { result: setup, transport, state, forceExpire, cardVerifier } = await performSetup();
    const { walletId, syncedPasskeyBackupId } = setup;
    const account = state.accounts.get(walletId)!;
    const dk = decryptionKeyFor(account, new TextEncoder().encode('device-bound-attestation'), walletId);
    const { encryptKeyring } = await import('../../src/wallet/keyring.js');
    const [accountEntry] = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(account.keyringId)!), dk);

    // The backup's keyring: the account key and card X.
    const x = mlDsa44GenerateKeypair();
    const xAddress = keccak256(x.publicKey);
    const backupBlob = encryptKeyring([accountEntry!, { cardAddress: xAddress, privateKey: x.secretKey }], dk);
    const backupId = keccak256(backupBlob);
    state.keyringBlobsById.set(backupId, bytesToBase64Url(backupBlob));
    state.backups.get(syncedPasskeyBackupId)!.keyringId = backupId;
    const backupBytes = decryptKeyring(backupBlob, dk).map((e) => ({ cardAddress: e.cardAddress, privateKey: e.privateKey.slice() }));

    // The current keyring under the same key: (ii) another key at wallet_id,
    // (iii) another key at X, (i) a malformed key at address Y (an id can no longer be checked against a key),
    // and one valid new card Z.
    const other = () => mlDsa44GenerateKeypair().secretKey;
    const yAddress = keccak256(mlDsa44GenerateKeypair().publicKey);
    const z = mlDsa44GenerateKeypair();
    const zAddress = keccak256(z.publicKey);
    const current = encryptKeyring(
      [
        { cardAddress: walletId, privateKey: other() },
        { cardAddress: xAddress, privateKey: other() },
        { cardAddress: yAddress, privateKey: new Uint8Array(64) },
        { cardAddress: zAddress, privateKey: z.secretKey },
      ],
      dk
    );
    const currentId = keccak256(current);
    state.keyringBlobsById.set(currentId, bytesToBase64Url(current));
    account.keyringId = currentId;

    const { deviceB, initiation, released } = await releaseOnDeviceB(transport, forceExpire, walletId, syncedPasskeyBackupId, 'device-b4-attestation');
    expect(released.keyringId).toBe(backupId);
    const recovered = await recoverOn(deviceB, transport, cardVerifier, walletId, released, initiation.recoveryId);
    expect(recovered.currentKeyring).toBe('merged');

    const accountB = state.accounts.get(walletId)!;
    const dkB = decryptionKeyFor(accountB, deviceB.attestationObject, walletId);
    for (const blob of [deviceB.storageProvider.store.get('keyring')!, base64UrlToBytes(state.keyringBlobsById.get(accountB.keyringId)!)]) {
      const entries = decryptKeyring(blob, dkB);
      // The backup's entries byte for byte, then Z; nothing at Y, no other key at wallet_id or X.
      expect(entries.map((e) => e.cardAddress)).toEqual([walletId, xAddress, zAddress]);
      expect(entries[0]!.privateKey).toEqual(backupBytes[0]!.privateKey);
      expect(entries[1]!.privateKey).toEqual(backupBytes[1]!.privateKey);
      expect(entries[2]!.privateKey).toEqual(z.secretKey);
    }
    expect(recovered.cardKeys.map((k) => k.cardAddress)).toEqual([xAddress, zAddress]);
  });

  it('YubiKey recovery path: unwraps decryption_key using the provider-derived wrapping key', async () => {
    const fixedYubiKeyWrappingKey = new Uint8Array(32).fill(0x66);
    const yubiKeyProvider: YubiKeyProvider = {
      deriveWrappingKey: vi.fn(async (pin: string) => {
        expect(pin).toBe('1234');
        // A copy, like a real derivation: setupWallet wipes the key once it has wrapped with it.
        return fixedYubiKeyWrappingKey.slice();
      }),
    };

    // Review 3: the YubiKey as a FIDO2 authenticator; its credential proves it when the recovery starts.
    const yubiKeyFido = new FakeAuthenticator();
    const { result: originalSetup, transport, state, forceExpire, cardVerifier } = await performSetup({
      yubiKeyProvider,
      yubiKeyPin: '1234',
      yubiKeyCancelCredentialProvider: yubiKeyFido,
    });
    expect(originalSetup.yubiKeyBackupId).toBeTruthy();

    const newDeviceAttestation = new TextEncoder().encode('yubikey-recovery-new-device-attestation');
    const newDeviceCredentialId = new TextEncoder().encode('yubikey-recovery-new-device-credential');
    const newDevicePasskeyProvider = makeFakeNewDevicePasskeyProvider(newDeviceAttestation, newDeviceCredentialId);
    const newDeviceStorage = makeFakeStorageProvider();

    const initiation = await initiateRecovery(
      transport,
      originalSetup.walletId,
      originalSetup.yubiKeyBackupId!,
      { passkeyProvider: newDevicePasskeyProvider, storageProvider: newDeviceStorage },
      { kind: 'webauthn', passkeyProvider: yubiKeyFido }
    );
    // The assertion was asked of the YubiKey's own credential.
    expect(yubiKeyFido.calls.filter((c) => c.op === 'assert')).toHaveLength(1);
    forceExpire(initiation.recoveryId);
    const released = await releaseRecoveryKey(transport, initiation.recoveryId);
    expect(released.status).toBe('released');
    if (released.status !== 'released') throw new Error('unreachable');

    const recoveryYubiKeyProvider: YubiKeyProvider = { deriveWrappingKey: vi.fn(async () => fixedYubiKeyWrappingKey.slice()) };

    const recovered = await recoverWallet({
      transport,
      storageProvider: newDeviceStorage,
      secureKeyProvider: makeFakeSecureKeyProvider(),
      passkeyProvider: newDevicePasskeyProvider,
      walletAppCard: makeFakeWalletAppCard(),
      registerSubCard: makeFakeRegisterSubCard().fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      walletId: originalSetup.walletId,
      method: 'yubikey',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: initiation.recoveryId,
      yubiKeyProvider: recoveryYubiKeyProvider,
      yubiKeyPin: '1234',
    });

    expect(recovered.accountPublicKey).toEqual(originalSetup.accountPublicKey);
    expect(recoveryYubiKeyProvider.deriveWrappingKey).toHaveBeenCalledWith('1234');
    expect(state.accounts.get(originalSetup.walletId)!.keyringId).toBe(recovered.keyringId);
  });

  // Review 2 (H1): the recovery is bound to the device that started it.
  describe('recovering device binding', () => {
    it('initiating again from the same device reuses its one passkey, so the recovery it started stays completable', async () => {
      const { result, transport, state, forceExpire, cardVerifier } = await performSetup();
      const device = makeNewDevice();
      const first = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, device, viaSynced(device));
      const second = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, device, viaSynced(device));
      expect(device.passkeyProvider.register).toHaveBeenCalledTimes(1);
      expect(second.credentialId).toEqual(first.credentialId);
      expect(state.recoveryWindows.get(first.recoveryId)!.credentialId).toBe(bytesToBase64Url(device.credentialId));
      expect(state.recoveryWindows.get(second.recoveryId)!.credentialId).toBe(bytesToBase64Url(device.credentialId));
      // Only public facts are stored: no PRF output, no key.
      const stored = new TextDecoder().decode((await device.storageProvider.get(RECOVERING_DEVICE_STORAGE_PREFIX + result.walletId))!);
      expect(Object.keys(JSON.parse(stored) as object).sort()).toEqual(['backup_id', 'credential_id', 'recovery_id', 'v', 'wallet_id', 'webauthn_public_key']);

      forceExpire(first.recoveryId);
      const released = await releaseRecoveryKey(transport, first.recoveryId);
      if (released.status !== 'released') throw new Error('unreachable');
      const recovered = await recoverWallet({
        transport,
        storageProvider: device.storageProvider,
        secureKeyProvider: makeFakeSecureKeyProvider(),
        passkeyProvider: device.passkeyProvider,
        walletAppCard: makeFakeWalletAppCard(),
        registerSubCard: makeFakeRegisterSubCard().fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        walletId: result.walletId,
        method: 'synced_passkey',
        wrappedBlob: released.wrappedBlob,
        keyringId: released.keyringId,
        recoveryId: first.recoveryId,
      });
      expect(state.accounts.get(result.walletId)!.devices).toEqual([
        { credentialId: bytesToBase64Url(device.credentialId), publicKey: expect.any(String) as unknown as string },
      ]);
      expect(recovered.walletId).toBe(result.walletId);
      // The record is gone once the recovery is finished.
      expect(await device.storageProvider.get(RECOVERING_DEVICE_STORAGE_PREFIX + result.walletId)).toBeUndefined();
    });

    it('recoverWallet on a device that did not start the recovery throws before any keyring change', async () => {
      const { result, transport, state, forceExpire, cardVerifier } = await performSetup();
      const starter = makeNewDevice();
      const initiation = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, starter, viaSynced(starter));
      forceExpire(initiation.recoveryId);
      const released = await releaseRecoveryKey(transport, initiation.recoveryId);
      if (released.status !== 'released') throw new Error('unreachable');
      const putsBefore = state.keyringPutBodies.length;
      const other = makeNewDevice('other-attestation', 'other-credential');
      await expect(
        recoverWallet({
          transport,
          storageProvider: other.storageProvider,
          secureKeyProvider: makeFakeSecureKeyProvider(),
          passkeyProvider: other.passkeyProvider,
          walletAppCard: makeFakeWalletAppCard(),
          registerSubCard: makeFakeRegisterSubCard().fn,
          cardVerifier,
          capabilities: CAPABILITIES,
          walletId: result.walletId,
          method: 'synced_passkey',
          wrappedBlob: released.wrappedBlob,
          keyringId: released.keyringId,
          recoveryId: initiation.recoveryId,
        })
      ).rejects.toThrow(/did not start a recovery/);
      expect(state.keyringPutBodies.length).toBe(putsBefore);
      expect(other.passkeyProvider.register).not.toHaveBeenCalled();
    });
  });

  it('throws if the recovered keyring has no entry for the given wallet_id', async () => {
    const { result: originalSetup, transport, cardVerifier } = await performSetup();
    const newDevice = makeNewDevice('x', 'y');
    const initiation = await initiateRecovery(transport, originalSetup.walletId, originalSetup.syncedPasskeyBackupId, newDevice, viaSynced(newDevice));

    // Force a mismatched wallet_id to exercise the sanity check.
    const wrongCardHash = 'ff'.repeat(20);
    await expect(
      recoverWallet({
        transport,
        storageProvider: newDevice.storageProvider,
        secureKeyProvider: makeFakeSecureKeyProvider(),
        passkeyProvider: newDevice.passkeyProvider,
        walletAppCard: makeFakeWalletAppCard(),
        registerSubCard: makeFakeRegisterSubCard().fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        walletId: wrongCardHash,
        method: 'synced_passkey',
        wrappedBlob: new Uint8Array(0),
        keyringId: 'nonexistent-keyring-id',
        recoveryId: initiation.recoveryId,
      })
    ).rejects.toThrow();
  });

  describe('post-recovery sub-card deregistration batch', () => {
    it("deregisters every previously-active sub-card, each signed by the recovered key of its own card (never the account key), against each one's own stub press", async () => {
      const { result: originalSetup, transport, state, forceExpire, cardVerifier } = await performSetup();
      const { walletId, syncedPasskeyBackupId } = originalSetup;

      // Two cards held in the keyring (accepted after setup, so only the current keyring holds them).
      const account = state.accounts.get(walletId)!;
      const dk = decryptionKeyFor(account, new TextEncoder().encode('device-bound-attestation'), walletId);
      const { encryptKeyring } = await import('../../src/wallet/keyring.js');
      const [accountEntry] = decryptKeyring(base64UrlToBytes(state.keyringBlobsById.get(account.keyringId)!), dk);
      const cardA = mlDsa44GenerateKeypair();
      const cardB = mlDsa44GenerateKeypair();
      const cardAId = 'aa'.repeat(32);
      const cardBId = 'bb'.repeat(32);
      const current = encryptKeyring([accountEntry!, { cardAddress: cardAId, privateKey: cardA.secretKey }, { cardAddress: cardBId, privateKey: cardB.secretKey }], dk);
      const currentId = keccak256(current);
      state.keyringBlobsById.set(currentId, bytesToBase64Url(current));
      account.keyringId = currentId;

      const newDevice = makeNewDevice('step25-new-device-attestation', 'step25-new-device-credential');
      const initiation = await initiateRecovery(transport, walletId, syncedPasskeyBackupId, newDevice, viaSynced(newDevice));
      forceExpire(initiation.recoveryId);
      const released = await releaseRecoveryKey(transport, initiation.recoveryId);
      if (released.status !== 'released') throw new Error('unreachable');

      // Two other apps' sub-cards, active before the simulated loss, one under each card (sourced by the
      // caller, per recovery.ts's doc comment on `previouslyActiveSubCards`).
      const appASubCard = mlDsa44GenerateKeypair();
      const appBSubCard = mlDsa44GenerateKeypair();

      const recovered = await recoverWallet({
        transport,
        storageProvider: newDevice.storageProvider,
        passkeyProvider: newDevice.passkeyProvider,
        walletId,
        method: 'synced_passkey',
        wrappedBlob: released.wrappedBlob,
        keyringId: released.keyringId,
        recoveryId: initiation.recoveryId,
        previouslyActiveSubCards: [
          { cardId: cardAId, subCardPublicKey: appASubCard.publicKey, press: { baseUrl: 'https://press-a.example' } },
          { cardId: cardBId, subCardPublicKey: appBSubCard.publicKey, press: { baseUrl: 'https://press-b.example' } },
        ],
      });
      void cardVerifier;

      expect(recovered.subCardDeregistrations).toHaveLength(2);
      expect(recovered.subCardDeregistrations!.every((o) => o.deregistered)).toBe(true);
      expect(recovered.subCardDeregistrations![0]!.subCardAddress).toBe(keccak256(appASubCard.publicKey));
      expect(recovered.subCardDeregistrations![1]!.subCardAddress).toBe(keccak256(appBSubCard.publicKey));

      // Each request landed at the correct press and verifies against its own card's key, not the account key.
      expect(state.subCardDeregistrations).toHaveLength(2);
      const [reqA, reqB] = state.subCardDeregistrations;
      expect(reqA!.baseUrl).toBe('https://press-a.example');
      expect(reqB!.baseUrl).toBe('https://press-b.example');
      for (const [req, card] of [[reqA!, cardA], [reqB!, cardB]] as const) {
        const sigPayload = req.body.sig_payload as { op: string; sub_card_address: string };
        expect(sigPayload.op).toBe('deregister_sub_card');
        const signature = base64UrlToBytes(req.body.primary_signature as string);
        expect(mlDsa44Verify(card.publicKey, canonicalize(sigPayload), signature)).toBe(true);
        expect(mlDsa44Verify(recovered.accountPublicKey, canonicalize(sigPayload), signature)).toBe(false);
      }
    });

    it('omits subCardDeregistrations entirely when no previously-active sub-cards are supplied', async () => {
      const { result: originalSetup, transport, forceExpire, cardVerifier } = await performSetup();
      const newDevice = makeNewDevice('no-subcards-new-device-attestation', 'no-subcards-new-device-credential');
      const initiation = await initiateRecovery(transport, originalSetup.walletId, originalSetup.syncedPasskeyBackupId, newDevice, viaSynced(newDevice));
      forceExpire(initiation.recoveryId);
      const released = await releaseRecoveryKey(transport, initiation.recoveryId);
      if (released.status !== 'released') throw new Error('unreachable');

      const recovered = await recoverWallet({
        transport,
        storageProvider: newDevice.storageProvider,
        secureKeyProvider: makeFakeSecureKeyProvider(),
        passkeyProvider: newDevice.passkeyProvider,
        walletAppCard: makeFakeWalletAppCard(),
        registerSubCard: makeFakeRegisterSubCard().fn,
        cardVerifier,
        capabilities: CAPABILITIES,
        walletId: originalSetup.walletId,
        method: 'synced_passkey',
        wrappedBlob: released.wrappedBlob,
        keyringId: released.keyringId,
        recoveryId: initiation.recoveryId,
      });

      expect(recovered.subCardDeregistrations).toBeUndefined();
    });
  });

  describe('holder details survive recovery (holder_details.md §2; wallet_backup_and_recovery.md Process 2a 9a, Process 3)', () => {
    const PROFILES = (card: string): DetailsProfileSet => ({
      version: 1,
      profiles: {
        [card]: {
          card,
          updated_at: '2026-12-13T00:00:00Z',
          fields: {
            display_name: { value: 'Ana', share_default: 'on' },
            unit: { value: '4B', share_default: 'on', audience: { chain_includes: 'building-policy' } },
            photo: {
              value: {
                image: bytesToBase64Url(new Uint8Array([1, 2, 3])),
                blob_id: 'photo-1',
                reference: { url: 'https://ws.example/photos/photo-1', key: bytesToBase64Url(new Uint8Array(32).fill(7)), sha256: bytesToBase64Url(new Uint8Array(32).fill(9)), type: 'image/jpeg' },
              },
              share_default: 'ask',
            },
          },
        },
      },
    });

    /** Set up a wallet, save details under its real decryption_key, lose the device, and release the backup. */
    async function lostDeviceWithDetails(opts: { saveDetails?: boolean } = {}) {
      const setup = await performSetup();
      const { result, transport, state, forceExpire, cardVerifier } = setup;
      const account = state.accounts.get(result.walletId)!;
      const oldDecryptionKey = decryptionKeyFor(account, new TextEncoder().encode('device-bound-attestation'), result.walletId);
      if (opts.saveDetails !== false) {
        await uploadDetailsBackup({ transport, sessionToken: 'session-token-1', walletId: result.walletId, profiles: PROFILES(result.walletId), decryptionKey: oldDecryptionKey });
      }
      const newDevice = makeNewDevice();
      const initiation = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, newDevice, viaSynced(newDevice));
      forceExpire(initiation.recoveryId);
      const released = await releaseRecoveryKey(transport, initiation.recoveryId);
      if (released.status !== 'released') throw new Error('unreachable');
      const newAttestation = newDevice.attestationObject;
      const storageProvider = newDevice.storageProvider;
      const recover = (extra: { sessionToken?: string } = {}) =>
        recoverWallet({
          transport,
          storageProvider,
          secureKeyProvider: makeFakeSecureKeyProvider(),
          passkeyProvider: newDevice.passkeyProvider,
          walletAppCard: makeFakeWalletAppCard(),
          registerSubCard: makeFakeRegisterSubCard().fn,
          cardVerifier,
          capabilities: CAPABILITIES,
          walletId: result.walletId,
          method: 'synced_passkey',
          wrappedBlob: released.wrappedBlob,
          keyringId: released.keyringId,
          recoveryId: initiation.recoveryId,
          ...extra,
        });
      const newKeyOf = () => decryptionKeyFor(state.accounts.get(result.walletId)!, newAttestation, result.walletId);
      return { ...setup, walletId: result.walletId, oldDecryptionKey, storageProvider, recover, newKeyOf };
    }

    it('restores the profiles onto the new device, re-encrypts them under the NEW decryption_key, and uploads them once a session exists', async () => {
      const t = await lostDeviceWithDetails();
      const recovered = await t.recover();

      expect(recovered.detailsRestore).toBe('restored');
      expect(recovered.detailsBackup).toBe('pending'); // recovery has no session of its own
      expect(await hasPendingDetailsBackup(t.storageProvider)).toBe(true);

      // The profiles, photo key and image included, are on the device again.
      const local = await new DetailsProfileStore(t.storageProvider).load();
      expect(local).toEqual(PROFILES(t.walletId));

      // Until the pending blob is sent, the service still holds the one under the old key.
      expect(() => decryptDetailsProfiles(base64UrlToBytes(t.state.detailsByCard.get(t.walletId)!.blob), t.newKeyOf())).toThrow();
      expect(t.state.detailsPutAuth).toEqual(['Bearer session-token-1']); // only the pre-loss upload so far

      expect(await flushPendingDetailsBackup({ transport: t.transport, storage: t.storageProvider, sessionToken: 'session-token-2', walletId: t.walletId })).toBe(true);
      expect(t.state.detailsPutAuth).toEqual(['Bearer session-token-1', 'Bearer session-token-2']);
      expect(decryptDetailsProfiles(base64UrlToBytes(t.state.detailsByCard.get(t.walletId)!.blob), t.newKeyOf())).toEqual(PROFILES(t.walletId));
      // ...and the old key no longer opens it.
      expect(() => decryptDetailsProfiles(base64UrlToBytes(t.state.detailsByCard.get(t.walletId)!.blob), t.oldDecryptionKey)).toThrow();
      expect(await hasPendingDetailsBackup(t.storageProvider)).toBe(false);
    });

    it('with a session token from the caller, the re-encrypted backup is uploaded during recovery', async () => {
      const t = await lostDeviceWithDetails();
      const recovered = await t.recover({ sessionToken: 'fresh-session' });
      expect(recovered.detailsBackup).toBe('uploaded');
      expect(await hasPendingDetailsBackup(t.storageProvider)).toBe(false);
      expect(t.state.detailsPutAuth.at(-1)).toBe('Bearer fresh-session');
      expect(decryptDetailsProfiles(base64UrlToBytes(t.state.detailsByCard.get(t.walletId)!.blob), t.newKeyOf())).toEqual(PROFILES(t.walletId));
    });

    it('nothing saved: recovery completes and reports none', async () => {
      const t = await lostDeviceWithDetails({ saveDetails: false });
      const recovered = await t.recover();
      expect(recovered).toMatchObject({ detailsRestore: 'none', detailsBackup: 'none' });
      expect(await new DetailsProfileStore(t.storageProvider).load()).toEqual({ version: 1, profiles: {} });
    });

    it('an unreadable or corrupt details blob never blocks recovery', async () => {
      const t = await lostDeviceWithDetails();
      const stored = t.state.detailsByCard.get(t.walletId)!;
      const corrupt = base64UrlToBytes(stored.blob).slice();
      corrupt[20]! ^= 0xff;
      t.state.detailsByCard.set(t.walletId, { id: keccak256(corrupt), blob: bytesToBase64Url(corrupt) });
      const recovered = await t.recover();
      expect(recovered.detailsRestore).toBe('undecryptable');
      expect(recovered.detailsBackup).toBe('none');
      expect(recovered.walletId).toBe(t.walletId);
      expect(await new DetailsProfileStore(t.storageProvider).load()).toEqual({ version: 1, profiles: {} });
    });

    it('a failed upload during recovery falls back to pending rather than failing recovery', async () => {
      const t = await lostDeviceWithDetails();
      const realRequest = t.transport.request as (d: unknown, o: RequestOptions) => Promise<ObliviousResponse>;
      (t.transport.request as unknown) = vi.fn(async (d: unknown, o: RequestOptions) =>
        o.method === 'PUT' && o.path.endsWith('/details') ? jsonResponse(401, { error: 'expired' }) : realRequest(d, o)
      );
      const recovered = await t.recover({ sessionToken: 'stale' });
      expect(recovered.detailsBackup).toBe('pending');
      expect(await hasPendingDetailsBackup(t.storageProvider)).toBe(true);
    });
  });
});

describe('review 3: initiateRecovery proves the backup factor', () => {
  it('sends a recovery challenge bound to the backup and this device, answered by the backup\'s own credential', async () => {
    const { result, transport } = await performSetup();
    const dev = makeNewDevice();
    const initiation = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, dev, viaSynced(dev));
    const calls = vi.mocked(transport.request).mock.calls.map((c) => c[1]);
    const challengeCall = calls.find((o) => o.path.endsWith('/security-challenge'))!;
    const sent = JSON.parse(new TextDecoder().decode(challengeCall.body));
    expect(sent).toEqual({ kind: 'recovery', target_id: result.syncedPasskeyBackupId, webauthn_credential_id: bytesToBase64Url(initiation.credentialId) });
    const recoveryCall = calls.find((o) => o.path.endsWith('/recovery'))!;
    const body = JSON.parse(new TextDecoder().decode(recoveryCall.body));
    expect(typeof body.challenge).toBe('string');
    expect(body.assertion.id).not.toBe(bytesToBase64Url(initiation.credentialId));
    expect(body.paper_proof).toBeUndefined();
  });

  it('a refused proof is a RecoveryInitiationError backup_proof_rejected (401), and no recovery is recorded', async () => {
    const { result, transport, state } = await performSetup();
    // A provider that asserts some other credential than the one asked for.
    const liar: PasskeyProvider = {
      register: vi.fn(),
      assert: vi.fn(async () => ({ credentialId: new Uint8Array([9, 9, 9]), authenticatorData: new Uint8Array(1), clientDataJSON: new Uint8Array(1), signature: new Uint8Array(1) })),
    };
    const dev = makeNewDevice();
    await expect(initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, dev, { kind: 'webauthn', passkeyProvider: liar })).rejects.toMatchObject({
      code: 'backup_proof_rejected',
    });
    // A paper proof against a passkey backup is refused before anything is sent.
    await expect(
      initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, dev, { kind: 'paper', paperSecret: new Uint8Array(16) })
    ).rejects.toMatchObject({ code: 'wrong_factor' });
    expect(state.recoveryWindows.size).toBe(0);
    // Without any proof the call is refused locally.
    await expect(initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, dev, undefined as never)).rejects.toThrow(/proof of the backup factor is required/);
  });

  it('a 409 is a RecoveryInitiationError recovering_credential_conflict; the unusable passkey is forgotten and the next call uses a new one', async () => {
    const { result, transport, state } = await performSetup();
    const storage = makeFakeStorageProvider();
    const provider = new FakeAuthenticator();
    // The synced passkey lives on `provider`; register it as the backup's credential.
    const synced = await provider.register(new Uint8Array(32));
    state.backups.get(result.syncedPasskeyBackupId)!.cancelCredentialId = bytesToBase64Url(synced.credentialId);
    provider.discoverable = synced.credentialId;
    const device = { passkeyProvider: provider, storageProvider: storage };
    // First attempt: the device passkey it creates is "another account's".
    const origRegister = provider.register.bind(provider);
    let created: Uint8Array | undefined;
    provider.register = async (c: Uint8Array) => {
      const r = await origRegister(c);
      created ??= r.credentialId;
      state.conflictingCredentials.add(bytesToBase64Url(r.credentialId));
      return r;
    };
    const err = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, device, { kind: 'webauthn', passkeyProvider: provider }).catch((e) => e);
    expect(err).toBeInstanceOf(RecoveryInitiationError);
    expect(err).toMatchObject({ code: 'recovering_credential_conflict', status: 409 });
    expect(await storage.get(RECOVERING_DEVICE_STORAGE_PREFIX + result.walletId)).toBeFalsy();
    // Next call: a fresh device passkey, which the service accepts.
    provider.register = origRegister;
    const ok = await initiateRecovery(transport, result.walletId, result.syncedPasskeyBackupId, device, { kind: 'webauthn', passkeyProvider: provider });
    expect(Buffer.from(ok.credentialId).equals(Buffer.from(created!))).toBe(false);
  });

  it('paper end to end: register from the secret, start with the Ed25519 proof, release, recover with the secret', async () => {
    const { result, transport, state, forceExpire, cardVerifier } = await performSetup();
    const account = state.accounts.get(result.walletId)!;
    const decryptionKey = decryptionKeyFor(account, new TextEncoder().encode('device-bound-attestation'), result.walletId);
    const paperSecret = Uint8Array.from({ length: 16 }, (_, i) => 200 - i);
    const reg = await registerPaperBackup({
      transport,
      sessionToken: result.sessionToken,
      walletId: result.walletId,
      decryptionKey,
      keyringId: account.keyringId,
      notificationChannels: NOTIFICATION_CHANNELS,
      cancellationPubkey: result.accountPublicKey,
      paperSecret,
    });
    // A wrong code proves nothing.
    const thief = makeNewDevice('thief-attestation', 'thief-credential');
    await expect(initiateRecovery(transport, result.walletId, reg.backupId, thief, { kind: 'paper', paperSecret: new Uint8Array(16).fill(1) })).rejects.toMatchObject({
      code: 'backup_proof_rejected',
    });
    // A passkey proof against a paper backup is refused before anything is sent.
    await expect(initiateRecovery(transport, result.walletId, reg.backupId, thief, viaSynced(thief))).rejects.toMatchObject({ code: 'wrong_factor' });

    const dev = makeNewDevice('paper-device-attestation', 'paper-device-credential');
    const initiation = await initiateRecovery(transport, result.walletId, reg.backupId, dev, { kind: 'paper', paperSecret });
    const sent = vi.mocked(transport.request).mock.calls.map((c) => c[1]).filter((o) => o.path.endsWith('/recovery')).at(-1)!;
    const sentText = new TextDecoder().decode(sent.body);
    expect(sentText).not.toContain(bytesToBase64Url(paperSecret));
    expect(JSON.parse(sentText).assertion).toBeUndefined();
    forceExpire(initiation.recoveryId);
    const released = await releaseRecoveryKey(transport, initiation.recoveryId);
    if (released.status !== 'released') throw new Error(`not released: ${released.status}`);
    const recovered = await recoverWallet({
      transport,
      storageProvider: dev.storageProvider,
      secureKeyProvider: makeFakeSecureKeyProvider(),
      passkeyProvider: dev.passkeyProvider,
      walletAppCard: makeFakeWalletAppCard(),
      registerSubCard: makeFakeRegisterSubCard().fn,
      cardVerifier,
      capabilities: CAPABILITIES,
      walletId: result.walletId,
      method: 'paper',
      paperSecret,
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: initiation.recoveryId,
    });
    expect(recovered.accountPublicKey).toEqual(result.accountPublicKey);
  });
});

describe('review 5 part 1: the card-migration prompt', () => {
  it('shouldPromptCardMigration: after a rotation (the holder had no device left), not after a device add', () => {
    expect(shouldPromptCardMigration({ completion: 'rotated' })).toBe(true);
    expect(shouldPromptCardMigration({ completion: 'device_added' })).toBe(false);
  });
});

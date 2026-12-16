/**
 * H3: an interruption (crash, closed tab, lost network) at any point of a
 * flow that replaces the keyring key must never leave the wallet unopenable.
 * Each test kills one flow at a chosen request, against the REAL
 * wallet-service handlers (in-process, Postgres; skipped without
 * `DATABASE_URL`), then finishes it with `resumePendingKeyring` (setup,
 * recovery, migration) or by calling `completeDeviceAddAsTarget` again (a
 * target device), and checks that the device unlocks the same primary key.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { base64UrlToBytes, bytesToBase64Url, type ObliviousProtocolTransport, type RequestOptions } from '@membership-card-protocol/app-sdk';
import { startInProcessService, type InProcessService } from '../helpers/inProcessService.js';
import { FakeAuthenticator } from '../helpers/webauthn.js';
import { makeStorage, makeSecureKeyProvider, makeWalletAppCard, makeRegisterSubCard, makeTrustingCardVerifier } from '../helpers/walletFixtures.js';
import { setupWallet } from '../../src/wallet/setupWallet.js';
import { deriveDecryptionKey } from '../../src/wallet/kdf.js';
import { encryptKeyring, computeKeyringId } from '../../src/wallet/keyring.js';
import { withUnlockedWallet, signedRequestBody } from '../../src/wallet/deviceSession.js';
import { resumePendingKeyring, getPendingKeyring, PendingKeyringError, putKeyring } from '../../src/wallet/pendingKeyring.js';
import { wrapForDevice } from '../../src/wallet/deviceWrapper.js';
import { initiateRecovery, releaseRecoveryKey, recoverWallet, RECOVERING_DEVICE_STORAGE_PREFIX } from '../../src/wallet/recovery.js';
import { migrateToDeviceWrappers } from '../../src/wallet/devices.js';
import { beginDeviceAddAsTarget, openTransferWindow, authorizeDeviceAdd, completeDeviceAddAsTarget, getPendingDeviceAdd } from '../../src/wallet/transfer.js';
import type { KeyringEntry } from '../../src/wallet/keyring.js';

const SERVICE_URL = 'http://localhost:3000';
const NOTIFY = { email: 'holder@example.com' };
const utf8 = (s: string) => new TextEncoder().encode(s);

let svc: InProcessService;

class SimulatedCrash extends Error {}

/**
 * The service transport, armed to "crash" once on the first request matching
 * `method path` — either before it is sent, or after the service answered
 * (the answer is lost). Later requests go through.
 */
function crashing(inner: ObliviousProtocolTransport, method: string, path: RegExp, when: 'before' | 'after') {
  let armed = true;
  const t = {
    crashed: false,
    async request(dest: Parameters<ObliviousProtocolTransport['request']>[0], options: RequestOptions) {
      const hit = armed && (options.method ?? 'GET') === method && path.test(options.path ?? '');
      if (hit && when === 'before') {
        armed = false;
        t.crashed = true;
        throw new SimulatedCrash(`crash before ${method} ${options.path}`);
      }
      const res = await inner.request(dest, options);
      if (hit) {
        armed = false;
        t.crashed = true;
        throw new SimulatedCrash(`crash after ${method} ${options.path} (${res.status})`);
      }
      return res;
    },
  };
  return t as ObliviousProtocolTransport & { crashed: boolean };
}

const setupOptions = (transport: ObliviousProtocolTransport, auth: FakeAuthenticator, storage: ReturnType<typeof makeStorage>) => ({
  passkeyProvider: auth,
  storageProvider: storage,
  transport,
  secureKeyProvider: makeSecureKeyProvider(),
  walletAppCard: makeWalletAppCard(),
  registerSubCard: makeRegisterSubCard().fn,
  cardVerifier: makeTrustingCardVerifier(),
  capabilities: ['auth_response'],
  notificationChannels: NOTIFY,
});

/** Unlocks with the SDK's own path and returns the primary key's card address and the decryption key. */
async function opened(unlock: { transport: ObliviousProtocolTransport; passkeyProvider: FakeAuthenticator; cardHash: string; storageProvider: ReturnType<typeof makeStorage> }) {
  return withUnlockedWallet(unlock, async (w) => ({
    cardAddresses: w.entries.map((e) => e.cardAddress),
    decryptionKey: w.decryptionKey.slice(),
    primarySecretKey: w.primarySecretKey.slice(),
    serviceSecret: w.serviceSecret.slice(),
    devicePasskeyOutput: w.devicePasskeyOutput.slice(),
    sessionToken: w.sessionToken,
  }));
}

async function newWallet() {
  const auth = new FakeAuthenticator();
  const storage = makeStorage();
  const r = await setupWallet(setupOptions(svc.transport, auth, storage));
  return {
    auth,
    storage,
    r,
    cardHash: r.cardHash,
    unlock: { transport: svc.transport, passkeyProvider: auth, cardHash: r.cardHash, storageProvider: storage },
  };
}

describe.skipIf(!process.env['DATABASE_URL'])('H3: interrupted keyring flows resume (real wallet-service handlers)', () => {
  beforeAll(async () => {
    svc = await startInProcessService();
  });
  afterAll(async () => {
    await svc?.close();
  });

  describe('setupWallet', () => {
    for (const [label, method, path, when, alreadyFinalized] of [
      ['before POST /accounts is sent', 'POST', /^\/accounts$/, 'before', false],
      ['after POST /accounts succeeded, before the final keyring PUT', 'POST', /^\/accounts$/, 'after', false],
      ['before the final keyring PUT is sent', 'PUT', /\/keyring$/, 'before', false],
      ['after the final keyring PUT succeeded, before the keyring is cached', 'PUT', /\/keyring$/, 'after', true],
    ] as const) {
      it(`crash ${label}: resumePendingKeyring finishes it and the device unlocks`, async () => {
        const auth = new FakeAuthenticator();
        const storage = makeStorage();
        const transport = crashing(svc.transport, method, path, when);
        await expect(setupWallet(setupOptions(transport, auth, storage))).rejects.toBeInstanceOf(SimulatedCrash);
        expect(transport.crashed).toBe(true);
        expect(await storage.get('keyring')).toBeUndefined();

        const pending = await getPendingKeyring(storage);
        expect(pending).toMatchObject({ flow: 'setup' });
        // A second setup on this device is refused: it would orphan the pending wallet.
        await expect(setupWallet(setupOptions(svc.transport, auth, storage))).rejects.toBeInstanceOf(PendingKeyringError);

        const resumed = await resumePendingKeyring({ transport: svc.transport, passkeyProvider: auth, storageProvider: storage });
        expect(resumed).toMatchObject({ flow: 'setup', cardHash: pending!.cardHash, alreadyFinalized });
        // A fresh wallet holds no card keys besides the primary's.
        expect(resumed.cardKeys).toEqual([]);
        expect(await getPendingKeyring(storage)).toBeNull();
        const blob = (await storage.get('keyring'))!;
        expect(computeKeyringId(blob)).toBe(resumed.keyringId);

        const w = await opened({ transport: svc.transport, passkeyProvider: auth, cardHash: resumed.cardHash, storageProvider: storage });
        expect(w.cardAddresses).toContain(resumed.cardHash);
        // Resuming again has nothing to do.
        await expect(resumePendingKeyring({ transport: svc.transport, passkeyProvider: auth, storageProvider: storage })).rejects.toMatchObject({ code: 'no_pending' });
      });
    }

    it('the pending record opens only with this device passkey', async () => {
      const auth = new FakeAuthenticator();
      const storage = makeStorage();
      await expect(setupWallet(setupOptions(crashing(svc.transport, 'PUT', /\/keyring$/, 'before'), auth, storage))).rejects.toBeInstanceOf(SimulatedCrash);
      const raw = JSON.parse(new TextDecoder().decode((await storage.get('pending-keyring'))!)) as Record<string, unknown>;
      // The record carries no key in the clear.
      expect(Object.keys(raw)).not.toContain('decryption_key');
      const other = new FakeAuthenticator();
      await other.register(new Uint8Array(32));
      const credId = base64UrlToBytes(raw['credential_id'] as string);
      // Another authenticator holding a credential with the same id but another PRF secret.
      other.credentials[0]!.id = credId;
      await expect(resumePendingKeyring({ transport: svc.transport, passkeyProvider: other, storageProvider: storage })).rejects.toBeDefined();
      expect(await getPendingKeyring(storage)).not.toBeNull();
    });
    it('the pending record\'s cleartext fields are bound to the seal: a swapped public key or flow does not open', async () => {
      const auth = new FakeAuthenticator();
      const storage = makeStorage();
      await expect(setupWallet(setupOptions(crashing(svc.transport, 'POST', /^\/accounts$/, 'before'), auth, storage))).rejects.toBeInstanceOf(SimulatedCrash);
      const original = (await storage.get('pending-keyring'))!;
      const other = new FakeAuthenticator();
      const reg = await other.register(new Uint8Array(32));
      for (const tamper of [
        (r: Record<string, unknown>) => ({ ...r, webauthn_public_key: bytesToBase64Url(reg.attestationObject.slice(0, 77)) }),
        (r: Record<string, unknown>) => ({ ...r, flow: 'recovery' }),
      ]) {
        const rec = JSON.parse(new TextDecoder().decode(original)) as Record<string, unknown>;
        await storage.set('pending-keyring', utf8(JSON.stringify(tamper(rec))));
        await expect(resumePendingKeyring({ transport: svc.transport, passkeyProvider: auth, storageProvider: storage })).rejects.toMatchObject({ code: 'unseal_failed' });
      }
      // Nothing reached the service: the untampered record still resumes.
      await storage.set('pending-keyring', original);
      const resumed = await resumePendingKeyring({ transport: svc.transport, passkeyProvider: auth, storageProvider: storage });
      expect(resumed).toMatchObject({ flow: 'setup', alreadyFinalized: false });
    });
  });

  describe('recoverWallet', () => {
    /** initiateRecovery from the recovering device, then let the 72 hours pass. */
    async function startedRecovery(cardHash: string, backupId: string, passkeyProvider: FakeAuthenticator, storageProvider: ReturnType<typeof makeStorage>) {
      // Review 3: the new device holds the synced passkey (it synced), and its assertion proves the backup.
      const started = await initiateRecovery(svc.transport, cardHash, backupId, { passkeyProvider, storageProvider }, { kind: 'webauthn', passkeyProvider });
      await svc.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 minute' WHERE id = $1`, [started.recoveryId]);
      return { id: started.recoveryId };
    }

    // Review 2 (H1) and review 3, against the real handlers: one window per backup, bound to one device,
    // and only the backup factor starts it.
    it('initiating again from the same device returns the same window; another device holding the synced passkey replaces it', async () => {
      const w = await newWallet();
      const auth = new FakeAuthenticator();
      w.auth.syncTo(auth, w.auth.credentials[1]!.id);
      const storage = makeStorage();
      const proof = { kind: 'webauthn' as const, passkeyProvider: auth };
      const first = await initiateRecovery(svc.transport, w.cardHash, w.r.syncedPasskeyBackupId, { passkeyProvider: auth, storageProvider: storage }, proof);
      const again = await initiateRecovery(svc.transport, w.cardHash, w.r.syncedPasskeyBackupId, { passkeyProvider: auth, storageProvider: storage }, proof);
      expect(again.recoveryId).toBe(first.recoveryId);
      expect(auth.credentials).toHaveLength(2); // the synced passkey and one device passkey
      const [row] = await svc.query<{ recovering_credential_id: string }>('SELECT recovering_credential_id FROM recovery_windows WHERE id = $1', [first.recoveryId]);
      expect(row!.recovering_credential_id).toBe(bytesToBase64Url(auth.credentials[1]!.id));
      // Before review 3 another device got 409 here. Now, holding the synced passkey, it replaces the window.
      const other = new FakeAuthenticator();
      w.auth.syncTo(other, w.auth.credentials[1]!.id);
      const replaced = await initiateRecovery(svc.transport, w.cardHash, w.r.syncedPasskeyBackupId, { passkeyProvider: other, storageProvider: makeStorage() }, { kind: 'webauthn', passkeyProvider: other });
      expect(replaced.recoveryId).not.toBe(first.recoveryId);
      expect(replaced.replacedRecoveryIds).toEqual([first.recoveryId]);
      const [old] = await svc.query<{ status: string }>('SELECT status FROM recovery_windows WHERE id = $1', [first.recoveryId]);
      expect(old!.status).toBe('cancelled');
    });

    it('review 3: without the synced passkey nothing starts: no credential, a forged one, or the device\'s own passkey', async () => {
      const w = await newWallet();
      const windows = async () =>
        (await svc.query<{ n: string }>('SELECT count(*) AS n FROM recovery_windows r JOIN backup_registrations b ON b.id = r.backup_reg_id JOIN holder_accounts a ON a.id = b.holder_id WHERE a.card_hash = $1', [w.cardHash]))[0]!.n;
      // A device that does not hold the synced passkey: the platform has nothing to offer.
      const bare = new FakeAuthenticator();
      await expect(
        initiateRecovery(svc.transport, w.cardHash, w.r.syncedPasskeyBackupId, { passkeyProvider: bare, storageProvider: makeStorage() }, { kind: 'webauthn', passkeyProvider: bare })
      ).rejects.toThrow(/NotAllowedError/);
      // A forged credential claiming the synced passkey's (public) id: the service checks the real key.
      const forger = new FakeAuthenticator();
      forger.impersonate(w.auth.credentials[1]!.id);
      await expect(
        initiateRecovery(svc.transport, w.cardHash, w.r.syncedPasskeyBackupId, { passkeyProvider: forger, storageProvider: makeStorage() }, { kind: 'webauthn', passkeyProvider: forger })
      ).rejects.toMatchObject({ name: 'RecoveryInitiationError', code: 'backup_proof_rejected', status: 401 });
      // A paper proof for a passkey backup is refused before anything is sent.
      await expect(
        initiateRecovery(svc.transport, w.cardHash, w.r.syncedPasskeyBackupId, { passkeyProvider: new FakeAuthenticator(), storageProvider: makeStorage() }, { kind: 'paper', paperSecret: new Uint8Array(16) })
      ).rejects.toMatchObject({ code: 'wrong_factor' });
      expect(await windows()).toBe('0');
    });

    async function lostDevice() {
      const w = await newWallet();
      const before = await opened(w.unlock);
      // The new device has the synced passkey (cloud sync) and nothing else.
      const newAuth = new FakeAuthenticator();
      const synced = w.auth.credentials[1]!;
      newAuth.credentials.push(synced);
      newAuth.discoverable = synced.id;
      const storage = makeStorage();
      // Review 2 (H1): the new device starts the recovery through the OHTTP
      // router, binding its own device passkey to the window.
      const initiation = await startedRecovery(w.cardHash, w.r.syncedPasskeyBackupId, newAuth, storage);
      const released = await releaseRecoveryKey(svc.transport, initiation.id);
      if (released.status !== 'released') throw new Error(`not released: ${released.status}`);
      const recover = (transport: ObliviousProtocolTransport) =>
        recoverWallet({
          transport,
          storageProvider: storage,
          secureKeyProvider: makeSecureKeyProvider(),
          passkeyProvider: newAuth,
          walletAppCard: makeWalletAppCard(),
          registerSubCard: makeRegisterSubCard().fn,
          cardVerifier: makeTrustingCardVerifier(),
          capabilities: ['auth_response'],
          cardHash: w.cardHash,
          method: 'synced_passkey',
          wrappedBlob: released.wrappedBlob,
          keyringId: released.keyringId,
          recoveryId: initiation.id,
        });
      return { w, before, newAuth, storage, recover };
    }

    for (const [label, when, nth, alreadyFinalized] of [
      ['before the provisional (rotating) keyring PUT is sent', 'before', 1, false],
      ['after the provisional keyring PUT rotated the secret, before the final PUT', 'after', 1, false],
      ['after the final keyring PUT succeeded, before the keyring is cached', 'after', 2, true],
    ] as const) {
      it(`crash ${label}: resumePendingKeyring finishes it and the new device unlocks the recovered key`, async () => {
        const t = await lostDevice();
        let seen = 0;
        const counted: ObliviousProtocolTransport = {
          request: (dest, options) => {
            if (options.method === 'PUT' && /\/keyring$/.test(options.path ?? '')) seen += 1;
            return svc.transport.request(dest, options);
          },
        };
        const transport = crashing(counted, 'PUT', new RegExp(`/keyring$`), when);
        // Let the first nth-1 keyring PUTs through by pre-sending them via a transport that skips the crash.
        const gated: ObliviousProtocolTransport = {
          request: (dest, options) => {
            const isPut = options.method === 'PUT' && /\/keyring$/.test(options.path ?? '');
            if (isPut && seen + 1 < nth) return counted.request(dest, options);
            return transport.request(dest, options);
          },
        };
        await expect(t.recover(gated)).rejects.toBeInstanceOf(SimulatedCrash);
        expect(await t.storage.get('keyring')).toBeUndefined();
        expect(await getPendingKeyring(t.storage)).toMatchObject({ flow: 'recovery', cardHash: t.w.cardHash });

        // The recovering-device record survives the crash (it names the credential the recovery is bound to)...
        expect(await t.storage.get(RECOVERING_DEVICE_STORAGE_PREFIX + t.w.cardHash)).toBeDefined();
        const resumed = await resumePendingKeyring({ transport: svc.transport, passkeyProvider: t.newAuth, storageProvider: t.storage });
        expect(resumed).toMatchObject({ flow: 'recovery', cardHash: t.w.cardHash, alreadyFinalized });
        // ...and is cleared once the resumed recovery has finished.
        expect(await t.storage.get(RECOVERING_DEVICE_STORAGE_PREFIX + t.w.cardHash)).toBeUndefined();
        const after = await opened({ transport: svc.transport, passkeyProvider: t.newAuth, cardHash: t.w.cardHash, storageProvider: t.storage });
        expect(after.primarySecretKey).toEqual(t.before.primarySecretKey);
        expect(after.decryptionKey).not.toEqual(t.before.decryptionKey);
        // The card keys of the finished keyring, as public facts (none but the primary's here).
        expect(resumed.cardKeys.map((k) => k.cardAddress)).toEqual(after.cardAddresses.filter((a) => a !== t.w.cardHash));
        // The lost device is no longer an active device of the account.
        await expect(opened(t.w.unlock)).rejects.toBeDefined();
      });
    }

    // Spec change 2026-12-13 (wallet.md §7.3): every keyring PUT names the keyring
    // it replaces. A recovery staged before a NEWER recovery finished elsewhere
    // must not roll that newer recovery back when it is resumed.
    it('stale resume: after a newer recovery finished on another device, resuming the older one is refused (stale_pending_keyring), nothing changes, and the record is left for discardPendingKeyring', async () => {
      const a = await lostDevice();
      await expect(a.recover(crashing(svc.transport, 'PUT', /\/keyring$/, 'before'))).rejects.toBeInstanceOf(SimulatedCrash);
      expect(await getPendingKeyring(a.storage)).toMatchObject({ flow: 'recovery', replacesKeyringId: a.w.r.keyringId });

      // A second recovery of the same card completes on device B.
      const bAuth = new FakeAuthenticator();
      const synced = a.w.auth.credentials[1]!;
      bAuth.credentials.push(synced);
      bAuth.discoverable = synced.id;
      const bStorage = makeStorage();
      const second = await startedRecovery(a.w.cardHash, a.w.r.syncedPasskeyBackupId, bAuth, bStorage);
      const released = await releaseRecoveryKey(svc.transport, second.id);
      if (released.status !== 'released') throw new Error(`not released: ${released.status}`);
      const b = await recoverWallet({
        transport: svc.transport,
        storageProvider: bStorage,
        secureKeyProvider: makeSecureKeyProvider(),
        passkeyProvider: bAuth,
        walletAppCard: makeWalletAppCard(),
        registerSubCard: makeRegisterSubCard().fn,
        cardVerifier: makeTrustingCardVerifier(),
        capabilities: ['auth_response'],
        cardHash: a.w.cardHash,
        method: 'synced_passkey',
        wrappedBlob: released.wrappedBlob,
        keyringId: released.keyringId,
        recoveryId: second.id,
      });
      const accountBefore = (await svc.query<{ keyring_id: string; service_secret_enc: string }>('SELECT keyring_id, service_secret_enc FROM holder_accounts WHERE card_hash = $1', [a.w.cardHash]))[0]!;
      expect(accountBefore.keyring_id).toBe(b.keyringId);

      // Device A resumes its older recovery: refused, nothing sent that changes anything.
      await expect(resumePendingKeyring({ transport: svc.transport, passkeyProvider: a.newAuth, storageProvider: a.storage })).rejects.toMatchObject({ code: 'stale_pending_keyring' });
      expect(await getPendingKeyring(a.storage)).toMatchObject({ flow: 'recovery' }); // the decision is the host's
      const accountAfter = (await svc.query<{ keyring_id: string; service_secret_enc: string }>('SELECT keyring_id, service_secret_enc FROM holder_accounts WHERE card_hash = $1', [a.w.cardHash]))[0]!;
      expect(accountAfter).toEqual(accountBefore);
      const firstRecovery = (await svc.query<{ rotation_used_at: Date | null }>('SELECT rotation_used_at FROM recovery_windows WHERE backup_reg_id = $1 AND id <> $2', [a.w.r.syncedPasskeyBackupId, second.id]))[0]!;
      expect(firstRecovery.rotation_used_at).toBeNull();
      // Device B still unlocks the newer keyring, with the same primary key.
      const bOpened = await opened({ transport: svc.transport, passkeyProvider: bAuth, cardHash: a.w.cardHash, storageProvider: bStorage });
      expect(bOpened.primarySecretKey).toEqual(a.before.primarySecretKey);
      expect(computeKeyringId((await bStorage.get('keyring'))!)).toBe(b.keyringId);
    });

    // Security review 2 (L1): the service checks expected_keyring_id before it
    // looks at the device, so a resume whose device a later recovery removed
    // learns it is stale (not merely "that device was removed").
    it('stale resume after removal: A\'s provisional rotation landed, then a later recovery on B removed A; resuming on A yields stale_pending_keyring and changes nothing', async () => {
      const a = await lostDevice();
      // A's provisional (rotating) PUT took effect; its answer was lost.
      await expect(a.recover(crashing(svc.transport, 'PUT', /\/keyring$/, 'after'))).rejects.toBeInstanceOf(SimulatedCrash);
      expect(await getPendingKeyring(a.storage)).toMatchObject({ flow: 'recovery', replacesKeyringId: a.w.r.keyringId });
      const aCredential = bytesToBase64Url((await getPendingKeyring(a.storage))!.credentialId);
      const aRow = (await svc.query<{ status: string }>('SELECT status FROM holder_devices WHERE webauthn_credential_id = $1', [aCredential]))[0]!;
      expect(aRow.status).toBe('active');

      // A later recovery of the same card completes on device B and removes A.
      const bAuth = new FakeAuthenticator();
      const synced = a.w.auth.credentials[1]!;
      bAuth.credentials.push(synced);
      bAuth.discoverable = synced.id;
      const bStorage = makeStorage();
      const second = await startedRecovery(a.w.cardHash, a.w.r.syncedPasskeyBackupId, bAuth, bStorage);
      const released = await releaseRecoveryKey(svc.transport, second.id);
      if (released.status !== 'released') throw new Error(`not released: ${released.status}`);
      const recoverOnB = (extra: { acceptLossOfCardsSinceBackup?: boolean } = {}) =>
        recoverWallet({
          transport: svc.transport,
          storageProvider: bStorage,
          secureKeyProvider: makeSecureKeyProvider(),
          passkeyProvider: bAuth,
          walletAppCard: makeWalletAppCard(),
          registerSubCard: makeRegisterSubCard().fn,
          cardVerifier: makeTrustingCardVerifier(),
          capabilities: ['auth_response'],
          cardHash: a.w.cardHash,
          method: 'synced_passkey',
          wrappedBlob: released.wrappedBlob,
          keyringId: released.keyringId,
          recoveryId: second.id,
          ...extra,
        });
      // A's provisional keyring is under A's new key, which the backup does not
      // open: by default B stops before changing anything (that keyring could
      // hold cards accepted since the backup)...
      const keyringBeforeB = (await svc.query<{ keyring_id: string }>('SELECT keyring_id FROM holder_accounts WHERE card_hash = $1', [a.w.cardHash]))[0]!.keyring_id;
      await expect(recoverOnB()).rejects.toMatchObject({ name: 'RecoveryKeyringError', code: 'current_keyring_unreadable' });
      expect((await svc.query<{ keyring_id: string }>('SELECT keyring_id FROM holder_accounts WHERE card_hash = $1', [a.w.cardHash]))[0]!.keyring_id).toBe(keyringBeforeB);
      // ...and goes ahead from the backup's keyring once the holder accepts that.
      const b = await recoverOnB({ acceptLossOfCardsSinceBackup: true });
      expect(b.currentKeyring).toBe('unreadable_accepted');
      expect((await svc.query<{ status: string }>('SELECT status FROM holder_devices WHERE webauthn_credential_id = $1', [aCredential]))[0]!.status).toBe('removed');
      const snapshot = async () => ({
        account: (await svc.query<{ keyring_id: string; service_secret_enc: string }>('SELECT keyring_id, service_secret_enc FROM holder_accounts WHERE card_hash = $1', [a.w.cardHash]))[0]!,
        devices: await svc.query<{ id: string; status: string; device_wrapper: string | null }>(
          'SELECT d.id, d.status, d.device_wrapper FROM holder_devices d JOIN holder_accounts h ON h.id = d.holder_id WHERE h.card_hash = $1 ORDER BY d.id',
          [a.w.cardHash]
        ),
        recoveries: await svc.query<{ id: string; rotation_used_at: Date | null }>('SELECT id, rotation_used_at FROM recovery_windows WHERE backup_reg_id = $1 ORDER BY id', [a.w.r.syncedPasskeyBackupId]),
      });
      const before = await snapshot();
      expect(before.account.keyring_id).toBe(b.keyringId);

      await expect(resumePendingKeyring({ transport: svc.transport, passkeyProvider: a.newAuth, storageProvider: a.storage })).rejects.toMatchObject({ code: 'stale_pending_keyring' });
      expect(await snapshot()).toEqual(before);
      expect(await getPendingKeyring(a.storage)).toMatchObject({ flow: 'recovery' }); // the decision is the host's
      const bOpened = await opened({ transport: svc.transport, passkeyProvider: bAuth, cardHash: a.w.cardHash, storageProvider: bStorage });
      expect(bOpened.primarySecretKey).toEqual(a.before.primarySecretKey);
    });

    it('concurrent keyring PUTs naming the same keyring: exactly one wins, the other gets stale_pending_keyring, and the device unlocks the winner', async () => {
      const w = await newWallet();
      const outcome = await withUnlockedWallet(w.unlock, async (u) => {
        const attempts = await Promise.all(
          [0, 1, 2].map(async () => {
            const blob = encryptKeyring(u.entries, u.decryptionKey);
            const body = await signedRequestBody(svc.transport, u.cardHash, u.primarySecretKey, 'keyring-update', {
              new_encrypted_keyring_blob: bytesToBase64Url(blob),
              rotate_service_secret: false,
              expected_keyring_id: u.keyringId,
              device: { webauthn_credential_id: bytesToBase64Url(u.credentialId), device_wrapper: bytesToBase64Url(wrapForDevice(u.decryptionKey, u.devicePasskeyOutput, u.serviceSecret, { cardHash: u.cardHash, credentialId: u.credentialId })) },
            });
            return { blob, body };
          })
        );
        const settled = await Promise.allSettled(
          attempts.map((x) => putKeyring<{ keyring_id: string }>(svc.transport, u.cardHash, x.body, { authorization: `Bearer ${u.sessionToken}` }, 'test'))
        );
        return { attempts, settled };
      });
      const wins = outcome.settled.map((r, i) => (r.status === 'fulfilled' ? i : -1)).filter((i) => i >= 0);
      expect(wins).toHaveLength(1);
      for (const r of outcome.settled) if (r.status === 'rejected') expect(r.reason).toMatchObject({ code: 'stale_pending_keyring' });
      const winner = outcome.attempts[wins[0]!]!.blob;
      const current = (await svc.query<{ keyring_id: string }>('SELECT keyring_id FROM holder_accounts WHERE card_hash = $1', [w.cardHash]))[0]!;
      expect(current.keyring_id).toBe(computeKeyringId(winner));
      await w.storage.set('keyring', winner);
      expect((await opened(w.unlock)).cardAddresses).toContain(w.cardHash);
    });
  });

  describe('migrateToDeviceWrappers', () => {
    /** A wallet turned into a v0.4 one: keyring under KDF(passkey_output, service_secret), no device wrapper. */
    async function legacyWallet() {
      const w = await newWallet();
      const s = await opened(w.unlock);
      const entries: KeyringEntry[] = await withUnlockedWallet(w.unlock, async (u) => u.entries.map((e) => ({ cardAddress: e.cardAddress, privateKey: e.privateKey.slice() })));
      const legacyKey = deriveDecryptionKey(s.devicePasskeyOutput, s.serviceSecret);
      const legacyBlob = encryptKeyring(entries, legacyKey);
      const signedBody = await signedRequestBody(svc.transport, w.cardHash, s.primarySecretKey, 'keyring-update', {
        new_encrypted_keyring_blob: bytesToBase64Url(legacyBlob),
        rotate_service_secret: false,
        expected_keyring_id: computeKeyringId((await w.storage.get('keyring'))!),
      });
      const put = await svc.transport.request(
        { kind: 'wallet_service' },
        {
          method: 'PUT',
          path: `/accounts/${w.cardHash}/keyring`,
          // Review 2 (H4): a keyring-only PUT needs a device session.
          headers: { 'content-type': 'application/json', authorization: `Bearer ${s.sessionToken}` },
          body: utf8(JSON.stringify(signedBody)),
        }
      );
      expect(put.status).toBe(200);
      await svc.query('UPDATE holder_devices SET device_wrapper = NULL WHERE webauthn_credential_id = $1', [bytesToBase64Url(w.r.passkeyCredentialId)]);
      await w.storage.set('keyring', legacyBlob);
      return { ...w, s, legacyKey, legacyBlob };
    }

    for (const [label, when, alreadyFinalized] of [
      ['before the keyring PUT is sent', 'before', false],
      ['after the keyring PUT succeeded, before the new keyring is cached', 'after', true],
    ] as const) {
      it(`crash ${label}: resumePendingKeyring installs the wrapper and the device unlocks under the new key`, async () => {
        const w = await legacyWallet();
        const transport = crashing(svc.transport, 'PUT', /\/keyring$/, when);
        await expect(migrateToDeviceWrappers({ ...w.unlock, transport, notificationChannels: NOTIFY, syncedPasskey: false })).rejects.toBeInstanceOf(SimulatedCrash);
        expect(await w.storage.get('keyring')).toEqual(w.legacyBlob); // the old cache is untouched
        expect(await getPendingKeyring(w.storage)).toMatchObject({ flow: 'migration' });

        const resumed = await resumePendingKeyring({ transport: svc.transport, passkeyProvider: w.auth, storageProvider: w.storage });
        expect(resumed).toMatchObject({ flow: 'migration', alreadyFinalized });
        const after = await opened(w.unlock);
        expect(after.primarySecretKey).toEqual(w.s.primarySecretKey);
        expect(after.decryptionKey).not.toEqual(w.legacyKey);
      });
    }
  });

  describe('completeDeviceAddAsTarget', () => {
    async function authorizedTarget() {
      const w = await newWallet();
      const auth = new FakeAuthenticator();
      const storage = makeStorage();
      const pairing = await beginDeviceAddAsTarget({
        transport: svc.transport,
        passkeyProvider: auth,
        storageProvider: storage,
        serviceUrl: SERVICE_URL,
        deviceDescription: 'Laptop',
        hardwareBackedKeyStorage: true,
      });
      const win = await openTransferWindow(w.unlock);
      const out = await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode, transferWindowId: win.transferWindowId, serviceUrl: SERVICE_URL });
      expect(out).toMatchObject({ ok: true, path: 'immediate' });
      const complete = (transport: ObliviousProtocolTransport) =>
        completeDeviceAddAsTarget({
          transport,
          passkeyProvider: auth,
          storageProvider: storage,
          secureKeyProvider: makeSecureKeyProvider(),
          walletAppCard: makeWalletAppCard(),
          registerSubCard: makeRegisterSubCard().fn,
          cardVerifier: makeTrustingCardVerifier(),
          capabilities: ['auth_response'],
        });
      return { w, auth, storage, complete };
    }

    // From the moment the SDK has the blob it is re-sealed locally. These are
    // every crash point after that.
    for (const [label, method, path, when] of [
      ['after the one-shot mailbox was read, before the keyring fetch', 'GET', /^\/keyrings\/[^/]+$/, 'before'],
      ['after the one-shot mailbox was read, before the device registration is sent', 'POST', /^\/accounts\/[^/]+\/devices$/, 'before'],
      ['after the device was registered, before the keyring is cached', 'POST', /^\/accounts\/[^/]+\/devices$/, 'after'],
    ] as const) {
      it(`crash ${label}: calling it again completes the add and the target unlocks`, async () => {
        const t = await authorizedTarget();
        await expect(t.complete(crashing(svc.transport, method, path, when))).rejects.toBeInstanceOf(SimulatedCrash);
        expect(await getPendingDeviceAdd(t.storage)).not.toBeNull(); // the hand-off is kept until registration is confirmed

        const done = await t.complete(svc.transport);
        expect(done.status).toBe('completed');
        if (done.status !== 'completed') return;
        expect(await getPendingDeviceAdd(t.storage)).toBeNull();
        const source = await opened(t.w.unlock);
        const target = await opened({ transport: svc.transport, passkeyProvider: t.auth, cardHash: t.w.cardHash, storageProvider: t.storage });
        expect(target.primarySecretKey).toEqual(source.primarySecretKey);
        expect(target.decryptionKey).toEqual(source.decryptionKey);
      });
    }

    // The mailbox is no longer single-read (spec change approved 2026-12-13):
    // the service keeps the blob until the target registers, and every read
    // carries a proof of transfer_secret, so a target whose answer was lost in
    // transit reads it again on the next call.
    it('crash while the mailbox answer is in transit: calling it again completes the add', async () => {
      const t = await authorizedTarget();
      await expect(t.complete(crashing(svc.transport, 'GET', /^\/transfer\/[^/]+\/payload$/, 'after'))).rejects.toBeInstanceOf(SimulatedCrash);
      const done = await t.complete(svc.transport);
      expect(done.status, 'a lost mailbox response burns the hand-off for good (single-read mailbox)').toBe('completed');
    });
  });
});

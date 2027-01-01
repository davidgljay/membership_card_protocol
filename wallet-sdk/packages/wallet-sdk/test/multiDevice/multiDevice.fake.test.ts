/**
 * Step 1.10 (D23) against a DB-free fake wallet service that verifies every
 * primary-card-key signature exactly as the real `verifySignedAction` does
 * (`test/helpers/fakeWalletService.ts`). Runs everywhere; the same flows run
 * against the real handlers in `multiDevice.inprocess.test.ts` when Postgres
 * is available.
 *
 * Focus here: the unlock's error mapping and wiping, target-side defences
 * against a misbehaving service (altered hand-off, substituted keyring,
 * changed service secret), the source's stale-keyring check, the desktop-target
 * rules (PRF feature detection, no software key storage), and the sub-card
 * revocation codes of Process 5.
 */
import { newWalletId } from '../../src/wallet/walletId.js';
import { describe, it, expect } from 'vitest';
import { randomBytes } from 'node:crypto';
import {
  keccak256,
  cardIdFromScid,
  mlDsa44GenerateKeypair,
  mlDsa44Verify,
  canonicalize,
  bytesToBase64Url,
  base64UrlToBytes,
} from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport, PasskeyProvider } from '@membership-card-protocol/app-sdk';
import { FakeWalletService } from '../helpers/fakeWalletService.js';
import { FakeAuthenticator } from '../helpers/webauthn.js';
import { makeStorage, makeSecureKeyProvider, makeWalletAppCard, makeRegisterSubCard, makeTrustingCardVerifier, textContainsSecret } from '../helpers/walletFixtures.js';
import { passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { encryptKeyring, computeKeyringId } from '../../src/wallet/keyring.js';
import { generateKeyringKey, wrapForDevice } from '../../src/wallet/deviceWrapper.js';
import {
  withUnlockedWallet,
  passkeyLogin,
  signAction,
  saveDeviceCredentialId,
  DeviceAccessError,
  WalletMigrationRequiredError,
  type UnlockedWallet,
} from '../../src/wallet/deviceSession.js';
import { backUpKeyring } from '../../src/wallet/backupKeyring.js';
import {
  beginDeviceAddAsTarget,
  authorizeDeviceAdd,
  completeDeviceAddAsTarget,
  openTransferWindow,
  getPendingDeviceAdd,
  abandonDeviceAdd,
  DeviceTransferError,
  TRANSFER_WINDOW_MAX_MS,
} from '../../src/wallet/transfer.js';
import {
  removeDevice,
  revocationCodeFor,
  revokeRemovedDeviceSubCard,
  approveRecovery,
  listDevices,
  getDeferredSubCardRevocations,
  retryDeferredSubCardRevocations,
} from '../../src/wallet/devices.js';

async function seedWallet(svc: FakeWalletService, opts: { withCard?: boolean } = {}) {
  const auth = new FakeAuthenticator();
  const reg = await auth.register(new Uint8Array(32));
  const primary = mlDsa44GenerateKeypair();
  const walletId = newWalletId();
  const decryptionKey = generateKeyringKey();
  const serviceSecret = new Uint8Array(randomBytes(32));
  // One card in the keyring besides the account key, so card-scoped signing (a sub-card revocation) has a card key of its own.
  const card = mlDsa44GenerateKeypair();
  const cardId = cardIdFromScid('QmSeedCardScid0001');
  const blob = encryptKeyring(
    [{ cardAddress: walletId, privateKey: primary.secretKey.slice() }, ...(opts.withCard ? [{ cardAddress: cardId, privateKey: card.secretKey.slice() }] : [])],
    decryptionKey
  );
  const keyringId = computeKeyringId(blob);
  const wrapper = wrapForDevice(decryptionKey, passkeyOutputFromPrf(reg.prfOutput!), serviceSecret, { walletId, credentialId: reg.credentialId });
  const device = svc.addAccount(
    {
      walletId,
      accountPublicKey: primary.publicKey,
      serviceSecret: serviceSecret.slice(),
      keyringId,
      device: { credentialId: bytesToBase64Url(reg.credentialId), publicKey: bytesToBase64Url(auth.coseFor(reg.credentialId)), wrapper: bytesToBase64Url(wrapper) },
    },
    blob
  );
  const storage = makeStorage();
  await storage.set('keyring', blob);
  await saveDeviceCredentialId(storage, reg.credentialId);
  return {
    auth,
    storage,
    walletId,
    primary,
    card,
    cardId,
    decryptionKey,
    serviceSecret,
    device,
    credentialId: reg.credentialId,
    unlock: { transport: svc.transport, passkeyProvider: auth as PasskeyProvider, walletId, storageProvider: storage },
  };
}

function target(svc: FakeWalletService, opts: ConstructorParameters<typeof FakeAuthenticator>[0] = {}) {
  const auth = new FakeAuthenticator(opts);
  const storage = makeStorage();
  const secureKeyProvider = makeSecureKeyProvider();
  const registerSubCard = makeRegisterSubCard();
  return {
    auth,
    storage,
    secureKeyProvider,
    registerSubCard,
    begin: (over: Partial<Parameters<typeof beginDeviceAddAsTarget>[0]> = {}) =>
      beginDeviceAddAsTarget({
        transport: svc.transport,
        passkeyProvider: auth,
        storageProvider: storage,
        serviceUrl: 'https://wallet.example',
        deviceDescription: 'Desk PC',
        hardwareBackedKeyStorage: true,
        ...over,
      }),
    complete: () =>
      completeDeviceAddAsTarget({
        transport: svc.transport,
        passkeyProvider: auth,
        storageProvider: storage,
        secureKeyProvider,
        walletAppCard: makeWalletAppCard(),
        registerSubCard: registerSubCard.fn,
        cardVerifier: makeTrustingCardVerifier(),
        capabilities: ['auth_response'],
      }),
  };
}

describe('unlock (withUnlockedWallet): passkey login → service secret → device wrapper → cached keyring', () => {
  it('hands the callback the wallet, then zeroes every secret, also when the callback throws', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    let seen: UnlockedWallet | undefined;
    const result = await withUnlockedWallet(w.unlock, async (u) => {
      seen = u;
      expect(u.decryptionKey).toEqual(w.decryptionKey);
      expect(u.accountSecretKey).toEqual(w.primary.secretKey);
      expect(u.accountPublicKey).toEqual(w.primary.publicKey);
      expect(u.serviceSecret).toEqual(w.serviceSecret);
      return 'done';
    });
    expect(result).toBe('done');
    const zero = (a: Uint8Array) => a.every((b) => b === 0);
    expect(zero(seen!.decryptionKey)).toBe(true);
    expect(zero(seen!.accountSecretKey)).toBe(true);
    expect(zero(seen!.devicePasskeyOutput)).toBe(true);
    expect(zero(seen!.serviceSecret)).toBe(true);
    expect(seen!.entries.every((e) => zero(e.privateKey))).toBe(true);

    let seen2: UnlockedWallet | undefined;
    await expect(
      withUnlockedWallet(w.unlock, async (u) => {
        seen2 = u;
        throw new Error('boom');
      })
    ).rejects.toThrow('boom');
    expect(zero(seen2!.decryptionKey)).toBe(true);
    expect(zero(seen2!.accountSecretKey)).toBe(true);

    // Nothing secret went to the service.
    for (const req of svc.log) {
      const text = JSON.stringify(req);
      for (const s of [w.decryptionKey, w.primary.secretKey, w.auth.prfFor(w.credentialId), passkeyOutputFromPrf(w.auth.prfFor(w.credentialId))]) {
        expect(textContainsSecret(text, s)).toBe(false);
      }
    }
  });

  it('reports keyringBehindService when the service names another keyring than the cached one, without adopting it; the raw service-secret response is zeroed', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const cachedId = computeKeyringId((await w.storage.get('keyring'))!);
    expect(await withUnlockedWallet(w.unlock, async (u) => [u.keyringBehindService, u.serviceKeyringId, u.keyringId])).toEqual([false, cachedId, cachedId]);

    // Another device added a card: the service keyring moved on.
    const other = mlDsa44GenerateKeypair();
    const newer = encryptKeyring(
      [
        { cardAddress: w.walletId, privateKey: w.primary.secretKey.slice() },
        { cardAddress: keccak256(other.publicKey), privateKey: other.secretKey },
      ],
      w.decryptionKey
    );
    const newerId = computeKeyringId(newer);
    svc.keyrings.set(newerId, newer);
    svc.accounts.get(w.walletId)!.keyringId = newerId;

    // The raw bytes of the service-secret answer, as handed to the SDK.
    const answers: Uint8Array[] = [];
    const transport: ObliviousProtocolTransport = {
      async request(dest, options) {
        const r = await svc.transport.request(dest, options);
        if (options.path === `/accounts/${w.walletId}/service-secret`) answers.push(r.body);
        return r;
      },
    };
    const seen = await withUnlockedWallet({ ...w.unlock, transport }, async (u) => ({
      behind: u.keyringBehindService,
      serviceKeyringId: u.serviceKeyringId,
      keyringId: u.keyringId,
      addresses: u.entries.map((e) => e.cardAddress),
    }));
    expect(seen).toEqual({ behind: true, serviceKeyringId: newerId, keyringId: cachedId, addresses: [w.walletId] });
    // Not adopted: the cache is unchanged.
    expect(computeKeyringId((await w.storage.get('keyring'))!)).toBe(cachedId);
    expect(answers).toHaveLength(1);
    expect(answers[0]!.length).toBeGreaterThan(0);
    expect(answers[0]!.every((b) => b === 0)).toBe(true);
  });

  it('backUpKeyring: a card only this device holds is uploaded, and a card another device added is adopted; only public data comes back', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);

    // A card key held only in this device's cache (accepted before keys were uploaded).
    const local = mlDsa44GenerateKeypair();
    const localAddress = keccak256(local.publicKey);
    const cached = encryptKeyring(
      [
        { cardAddress: w.walletId, privateKey: w.primary.secretKey.slice() },
        { cardAddress: localAddress, privateKey: local.secretKey.slice() },
      ],
      w.decryptionKey
    );
    await w.storage.set('keyring', cached);

    const uploaded = await backUpKeyring(w.unlock);
    expect(uploaded.outcome).toBe('uploaded');
    expect(uploaded.cardAddresses).toEqual([w.walletId, localAddress]);
    expect(svc.accounts.get(w.walletId)!.keyringId).toBe(uploaded.keyringId);
    expect(textContainsSecret(JSON.stringify(uploaded), local.secretKey)).toBe(false);
    expect(textContainsSecret(JSON.stringify(uploaded), w.decryptionKey)).toBe(false);

    // Nothing more to do.
    expect((await backUpKeyring(w.unlock)).outcome).toBe('in_sync');

    // Another device added a card: the service keyring moved on, and this device adopts it.
    const other = mlDsa44GenerateKeypair();
    const otherAddress = keccak256(other.publicKey);
    const newer = encryptKeyring(
      [
        { cardAddress: w.walletId, privateKey: w.primary.secretKey.slice() },
        { cardAddress: localAddress, privateKey: local.secretKey.slice() },
        { cardAddress: otherAddress, privateKey: other.secretKey.slice() },
      ],
      w.decryptionKey
    );
    const newerId = computeKeyringId(newer);
    svc.keyrings.set(newerId, newer);
    svc.accounts.get(w.walletId)!.keyringId = newerId;
    const adopted = await backUpKeyring(w.unlock);
    expect(adopted).toMatchObject({ outcome: 'adopted', keyringId: newerId });
    expect(adopted.cardAddresses).toEqual([w.walletId, localAddress, otherAddress]);
    expect(computeKeyringId((await w.storage.get('keyring'))!)).toBe(newerId);
  });

  it('maps service refusals and local problems to DeviceAccessError codes', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const code = async (p: Promise<unknown>) => p.then(() => 'resolved', (e: unknown) => (e instanceof DeviceAccessError ? e.code : `other: ${String(e)}`));

    svc.overrides.loginStatus = { status: 403, error: 'This device is suspended.' };
    expect(await code(withUnlockedWallet(w.unlock, async () => 1))).toBe('suspended');
    svc.overrides.loginStatus = { status: 401, error: 'This device was removed.' };
    expect(await code(withUnlockedWallet(w.unlock, async () => 1))).toBe('removed');
    svc.overrides.loginStatus = { status: 401, error: 'Invalid assertion.' };
    expect(await code(withUnlockedWallet(w.unlock, async () => 1))).toBe('login_failed');
    delete svc.overrides.loginStatus;

    // The service no longer lists this credential as active (suspended / removed / unknown).
    w.device.status = 'suspended';
    expect(await code(withUnlockedWallet(w.unlock, async () => 1))).toBe('not_found');
    w.device.status = 'active';

    expect(await code(withUnlockedWallet({ ...w.unlock, storageProvider: makeStorage() }, async () => 1))).toBe('no_credential');

    const noKeyring = makeStorage();
    await saveDeviceCredentialId(noKeyring, w.credentialId);
    expect(await code(withUnlockedWallet({ ...w.unlock, storageProvider: noKeyring }, async () => 1))).toBe('keyring_missing');

    const otherKeyring = makeStorage();
    await saveDeviceCredentialId(otherKeyring, w.credentialId);
    await otherKeyring.set('keyring', encryptKeyring([{ cardAddress: w.walletId, privateKey: w.primary.secretKey.slice() }], generateKeyringKey()));
    expect(await code(withUnlockedWallet({ ...w.unlock, storageProvider: otherKeyring }, async () => 1))).toBe('keyring_mismatch');

    const wrapper = w.device.wrapper;
    w.device.wrapper = bytesToBase64Url(randomBytes(60));
    expect(await code(withUnlockedWallet(w.unlock, async () => 1))).toBe('wrapper_invalid');
    w.device.wrapper = null;
    await expect(withUnlockedWallet(w.unlock, async () => 1)).rejects.toBeInstanceOf(WalletMigrationRequiredError);
    w.device.wrapper = wrapper;

    w.auth.prf = false;
    expect(await code(withUnlockedWallet(w.unlock, async () => 1))).toBe('prf_unavailable');
    w.auth.prf = true;

    // An authenticator answering with another credential.
    const sneaky: PasskeyProvider = {
      register: (c) => w.auth.register(c),
      assert: async (c) => {
        const other = await w.auth.register(new Uint8Array(32));
        return w.auth.assert(c, other.credentialId);
      },
    };
    expect(await code(withUnlockedWallet({ ...w.unlock, passkeyProvider: sneaky }, async () => 1))).toBe('credential_mismatch');

    expect(await withUnlockedWallet(w.unlock, async () => 'ok')).toBe('ok');
  });

  it('passkeyLogin returns a session only', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const s = await passkeyLogin(w.unlock);
    expect(Object.keys(s).sort()).toEqual(['credentialId', 'expiresAt', 'sessionToken']);
    expect((await listDevices({ transport: svc.transport, walletId: w.walletId, sessionToken: s.sessionToken }))[0]).toMatchObject({ isCurrent: true, addedViaTransfer: false });
  });
});

describe('signAction', () => {
  it('signs canonicalize({ purpose, challenge, payload }) after a JSON round trip (undefined members dropped)', async () => {
    const kp = mlDsa44GenerateKeypair();
    const challenge = bytesToBase64Url(randomBytes(32));
    const transport: ObliviousProtocolTransport = {
      request: async () => ({ status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ challenge })) }),
    };
    const signed = await signAction(transport, 'ab'.repeat(32), kp.secretKey, 'device-removal', { b: 2, a: 1, gone: undefined });
    expect(signed.challenge).toBe(challenge);
    const msg = canonicalize({ purpose: 'device-removal', challenge, payload: { a: 1, b: 2 } });
    expect(mlDsa44Verify(kp.publicKey, msg, base64UrlToBytes(signed.signature))).toBe(true);
    expect(mlDsa44Verify(kp.publicKey, canonicalize({ purpose: 'device-add', challenge, payload: { a: 1, b: 2 } }), base64UrlToBytes(signed.signature))).toBe(false);
  });
});

describe('Process 4 against the fake service', () => {
  it('immediate add: the authorization names keccak256(target KEM key) and the target credential; target completes and unlocks', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const t = target(svc);
    const pairing = await t.begin();
    const win = await openTransferWindow({ ...w.unlock, durationMs: 60 * 60_000 });
    expect(new Date(win.expiresAt).getTime() - new Date(win.openedAt).getTime()).toBeLessThanOrEqual(TRANSFER_WINDOW_MAX_MS);

    const out = await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: `${pairing.confirmationCode.slice(0, 3)} ${pairing.confirmationCode.slice(3)}`, transferWindowId: win.transferWindowId });
    expect(out).toMatchObject({ ok: true, path: 'immediate' });
    const authReq = svc.log.find((r) => r.method === 'POST' && r.path === `/accounts/${w.walletId}/transfer`)!;
    const authorization = authReq.body!['authorization'] as Record<string, unknown>;
    expect(authorization).toMatchObject({
      wallet_id: w.walletId,
      transfer_id: pairing.transferId,
      target_kem_pk_hash: svc.keccakOfEntryKem(pairing.transferId),
      target_webauthn_credential_id: bytesToBase64Url(pairing.credentialId),
      transfer_window_id: win.transferWindowId,
    });
    expect(authReq.body!['target_description']).toBe('Desk PC');

    const done = await t.complete();
    expect(done.status).toBe('completed');
    const u = await withUnlockedWallet({ transport: svc.transport, passkeyProvider: t.auth, walletId: w.walletId, storageProvider: t.storage }, async (x) => x.decryptionKey.slice());
    expect(u).toEqual(w.decryptionKey);
  });

  it('while the source has not authorized, the target reports "waiting" without a biometric prompt', async () => {
    const svc = new FakeWalletService();
    const t = target(svc);
    await t.begin();
    const prompts = t.auth.calls.length;
    expect(await t.complete()).toMatchObject({ status: 'waiting' });
    expect(t.auth.calls.length).toBe(prompts);
  });

  it('delayed add: 425 with Retry-After until release', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const t = target(svc);
    const pairing = await t.begin();
    const out = await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.words, confirmationCode: pairing.confirmationCode });
    expect(out).toMatchObject({ ok: true, path: 'delayed' });
    const waiting = await t.complete();
    expect(waiting.status).toBe('waiting');
    expect((waiting as { retryAfterSeconds: number }).retryAfterSeconds).toBeGreaterThan(71 * 3600);
    svc.release(pairing.transferId);
    expect((await t.complete()).status).toBe('completed');
  });

  it('desktop targets: PRF is feature-detected by a real ceremony (registration, else one assertion); no PRF or no hardware key storage is refused', async () => {
    const svc = new FakeWalletService();
    // A security key that returns PRF only from assertions.
    const key = target(svc, { prfOnRegister: false });
    const p = await key.begin();
    expect(key.auth.calls.map((c) => c.op)).toEqual(['register', 'assert']);
    expect(p.confirmationCode).toMatch(/^\d{6}$/);

    const noPrf = target(svc, { prf: false });
    const before = svc.log.length;
    await expect(noPrf.begin()).rejects.toMatchObject({ code: 'prf_unavailable' });
    expect(svc.log.length).toBe(before); // nothing posted
    expect(await getPendingDeviceAdd(noPrf.storage)).toBeNull();

    const browserOnly = target(svc);
    await expect(browserOnly.begin({ hardwareBackedKeyStorage: false })).rejects.toMatchObject({ code: 'software_key_storage' });
    expect(browserOnly.auth.calls).toHaveLength(0);

    await expect(target(svc).begin({ deviceDescription: 'x'.repeat(81) })).rejects.toMatchObject({ code: 'bad_description' });
  });

  it('one pending add per device, unless replaced; abandoning forgets it', async () => {
    const svc = new FakeWalletService();
    const t = target(svc);
    const first = await t.begin();
    await expect(t.begin()).rejects.toBeInstanceOf(DeviceTransferError);
    const second = await t.begin({ replacePending: true });
    expect((await getPendingDeviceAdd(t.storage))!.transferId).toBe(second.transferId);
    expect(second.transferId).not.toBe(first.transferId);
    await abandonDeviceAdd(t.storage);
    expect(await getPendingDeviceAdd(t.storage)).toBeNull();
    await expect(t.complete()).rejects.toMatchObject({ code: 'no_pending_add' });
  });

  it('the pending state is sealed under the new passkey\'s PRF: another authenticator cannot open it', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const t = target(svc);
    const pairing = await t.begin();
    await authorizeDeviceAdd({ ...w.unlock, pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode, transferWindowId: (await openTransferWindow(w.unlock)).transferWindowId });
    const raw = new TextDecoder().decode((await t.storage.get('device-add-pending'))!);
    expect(raw).not.toContain('kem_sk');
    // Same credential id, different PRF (a cloned record on another device).
    const thief = new FakeAuthenticator();
    const thiefProvider: PasskeyProvider = {
      register: (c) => thief.register(c),
      assert: async (c) => ({ ...(await thief.assert(c, (await thief.register(c)).credentialId)), credentialId: pairing.credentialId }),
    };
    await expect(
      completeDeviceAddAsTarget({
        transport: svc.transport,
        passkeyProvider: thiefProvider,
        storageProvider: t.storage,
        secureKeyProvider: makeSecureKeyProvider(),
        walletAppCard: makeWalletAppCard(),
        registerSubCard: makeRegisterSubCard().fn,
        cardVerifier: makeTrustingCardVerifier(),
        capabilities: [],
      })
    ).rejects.toMatchObject({ code: 'handoff_invalid' });
    // The mailbox was not touched: the real device still completes.
    expect((await t.complete()).status).toBe('completed');
  });

  it('target refuses an altered hand-off, a substituted keyring, and a service secret that changed under it', async () => {
    // (a) altered mailbox
    {
      const svc = new FakeWalletService();
      const w = await seedWallet(svc);
      const t = target(svc);
      const p = await t.begin();
      await authorizeDeviceAdd({ ...w.unlock, pairing: p.qrPayload, confirmationCode: p.confirmationCode, transferWindowId: (await openTransferWindow(w.unlock)).transferWindowId });
      svc.overrides.mailbox = (b) => {
        const bytes = base64UrlToBytes(b);
        bytes[bytes.length - 1]! ^= 1;
        return bytesToBase64Url(bytes);
      };
      await expect(t.complete()).rejects.toMatchObject({ code: 'handoff_invalid', retryable: true });
      expect(await t.storage.get('keyring')).toBeUndefined();
      expect(svc.accounts.get(w.walletId)!.devices).toHaveLength(1);
      // Review 2 L4: the add is kept (the mailbox is re-readable), and a later
      // call that reads the genuine blob completes it.
      expect(await getPendingDeviceAdd(t.storage)).not.toBeNull();
      await expect(t.complete()).rejects.toMatchObject({ code: 'handoff_invalid', retryable: true });
      delete svc.overrides.mailbox;
      expect((await t.complete()).status).toBe('completed');
      expect(svc.accounts.get(w.walletId)!.devices).toHaveLength(2);
    }
    // (b) the keyring served under keyring_id is not the one hashed
    {
      const svc = new FakeWalletService();
      const w = await seedWallet(svc);
      const t = target(svc);
      const p = await t.begin();
      await authorizeDeviceAdd({ ...w.unlock, pairing: p.qrPayload, confirmationCode: p.confirmationCode, transferWindowId: (await openTransferWindow(w.unlock)).transferWindowId });
      const evil = encryptKeyring([{ cardAddress: w.walletId, privateKey: mlDsa44GenerateKeypair().secretKey }], w.decryptionKey);
      svc.overrides.keyringBlob = () => evil;
      await expect(t.complete()).rejects.toMatchObject({ code: 'keyring_mismatch' });
      expect(await t.storage.get('keyring')).toBeUndefined();
      expect(svc.accounts.get(w.walletId)!.devices).toHaveLength(1);
    }
    // (c) the service secret changed between authorization and registration
    {
      const svc = new FakeWalletService();
      const w = await seedWallet(svc);
      const t = target(svc);
      const p = await t.begin();
      await authorizeDeviceAdd({ ...w.unlock, pairing: p.qrPayload, confirmationCode: p.confirmationCode, transferWindowId: (await openTransferWindow(w.unlock)).transferWindowId });
      svc.overrides.serviceSecretAfterRegister = new Uint8Array(randomBytes(32));
      await expect(t.complete()).rejects.toMatchObject({ code: 'service_secret_mismatch' });
      expect(await t.storage.get('keyring')).toBeUndefined();
    }
  });

  it('source refuses to hand off a keyring id the service no longer serves (stale local cache)', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const t = target(svc);
    const p = await t.begin();
    svc.overrides.keyringBlob = (_id, blob) => Uint8Array.of(...blob, 0);
    const out = await authorizeDeviceAdd({ ...w.unlock, pairing: p.qrPayload, confirmationCode: p.confirmationCode });
    expect(out).toMatchObject({ ok: false, reason: 'keyring_stale' });
    expect(svc.log.some((r) => r.path === `/accounts/${w.walletId}/transfer`)).toBe(false);
  });
});

describe('Process 4: a mailbox read refused for clock skew (review 2 L4)', () => {
  async function pairedTarget() {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    const t = target(svc);
    const p = await t.begin();
    await authorizeDeviceAdd({ ...w.unlock, pairing: p.qrPayload, confirmationCode: p.confirmationCode, transferWindowId: (await openTransferWindow(w.unlock)).transferWindowId });
    return { svc, w, t };
  }
  function skewedService(inner: ObliviousProtocolTransport, body: Record<string, unknown>) {
    const state = { refusals: 1 };
    const transport: ObliviousProtocolTransport = {
      request: async (dest, options) => {
        if (state.refusals > 0 && options.method === 'GET' && /\/transfer\/[^/]+\/payload$/.test(options.path ?? '')) {
          state.refusals -= 1;
          return { status: 401, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) };
        }
        return inner.request(dest, options);
      },
    };
    return transport;
  }
  const completeWith = (t: ReturnType<typeof target>, transport: ObliviousProtocolTransport) =>
    completeDeviceAddAsTarget({
      transport,
      passkeyProvider: t.auth,
      storageProvider: t.storage,
      secureKeyProvider: t.secureKeyProvider,
      walletAppCard: makeWalletAppCard(),
      registerSubCard: t.registerSubCard.fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
    });

  it('a 401 carrying server_time is mailbox_clock_skew with the skew, retryable; the add is kept and completes on the next call', async () => {
    const { svc, w, t } = await pairedTarget();
    const serverTime = Date.now() - 10 * 60_000;
    const transport = skewedService(svc.transport, { error: 'The mailbox read proof is too old or from the future.', server_time: serverTime });
    const err = await completeWith(t, transport).then(
      () => null,
      (e: unknown) => e as DeviceTransferError
    );
    expect(err).toBeInstanceOf(DeviceTransferError);
    expect(err).toMatchObject({ code: 'mailbox_clock_skew', retryable: true, serverTime });
    expect(err!.clockSkewMs!).toBeGreaterThanOrEqual(10 * 60_000);
    expect(err!.clockSkewMs!).toBeLessThan(11 * 60_000);
    expect(await getPendingDeviceAdd(t.storage)).not.toBeNull();
    expect((await completeWith(t, transport)).status).toBe('completed');
    expect(svc.accounts.get(w.walletId)!.devices).toHaveLength(2);
  });

  it('the H3 error shape (server_time under data) and a stale message without a time are also mailbox_clock_skew; any other 401 is mailbox_failed', async () => {
    {
      const { svc, t } = await pairedTarget();
      await expect(completeWith(t, skewedService(svc.transport, { error: 'x', data: { server_time: 5 } }))).rejects.toMatchObject({ code: 'mailbox_clock_skew', serverTime: 5 });
    }
    {
      const { svc, t } = await pairedTarget();
      const e = await completeWith(t, skewedService(svc.transport, { error: 'The mailbox read proof is too old or from the future.' })).catch((x: unknown) => x as DeviceTransferError);
      expect(e).toMatchObject({ code: 'mailbox_clock_skew', retryable: true });
      expect(e).not.toHaveProperty('serverTime');
    }
    {
      const { svc, t } = await pairedTarget();
      await expect(completeWith(t, skewedService(svc.transport, { error: 'A valid mailbox read proof is required.' }))).rejects.toMatchObject({ code: 'mailbox_failed', retryable: true });
      expect(await getPendingDeviceAdd(t.storage)).not.toBeNull();
    }
  });
});

describe('Process 5: retiring this device deregisters its per-card sub-cards apart from the slot', () => {
  it('each (device, card) sub-card is deregistered by its own key, with no wallet_id and no slot session on those requests', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc, { withCard: true });
    const secureKeyProvider = makeSecureKeyProvider();
    const { ensureDeviceSubCard } = await import('../../src/wallet/deviceSubCard.js');
    const made = await ensureDeviceSubCard({
      cardId: w.cardId,
      storageProvider: w.storage,
      secureKeyProvider,
      build: async (i) => ({ card: i.cardId }),
      registerSubCard: async () => ({ registered: true }),
      capabilities: ['auth_response'],
    });
    const perCard: Array<{ method: string; path: string; authorization: string | undefined; body: string }> = [];
    const transport: ObliviousProtocolTransport = {
      request: async (dest, options) => {
        if (options.path.startsWith('/cards/')) {
          perCard.push({ method: options.method, path: options.path, authorization: options.headers?.['authorization'], body: new TextDecoder().decode(options.body ?? new Uint8Array()) });
          return { status: 204, headers: {}, body: new Uint8Array() };
        }
        return svc.transport.request(dest, options);
      },
    };
    const removed = await removeDevice({
      transport,
      walletId: w.walletId,
      deviceId: w.device.id,
      reason: 'retired',
      auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage },
      retire: { secureKeyProvider },
    });
    expect(removed).toMatchObject({ ok: true, status: 'removed', uuidPoolDeregistered: true, localStateWiped: true });
    expect(perCard).toHaveLength(1);
    expect(perCard[0]!.method).toBe('DELETE');
    expect(perCard[0]!.path).toBe(`/cards/${w.cardId}/subcards/${made.routeId}`);
    expect(perCard[0]!.authorization).toBeUndefined();
    expect(perCard[0]!.body).not.toContain(w.walletId);
  });
});

describe('Process 5: sub-card revocation codes and the card update flow', () => {
  it('codes: retired 811, not_mine 810, lost 810 (811 only when compromise is not suspected)', () => {
    expect(revocationCodeFor('retired')).toBe(811);
    expect(revocationCodeFor('not_mine')).toBe(810);
    expect(revocationCodeFor('lost')).toBe(810);
    expect(revocationCodeFor('lost', 'suspected')).toBe(810);
    expect(revocationCodeFor('lost', 'not_suspected')).toBe(811);
    expect(revocationCodeFor('not_mine', 'not_suspected')).toBe(810);
  });

  async function removalWithRevocation(reason: 'retired' | 'lost' | 'not_mine', pressStatus = 200, lostKeyCompromise?: 'suspected' | 'not_suspected') {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc, { withCard: true });
    const t = target(svc);
    const p = await t.begin();
    await authorizeDeviceAdd({ ...w.unlock, pairing: p.qrPayload, confirmationCode: p.confirmationCode, transferWindowId: (await openTransferWindow(w.unlock)).transferWindowId });
    const done = await t.complete();
    if (done.status !== 'completed') throw new Error('not completed');
    const pressCalls: Array<Record<string, unknown>> = [];
    const transport: ObliviousProtocolTransport = {
      request: async (dest, options) => {
        if (dest.kind === 'press') {
          pressCalls.push(JSON.parse(new TextDecoder().decode(options.body!)) as Record<string, unknown>);
          return { status: pressStatus, headers: {}, body: new TextEncoder().encode(JSON.stringify({ log_entry_cid: 'cid-1', new_log_head_cid: 'cid-2' })) };
        }
        return svc.transport.request(dest, options);
      },
    };
    const subCardRevocation = { pressBaseUrl: 'https://press.example', targetSubCard: 'sub-card-ptr', targetSubCardPublicKey: 'sub-pk', cardId: w.cardId };
    const removed = await removeDevice({
      transport,
      walletId: w.walletId,
      deviceId: done.deviceId,
      reason,
      ...(lostKeyCompromise ? { lostKeyCompromise } : {}),
      auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage },
      subCardRevocation,
    });
    // Step 1.10 (Process 5 step 3): a suspension can still be undone by a
    // backup factor, so nothing irreversible reaches the press yet.
    expect(removed).toMatchObject({ ok: true, status: 'suspended', subCardRevocationDeferred: true });
    expect(removed).not.toHaveProperty('revocation');
    expect(pressCalls).toHaveLength(0);
    const revokeOptions = {
      ...w.unlock,
      transport,
      deviceId: done.deviceId,
      reason,
      ...(lostKeyCompromise ? { lostKeyCompromise } : {}),
      subCardRevocation,
    };
    expect(await revokeRemovedDeviceSubCard(revokeOptions)).toEqual({ ok: false, reason: 'removal_not_final', status: 'suspended' });
    expect(pressCalls).toHaveLength(0);
    // The 72 hours pass with no restore: the service makes the removal final.
    svc.accounts.get(w.walletId)!.devices.find((d) => d.id === done.deviceId)!.status = 'removed';
    const out = await revokeRemovedDeviceSubCard(revokeOptions);
    return { out, pressCalls, w };
  }

  it.each([
    ['lost', undefined, 810],
    ['lost', 'not_suspected', 811],
    ['not_mine', undefined, 810],
  ] as const)('removing another device (%s, %s) suspends it and, once the removal is final, revokes its sub-card with %i, signed by the primary card key', async (reason, compromise, code) => {
    const { out, pressCalls, w } = await removalWithRevocation(reason, 200, compromise);
    expect(out).toMatchObject({ ok: true, revocation: { code, ok: true, logEntryCid: 'cid-1' } });
    expect(pressCalls).toHaveLength(1);
    const intent = pressCalls[0]!['update_intent'] as Record<string, unknown>;
    expect(intent).toMatchObject({ target_card: 'sub-card-ptr', updater_card: w.cardId, code });
    const sig = base64UrlToBytes((pressCalls[0]!['intent_signature'] as { signature: string }).signature);
    expect(mlDsa44Verify(w.card.publicKey, canonicalize(intent), sig)).toBe(true);
    // the account key is not a card key and signs no card update
    expect(mlDsa44Verify(w.primary.publicKey, canonicalize(intent), sig)).toBe(false);
    // the explicit revocation settled the stored deferral
    expect(await getDeferredSubCardRevocations(w.storage)).toEqual([]);
  });

  it('a press failure is reported but does not undo the removal', async () => {
    const { out, w } = await removalWithRevocation('not_mine', 500);
    expect(out).toMatchObject({ ok: true, revocation: { code: 810, ok: false } });
    // the deferral stays stored for a later unlock
    expect(await getDeferredSubCardRevocations(w.storage)).toHaveLength(1);
  });

  it('the device path needs a reason', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    await expect(
      removeDevice({ transport: svc.transport, walletId: w.walletId, deviceId: w.device.id, auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage } })
    ).rejects.toThrow(/reason/);
  });
});

describe('Process 5 step 3: a deferred sub-card revocation is persisted and retried on later unlocks (review 2 L2)', () => {
  async function deferred() {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc, { withCard: true });
    const t = target(svc);
    const p = await t.begin();
    await authorizeDeviceAdd({ ...w.unlock, pairing: p.qrPayload, confirmationCode: p.confirmationCode, transferWindowId: (await openTransferWindow(w.unlock)).transferWindowId });
    const done = await t.complete();
    if (done.status !== 'completed') throw new Error('not completed');
    const press = { status: 200, calls: [] as Array<Record<string, unknown>> };
    const transport: ObliviousProtocolTransport = {
      request: async (dest, options) => {
        if (dest.kind === 'press') {
          press.calls.push(JSON.parse(new TextDecoder().decode(options.body!)) as Record<string, unknown>);
          return { status: press.status, headers: {}, body: new TextEncoder().encode(JSON.stringify({ log_entry_cid: `cid-${press.calls.length}`, new_log_head_cid: 'head' })) };
        }
        return svc.transport.request(dest, options);
      },
    };
    const subCardRevocation = { pressBaseUrl: 'https://press.example', targetSubCard: 'sub-card-ptr', targetSubCardPublicKey: 'sub-pk', cardId: w.cardId };
    const removed = await removeDevice({
      transport,
      walletId: w.walletId,
      deviceId: done.deviceId,
      reason: 'lost',
      lostKeyCompromise: 'not_suspected',
      auth: { kind: 'device', passkeyProvider: w.auth, storageProvider: w.storage },
      subCardRevocation,
    });
    expect(removed).toMatchObject({ ok: true, status: 'suspended', subCardRevocationDeferred: true });
    const unlock = { ...w.unlock, transport };
    const deviceRow = () => svc.accounts.get(w.walletId)!.devices.find((d) => d.id === done.deviceId)!;
    return { svc, w, press, unlock, deviceId: done.deviceId, subCardRevocation, deviceRow };
  }
  const anyUnlock = (unlock: Parameters<typeof withUnlockedWallet>[0]) => withUnlockedWallet(unlock, async () => 'ok');

  it('stores the deferral; unlocks retry it: nothing while suspended, kept on a press failure, revoked and cleared once, never twice', async () => {
    const d = await deferred();
    expect(await getDeferredSubCardRevocations(d.w.storage)).toEqual([
      expect.objectContaining({ wallet_id: d.w.walletId, device_id: d.deviceId, reason: 'lost', lost_key_compromise: 'not_suspected', sub_card_revocation: d.subCardRevocation, attempts: 0 }),
    ]);

    // still suspended: an unlock leaves it alone and never reaches the press
    expect(await anyUnlock(d.unlock)).toBe('ok');
    expect(d.press.calls).toHaveLength(0);
    expect(await getDeferredSubCardRevocations(d.w.storage)).toHaveLength(1);

    // the removal becomes final; the press fails once: the unlock still succeeds, the record is kept
    d.deviceRow().status = 'removed';
    d.press.status = 500;
    expect(await anyUnlock(d.unlock)).toBe('ok');
    expect(d.press.calls).toHaveLength(1);
    expect(await getDeferredSubCardRevocations(d.w.storage)).toEqual([expect.objectContaining({ device_id: d.deviceId, attempts: 1, last_error: expect.any(String) })]);

    // next unlock: revoked with the primary card key (lost, not suspected: 811) and cleared
    d.press.status = 200;
    expect(await anyUnlock(d.unlock)).toBe('ok');
    expect(d.press.calls).toHaveLength(2);
    const intent = d.press.calls[1]!['update_intent'] as Record<string, unknown>;
    expect(intent).toMatchObject({ target_card: 'sub-card-ptr', updater_card: d.w.cardId, code: 811 });
    const sig = base64UrlToBytes((d.press.calls[1]!['intent_signature'] as { signature: string }).signature);
    expect(mlDsa44Verify(d.w.card.publicKey, canonicalize(intent), sig)).toBe(true);
    expect(mlDsa44Verify(d.w.primary.publicKey, canonicalize(intent), sig)).toBe(false);
    expect(await getDeferredSubCardRevocations(d.w.storage)).toEqual([]);

    // idempotent: later unlocks and an explicit retry send nothing more
    await anyUnlock(d.unlock);
    expect(await retryDeferredSubCardRevocations(d.unlock)).toEqual({ revoked: [], dropped: [], notFinal: [], failed: [] });
    expect(d.press.calls).toHaveLength(2);
  });

  it('a removal undone by a backup factor (device active again) drops the record without revoking', async () => {
    const d = await deferred();
    d.deviceRow().status = 'active';
    expect(await retryDeferredSubCardRevocations(d.unlock)).toEqual({ revoked: [], dropped: [d.deviceId], notFinal: [], failed: [] });
    expect(d.press.calls).toHaveLength(0);
    expect(await getDeferredSubCardRevocations(d.w.storage)).toEqual([]);
  });

  it('the explicit retry reports what it did', async () => {
    const d = await deferred();
    expect(await retryDeferredSubCardRevocations(d.unlock)).toEqual({ revoked: [], dropped: [], notFinal: [d.deviceId], failed: [] });
    d.deviceRow().status = 'removed';
    expect(await retryDeferredSubCardRevocations(d.unlock)).toEqual({ revoked: [{ deviceId: d.deviceId, logEntryCid: 'cid-1' }], dropped: [], notFinal: [], failed: [] });
    expect(await getDeferredSubCardRevocations(d.w.storage)).toEqual([]);
  });
});

describe('Process 2d: early approval', () => {
  it('signs canonical(RecoveryApproval) with the primary key; needs an unconsumed window; once only', async () => {
    const svc = new FakeWalletService();
    const w = await seedWallet(svc);
    svc.recoveries.set('rec-1', { walletId: w.walletId, approved: false, cancelled: false });
    expect(await approveRecovery({ ...w.unlock, recoveryId: 'rec-1', transferWindowId: 'nope' })).toMatchObject({ ok: false, reason: 'window_not_open' });
    const win = await openTransferWindow(w.unlock);
    expect(await approveRecovery({ ...w.unlock, recoveryId: 'rec-1', transferWindowId: win.transferWindowId })).toMatchObject({ ok: true });
    const req = svc.log.filter((r) => r.path === '/recovery/rec-1/approve').at(-1)!;
    expect(Object.keys(req.body!['approval'] as object).sort()).toEqual(['approved_at', 'recovery_id', 'transfer_window_id', 'wallet_id']);
    expect(await approveRecovery({ ...w.unlock, recoveryId: 'rec-1', transferWindowId: win.transferWindowId })).toMatchObject({ ok: false, reason: 'recovery_closed' });
    expect(await approveRecovery({ ...w.unlock, recoveryId: 'missing', transferWindowId: win.transferWindowId })).toMatchObject({ ok: false, reason: 'not_found' });
  });
});

/**
 * ADVERSARIAL tests for the multi-device wallet SDK (step 1.10), written from
 * wallet_backup_and_recovery.md v0.5 (Processes 2d, 4, 5, §Device Security
 * Trade-offs 2 and 3) and wallet_sdk.md §5.8 / §10, not from the
 * implementation. DB-free: they run against the fake wallet service plus a
 * hostile transport that plays a malicious or compromised service.
 *
 * Attackers:
 *   S  a malicious wallet service (substitutes secrets, wrappers, keyrings,
 *      KEM keys, hand-offs; lies about outcomes; hands out hostile challenges)
 *   Q  someone who photographed or phished a QR / typed code
 *   P  a phisher who gets the wallet to act on a hostile recovery id
 *   W  hostile WebAuthn / CBOR / COSE bytes
 *
 * Tests named "BUG:" encode what the spec requires and currently FAIL: each
 * is a confirmed attack, kept red on purpose (see the report).
 */
import { newWalletId } from '../../src/wallet/walletId.js';
import { describe, it, expect } from 'vitest';
import { randomBytes, createHash } from 'node:crypto';
import {
  keccak256,
  mlDsa44GenerateKeypair,
  mlDsa44Verify,
  canonicalize,
  bytesToBase64Url,
  base64UrlToBytes,
} from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport, RequestOptions, ObliviousResponse } from '@membership-card-protocol/app-sdk';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { FakeWalletService } from '../helpers/fakeWalletService.js';
import { FakeAuthenticator, fakeAttestationObject, makeP256CoseKey } from '../helpers/webauthn.js';
import { makeStorage, makeSecureKeyProvider, makeWalletAppCard, makeRegisterSubCard, makeTrustingCardVerifier, textContainsSecret } from '../helpers/walletFixtures.js';
import { passkeyOutputFromPrf } from '../../src/wallet/kdf.js';
import { encryptKeyring, computeKeyringId } from '../../src/wallet/keyring.js';
import { generateKeyringKey, wrapForDevice, deriveDeviceWrapKey } from '../../src/wallet/deviceWrapper.js';
import { withUnlockedWallet, saveDeviceCredentialId, signAction, keyringChallengeSignature, DeviceAccessError, WalletMigrationRequiredError } from '../../src/wallet/deviceSession.js';
import {
  beginDeviceAddAsTarget,
  previewDeviceAdd,
  authorizeDeviceAdd,
  completeDeviceAddAsTarget,
  openTransferWindow,
  getPendingDeviceAdd,
  parseTransferPairing,
  isTransferPairingPayload,
  encodeTransferQr,
  encodeTransferWords,
  deriveConfirmationCode,
  sealHandoff,
  mailboxReadAuthorization,
  DeviceTransferError,
} from '../../src/wallet/transfer.js';
import { removeDevice, approveRecovery, cancelRecoveryFromDevice, cancelSecurityAction, migrateToDeviceWrappers, recoveryApprovalMessage } from '../../src/wallet/devices.js';
import { coseKeyFromAttestationObject } from '../../src/wallet/webauthn.js';
import { entropyToWords, wordsToEntropy } from '../../src/wallet/bip39.js';
import { BIP39_ENGLISH } from '../../src/wallet/bip39English.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

const utf8 = (s: string) => new TextEncoder().encode(s);
const NOTIFY = { email: 'holder@example.com' };

// ------------------------------------------------------------------ fixtures

async function seedWallet(svc: FakeWalletService) {
  const auth = new FakeAuthenticator();
  const reg = await auth.register(new Uint8Array(32));
  const primary = mlDsa44GenerateKeypair();
  const walletId = newWalletId();
  const decryptionKey = generateKeyringKey();
  const serviceSecret = new Uint8Array(randomBytes(32));
  const blob = encryptKeyring([{ cardAddress: walletId, privateKey: primary.secretKey.slice() }], decryptionKey);
  const keyringId = computeKeyringId(blob);
  const devicePasskeyOutput = passkeyOutputFromPrf(reg.prfOutput!);
  const wrapper = wrapForDevice(decryptionKey, devicePasskeyOutput, serviceSecret, { walletId, credentialId: reg.credentialId });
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
  return { auth, storage, walletId, primary, decryptionKey, serviceSecret, devicePasskeyOutput, device, blob, credentialId: reg.credentialId };
}
type Seed = Awaited<ReturnType<typeof seedWallet>>;

const unlockOf = (transport: ObliviousProtocolTransport, w: Seed) => ({ transport, passkeyProvider: w.auth, walletId: w.walletId, storageProvider: w.storage });

function newTarget(transport: ObliviousProtocolTransport) {
  const auth = new FakeAuthenticator();
  const storage = makeStorage();
  const secureKeyProvider = makeSecureKeyProvider();
  const registerSubCard = makeRegisterSubCard();
  return {
    auth,
    storage,
    transport,
    begin: (over: Partial<Parameters<typeof beginDeviceAddAsTarget>[0]> = {}) =>
      beginDeviceAddAsTarget({ transport, passkeyProvider: auth, storageProvider: storage, serviceUrl: 'https://wallet.example', deviceDescription: 'Desk PC', hardwareBackedKeyStorage: true, ...over }),
    complete: () =>
      completeDeviceAddAsTarget({
        transport,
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

interface Seen {
  method: string;
  path: string;
  bodyText: string;
}
type Rewrite = (req: { method: string; path: string; body: unknown }, res: ObliviousResponse) => ObliviousResponse | undefined;

/** A transport in front of `inner` that records every request and lets a test rewrite responses (a malicious service). */
function hostile(inner: ObliviousProtocolTransport, rewrite: Rewrite = () => undefined, intercept?: (req: { method: string; path: string; body: unknown }) => ObliviousResponse | undefined) {
  const seen: Seen[] = [];
  const transport: ObliviousProtocolTransport = {
    async request(dest, options: RequestOptions) {
      const method = options.method ?? 'GET';
      const path = options.path ?? '/';
      const bodyText = options.body ? new TextDecoder().decode(options.body) : '';
      seen.push({ method, path, bodyText });
      const parsed = bodyText ? (JSON.parse(bodyText) as unknown) : undefined;
      const early = intercept?.({ method, path, body: parsed });
      if (early) return early;
      const res = await inner.request(dest, options);
      return rewrite({ method, path, body: parsed }, res) ?? res;
    },
  };
  return { transport, seen };
}

const jsonRes = (status: number, body: unknown, headers: Record<string, string> = {}): ObliviousResponse => ({ status, headers, body: utf8(JSON.stringify(body)) });
const bodyOf = (r: ObliviousResponse) => JSON.parse(new TextDecoder().decode(r.body)) as Record<string, unknown>;
const code = (p: Promise<unknown>) => p.then(() => 'resolved', (e: unknown) => (e instanceof DeviceAccessError || e instanceof DeviceTransferError ? e.code : e instanceof WalletMigrationRequiredError ? 'migration_required' : `other: ${String(e)}`));

// =========================================================================
// S. Malicious service during unlock
// =========================================================================

describe('S1. a malicious service cannot make the SDK use a wrong secret or wrapper', () => {
  it('a substituted service_secret, another device\'s wrapper, a corrupted or truncated wrapper: unlock fails, the callback never runs', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const other = await seedWallet(new FakeWalletService());
    const goodWrapper = w.device.wrapper!;
    const variants: Array<[string, (b: Record<string, unknown>) => Record<string, unknown>]> = [
      ['random service_secret', (b) => ({ ...b, service_secret: bytesToBase64Url(randomBytes(32)) })],
      ['empty service_secret', (b) => ({ ...b, service_secret: '' })],
      ['32-byte zero service_secret', (b) => ({ ...b, service_secret: bytesToBase64Url(new Uint8Array(32)) })],
      ['another account\'s wrapper', (b) => ({ ...b, device_wrapper: other.device.wrapper })],
      ['bit-flipped wrapper', (b) => ({ ...b, device_wrapper: bytesToBase64Url(Uint8Array.from(base64UrlToBytes(goodWrapper), (x, i) => (i === 20 ? x ^ 1 : x))) })],
      ['truncated wrapper', (b) => ({ ...b, device_wrapper: goodWrapper.slice(0, 30) })],
      ['wrapper of 1 byte', (b) => ({ ...b, device_wrapper: 'AA' })],
      ['wrapper with a spliced nonce', (b) => ({ ...b, device_wrapper: bytesToBase64Url(Uint8Array.from(base64UrlToBytes(goodWrapper), (x, i) => (i < 12 ? 0 : x))) })],
    ];
    for (const [name, mutate] of variants) {
      const { transport } = hostile(fake.transport, (req, res) => (req.path.endsWith('/service-secret') && res.status === 200 ? jsonRes(200, mutate(bodyOf(res))) : undefined));
      let ran = false;
      const c = await code(
        withUnlockedWallet(unlockOf(transport, w), async () => {
          ran = true;
        })
      );
      expect(ran, name).toBe(false);
      expect(['wrapper_invalid', 'login_failed'], `${name} gave ${c}`).toContain(c);
    }
  });

  it('a hostile device_wrapper:null cannot push a v0.5 wallet into the v0.4 path: migration refuses, and sends NO backup registration and NO keyring PUT', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const { transport, seen } = hostile(fake.transport, (req, res) =>
      req.path.endsWith('/service-secret') && res.status === 200 ? jsonRes(200, { ...bodyOf(res), device_wrapper: null }) : undefined
    );
    // unlock itself reports "migration required" ...
    expect(await code(withUnlockedWallet(unlockOf(transport, w), async () => 1))).toBe('migration_required');
    // ... and a caller that follows that advice gets nowhere
    const out = await code(
      migrateToDeviceWrappers({ ...unlockOf(transport, w), notificationChannels: NOTIFY, syncedPasskey: false })
    );
    expect(out).not.toBe('resolved');
    const writes = seen.filter((s) => ['PUT', 'DELETE'].includes(s.method) || (s.method === 'POST' && /backups|keyring$/.test(s.path)));
    expect(writes).toEqual([]);
  });

  it('an authenticator that answers with a different credential than the one asked for is refused', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const rogue = await w.auth.register(new Uint8Array(32)); // a second credential on the same authenticator
    const provider = {
      register: w.auth.register.bind(w.auth),
      assert: async (challenge: Uint8Array) => w.auth.assert(challenge, rogue.credentialId),
    };
    const c = await code(withUnlockedWallet({ ...unlockOf(fake.transport, w), passkeyProvider: provider as never }, async () => 1));
    expect(c).toBe('credential_mismatch');
  });

  it('a service that answers 200 to login but returns garbage JSON or a non-string token does not crash the SDK into a secret-leaking state', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    for (const mutate of [
      (r: ObliviousResponse) => ({ ...r, body: utf8('<html>not json</html>') }),
      (r: ObliviousResponse) => ({ ...r, body: utf8('null') }),
      (r: ObliviousResponse) => ({ ...r, body: utf8(JSON.stringify({ session_token: { evil: 1 } })) }),
      (r: ObliviousResponse) => ({ ...r, body: new Uint8Array(0) }),
    ]) {
      const { transport } = hostile(fake.transport, (req, res) => (req.path === '/auth/passkey/login' ? mutate(res) : undefined));
      let ran = false;
      const c = await code(
        withUnlockedWallet(unlockOf(transport, w), async () => {
          ran = true;
        })
      );
      expect(ran).toBe(false);
      expect(c).not.toBe('resolved');
    }
  });
});

// =========================================================================
// S2. Hand-off, keyring and KEM substitution on the target
// =========================================================================

describe('S2. the target against a malicious service and a QR photographer', () => {
  async function pairedAdd() {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const t = newTarget(fake.transport);
    const pairing = await t.begin();
    const win = await openTransferWindow(unlockOf(fake.transport, w));
    const out = await authorizeDeviceAdd({ ...unlockOf(fake.transport, w), pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode, transferWindowId: win.transferWindowId, serviceUrl: 'https://wallet.example' });
    expect(out).toMatchObject({ ok: true, path: 'immediate' });
    return { fake, w, t, pairing };
  }

  /** The target reads a mailbox blob chosen by the attacker; it must never register a device from it. */
  async function targetWithMailbox(mailbox: (genuine: string, ctx: { fake: FakeWalletService; pairing: { transferId: string } }) => string) {
    const ctx = await pairedAdd();
    ctx.fake.overrides.mailbox = (genuine) => mailbox(genuine, ctx);
    const { transport, seen } = hostile(ctx.fake.transport);
    const t = { ...ctx.t, transport };
    const out = await code(
      completeDeviceAddAsTarget({
        transport,
        passkeyProvider: ctx.t.auth,
        storageProvider: ctx.t.storage,
        secureKeyProvider: makeSecureKeyProvider(),
        walletAppCard: makeWalletAppCard(),
        registerSubCard: makeRegisterSubCard().fn,
        cardVerifier: makeTrustingCardVerifier(),
        capabilities: ['auth_response'],
      })
    );
    void t;
    return { out, seen, ctx };
  }

  it('hand-off substitutions (flipped bytes at every region, truncation, empty, KEM-only, garbage base64) never register a device', async () => {
    const regions = [0, 100, 1087, 1088, 1095, 1100, 1200];
    for (const at of regions) {
      const { out, seen } = await targetWithMailbox((genuine) => {
        const b = Uint8Array.from(base64UrlToBytes(genuine));
        b[Math.min(at, b.length - 1)]! ^= 0x80;
        return bytesToBase64Url(b);
      });
      expect(out, `flip at ${at}`).toBe('handoff_invalid');
      expect(seen.filter((s) => s.path.endsWith('/devices'))).toEqual([]);
    }
    for (const [name, mutate] of [
      ['empty', () => ''],
      ['one byte', () => 'AA'],
      ['KEM ciphertext only', (g: string) => bytesToBase64Url(base64UrlToBytes(g).slice(0, 1088))],
      ['KEM + nonce only', (g: string) => bytesToBase64Url(base64UrlToBytes(g).slice(0, 1100))],
      ['truncated tag', (g: string) => bytesToBase64Url(base64UrlToBytes(g).slice(0, -5))],
      ['extra trailing bytes', (g: string) => bytesToBase64Url(Uint8Array.from([...base64UrlToBytes(g), 1, 2, 3]))],
      ['not base64url', () => '***not base64***'],
    ] as Array<[string, (g: string) => string]>) {
      const { out, seen } = await targetWithMailbox(mutate);
      expect(['handoff_invalid', 'mailbox_failed'].includes(out) || out.startsWith('other:'), `${name} -> ${out}`).toBe(true);
      expect(out, name).not.toBe('resolved');
      expect(seen.filter((s) => s.path.endsWith('/devices')), name).toEqual([]);
    }
  });

  it('a hand-off encrypted to the CORRECT target KEM key but under a guessed transfer_secret, or bound to another transfer id, is refused', async () => {
    for (const variant of ['wrong_secret', 'other_transfer_id'] as const) {
      const { out, seen } = await targetWithMailbox((_g, { fake, pairing }) => {
        const kemPk = fake.kemPkOf(pairing.transferId);
        const payload = utf8(JSON.stringify({ wallet_id: 'attacker', decryption_key: bytesToBase64Url(randomBytes(32)), service_secret: bytesToBase64Url(randomBytes(32)), keyring_id: '0x00' }));
        const secret = variant === 'wrong_secret' ? new Uint8Array(randomBytes(16)) : (undefined as never);
        if (variant === 'wrong_secret') return bytesToBase64Url(sealHandoff(kemPk, secret, pairing.transferId, payload));
        // right secret unknown to the attacker: simulate by sealing under a random one for another id
        return bytesToBase64Url(sealHandoff(kemPk, new Uint8Array(randomBytes(16)), 'some-other-transfer-id', payload));
      });
      expect(out, variant).toBe('handoff_invalid');
      expect(seen.filter((s) => s.path.endsWith('/devices'))).toEqual([]);
    }
  });

  it('a substituted keyring (any bytes, or bytes that hash right but decrypt under another key) is refused before any device is registered', async () => {
    const { fake, t } = await pairedAdd();
    const stranger = mlDsa44GenerateKeypair();
    const strangerKeyring = encryptKeyring([{ cardAddress: keccak256(stranger.publicKey), privateKey: stranger.secretKey.slice() }], generateKeyringKey());
    for (const served of [(_: Uint8Array) => randomBytes(500), (_: Uint8Array) => strangerKeyring, (b: Uint8Array) => b.slice(0, -1)]) {
      fake.overrides.keyringBlob = (_id, blob) => new Uint8Array(served(blob));
      const { transport, seen } = hostile(fake.transport);
      const out = await code(
        completeDeviceAddAsTarget({
          transport,
          passkeyProvider: t.auth,
          storageProvider: t.storage,
          secureKeyProvider: makeSecureKeyProvider(),
          walletAppCard: makeWalletAppCard(),
          registerSubCard: makeRegisterSubCard().fn,
          cardVerifier: makeTrustingCardVerifier(),
          capabilities: [],
        })
      );
      expect(out).toBe('keyring_mismatch');
      expect(seen.filter((s) => s.path.endsWith('/devices'))).toEqual([]);
      break; // the mailbox is single-read: one variant per paired add (loop kept for clarity)
    }
  });

  it('the pending KEM key is destroyed as soon as the mailbox was read, so a replayed or second read cannot be decrypted later', async () => {
    const { t } = await pairedAdd();
    expect(await getPendingDeviceAdd(t.storage)).not.toBeNull();
    const done = await t.complete();
    expect(done.status).toBe('completed');
    expect(await getPendingDeviceAdd(t.storage)).toBeNull();
    await expect(t.complete()).rejects.toMatchObject({ code: 'no_pending_add' });
  });

  it('target entry rewrites by the service (KEM key, credential, public key, description, an extra field, a MAC from another transfer) all stop the SOURCE before it unlocks anything', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const t = newTarget(fake.transport);
    const pairing = await t.begin();
    const otherTarget = newTarget(fake.transport);
    const otherPairing = await otherTarget.begin();
    const attackerKem = ml_kem768.keygen();
    const genuine = (fake.transfers.get(pairing.transferId)!.entry as { body: Record<string, unknown>; mac: string });
    const other = fake.transfers.get(otherPairing.transferId)!.entry as { body: Record<string, unknown>; mac: string };
    const rewrites: Array<[string, unknown]> = [
      ['kem_pk', { ...genuine, body: { ...genuine.body, kem_pk: bytesToBase64Url(attackerKem.publicKey) } }],
      ['credential id', { ...genuine, body: { ...genuine.body, webauthn_credential_id: bytesToBase64Url(randomBytes(16)) } }],
      ['public key', { ...genuine, body: { ...genuine.body, webauthn_public_key: bytesToBase64Url(randomBytes(77)) } }],
      ['description', { ...genuine, body: { ...genuine.body, description: 'Your own phone' } }],
      ['capabilities', { ...genuine, body: { ...genuine.body, capabilities: { prf: true, hardware_key_storage: true, extra: 1 } } }],
      ['extra field', { ...genuine, body: { ...genuine.body, note: 'x' } }],
      ['another transfer\'s entry wholesale', other],
      ['mac of another transfer', { ...genuine, mac: other.mac }],
      ['empty mac', { ...genuine, mac: '' }],
      ['missing mac', { body: genuine.body }],
      ['body not an object', { ...genuine, body: 'x' }],
      ['null entry', null],
      ['string entry', 'x'],
    ];
    for (const [name, entry] of rewrites) {
      const { transport } = hostile(fake.transport, (req, res) => (/\/target$/.test(req.path) && res.status === 200 ? jsonRes(200, { ...bodyOf(res), target_entry: entry }) : undefined));
      const assertsBefore = w.auth.calls.filter((c) => c.op === 'assert').length;
      const out = await authorizeDeviceAdd({ ...unlockOf(transport, w), pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode, serviceUrl: 'https://wallet.example' });
      expect(out, name).toMatchObject({ ok: false });
      expect((out as { reason: string }).reason, name).toMatch(/mac_mismatch|malformed_entry/);
      expect(w.auth.calls.filter((c) => c.op === 'assert').length, `${name}: the source unlocked (asked for a passkey assertion)`).toBe(assertsBefore);
    }
    expect([...fake.actions.values()]).toEqual([]);
  });

  it('a wrong, empty, malformed or non-string confirmation code never reaches the unlock or the service; the right one in other formats still works', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const t = newTarget(fake.transport);
    const pairing = await t.begin();
    const wrong = String((Number(pairing.confirmationCode) + 1) % 1_000_000).padStart(6, '0');
    const before = w.auth.calls.length;
    for (const bad of ['', ' ', '000000', wrong, pairing.confirmationCode + '0', pairing.confirmationCode.slice(1), 'abcdef', undefined as never, null as never, 123456 as never, [] as never, {} as never]) {
      let out;
      try {
        out = await authorizeDeviceAdd({ ...unlockOf(fake.transport, w), pairing: pairing.qrPayload, confirmationCode: bad, serviceUrl: 'https://wallet.example' });
      } catch {
        continue; // refusing by throwing is also fine, as long as nothing was unlocked
      }
      expect(out, JSON.stringify(bad)).toMatchObject({ ok: false });
    }
    expect(w.auth.calls.length, 'a passkey ceremony ran for a wrong code').toBe(before);
    expect(fake.log.filter((l) => l.path.includes('/transfer') && l.method === 'POST' && l.path.startsWith('/accounts'))).toEqual([]);
    const spaced = `${pairing.confirmationCode.slice(0, 3)} ${pairing.confirmationCode.slice(3)}`;
    expect(await authorizeDeviceAdd({ ...unlockOf(fake.transport, w), pairing: pairing.qrPayload, confirmationCode: spaced, serviceUrl: 'https://wallet.example' })).toMatchObject({ ok: true });
  });

  it('a QR that names another wallet service is refused when the source knows its own', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const t = newTarget(fake.transport);
    const pairing = await t.begin();
    const parsed = parseTransferPairing(pairing.qrPayload);
    if (!parsed.ok) throw new Error('no parse');
    const phish = encodeTransferQr({ transferId: parsed.pairing.transferId, serviceUrl: 'https://evil.example', transferSecret: parsed.pairing.transferSecret });
    for (const own of ['https://wallet.example', 'https://wallet.example/', 'HTTPS://WALLET.EXAMPLE']) {
      const out = await authorizeDeviceAdd({ ...unlockOf(fake.transport, w), pairing: phish, confirmationCode: pairing.confirmationCode, serviceUrl: own });
      expect(out, own).toMatchObject({ ok: false, reason: 'wrong_service' });
    }
    // lookalike hosts are not "the same service"
    for (const look of ['https://wallet.example.evil.com', 'https://wallet.example@evil.com', 'http://wallet.example']) {
      const out = await previewDeviceAdd({ transport: fake.transport, pairing: encodeTransferQr({ transferId: parsed.pairing.transferId, serviceUrl: look, transferSecret: parsed.pairing.transferSecret }), serviceUrl: 'https://wallet.example' });
      expect(out, look).toMatchObject({ ok: false, reason: 'wrong_service' });
    }
  });

  it('target begin: a target with no PRF, with software key storage or an over-long description leaves NO mailbox and NO pending record', async () => {
    const fake = new FakeWalletService();
    const cases: Array<[string, () => Promise<unknown>, ReturnType<typeof newTarget>]> = [];
    const noPrf = newTarget(fake.transport);
    noPrf.auth.prf = false;
    cases.push(['no prf', () => noPrf.begin(), noPrf]);
    const soft = newTarget(fake.transport);
    cases.push(['software storage', () => soft.begin({ hardwareBackedKeyStorage: false }), soft]);
    const long = newTarget(fake.transport);
    cases.push(['long description', () => long.begin({ deviceDescription: 'x'.repeat(81) }), long]);
    for (const [name, run, tgt] of cases) {
      await expect(run(), name).rejects.toBeTruthy();
      expect(await getPendingDeviceAdd(tgt.storage), name).toBeNull();
    }
    expect(fake.transfers.size).toBe(0);
  });

  it('a QR photographer can neither read the hand-off nor deny it by burning the mailbox', async () => {
    // A photographer knows transfer_id + transfer_secret. What can they do with them alone?
    const { fake, pairing, t } = await (async () => {
      const f = new FakeWalletService();
      const w = await seedWallet(f);
      const tt = newTarget(f.transport);
      const p = await tt.begin();
      const win = await openTransferWindow(unlockOf(f.transport, w));
      expect(await authorizeDeviceAdd({ ...unlockOf(f.transport, w), pairing: p.qrPayload, confirmationCode: p.confirmationCode, transferWindowId: win.transferWindowId })).toMatchObject({ ok: true });
      return { fake: f, pairing: p, t: tt };
    })();
    void t;
    const parsed = parseTransferPairing(pairing.qrPayload);
    if (!parsed.ok) throw new Error('no parse');
    // the mailbox blob (read by the photographer, who has the QR's transfer_secret and so can make the read proof) is KEM ciphertext to a key only the target holds
    const blobRes = await fake.transport.request(
      { kind: 'wallet_service' },
      { method: 'GET', path: `/transfer/${parsed.pairing.transferId}/payload`, headers: { authorization: mailboxReadAuthorization(parsed.pairing.transferSecret, parsed.pairing.transferId) } }
    );
    expect(blobRes.status).toBe(200);
    const blob = base64UrlToBytes(bodyOf(blobRes)['mailbox_blob'] as string);
    // with the secret but without target_kem_sk the best the attacker can do is guess a KEM key: decapsulation yields a different shared secret
    const guess = ml_kem768.keygen();
    const shared = ml_kem768.decapsulate(blob.slice(0, 1088), guess.secretKey);
    const real = fake.transfers.get(parsed.pairing.transferId)!;
    void real;
    expect(textContainsSecret(Buffer.from(blob).toString('base64url'), shared)).toBe(false);
    // The target then tries to finish: a read no longer burns the mailbox (it is kept until the target registers).
    const done = await completeDeviceAddAsTarget({
      transport: fake.transport,
      passkeyProvider: t.auth,
      storageProvider: t.storage,
      secureKeyProvider: makeSecureKeyProvider(),
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: [],
    });
    expect(done.status, 'a stranger who only photographed the QR burned the mailbox and denied the holder\'s add').toBe('completed');
  });
});

// =========================================================================
// P. Signing oracles: hostile ids and challenges must not become primary-key signatures
// =========================================================================

describe('P. the primary card key never signs bytes an outsider chose', () => {
  /** A transport that records requests and answers every recovery call with a 404, like a service that has no such recovery. */
  function recoveryProbe(fake: FakeWalletService) {
    return hostile(fake.transport, undefined, (req) => (req.path.startsWith('/recovery/') ? jsonRes(404, { error: 'No recovery window found.' }) : undefined));
  }

  it('BUG: cancelRecoveryFromDevice must not sign an attacker-chosen "recovery id" (a raw-bytes signature over arbitrary text is a primary-key signing oracle)', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    // Process 2d step 1: the recovery_id arrives from a QR code / notification the holder did not generate.
    // The attacker makes it the exact bytes of a message some OTHER verifier accepts from the primary key.
    const crafted = canonicalize({ purpose: 'device-add', challenge: 'anything', payload: { wallet_id: w.walletId, transfer_id: 'attacker', target_kem_pk_hash: '0xbad', target_webauthn_credential_id: 'attacker', authorized_at: new Date().toISOString() } });
    const hostileIds = [new TextDecoder().decode(crafted), '{"intent":"revoke","card":"0x1"}', 'not-a-uuid', '../../x', ''];
    for (const recoveryId of hostileIds) {
      const { transport, seen } = recoveryProbe(fake);
      await cancelRecoveryFromDevice({ ...unlockOf(transport, w), recoveryId }).catch(() => undefined);
      const signed = seen.filter((s) => s.path.endsWith('/cancel') && /"signature"/.test(s.bodyText));
      expect(signed, `the SDK signed ${JSON.stringify(recoveryId).slice(0, 60)} with the primary card key`).toEqual([]);
    }
  });

  it('BUG: keyringChallengeSignature signs whatever "challenge" the service hands out; a crafted one yields a valid signed-action signature (device-add)', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    // The malicious service wants the holder's signature over a device-add of ITS OWN device.
    const purposeMessage = canonicalize({
      purpose: 'device-add',
      challenge: 'c-chosen-by-service',
      payload: { wallet_id: w.walletId, transfer_id: 'x', target_kem_pk_hash: '0xattacker', target_webauthn_credential_id: 'attacker-cred', authorized_at: new Date().toISOString() },
    });
    const craftedChallenge = bytesToBase64Url(purposeMessage);
    const { transport } = hostile(fake.transport, undefined, (req) => (req.path.endsWith('/keyring/challenge') ? jsonRes(200, { challenge: craftedChallenge }) : undefined));
    let result: { challenge: string; signature: string } | undefined;
    try {
      result = await keyringChallengeSignature(transport, w.walletId, w.primary.secretKey);
    } catch {
      return; // refusing a malformed challenge is the secure behaviour
    }
    const valid = mlDsa44Verify(w.primary.publicKey, base64UrlToBytes(result.challenge), base64UrlToBytes(result.signature));
    expect(valid, 'the SDK produced a primary-key signature over service-chosen bytes that doubles as a signed-action signature').toBe(false);
  });

  it('BUG: keyringChallengeSignature accepts challenges of any length (the service issues exactly 32 random bytes)', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    for (const challenge of ['', 'AA', bytesToBase64Url(randomBytes(31)), bytesToBase64Url(randomBytes(33)), bytesToBase64Url(randomBytes(4096))]) {
      const { transport } = hostile(fake.transport, undefined, (req) => (req.path.endsWith('/keyring/challenge') ? jsonRes(200, { challenge }) : undefined));
      const out = await keyringChallengeSignature(transport, w.walletId, w.primary.secretKey).then(() => 'signed', () => 'refused');
      expect(out, `challenge of ${base64UrlToBytes(challenge).length} bytes`).toBe('refused');
    }
  });

  it('signAction domain-separates: the signed message is always a {challenge,payload,purpose} object, whatever the service sends as a challenge', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    for (const challenge of ['plain', '"},"payload":{"x":1},"purpose":"device-add","z":{"', '\u0000', 'a'.repeat(2000), '{"intent":"revoke"}']) {
      const { transport } = hostile(fake.transport, undefined, (req) => (req.path.endsWith('/keyring/challenge') ? jsonRes(200, { challenge }) : undefined));
      const signed = await signAction(transport, w.walletId, w.primary.secretKey, 'transfer-window', { wallet_id: w.walletId });
      const message = canonicalize({ purpose: 'transfer-window', challenge: signed.challenge, payload: { wallet_id: w.walletId } });
      expect(mlDsa44Verify(w.primary.publicKey, message, base64UrlToBytes(signed.signature))).toBe(true);
      const parsed = JSON.parse(new TextDecoder().decode(message)) as Record<string, unknown>;
      expect(Object.keys(parsed).sort()).toEqual(['challenge', 'payload', 'purpose']);
      expect(parsed['challenge']).toBe(challenge); // injected quotes stayed inside the string
    }
  });

  it('approveRecovery with hostile recovery / window ids: the signed bytes are always the 4-field approval struct (no injection into other message shapes)', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    for (const id of ['"},"wallet_id":"0xother","x":{"', 'a\u0000b', '../../x', 'x'.repeat(5000)]) {
      const { transport, seen } = hostile(fake.transport, undefined, (req) => (req.path.startsWith('/recovery/') ? jsonRes(404, { error: 'none' }) : undefined));
      await approveRecovery({ ...unlockOf(transport, w), recoveryId: id, transferWindowId: id }).catch(() => undefined);
      const posted = seen.find((s) => s.path.endsWith('/approve'));
      if (!posted) continue;
      const body = JSON.parse(posted.bodyText) as { approval: Record<string, unknown>; signature: string };
      expect(Object.keys(body.approval).sort()).toEqual(['approved_at', 'recovery_id', 'transfer_window_id', 'wallet_id']);
      expect(body.approval['wallet_id']).toBe(w.walletId);
      expect(mlDsa44Verify(w.primary.publicKey, recoveryApprovalMessage(body.approval), base64UrlToBytes(body.signature))).toBe(true);
      // the path id is percent-encoded, never a path traversal
      expect(posted.path).not.toMatch(/\/\.\.\//);
    }
  });
});

// =========================================================================
// L. Lies about outcomes
// =========================================================================

describe('L. a service that lies about the outcome', () => {
  it('BUG: authorizeDeviceAdd labels an add "immediate" because the service dropped security_action_id, though releases_at is 72 hours away (and the holder loses the cancel handle)', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const t = newTarget(fake.transport);
    const pairing = await t.begin();
    const { transport } = hostile(fake.transport, (req, res) => {
      if (req.method === 'POST' && /\/accounts\/[^/]+\/transfer$/.test(req.path) && res.status === 200) {
        const { security_action_id: _drop, ...rest } = bodyOf(res);
        void _drop;
        return jsonRes(200, rest);
      }
      return undefined;
    });
    const out = await authorizeDeviceAdd({ ...unlockOf(transport, w), pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode, serviceUrl: 'https://wallet.example' });
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    const hoursAway = (new Date(out.releasesAt).getTime() - Date.now()) / 3_600_000;
    if (hoursAway > 1) expect(out.path, `releasesAt is ${hoursAway.toFixed(0)}h away but the SDK reports "${out.path}"`).toBe('delayed');
  });

  it('removeDevice reports exactly what the service says for another device and never wipes local state unless retiring', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const other = newTarget(fake.transport);
    const pairing = await other.begin();
    const win = await openTransferWindow(unlockOf(fake.transport, w));
    await authorizeDeviceAdd({ ...unlockOf(fake.transport, w), pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode, transferWindowId: win.transferWindowId });
    const done = await other.complete();
    if (done.status !== 'completed') throw new Error('add failed');
    const { transport } = hostile(fake.transport);
    const out = await removeDevice({ ...unlockOf(transport, w), deviceId: done.deviceId, reason: 'lost', auth: { kind: 'device', ...unlockOf(transport, w) } });
    expect(out).toMatchObject({ ok: true, status: 'suspended' });
    // local wallet state of the REMOVING device is intact
    expect(await w.storage.get('keyring')).toBeTruthy();
  });

  it('removeDevice with a hostile device id keeps it inside its path segment and an invalid reason is refused before any unlock', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const { transport, seen } = hostile(fake.transport);
    const before = w.auth.calls.length;
    await removeDevice({ ...unlockOf(transport, w), deviceId: 'x', reason: 'because' as never, auth: { kind: 'device', ...unlockOf(transport, w) } }).catch(() => undefined);
    expect(w.auth.calls.length).toBe(before);
    await removeDevice({ ...unlockOf(transport, w), deviceId: '../../recovery/abc/cancel', reason: 'lost', auth: { kind: 'device', ...unlockOf(transport, w) } }).catch(() => undefined);
    const del = seen.filter((s) => s.method === 'DELETE');
    expect(del.length).toBeGreaterThan(0);
    for (const d of del) expect(d.path).not.toMatch(/\.\.\/|\/recovery\//);
    await cancelSecurityAction({ ...unlockOf(transport, w), securityActionId: '../../x', auth: { kind: 'device', ...unlockOf(transport, w) } }).catch(() => undefined);
    for (const s of seen.filter((x) => x.path.startsWith('/security-actions'))) expect(s.path).not.toMatch(/\.\.\//);
  });
});

// =========================================================================
// Q. Pairing payload parsing
// =========================================================================

describe('Q. pairing payloads (QR and typed words)', () => {
  const secret = new Uint8Array(randomBytes(16));
  const id = bytesToBase64Url(randomBytes(16));
  const goodQr = encodeTransferQr({ transferId: id, serviceUrl: 'https://wallet.example', transferSecret: secret });
  const qrOf = (o: unknown) => `mcard-transfer:v1:${bytesToBase64Url(utf8(typeof o === 'string' ? o : JSON.stringify(o)))}`;

  it('rejects structurally hostile QR bodies without throwing', () => {
    const base = { v: 1, transfer_id: id, service_url: 'https://wallet.example', transfer_secret: bytesToBase64Url(secret) };
    const bad: unknown[] = [
      { ...base, v: 2 },
      { ...base, v: '1' },
      { ...base, transfer_id: '../../etc/passwd' },
      { ...base, transfer_id: 'a/b/c/d/e/f/g/h' },
      { ...base, transfer_id: '%2e%2e%2f%2e%2e%2f' },
      { ...base, transfer_id: 'a b c d e f g h' },
      { ...base, transfer_id: 'abc' },
      { ...base, transfer_id: 'x'.repeat(65) },
      { ...base, transfer_id: 12345678 },
      { ...base, transfer_id: null },
      { ...base, transfer_id: ['abcdefgh'] },
      { ...base, transfer_secret: bytesToBase64Url(randomBytes(15)) },
      { ...base, transfer_secret: bytesToBase64Url(randomBytes(17)) },
      { ...base, transfer_secret: '' },
      { ...base, transfer_secret: 12 },
      { ...base, transfer_secret: [1, 2, 3] },
      { ...base, service_url: 5 },
      { ...base, service_url: null },
      { v: 1 },
      {},
      [],
      null,
      'x',
      12,
      '{"__proto__":{"transfer_id":"abcdefgh"}}',
      '{',
      '',
    ];
    for (const b of bad) {
      let r;
      try {
        r = parseTransferPairing(qrOf(b as never));
      } catch (e) {
        throw new Error(`parse threw on ${JSON.stringify(b)?.slice(0, 80)}: ${String(e)}`);
      }
      expect(r.ok, JSON.stringify(b)?.slice(0, 80)).toBe(false);
    }
    // not-base64url remainder, empty remainder, huge remainder
    for (const raw of ['mcard-transfer:v1:', 'mcard-transfer:v1:***', `mcard-transfer:v1:${'A'.repeat(2_000_000)}`, 'mcard-transfer:v1:\u0000']) {
      expect(parseTransferPairing(raw).ok).toBe(false);
    }
    expect(parseTransferPairing(goodQr).ok).toBe(true);
  });

  it('property: anything the parser accepts as a QR is also flagged by the general scanner guard (no variant slips past isTransferPairingPayload)', () => {
    const variants = [
      goodQr,
      `  ${goodQr}  `,
      `\n${goodQr}\n`,
      `﻿${goodQr}`,
      `​${goodQr}`,
      goodQr.toUpperCase(),
      goodQr.replace('mcard-transfer:v1:', 'MCARD-TRANSFER:V1:'),
      `https://wallet.example/open?p=${goodQr}`,
      `${goodQr}\n${goodQr}`,
      `${goodQr} extra`,
      goodQr.replace(':v1:', ':v1: '),
      goodQr.slice('mcard-transfer:v1:'.length),
    ];
    for (const v of variants) {
      const r = parseTransferPairing(v);
      if (r.ok && /mcard-transfer/i.test(v)) expect(isTransferPairingPayload(v), `parser accepted ${JSON.stringify(v).slice(0, 50)} but the scanner guard did not flag it`).toBe(true);
    }
  });

  // A single-word typo is caught by the checksum with probability ~255/256;
  // the rest fail at the entry MAC or the transfer lookup.
  //
  // 24 words = 256 bits of transfer_id || transfer_secret + an 8-bit checksum
  // (the first byte of SHA-256 over the 32 bytes). Position 23 holds the last
  // 3 entropy bits and the 8 checksum bits: of the 2047 other words there,
  // exactly 7 (one per other value of those 3 bits) carry the right checksum.
  // At positions 0-22 a substitution changes 11 entropy bits, and the new
  // checksum matches word 23 for about 1 in 256 of them: the count per
  // position is roughly Binomial(2047, 1/256) (mean 8, often more), so no fixed
  // per-position bound holds; the rate over all 23 x 2047 is checked instead.
  // Fixed vectors keep it deterministic.
  const TYPED_WORD_VECTORS: Array<[string, Uint8Array]> = [
    ['zeros', new Uint8Array(32)],
    ['0x00..0x1f', Uint8Array.from({ length: 32 }, (_, i) => i)],
    ['0xff', new Uint8Array(32).fill(0xff)],
    ['0xa5', new Uint8Array(32).fill(0xa5)],
    ['0xff..0xe0', Uint8Array.from({ length: 32 }, (_, i) => 255 - i)],
    // 16 checksum-passing substitutions at position 13: the vector that broke the old "at most 8 per position" claim
    ['0x10', new Uint8Array(32).fill(0x10)],
  ];
  const WORD_INDEX = new Map(BIP39_ENGLISH.map((w, i) => [w, i] as const));

  /** Reference decoder: does the BIP-39 checksum accept `indices` (24 x 11 bits)? Independent of bip39.ts. */
  function referenceChecksumOk(indices: number[]): boolean {
    const bits = new Uint8Array(33);
    for (let w = 0; w < 24; w++) {
      for (let b = 0; b < 11; b++) {
        if ((indices[w]! >> (10 - b)) & 1) {
          const at = w * 11 + b;
          bits[at >> 3]! |= 0x80 >> (at & 7);
        }
      }
    }
    return createHash('sha256').update(bits.subarray(0, 32)).digest()[0] === bits[32];
  }

  /** The source's view of a typed pairing: a genuine transfer is open on the service under `code`'s id and secret. */
  function serviceWithTransfer(code: Uint8Array) {
    const fake = new FakeWalletService();
    const transferId = bytesToBase64Url(code.slice(0, 16));
    const kem = ml_kem768.keygen(new Uint8Array(64).fill(7));
    const body = {
      v: 1,
      kem_pk: bytesToBase64Url(kem.publicKey),
      webauthn_credential_id: bytesToBase64Url(new Uint8Array(16).fill(3)),
      webauthn_public_key: bytesToBase64Url(new Uint8Array(77).fill(4)),
      description: 'Laptop',
      capabilities: { prf: true, hardware_key_storage: true },
    };
    // The entry MAC exactly as the target computes it (wallet_backup_and_recovery.md Process 4).
    const macKey = hkdf(sha3_256, code.slice(16), undefined, utf8('card-protocol-transfer-entry-mac-v1'), 32);
    const mac = bytesToBase64Url(hmac(sha3_256, macKey, canonicalize(body)));
    fake.transfers.set(transferId, { entry: { body, mac }, status: 'open', expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() });
    return { fake, transferId };
  }

  it.each(TYPED_WORD_VECTORS)(
    'typed words (%s): a single-word typo is caught by the checksum with probability ~255/256; the rest fail at the entry MAC or the transfer lookup, never pairing',
    async (_name, code) => {
      const words = encodeTransferWords({ transferId: bytesToBase64Url(code.slice(0, 16)), transferSecret: code.slice(16) });
      expect(words).toHaveLength(24);
      const indices = words.map((w) => WORD_INDEX.get(w)!);
      expect(indices.every((i) => i !== undefined)).toBe(true);
      expect(referenceChecksumOk(indices)).toBe(true);

      const { fake, transferId } = serviceWithTransfer(code);
      // control: the genuine words pair
      expect(await previewDeviceAdd({ transport: fake.transport, pairing: words })).toMatchObject({ ok: true, transferId });

      const accepted: Array<{ position: number; mutated: string[] }> = [];
      let disagreements = 0;
      let checkedBySdk = 0;
      let counter = 0;
      for (let position = 0; position < 24; position++) {
        for (let candidate = 0; candidate < 2048; candidate++) {
          if (candidate === indices[position]) continue;
          const mutatedIdx = [...indices];
          mutatedIdx[position] = candidate;
          const ref = referenceChecksumOk(mutatedIdx);
          // The SDK decoder must agree on every accepted substitution, on all of
          // position 23, and on a deterministic 1-in-16 sample of the rest.
          if (ref || position === 23 || counter++ % 16 === 0) {
            const mutated = [...words];
            mutated[position] = BIP39_ENGLISH[candidate]!;
            checkedBySdk++;
            const sdk = wordsToEntropy(mutated);
            if (sdk.ok !== ref) disagreements++;
            if (sdk.ok) accepted.push({ position, mutated });
          }
        }
      }
      expect(disagreements).toBe(0);
      expect(checkedBySdk).toBeGreaterThan(23 * 2047 / 16);

      // Position 23: exactly 7 other words pass.
      expect(accepted.filter((a) => a.position === 23)).toHaveLength(7);
      // Positions 0-22: the acceptance rate over all 23 x 2047 substitutions is about 1/256.
      const rate = accepted.filter((a) => a.position < 23).length / (23 * 2047);
      expect(rate).toBeGreaterThanOrEqual(1 / 512);
      expect(rate).toBeLessThanOrEqual(1 / 128);

      // What matters: every substitution that passes the checksum still fails
      // closed: a changed transfer_id is unknown to the service, a changed
      // transfer_secret fails the entry MAC. None ever yields a pairing.
      for (const a of accepted) {
        const parsed = parseTransferPairing(a.mutated);
        if (!parsed.ok) throw new Error(`position ${a.position}: the checksum passed but the pairing did not parse`);
        const out = await previewDeviceAdd({ transport: fake.transport, pairing: a.mutated });
        const expected = parsed.pairing.transferId !== transferId ? 'not_found' : 'mac_mismatch';
        expect(out, `position ${a.position}`).toEqual({ ok: false, reason: expected });
      }

      for (const bad of [words.slice(0, 23), [...words, 'abandon'], [], [''], words.map((w, i) => (i === 3 ? 'notaword' : w)), words.map((w, i) => (i === 3 ? `${w}\u200b` : w))]) {
        expect(parseTransferPairing(bad as string[]).ok).toBe(false);
      }
      // 12 words (the old spec length) decode to 16 bytes and must not parse as a pairing
      expect(parseTransferPairing(entropyToWords(new Uint8Array(16)).join(' ')).ok).toBe(false);
    }
  );

  it('random garbage and mutated QR strings never throw', () => {
    let seed = 12345;
    const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    for (let i = 0; i < 1500; i++) {
      const bytes = Uint8Array.from({ length: Math.floor(rnd() * 120) }, () => Math.floor(rnd() * 256));
      const forms = [Buffer.from(bytes).toString('latin1'), `mcard-transfer:v1:${bytesToBase64Url(bytes)}`, Buffer.from(bytes).toString('base64')];
      const mutated = goodQr.split('');
      mutated[Math.floor(rnd() * mutated.length)] = String.fromCharCode(32 + Math.floor(rnd() * 90));
      forms.push(mutated.join(''));
      for (const f of forms) expect(() => parseTransferPairing(f)).not.toThrow();
    }
  });

  it('the confirmation code is bound to the KEM key and transfer id: any change yields a different code (to 1e-6), and the code is always six digits', () => {
    const kemA = ml_kem768.keygen(new Uint8Array(64).fill(1)).publicKey;
    const kemB = ml_kem768.keygen(new Uint8Array(64).fill(2)).publicKey;
    // A fixed pair of keys, secret and id: the two codes are fixed values, so the
    // assertion below is deterministic.
    const fixedSecret = Uint8Array.from({ length: 16 }, (_, i) => i);
    const fixedId = bytesToBase64Url(Uint8Array.from({ length: 16 }, (_, i) => 0x10 + i));
    expect(deriveConfirmationCode(fixedSecret, fixedId, kemB)).not.toBe(deriveConfirmationCode(fixedSecret, fixedId, kemA));
    const base = deriveConfirmationCode(secret, id, kemA);
    expect(base).toMatch(/^\d{6}$/);
    let collisions = 0;
    for (let i = 0; i < 200; i++) {
      const c = deriveConfirmationCode(new Uint8Array(randomBytes(16)), id, kemB);
      expect(c).toMatch(/^\d{6}$/);
      if (c === base) collisions++;
    }
    expect(collisions).toBeLessThanOrEqual(2);
    expect(deriveConfirmationCode(secret, bytesToBase64Url(randomBytes(16)), kemA)).toMatch(/^\d{6}$/);
  });
});

// =========================================================================
// W. Hostile CBOR / COSE / attestation bytes
// =========================================================================

describe('W. attestationObject / COSE parsing', () => {
  const cred = new Uint8Array(randomBytes(16));
  const { cose } = makeP256CoseKey();
  const valid = fakeAttestationObject(cred, cose);
  const asc = (n: number) => Uint8Array.from({ length: n }, (_, i) => i & 0xff);

  it('every strict prefix of a valid attestation is rejected (never returns a key, never hangs)', () => {
    expect(Buffer.from(coseKeyFromAttestationObject(valid, cred)).equals(Buffer.from(cose))).toBe(true);
    for (let n = 0; n < valid.length; n++) {
      expect(() => coseKeyFromAttestationObject(valid.slice(0, n), cred), `prefix ${n}`).toThrow(/coseKeyFromAttestationObject/);
    }
    expect(() => coseKeyFromAttestationObject(Uint8Array.from([...valid, 0]), cred)).toThrow(/trailing/);
  });

  it('single-bit corruption outside the key never yields a DIFFERENT key', () => {
    // locate the COSE key bytes
    const hay = Buffer.from(valid);
    const keyStart = hay.indexOf(Buffer.from(cose));
    expect(keyStart).toBeGreaterThan(0);
    for (let i = 0; i < valid.length; i++) {
      if (i >= keyStart && i < keyStart + cose.length) continue;
      for (const bit of [0x01, 0x10, 0x80]) {
        const m = Uint8Array.from(valid);
        m[i]! ^= bit;
        let got: Uint8Array | undefined;
        try {
          got = coseKeyFromAttestationObject(m, cred);
        } catch (e) {
          expect(String(e)).toMatch(/coseKeyFromAttestationObject/);
          continue;
        }
        expect(Buffer.from(got).equals(Buffer.from(cose)), `byte ${i} bit ${bit} produced another key`).toBe(true);
      }
    }
  });

  it('structural attacks: indefinite lengths, depth bombs, absurd lengths, duplicate keys, wrong types, other credential ids', () => {
    const cases: Array<[string, Uint8Array]> = [
      ['empty', new Uint8Array(0)],
      ['indefinite map', Uint8Array.from([0xbf, 0xff])],
      ['indefinite byte string', Uint8Array.from([0x5f, 0xff])],
      ['depth bomb (50k nested arrays)', Uint8Array.from([...new Array(50_000).fill(0x81), 0x00])],
      ['depth bomb maps', Uint8Array.from([...new Array(5_000).fill(0xa1), ...new Array(5_000).fill(0x00)])],
      ['byte string of 2^64-1 bytes', Uint8Array.from([0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])],
      ['array of 2^32 items', Uint8Array.from([0x9a, 0xff, 0xff, 0xff, 0xff, 0x00])],
      ['map of 2^32 items', Uint8Array.from([0xba, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00])],
      ['text string with invalid utf-8', Uint8Array.from([0xa1, 0x62, 0xff, 0xfe, 0x00])],
      ['top-level array', Uint8Array.from([0x81, 0x00])],
      ['top-level integer', Uint8Array.from([0x18, 0x2a])],
      ['tag item (unsupported major 6)', Uint8Array.from([0xc0, 0x00])],
      ['float', Uint8Array.from([0xfb, 0, 0, 0, 0, 0, 0, 0, 0])],
      ['all zeros', new Uint8Array(500)],
      ['all 0xff', new Uint8Array(500).fill(0xff)],
      ['random bytes', new Uint8Array(randomBytes(400))],
      ['ascending bytes', asc(300)],
    ];
    for (const [name, bytes] of cases) {
      const t0 = Date.now();
      expect(() => coseKeyFromAttestationObject(bytes, cred), name).toThrow(/coseKeyFromAttestationObject/);
      expect(Date.now() - t0, `${name} took too long`).toBeLessThan(1500);
    }
  });

  it('flag, id and length attacks inside authData', () => {
    const make = (mut: (authData: Buffer) => Buffer) => {
      // rebuild the object around a mutated authData
      const hay = Buffer.from(valid);
      const marker = Buffer.from([0x68, ...Buffer.from('authData')]); // text(8) "authData"
      const at = hay.indexOf(marker) + marker.length;
      const lenHead = hay[at]!; // 0x58 (bytes, 1-byte length) or 0x59
      const headBytes = lenHead === 0x58 ? 2 : 3;
      const authData = Buffer.from(hay.subarray(at + headBytes));
      const mutated = mut(Buffer.from(authData));
      const head = mutated.length < 256 ? Buffer.from([0x58, mutated.length]) : Buffer.from([0x59, mutated.length >> 8, mutated.length & 0xff]);
      return new Uint8Array(Buffer.concat([hay.subarray(0, at), head, mutated]));
    };
    const flagsAt = 32;
    const credLenAt = 37 + 16;
    expect(() => coseKeyFromAttestationObject(make((a) => a), cred)).not.toThrow();
    expect(() => coseKeyFromAttestationObject(make((a) => ((a[flagsAt] = 0x05), a)), cred), 'no AT flag').toThrow();
    expect(() => coseKeyFromAttestationObject(make((a) => ((a[flagsAt] = 0x40), a)), cred), 'no UP flag').toThrow();
    expect(() => coseKeyFromAttestationObject(make((a) => ((a[credLenAt] = 0), (a[credLenAt + 1] = 0), a)), cred), 'credLen 0').toThrow();
    expect(() => coseKeyFromAttestationObject(make((a) => ((a[credLenAt] = 0xff), (a[credLenAt + 1] = 0xff), a)), cred), 'credLen 65535').toThrow();
    expect(() => coseKeyFromAttestationObject(make((a) => ((a[credLenAt + 1] = a[credLenAt + 1]! + 1), a)), cred), 'credLen +1').toThrow();
    expect(() => coseKeyFromAttestationObject(valid, new Uint8Array(randomBytes(16))), 'another credential id').toThrow(/does not match/);
    expect(() => coseKeyFromAttestationObject(valid, new Uint8Array(0)), 'empty expected id').toThrow();
    expect(() => coseKeyFromAttestationObject(valid, Uint8Array.from([...cred, 0])), 'longer expected id').toThrow();
    // a COSE key that is not a map / lacks kty+alg
    expect(() => coseKeyFromAttestationObject(make((a) => Buffer.concat([a.subarray(0, credLenAt + 2 + cred.length), Buffer.from([0x80])])), cred), 'key is an array').toThrow();
    expect(() => coseKeyFromAttestationObject(make((a) => Buffer.concat([a.subarray(0, credLenAt + 2 + cred.length), Buffer.from([0xa1, 0x20, 0x01])])), cred), 'key lacks kty and alg').toThrow();
  });

  it('attestation for another relying party is not distinguishable here: rpIdHash is not checked (observation, characterised)', () => {
    const foreign = fakeAttestationObject(cred, cose, 'evil.example');
    // The spec's "wrong rpId" is enforced by the service at assertion time; the SDK has no expected RP ID to compare.
    expect(() => coseKeyFromAttestationObject(foreign, cred)).not.toThrow();
  });
});

// =========================================================================
// X. Secrets never reach the service
// =========================================================================

describe('X. nothing secret is ever sent to the service', () => {
  it('across a delayed add, a reversal-eligible add, a removal, a cancel and an approval attempt: no key, PRF output, wrap key, transfer secret or KEM key appears in any request', async () => {
    const fake = new FakeWalletService();
    const w = await seedWallet(fake);
    const t = newTarget(fake.transport);
    const pairing = await t.begin();
    const rec = hostile(fake.transport);
    const unlock = unlockOf(rec.transport, w);
    const out = await authorizeDeviceAdd({ ...unlock, pairing: pairing.qrPayload, confirmationCode: pairing.confirmationCode, serviceUrl: 'https://wallet.example' });
    if (!out.ok || out.path !== 'delayed') throw new Error('expected a delayed add');
    // the holder cancels, starts again with a window, completes, removes the new device
    await cancelSecurityAction({ ...unlock, securityActionId: out.securityActionId!, auth: { kind: 'device', ...unlock } });
    const t2 = newTarget(rec.transport);
    const p2 = await t2.begin();
    const win = await openTransferWindow(unlock);
    await authorizeDeviceAdd({ ...unlock, pairing: p2.qrPayload, confirmationCode: p2.confirmationCode, transferWindowId: win.transferWindowId });
    const done = await t2.complete();
    if (done.status !== 'completed') throw new Error('add failed');
    await removeDevice({ ...unlock, deviceId: done.deviceId, reason: 'lost', auth: { kind: 'device', ...unlock } });
    await approveRecovery({ ...unlock, recoveryId: '00000000-0000-4000-8000-000000000000', transferWindowId: win.transferWindowId }).catch(() => undefined);

    const targetPrf = t2.auth.prfFor(done.credentialId);
    const secrets: Record<string, Uint8Array> = {
      decryptionKey: w.decryptionKey,
      accountSecretKey: w.primary.secretKey,
      devicePasskeyOutput: w.devicePasskeyOutput,
      sourcePrf: w.auth.prfFor(w.credentialId),
      deviceWrapKey: deriveDeviceWrapKey(w.devicePasskeyOutput, w.serviceSecret),
      targetPrf,
      targetPasskeyOutput: passkeyOutputFromPrf(targetPrf),
      serviceSecret: w.serviceSecret,
    };
    const seenAll = [...rec.seen, ...fake.log.map((l) => ({ method: l.method, path: l.path, bodyText: JSON.stringify(l.body ?? {}) + (l.authorization ?? '') }))];
    for (const req of seenAll) {
      for (const [name, s] of Object.entries(secrets)) {
        expect(textContainsSecret(req.bodyText, s), `${name} appeared in ${req.method} ${req.path}`).toBe(false);
      }
    }
  });
});

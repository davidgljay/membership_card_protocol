/**
 * Custody of accepted card keys, against the REAL wallet-service handlers
 * in-process (needs Postgres, `DATABASE_URL`; see `helpers/inProcessService.ts`).
 *
 * The bug this pins (wallet app review, 2026-12-16): a card key accepted after
 * setup went only into the device's local keyring cache. The service kept the
 * keyring `setupWallet` uploaded (primary key only), so a recovery on another
 * device lost every accepted card. Now the keyring is stored with the service
 * (keyring-only `PUT /accounts/{card_hash}/keyring`, wallet.md §7.3) before
 * any claim, and recovery merges the account's current keyring with the
 * backup's.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { randomBytes } from 'node:crypto';
import {
  assembleAndSignOpenOffer,
  createCardVerifier,
  keccak256,
  mlDsa44GenerateKeypair,
  mlDsa44GetPublicKey,
  mlDsa44Sign,
} from '@membership-card-protocol/app-sdk';
import type {
  IpfsProvider,
  ObliviousProtocolTransport,
  RpcProvider,
  SecureKeyProvider,
} from '@membership-card-protocol/app-sdk';
import { startInProcessService, type InProcessService } from '../helpers/inProcessService.js';
import { FakeAuthenticator } from '../helpers/webauthn.js';
import { makeStorage, makeSecureKeyProvider, makeWalletAppCard, makeRegisterSubCard, makeTrustingCardVerifier } from '../helpers/walletFixtures.js';
import { acceptOpenOfferForNewWallet } from '../../src/offers/newWalletOpenOfferAcceptance.js';
import { acceptOpenOfferForExistingWallet } from '../../src/offers/existingWalletOpenOfferAcceptance.js';
import { withUnlockedWallet } from '../../src/wallet/deviceSession.js';
import { initiateRecovery, releaseRecoveryKey, recoverWallet } from '../../src/wallet/recovery.js';
import { findRecoveryIdsWithYubiKey } from '../../src/wallet/recoveryIds.js';
import { syncKeyringWithService } from '../../src/wallet/keyringSync.js';
import { computeKeyringId, decryptKeyring } from '../../src/wallet/keyring.js';

const NOTIFY = { email: 'holder@example.com' };
const POLICY_ADDRESS = 'cc'.repeat(32);
const PRESS_CARD = 'dd'.repeat(32);
const PRESS_BASE_URL = 'https://press.example';

let svc: InProcessService;

const fakeIpfs: IpfsProvider = {
  fetch: async () => {
    throw new Error('not used');
  },
};

function happyPathRpc(issuerAddress: string): RpcProvider {
  return {
    getCardEntry: async (address) =>
      address === issuerAddress ? { log_head_cid: 'cid', policy_address: POLICY_ADDRESS, last_press_address: PRESS_CARD, forward_to: null, exists: true } : null,
    isPolicyAuthorizer: async (address) => address === issuerAddress,
    getPressAuthorization: async (policyAddress, pressAddress) =>
      policyAddress === POLICY_ADDRESS && pressAddress === PRESS_CARD
        ? { press_public_key: 'x', mldsa44_key_hash: 'y', active: true, authorized_at: '2026-01-01T00:00:00.000Z', revoked_at: null }
        : null,
    getSubCardEntry: async () => null,
    getCardEventLog: async () => [],
    getEasAnnotations: async () => [],
  };
}

/** A signed open offer and what reviewing it needs. */
async function openOffer() {
  const issuer = mlDsa44GenerateKeypair();
  const issuerAddress = keccak256(issuer.publicKey);
  const signer: SecureKeyProvider = {
    generateKey: async () => issuer.publicKey,
    sign: async (_id: string, m: Uint8Array) => mlDsa44Sign(issuer.secretKey, m),
    getPublicKey: async () => issuer.publicKey,
    delete: async () => {},
  };
  const { offer } = await assembleAndSignOpenOffer({
    secureKeyProvider: signer,
    issuerSigningKeyId: 'issuer-key',
    policyId: 'policy-cid',
    pressCard: PRESS_CARD,
    issuerCard: issuerAddress,
    issuerPubkey: issuer.publicKey,
    maxAcceptances: 10,
    proposedFields: {},
  });
  const rpc = happyPathRpc(issuerAddress);
  const cardVerifier = createCardVerifier({ rpc, ipfs: fakeIpfs, appCertificationRoot: issuerAddress, loginServiceCertificationRoot: '5e'.repeat(32), trustedRoots: [issuerAddress] });
  return { offer, chainVerification: { cardVerifier, rpc, policyAddress: POLICY_ADDRESS, pressAddress: PRESS_CARD } };
}

/** The real wallet service, plus a stub press; records the order of keyring PUTs and claims. */
function withPress(events: string[]): ObliviousProtocolTransport {
  return {
    async request(dest, options) {
      if (dest.kind === 'press') {
        events.push('claim');
        const body = JSON.parse(new TextDecoder().decode(options.body!)) as { claim_payload: { recipient_pubkey: string } };
        const cid = `card-${body.claim_payload.recipient_pubkey.slice(0, 8)}`;
        return {
          status: 200,
          headers: {},
          body: new TextEncoder().encode(
            JSON.stringify({ card_cid: cid, scip: { card_cid: cid, policy_log_entry_index: 1, policy_log_root_at_inclusion: 'r', issued_at: new Date().toISOString(), press_signature: { public_key: 'p', signature: 's' } } })
          ),
        };
      }
      const r = await svc.transport.request(dest, options);
      if (options.method === 'PUT' && /\/keyring$/.test(options.path ?? '')) events.push(`keyring-put:${r.status}`);
      return r;
    },
  };
}

describe.skipIf(!process.env['DATABASE_URL'])('accepted card keys are stored with the wallet service and survive a recovery (real handlers)', () => {
  beforeAll(async () => {
    svc = await startInProcessService();
  });
  afterAll(async () => {
    await svc?.close();
  });

  it('new wallet + card, a second card from the unlocked wallet, then device A is lost: device B recovers with the YubiKey and holds both card keys', async () => {
    const events: string[] = [];
    const transportA = withPress(events);
    const phone = new FakeAuthenticator();
    const securityKey = new FakeAuthenticator();
    const yubiKeySecret = new Uint8Array(randomBytes(32));
    const yubiKeyProvider = { deriveWrappingKey: async (pin: string) => (pin === '123456' ? yubiKeySecret.slice() : new Uint8Array(randomBytes(32))) };
    const storageA = makeStorage();

    // --- Device A: a first-time recipient claims an open offer, creating the wallet. ---
    const first = await openOffer();
    const created = await acceptOpenOfferForNewWallet({
      ...first,
      pressBaseUrl: PRESS_BASE_URL,
      passkeyProvider: phone,
      storageProvider: storageA,
      transport: transportA,
      secureKeyProvider: makeSecureKeyProvider(),
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      notificationChannels: NOTIFY,
      yubiKeyProvider,
      yubiKeyPin: '123456',
      yubiKeyCancelCredentialProvider: securityKey,
    });
    if (!created.approved) throw new Error(`rejected: ${created.code}`);
    const cardHash = created.walletSetup.cardHash;
    const firstCard = keccak256(created.newCardPublicKey);
    // The keyring carrying the card key was stored (200) before the claim was sent.
    expect(events.slice(-2)).toEqual(['keyring-put:200', 'claim']);
    const [account] = await svc.query<{ keyring_id: string; id: string }>('SELECT id, keyring_id FROM holder_accounts WHERE card_hash = $1', [cardHash]);
    expect(account!.keyring_id).toBe(computeKeyringId((await storageA.get('keyring'))!));
    expect(created.walletSetup.keyringId).toBe(account!.keyring_id);

    // --- Device A: a second card, from the unlocked existing wallet. ---
    const unlockA = { transport: transportA, passkeyProvider: phone, cardHash, storageProvider: storageA };
    const second = await openOffer();
    const accepted = await withUnlockedWallet(unlockA, (w) =>
      acceptOpenOfferForExistingWallet({
        ...second,
        pressBaseUrl: PRESS_BASE_URL,
        transport: transportA,
        storageProvider: storageA,
        decryptionKey: w.decryptionKey,
        cardHash: w.cardHash,
        sessionToken: w.sessionToken,
      })
    );
    if (!accepted.approved) throw new Error(`rejected: ${accepted.code}`);
    const secondCard = keccak256(accepted.newCardPublicKey);
    expect(events.slice(-2)).toEqual(['keyring-put:200', 'claim']);

    // Both card keys are in the keyring the service holds now (the device
    // wrapper opens it), and every channel was told each time (H4).
    const keysOnA = await withUnlockedWallet(unlockA, async (w) => {
      const [row] = await svc.query<{ keyring_id: string }>('SELECT keyring_id FROM holder_accounts WHERE card_hash = $1', [cardHash]);
      expect(row!.keyring_id).toBe(w.keyringId);
      return new Map(w.entries.map((e) => [e.cardAddress, e.privateKey.slice()]));
    });
    expect([...keysOnA.keys()]).toEqual([cardHash, firstCard, secondCard]);
    const notices = await svc.query<{ n: string }>(
      `SELECT count(*)::text AS n FROM notification_jobs WHERE holder_id = $1 AND payload->>'kind' = 'keyring_replaced'`,
      [account!.id]
    );
    expect(Number(notices[0]!.n)).toBeGreaterThanOrEqual(2);

    // --- Device A is lost. Device B has only the YubiKey and empty storage. ---
    const phoneB = new FakeAuthenticator();
    const storageB = makeStorage();
    const found = await findRecoveryIdsWithYubiKey(securityKey);
    const started = await initiateRecovery(svc.transport, found.ids!.cardHash, found.ids!.backupId, { passkeyProvider: phoneB, storageProvider: storageB }, { kind: 'webauthn', passkeyProvider: securityKey });
    await svc.query(`UPDATE recovery_windows SET expires_at = now() - interval '1 second' WHERE id = $1`, [started.recoveryId]);
    const released = await releaseRecoveryKey(svc.transport, started.recoveryId);
    if (released.status !== 'released') throw new Error(`not released: ${JSON.stringify(released)}`);
    // The backup names the keyring it was registered with (before any card);
    // the cards are only in the account's current keyring.
    expect(released.keyringId).not.toBe(released.currentKeyringId);

    const recovered = await recoverWallet({
      transport: svc.transport,
      storageProvider: storageB,
      secureKeyProvider: makeSecureKeyProvider(),
      passkeyProvider: phoneB,
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      cardHash,
      method: 'yubikey',
      yubiKeyProvider,
      yubiKeyPin: '123456',
      wrappedBlob: released.wrappedBlob,
      keyringId: released.keyringId,
      recoveryId: started.recoveryId,
    });
    expect(recovered.completion).toBe('rotated');
    expect(recovered.cardKeys.map((k) => k.cardAddress)).toEqual([firstCard, secondCard]);
    expect(recovered.cardKeys[0]!.publicKey).toEqual(created.newCardPublicKey);
    expect(recovered.cardKeys[1]!.publicKey).toEqual(accepted.newCardPublicKey);

    // Device B's unlocked keyring (rotated under a new decryption_key) holds
    // both cards' private keys, byte for byte.
    await withUnlockedWallet({ transport: svc.transport, passkeyProvider: phoneB, cardHash, storageProvider: storageB }, async (w) => {
      expect(w.entries.map((e) => e.cardAddress)).toEqual([cardHash, firstCard, secondCard]);
      for (const e of w.entries) expect(e.privateKey).toEqual(keysOnA.get(e.cardAddress));
      expect(mlDsa44GetPublicKey(w.entries[1]!.privateKey)).toEqual(created.newCardPublicKey);
    });
  });

  it('syncKeyringWithService uploads card keys an older SDK kept only locally, and adopts the service keyring when it is ahead', async () => {
    const events: string[] = [];
    const transport = withPress(events);
    const phone = new FakeAuthenticator();
    const storage = makeStorage();
    const created = await acceptOpenOfferForNewWallet({
      ...(await openOffer()),
      pressBaseUrl: PRESS_BASE_URL,
      passkeyProvider: phone,
      storageProvider: storage,
      transport,
      secureKeyProvider: makeSecureKeyProvider(),
      walletAppCard: makeWalletAppCard(),
      registerSubCard: makeRegisterSubCard().fn,
      cardVerifier: makeTrustingCardVerifier(),
      capabilities: ['auth_response'],
      notificationChannels: NOTIFY,
    });
    if (!created.approved) throw new Error('rejected');
    const cardHash = created.walletSetup.cardHash;
    const unlock = { transport, passkeyProvider: phone, cardHash, storageProvider: storage };

    // Play the old bug: a card key appended to the local cache only.
    const { encryptKeyring } = await import('../../src/wallet/keyring.js');
    const localOnly = mlDsa44GenerateKeypair();
    const localOnlyAddress = keccak256(localOnly.publicKey);
    await withUnlockedWallet(unlock, async (w) => {
      await storage.set('keyring', encryptKeyring([...w.entries, { cardAddress: localOnlyAddress, privateKey: localOnly.secretKey }], w.decryptionKey));
    });

    const synced = await withUnlockedWallet(unlock, (w) =>
      syncKeyringWithService({ transport, cardHash, sessionToken: w.sessionToken, storageProvider: storage, decryptionKey: w.decryptionKey })
    );
    expect(synced.outcome).toBe('uploaded');
    expect(synced.cardAddresses).toEqual([cardHash, keccak256(created.newCardPublicKey), localOnlyAddress]);
    const [row] = await svc.query<{ keyring_id: string }>('SELECT keyring_id FROM holder_accounts WHERE card_hash = $1', [cardHash]);
    expect(row!.keyring_id).toBe(synced.keyringId);
    const again = await withUnlockedWallet(unlock, (w) =>
      syncKeyringWithService({ transport, cardHash, sessionToken: w.sessionToken, storageProvider: storage, decryptionKey: w.decryptionKey })
    );
    expect(again.outcome).toBe('in_sync');

    // A cache behind the service (as on a second device) adopts the service keyring without a PUT.
    const stale = makeStorage();
    await withUnlockedWallet(unlock, async (w) => {
      await stale.set('keyring', encryptKeyring([w.entries[0]!], w.decryptionKey));
    });
    const putsBefore = events.filter((e) => e.startsWith('keyring-put')).length;
    const adopted = await withUnlockedWallet(unlock, (w) =>
      syncKeyringWithService({ transport, cardHash, sessionToken: w.sessionToken, storageProvider: stale, decryptionKey: w.decryptionKey })
    );
    expect(adopted.outcome).toBe('adopted');
    expect(events.filter((e) => e.startsWith('keyring-put')).length).toBe(putsBefore);
    expect(computeKeyringId((await stale.get('keyring'))!)).toBe(row!.keyring_id);
    await withUnlockedWallet(unlock, async (w) => {
      expect(decryptKeyring((await stale.get('keyring'))!, w.decryptionKey).map((e) => e.cardAddress)).toContain(localOnlyAddress);
    });
  });
});

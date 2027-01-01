import { newWalletId } from '../../src/wallet/walletId.js';
import { describe, it, expect, vi } from 'vitest';
import { mlDsa44GenerateKeypair, mlDsa44Verify, canonicalize, keccak256, mlDsa44GetPublicKey } from '@membership-card-protocol/app-sdk';
import { base64UrlToBytes, bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import { encryptKeyring, decryptKeyring } from '../../src/wallet/keyring.js';
import type { StorageProvider, SignedTargetedOffer, SignedOpenCardOffer } from '@membership-card-protocol/app-sdk';
import type { ApprovedTargetedOffer, ApprovedOpenOffer } from '../../src/offers/offerVerification.js';

const callOrder = vi.hoisted(() => [] as string[]);

vi.mock('@membership-card-protocol/app-sdk', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@membership-card-protocol/app-sdk')>();
  return {
    ...actual,
    mlDsa44Sign: vi.fn((secretKey: Uint8Array, message: Uint8Array) => {
      callOrder.push('sign');
      return actual.mlDsa44Sign(secretKey, message);
    }),
  };
});

import {
  acceptTargetedOfferAndCountersign,
  acceptOpenOfferAndCountersign,
  PENDING_CARD_KEY_SUFFIX,
  CARD_KEY_LOCK_PREFIX,
  offerDigest,
} from '../../src/offers/countersign.js';
import { KeyringSyncError } from '../../src/wallet/keyringSync.js';
import { computeKeyringId } from '../../src/wallet/keyring.js';
import { FakeWalletService } from '../helpers/fakeWalletService.js';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

const DECRYPTION_KEY = new Uint8Array(32).fill(7);

function makeFakeStorageProvider(initialBlob?: Uint8Array): StorageProvider & { store: Map<string, Uint8Array> } {
  const store = new Map<string, Uint8Array>();
  if (initialBlob) store.set('keyring', initialBlob);
  return {
    store,
    get: vi.fn(async (key: string) => {
      return store.get(key);
    }),
    set: vi.fn(async (key: string, value: Uint8Array) => {
      callOrder.push(key === 'keyring' ? 'write' : `stage`);
      store.set(key, value.slice());
    }),
    delete: vi.fn(async (key: string) => {
      store.delete(key);
    }),
  };
}

interface Wallet {
  svc: FakeWalletService;
  transport: ObliviousProtocolTransport;
  walletId: string;
  sessionToken: string;
  storageProvider: StorageProvider & { store: Map<string, Uint8Array> };
  initialKeyringId: string;
  /** The options every accept call takes. */
  write: () => {
    transport: ObliviousProtocolTransport;
    walletId: string;
    sessionToken: string;
    storageProvider: StorageProvider;
    decryptionKey: Uint8Array;
  };
  /** Entries of the keyring the service holds now. */
  serviceEntries: () => ReturnType<typeof decryptKeyring>;
}

/** A wallet as setupWallet leaves it: the service and the local cache hold the same account-only keyring. */
function makeWallet(): Wallet {
  const account = mlDsa44GenerateKeypair();
  const walletId = newWalletId();
  const blob = encryptKeyring([{ cardAddress: walletId, privateKey: account.secretKey }], DECRYPTION_KEY);
  const svc = new FakeWalletService();
  svc.addAccount(
    {
      walletId,
      accountPublicKey: account.publicKey,
      serviceSecret: new Uint8Array(32).fill(3),
      keyringId: computeKeyringId(blob),
      device: { credentialId: 'cred-a', publicKey: 'pk-a', wrapper: 'wrapper-a' },
    },
    blob
  );
  const sessionToken = svc.openSession(walletId);
  const transport: ObliviousProtocolTransport = {
    async request(dest, options) {
      const r = await svc.transport.request(dest, options);
      if (options.method === 'PUT' && options.path === `/accounts/${walletId}/keyring`) callOrder.push(`put:${r.status}`);
      return r;
    },
  };
  const storageProvider = makeFakeStorageProvider(blob);
  return {
    svc,
    transport,
    walletId,
    sessionToken,
    storageProvider,
    initialKeyringId: computeKeyringId(blob),
    write: () => ({ transport, walletId, sessionToken, storageProvider, decryptionKey: DECRYPTION_KEY }),
    serviceEntries: () => decryptKeyring(svc.keyrings.get(svc.accounts.get(walletId)!.keyringId)!, DECRYPTION_KEY),
  };
}

/** Only the card signature counts: the keyring-update's account-key signature is not a countersignature. */
function cardSignIndex(order: string[]): number {
  return order.lastIndexOf('sign');
}

function makeApprovedTargetedOffer(): ApprovedTargetedOffer {
  const issuer = mlDsa44GenerateKeypair();
  const offer: SignedTargetedOffer = {
    policy_id: 'policy-cid',
    issuer_card: keccak256(issuer.publicKey),
    press_card: 'press-card',
    issued_at: '2026-01-01T00:00:00.000Z',
    ancestry_pubkeys: [],
    issuer_signature: 'sig',
    tier: 'gold',
  };
  return {
    approved: true,
    offer,
    issuerVerification: {
      signer_card: offer.issuer_card,
      signature_valid: null,
      protocol_version: '0.1',
      scope_clean: 'skipped',
      chain_reaches_trusted_root: true,
      app_card_chain_valid: 'skipped',
      revocation: { status: 'not_revoked', code: null, effective_date: null, data_freshness_seconds: 0 },
      was_valid_at_signing_time: true,
      is_currently_valid: true,
      log_updates: [],
      policy_compliant: 'skipped',
      policy_match: null,
      press_subsequently_revoked: false,
      non_compliance_reported: false,
      addressed_to_verifier: false,
      errors: [],
      annotations: [],
    },
  };
}

function makeApprovedOpenOffer(): ApprovedOpenOffer {
  const issuer = mlDsa44GenerateKeypair();
  const offer: SignedOpenCardOffer = {
    offer_type: 'open',
    policy_id: 'policy-cid',
    press_card: 'press-card',
    issuer_card: keccak256(issuer.publicKey),
    issuer_pubkey: 'irrelevant-for-this-test',
    max_acceptances: 10,
    expires_at: null,
    proposed_fields: { tier: 'silver' },
    issuer_signature: 'sig',
  };
  return {
    approved: true,
    offer,
    issuerVerification: makeApprovedTargetedOffer().issuerVerification,
  };
}

describe('acceptTargetedOfferAndCountersign', () => {
  it('stores the keyring with the wallet service, then caches it, and only then signs; the countersignature verifies against the new key', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const approved = makeApprovedTargetedOffer();

    const result = await acceptTargetedOfferAndCountersign(approved, w.write());

    // Call-order assertion, not just final state: the service confirmed the
    // keyring (put:200) and the local cache was written before the card key
    // signed anything.
    const putAt = callOrder.indexOf('put:200');
    const writeAt = callOrder.indexOf('write');
    expect(putAt).toBeGreaterThanOrEqual(0);
    expect(writeAt).toBeGreaterThan(putAt);
    expect(cardSignIndex(callOrder)).toBeGreaterThan(writeAt);

    // The service's keyring holds the account-key entry and the new card's entry
    // (what recovery will see), and the local cache is exactly that keyring.
    const serviceEntries = w.serviceEntries();
    expect(serviceEntries.map((e) => e.cardAddress)).toEqual([w.walletId, keccak256(result.newCardPublicKey)]);
    const account = w.svc.accounts.get(w.walletId)!;
    expect(computeKeyringId(w.storageProvider.store.get('keyring')!)).toBe(account.keyringId);
    expect(w.storageProvider.store.has('keyring' + PENDING_CARD_KEY_SUFFIX)).toBe(false);

    // A keyring-only update (wallet.md §7.3): names the keyring it replaces,
    // carries the device session, rotates nothing, and every channel is told.
    const put = w.svc.log.find((r) => r.method === 'PUT' && r.path === `/accounts/${w.walletId}/keyring`)!;
    expect(put.body!['expected_keyring_id']).toBe(w.initialKeyringId);
    expect(put.body!['rotate_service_secret']).toBe(false);
    expect(put.body!['device']).toBeUndefined();
    expect(put.authorization).toBe(`Bearer ${w.sessionToken}`);
    expect(w.svc.notices).toEqual([{ walletId: w.walletId, kind: 'keyring_replaced' }]);

    expect(result.countersignedOffer.recipient_pubkey).toBe(
      Buffer.from(result.newCardPublicKey).toString('base64url')
    );
    const { holder_signature, ...withoutHolderSig } = result.countersignedOffer;
    expect(
      mlDsa44Verify(result.newCardPublicKey, canonicalize(withoutHolderSig), base64UrlToBytes(holder_signature))
    ).toBe(true);
  });

  it('never countersigns if the wallet service refuses the keyring; the cache is unchanged and a retry reuses the same staged key', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const before = w.storageProvider.store.get('keyring')!;
    w.svc.overrides.keyringPut = () => ({ status: 503, headers: {}, body: new TextEncoder().encode(JSON.stringify({ error: 'unavailable' })) });
    const approved = makeApprovedTargetedOffer();

    const err = await acceptTargetedOfferAndCountersign(approved, w.write()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeyringSyncError);
    expect((err as KeyringSyncError).code).toBe('upload_failed');
    expect(callOrder).toContain('put:503');
    // The only signature made was the keyring update's (account key): no countersignature.
    expect(callOrder.filter((c) => c === 'sign')).toHaveLength(1);
    expect(callOrder).not.toContain('write');
    expect(w.storageProvider.store.get('keyring')).toEqual(before);
    expect(w.svc.accounts.get(w.walletId)!.keyringId).toBe(w.initialKeyringId);
    const staged = JSON.parse(new TextDecoder().decode(w.storageProvider.store.get('keyring' + PENDING_CARD_KEY_SUFFIX)!)) as { card_address: string };

    // Retry once the service is back: the staged key is reused, not a second one.
    delete w.svc.overrides.keyringPut;
    const result = await acceptTargetedOfferAndCountersign(approved, w.write());
    expect(keccak256(result.newCardPublicKey)).toBe(staged.card_address);
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([w.walletId, staged.card_address]);
    expect(w.storageProvider.store.has('keyring' + PENDING_CARD_KEY_SUFFIX)).toBe(false);
  });

  it('a retry after an answer lost in transit (the service stored the keyring) finds it stored and proceeds with the same key', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    let lose = true;
    w.svc.overrides.keyringPutAnswerAfterStore = () => {
      if (!lose) return undefined;
      lose = false;
      return { status: 502, headers: {}, body: new TextEncoder().encode(JSON.stringify({ error: 'bad gateway' })) };
    };
    const approved = makeApprovedTargetedOffer();
    await expect(acceptTargetedOfferAndCountersign(approved, w.write())).rejects.toBeInstanceOf(KeyringSyncError);
    const storedId = w.svc.accounts.get(w.walletId)!.keyringId;
    expect(storedId).not.toBe(w.initialKeyringId);

    const result = await acceptTargetedOfferAndCountersign(approved, w.write());
    // The resend was refused as stale (409), and the service already held exactly this keyring.
    expect(callOrder).toContain('put:409');
    expect(w.svc.accounts.get(w.walletId)!.keyringId).toBe(storedId);
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([w.walletId, keccak256(result.newCardPublicKey)]);
    expect(computeKeyringId(w.storageProvider.store.get('keyring')!)).toBe(storedId);
  });

  it('a cache behind the service (another device added a card) is merged, never overwritten', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    // Device B added a card: the service keyring moved on; this device's cache did not.
    const other = mlDsa44GenerateKeypair();
    const otherAddress = keccak256(other.publicKey);
    const accountEntry = w.serviceEntries()[0]!;
    const bBlob = encryptKeyring([accountEntry, { cardAddress: otherAddress, privateKey: other.secretKey }], DECRYPTION_KEY);
    w.svc.keyrings.set(computeKeyringId(bBlob), bBlob);
    w.svc.accounts.get(w.walletId)!.keyringId = computeKeyringId(bBlob);

    const result = await acceptTargetedOfferAndCountersign(makeApprovedTargetedOffer(), w.write());
    expect(callOrder).toContain('put:409');
    const addresses = w.serviceEntries().map((e) => e.cardAddress);
    expect(new Set(addresses)).toEqual(new Set([w.walletId, otherAddress, keccak256(result.newCardPublicKey)]));
    expect(computeKeyringId(w.storageProvider.store.get('keyring')!)).toBe(w.svc.accounts.get(w.walletId)!.keyringId);
  });

  it('a service keyring under another wallet key is not overwritten: wallet_key_changed, nothing signed', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const accountEntry = w.serviceEntries()[0]!;
    const rotated = encryptKeyring([accountEntry], new Uint8Array(32).fill(8));
    w.svc.keyrings.set(computeKeyringId(rotated), rotated);
    w.svc.accounts.get(w.walletId)!.keyringId = computeKeyringId(rotated);

    const err = await acceptTargetedOfferAndCountersign(makeApprovedTargetedOffer(), w.write()).catch((e: unknown) => e);
    expect((err as KeyringSyncError).code).toBe('wallet_key_changed');
    expect(callOrder.filter((c) => c === 'sign')).toHaveLength(1);
    expect(w.svc.accounts.get(w.walletId)!.keyringId).toBe(computeKeyringId(rotated));
  });

  it('never produces a countersignature if the local write fails — errors out before signing, not after', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    w.storageProvider.set = vi.fn(async () => {
      callOrder.push('write-attempted');
      throw new Error('storage write failed');
    });
    const approved = makeApprovedTargetedOffer();

    await expect(acceptTargetedOfferAndCountersign(approved, w.write())).rejects.toThrow('storage write failed');

    // The (staging) write was attempted first; nothing was uploaded or signed.
    expect(callOrder).toEqual(['write-attempted']);
    expect(callOrder).not.toContain('sign');
  });

  it('throws (before signing) if no keyring exists in storage', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    w.storageProvider.store.delete('keyring');
    const approved = makeApprovedTargetedOffer();

    await expect(acceptTargetedOfferAndCountersign(approved, w.write())).rejects.toThrow(/no keyring found/);
    expect(callOrder).not.toContain('sign');
  });
});

describe('acceptOpenOfferAndCountersign', () => {
  it('stores the keyring with the wallet service before signing, and produces a claim submission signed by the new key', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const approved = makeApprovedOpenOffer();

    const result = await acceptOpenOfferAndCountersign(approved, w.write());

    expect(cardSignIndex(callOrder)).toBeGreaterThan(callOrder.indexOf('write'));
    expect(callOrder.indexOf('write')).toBeGreaterThan(callOrder.indexOf('put:200'));

    const entries = w.serviceEntries();
    expect(entries).toHaveLength(2);
    expect(entries[1]!.cardAddress).toBe(keccak256(result.newCardPublicKey));
    expect(decryptKeyring(w.storageProvider.store.get('keyring')!, DECRYPTION_KEY).map((e) => e.cardAddress)).toEqual(entries.map((e) => e.cardAddress));

    expect(result.claimSubmission.claim_payload.offer).toBe(approved.offer);
    expect(result.claimSubmission.claim_payload.recipient_pubkey).toBe(
      Buffer.from(result.newCardPublicKey).toString('base64url')
    );
    const signature = base64UrlToBytes(result.claimSubmission.recipient_signature);
    expect(
      mlDsa44Verify(result.newCardPublicKey, canonicalize(result.claimSubmission.claim_payload), signature)
    ).toBe(true);
  });

  it('never produces a claim submission if the wallet service does not store the keyring', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    w.svc.overrides.keyringPut = () => ({ status: 500, headers: {}, body: new TextEncoder().encode('{}') });
    const approved = makeApprovedOpenOffer();

    await expect(acceptOpenOfferAndCountersign(approved, w.write())).rejects.toBeInstanceOf(KeyringSyncError);
    expect(callOrder.filter((c) => c === 'sign')).toHaveLength(1);
    expect(w.serviceEntries()).toHaveLength(1);
  });

  it('never produces a claim submission if the local write fails', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    w.storageProvider.set = vi.fn(async () => {
      callOrder.push('write-attempted');
      throw new Error('storage write failed');
    });
    const approved = makeApprovedOpenOffer();

    await expect(acceptOpenOfferAndCountersign(approved, w.write())).rejects.toThrow('storage write failed');
    expect(callOrder).not.toContain('sign');
  });
});

function stagedRecord(w: Wallet): { card_address: string; offer_digest?: string } {
  return JSON.parse(new TextDecoder().decode(w.storageProvider.store.get('keyring' + PENDING_CARD_KEY_SUFFIX)!)) as { card_address: string; offer_digest?: string };
}

const unavailable = () => ({ status: 503, headers: {}, body: new TextEncoder().encode(JSON.stringify({ error: 'unavailable' })) });

/** Puts `entries` (under DECRYPTION_KEY) on the service as the account's current keyring. */
function moveServiceKeyring(w: Wallet, entries: Parameters<typeof encryptKeyring>[0]): string {
  const blob = encryptKeyring(entries, DECRYPTION_KEY);
  const id = computeKeyringId(blob);
  w.svc.keyrings.set(id, blob);
  w.svc.accounts.get(w.walletId)!.keyringId = id;
  return id;
}

describe('card keys are bound to the offer they were staged for (H1)', () => {
  it('after a failed upload, a different offer gets a fresh key; the staged key stays in the keyring but never signs', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const offerA = makeApprovedOpenOffer();
    const offerB = makeApprovedOpenOffer();
    w.svc.overrides.keyringPut = unavailable;
    await expect(acceptOpenOfferAndCountersign(offerA, w.write())).rejects.toBeInstanceOf(KeyringSyncError);
    const staged = stagedRecord(w);
    expect(staged.offer_digest).toBe(offerDigest(offerA.offer));
    delete w.svc.overrides.keyringPut;

    const b = await acceptOpenOfferAndCountersign(offerB, w.write());
    const bAddress = keccak256(b.newCardPublicKey);
    expect(bAddress).not.toBe(staged.card_address);
    // The staged key may already have reached the service: it is kept, next to the fresh one.
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([w.walletId, staged.card_address, bAddress]);
    expect(w.storageProvider.store.has('keyring' + PENDING_CARD_KEY_SUFFIX)).toBe(false);
    // Offer A, accepted later, also gets a key of its own: the old staged key never signs anything.
    const a = await acceptOpenOfferAndCountersign(offerA, w.write());
    expect(keccak256(a.newCardPublicKey)).not.toBe(staged.card_address);
    expect(keccak256(a.newCardPublicKey)).not.toBe(bAddress);
  });

  it('concurrent acceptances of two different offers after a failed upload get different keys', async () => {
    for (const order of ['AB', 'BA'] as const) {
      callOrder.length = 0;
      const w = makeWallet();
      const offerA = makeApprovedOpenOffer();
      const offerB = makeApprovedOpenOffer();
      w.svc.overrides.keyringPut = unavailable;
      await expect(acceptOpenOfferAndCountersign(offerA, w.write())).rejects.toBeInstanceOf(KeyringSyncError);
      const staged = stagedRecord(w);
      delete w.svc.overrides.keyringPut;

      const calls = order === 'AB' ? [offerA, offerB] : [offerB, offerA];
      const [first, second] = await Promise.all(calls.map((o) => acceptOpenOfferAndCountersign(o, w.write())));
      const byOffer = new Map([
        [calls[0]!, first!],
        [calls[1]!, second!],
      ]);
      const a = byOffer.get(offerA)!;
      const b = byOffer.get(offerB)!;
      const aAddress = keccak256(a.newCardPublicKey);
      const bAddress = keccak256(b.newCardPublicKey);
      expect(aAddress).not.toBe(bAddress);
      // B never gets the key staged for A.
      expect(bAddress).not.toBe(staged.card_address);
      // Each claim verifies under its own key; both keys are on the service and in the cache.
      for (const r of [a, b]) {
        expect(mlDsa44Verify(r.newCardPublicKey, canonicalize(r.claimSubmission.claim_payload), base64UrlToBytes(r.claimSubmission.recipient_signature))).toBe(true);
      }
      const onService = w.serviceEntries().map((e) => e.cardAddress);
      expect(onService).toEqual(expect.arrayContaining([w.walletId, aAddress, bAddress]));
      expect(computeKeyringId(w.storageProvider.store.get('keyring')!)).toBe(w.svc.accounts.get(w.walletId)!.keyringId);
    }
  });

  it('two calls for the same offer (concurrent, or a later retry) never produce claims under different keys', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const offer = makeApprovedOpenOffer();
    const [r1, r2] = await Promise.all([acceptOpenOfferAndCountersign(offer, w.write()), acceptOpenOfferAndCountersign(offer, w.write())]);
    expect(r1.claimSubmission.claim_payload.recipient_pubkey).toBe(r2.claimSubmission.claim_payload.recipient_pubkey);
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([w.walletId, keccak256(r1.newCardPublicKey)]);
    // Only one keyring upload: the second call got the key the service already confirmed.
    expect(callOrder.filter((c) => c.startsWith('put:'))).toEqual(['put:200']);

    // A later call for the same offer (say, after the claim submission failed): still the same key.
    const r3 = await acceptOpenOfferAndCountersign(offer, w.write());
    expect(r3.claimSubmission.claim_payload.recipient_pubkey).toBe(r1.claimSubmission.claim_payload.recipient_pubkey);
    expect(callOrder.filter((c) => c.startsWith('put:'))).toEqual(['put:200']);
  });

  it('serializes through the injected cross-context lock, and through Web Locks when the platform has them', async () => {
    const w = makeWallet();
    const lock = vi.fn(<T>(_name: string, fn: () => Promise<T>) => fn());
    await acceptOpenOfferAndCountersign(makeApprovedOpenOffer(), { ...w.write(), lock });
    expect(lock).toHaveBeenCalledTimes(1);
    expect(lock.mock.calls[0]![0]).toBe(CARD_KEY_LOCK_PREFIX + 'keyring');

    const request = vi.fn((_name: string, cb: () => Promise<unknown>) => cb());
    vi.stubGlobal('navigator', { locks: { request } });
    try {
      await acceptOpenOfferAndCountersign(makeApprovedOpenOffer(), w.write());
    } finally {
      vi.unstubAllGlobals();
    }
    expect(request).toHaveBeenCalledTimes(1);
    expect(request.mock.calls[0]![0]).toBe(CARD_KEY_LOCK_PREFIX + 'keyring');
  });
});

describe('staged-record checks (H2)', () => {
  it('a staged record built on another cached keyring (even one with the same entries) is not reused', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const offer = makeApprovedOpenOffer();
    w.svc.overrides.keyringPut = unavailable;
    await expect(acceptOpenOfferAndCountersign(offer, w.write())).rejects.toBeInstanceOf(KeyringSyncError);
    const staged = stagedRecord(w);
    delete w.svc.overrides.keyringPut;
    // The cache was replaced since (here: the same entries, encrypted again).
    const entries = decryptKeyring(w.storageProvider.store.get('keyring')!, DECRYPTION_KEY);
    w.storageProvider.store.set('keyring', encryptKeyring(entries, DECRYPTION_KEY));

    const r = await acceptOpenOfferAndCountersign(offer, w.write());
    expect(keccak256(r.newCardPublicKey)).not.toBe(staged.card_address);
    expect(w.serviceEntries().map((e) => e.cardAddress)).toContain(keccak256(r.newCardPublicKey));
  });

  it('a staged keyring that lacks a cached entry is not reused (the upload would drop that card)', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const x = await acceptOpenOfferAndCountersign(makeApprovedOpenOffer(), w.write());
    const xAddress = keccak256(x.newCardPublicKey);
    const cache = w.storageProvider.store.get('keyring')!;
    const [account] = decryptKeyring(cache, DECRYPTION_KEY);
    const k1 = mlDsa44GenerateKeypair();
    const offer = makeApprovedOpenOffer();
    w.storageProvider.store.set(
      'keyring' + PENDING_CARD_KEY_SUFFIX,
      new TextEncoder().encode(
        JSON.stringify({
          v: 2,
          offer_digest: offerDigest(offer.offer),
          local_keyring_id: computeKeyringId(cache),
          expected_keyring_id: computeKeyringId(cache),
          blob: bytesToBase64Url(encryptKeyring([account!, { cardAddress: keccak256(k1.publicKey), privateKey: k1.secretKey }], DECRYPTION_KEY)),
          card_address: keccak256(k1.publicKey),
        })
      )
    );

    const r = await acceptOpenOfferAndCountersign(offer, w.write());
    expect(keccak256(r.newCardPublicKey)).not.toBe(keccak256(k1.publicKey));
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual(expect.arrayContaining([w.walletId, xAddress, keccak256(r.newCardPublicKey)]));
  });

  it('a staged key that is not the key of its address is not reused', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const cache = w.storageProvider.store.get('keyring')!;
    const [account] = decryptKeyring(cache, DECRYPTION_KEY);
    const bogusAddress = keccak256(mlDsa44GenerateKeypair().publicKey);
    const offer = makeApprovedOpenOffer();
    w.storageProvider.store.set(
      'keyring' + PENDING_CARD_KEY_SUFFIX,
      new TextEncoder().encode(
        JSON.stringify({
          v: 2,
          offer_digest: offerDigest(offer.offer),
          local_keyring_id: computeKeyringId(cache),
          expected_keyring_id: computeKeyringId(cache),
          blob: bytesToBase64Url(encryptKeyring([account!, { cardAddress: bogusAddress, privateKey: mlDsa44GenerateKeypair().secretKey }], DECRYPTION_KEY)),
          card_address: bogusAddress,
        })
      )
    );

    const r = await acceptOpenOfferAndCountersign(offer, w.write());
    const address = keccak256(r.newCardPublicKey);
    expect(address).not.toBe(bogusAddress);
    // The key handed out is a keyring entry of its own address, on the service.
    const entry = w.serviceEntries().find((e) => e.cardAddress === address);
    expect(entry).toBeDefined();
    // Legacy flow: the card id is still keccak256 of the card public key.
    expect(keccak256(mlDsa44GetPublicKey(entry!.privateKey))).toBe(entry!.cardAddress);
  });
});

describe('keyring upload checks (H2)', () => {
  it('a cached keyring whose account key is malformed (changed with the wallet slot design: wallet_id is random, so the key is no longer checked against it) is refused before anything is sent', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    w.storageProvider.store.set('keyring', encryptKeyring([{ cardAddress: w.walletId, privateKey: new Uint8Array(64) }], DECRYPTION_KEY));
    const err = await acceptOpenOfferAndCountersign(makeApprovedOpenOffer(), w.write()).catch((e: unknown) => e);
    expect((err as KeyringSyncError).code).toBe('keyring_mismatch');
    expect(w.svc.log.some((r) => r.method === 'PUT')).toBe(false);
    expect(callOrder).not.toContain('sign');
  });

  it('a 200 naming another keyring_id is server_mismatch: nothing cached, nothing countersigned', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const before = w.storageProvider.store.get('keyring')!;
    w.svc.overrides.keyringPut = () => ({ status: 200, headers: {}, body: new TextEncoder().encode(JSON.stringify({ keyring_id: 'ab'.repeat(32) })) });
    const err = await acceptOpenOfferAndCountersign(makeApprovedOpenOffer(), w.write()).catch((e: unknown) => e);
    expect((err as KeyringSyncError).code).toBe('server_mismatch');
    // One signature: the keyring update's. No card signature, no cache write.
    expect(callOrder.filter((c) => c === 'sign')).toHaveLength(1);
    expect(callOrder).not.toContain('write');
    expect(w.storageProvider.store.get('keyring')).toEqual(before);
  });

  it('gives up with stale_keyring after exactly 4 PUTs when the service keyring changes before every PUT', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const [account] = w.serviceEntries();
    let puts = 0;
    const racing: ObliviousProtocolTransport = {
      async request(dest, options) {
        if (options.method === 'PUT' && options.path === `/accounts/${w.walletId}/keyring`) {
          puts += 1;
          // Another device wins the race every time (bounded here so an uncapped loop still ends).
          if (puts <= 10) {
            const k = mlDsa44GenerateKeypair();
            moveServiceKeyring(w, [account!, { cardAddress: keccak256(k.publicKey), privateKey: k.secretKey }]);
          }
        }
        return w.transport.request(dest, options);
      },
    };
    const err = await acceptOpenOfferAndCountersign(makeApprovedOpenOffer(), { ...w.write(), transport: racing }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeyringSyncError);
    expect((err as KeyringSyncError).code).toBe('stale_keyring');
    expect(puts).toBe(4);
    // Four keyring-update signatures, no countersignature.
    expect(callOrder.filter((c) => c === 'sign')).toHaveLength(4);
  });

  it('a stale-keyring merge takes only valid entries from the service keyring', async () => {
    callOrder.length = 0;
    const w = makeWallet();
    const [account] = w.serviceEntries();
    const yAddress = keccak256(mlDsa44GenerateKeypair().publicKey);
    const z = mlDsa44GenerateKeypair();
    const zAddress = keccak256(z.publicKey);
    moveServiceKeyring(w, [
      account!,
      { cardAddress: yAddress, privateKey: new Uint8Array(64) },
      { cardAddress: zAddress, privateKey: z.secretKey },
    ]);
    const r = await acceptOpenOfferAndCountersign(makeApprovedOpenOffer(), w.write());
    expect(callOrder).toContain('put:409');
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([w.walletId, keccak256(r.newCardPublicKey), zAddress]);
  });
});

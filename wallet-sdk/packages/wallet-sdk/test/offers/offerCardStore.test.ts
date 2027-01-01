import { describe, it, expect, vi } from 'vitest';
import { mlDsa44GenerateKeypair, mlDsa44GetPublicKey } from '@membership-card-protocol/app-sdk';
import type { ObliviousProtocolTransport, StorageProvider } from '@membership-card-protocol/app-sdk';
import { decryptKeyring, encryptKeyring, computeKeyringId, cardKeysOf } from '../../src/wallet/keyring.js';
import { newWalletId } from '../../src/wallet/walletId.js';
import { KeyringSyncError, keyringEntryIsConsistent } from '../../src/wallet/keyringSync.js';
import { keyringOfferCardStore, type StagedOfferCard } from '../../src/offers/offerCardStore.js';
import { FakeWalletService } from '../helpers/fakeWalletService.js';

// The private card format's card has several keys (the card key, an update key, a receiving key, the recovery keys, the content key): one keyring entry
// holds them as `secrets` under the card id, with the card's signing key as the entry's private key (so recovery and the keyring merge read it as before).
// Custody is the old rule: the whole keyring is stored by the wallet service, and only then does `persist` resolve, so nothing is signed with a key
// that a lost device would take with it (`open_offer_acceptance_*.md`: no claim until the keyring is stored).
const DECRYPTION_KEY = new Uint8Array(32).fill(7);
const order: string[] = [];

function makeWallet() {
  const account = mlDsa44GenerateKeypair(), walletId = newWalletId();
  const blob = encryptKeyring([{ cardAddress: walletId, privateKey: account.secretKey }], DECRYPTION_KEY);
  const svc = new FakeWalletService();
  svc.addAccount({ walletId, accountPublicKey: account.publicKey, serviceSecret: new Uint8Array(32).fill(3), keyringId: computeKeyringId(blob), device: { credentialId: 'c', publicKey: 'p', wrapper: 'w' } }, blob);
  const sessionToken = svc.openSession(walletId);
  const transport: ObliviousProtocolTransport = { async request(d, o) { const r = await svc.transport.request(d, o); if (o.method === 'PUT' && o.path === `/accounts/${walletId}/keyring`) order.push(`put:${r.status}`); return r; } };
  const store = new Map<string, Uint8Array>([['keyring', blob]]);
  const storage: StorageProvider = {
    get: async (k) => store.get(k),
    set: vi.fn(async (k: string, v: Uint8Array) => { order.push(k === 'keyring' ? 'cache' : 'other'); store.set(k, v.slice()); }),
    delete: async (k) => { store.delete(k); },
  };
  const write = () => ({ transport, walletId, sessionToken, storageProvider: storage, decryptionKey: DECRYPTION_KEY });
  const serviceEntries = () => decryptKeyring(svc.keyrings.get(svc.accounts.get(walletId)!.keyringId)!, DECRYPTION_KEY);
  return { svc, walletId, store, storage, write, serviceEntries };
}

const signingKey = mlDsa44GenerateKeypair();
const staged = (offer = 'ab'.repeat(32), card = 'cd'.repeat(32)): StagedOfferCard => ({
  offer, scid: 'QmScid0001', card, did_log: [{ versionId: '1-Qm' }], holder_key_ref: '1-Qm', secrets: { v: 1, card: { sk: 'secret-card-key' }, K: 'content-key' },
});
const storeFor = (w: ReturnType<typeof makeWallet>) => keyringOfferCardStore(w.write(), () => signingKey.secretKey);

describe('keyringOfferCardStore', () => {
  it('persists the card\'s secrets as a keyring entry under the card id, stored by the wallet service before it resolves, then cached', async () => {
    order.length = 0;
    const w = makeWallet();
    await storeFor(w).persist(staged());
    expect(order).toEqual(['put:200', 'cache']);
    for (const entries of [w.serviceEntries(), decryptKeyring(w.store.get('keyring')!, DECRYPTION_KEY)]) {
      expect(entries.map((e) => e.cardAddress)).toEqual([w.walletId, 'cd'.repeat(32)]);
      const e = entries[1]!;
      expect(Array.from(e.privateKey)).toEqual(Array.from(signingKey.secretKey));
      expect(e.secrets).toMatchObject({ v: 1, kind: 'open-offer-card', offer: 'ab'.repeat(32), scid: 'QmScid0001', secrets: { K: 'content-key' } });
      expect(keyringEntryIsConsistent(e)).toBe(true);
    }
    // recovery reads it as a card key of the keyring (public facts only)
    expect(cardKeysOf(w.serviceEntries(), w.walletId)).toEqual([{ cardAddress: 'cd'.repeat(32), publicKey: mlDsa44GetPublicKey(signingKey.secretKey) }]);
  });

  it('never resolves, and caches nothing, when the wallet service does not store the keyring', async () => {
    order.length = 0;
    const w = makeWallet();
    const before = w.store.get('keyring')!;
    w.svc.overrides.keyringPut = () => ({ status: 500, headers: {}, body: new TextEncoder().encode('{}') });
    await expect(storeFor(w).persist(staged())).rejects.toBeInstanceOf(KeyringSyncError);
    expect(order).not.toContain('cache');
    expect(w.store.get('keyring')).toBe(before);
    expect(w.serviceEntries()).toHaveLength(1);
  });

  it('a local write that fails rejects too (the caller signs nothing)', async () => {
    const w = makeWallet();
    w.storage.set = vi.fn(async () => { throw new Error('storage write failed'); });
    await expect(storeFor(w).persist(staged())).rejects.toThrow('storage write failed');
  });

  it('finds the card an earlier attempt made for the same offer, and none for another offer', async () => {
    const w = makeWallet();
    const s = storeFor(w);
    expect(await s.find('ab'.repeat(32))).toBeNull();
    await s.persist(staged());
    expect(await s.find('ab'.repeat(32))).toEqual(staged());
    expect(await s.find('ee'.repeat(32))).toBeNull();
    // a second offer gets its own entry; the first is kept
    await s.persist(staged('ee'.repeat(32), '11'.repeat(32)));
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([w.walletId, 'cd'.repeat(32), '11'.repeat(32)]);
    expect((await s.find('ee'.repeat(32)))!.card).toBe('11'.repeat(32));
  });

  it('persisting the same card again changes nothing; another secret under a used card id is refused', async () => {
    const w = makeWallet();
    const s = storeFor(w);
    await s.persist(staged());
    await s.persist(staged());
    expect(w.serviceEntries()).toHaveLength(2);
    const other = mlDsa44GenerateKeypair();
    await expect(keyringOfferCardStore(w.write(), () => other.secretKey).persist(staged())).rejects.toMatchObject({ code: 'keyring_conflict' });
  });

  it('a cache behind the service (another device added a card) is merged, never overwritten', async () => {
    const w = makeWallet();
    const account = decryptKeyring(w.store.get('keyring')!, DECRYPTION_KEY)[0]!;
    const otherCard = mlDsa44GenerateKeypair();
    const moved = encryptKeyring([account, { cardAddress: '99'.repeat(32), privateKey: otherCard.secretKey }], DECRYPTION_KEY);
    const id = computeKeyringId(moved);
    w.svc.keyrings.set(id, moved);
    w.svc.accounts.get(w.walletId)!.keyringId = id;
    await storeFor(w).persist(staged());
    expect(w.serviceEntries().map((e) => e.cardAddress).sort()).toEqual([w.walletId, 'cd'.repeat(32), '99'.repeat(32)].sort());
    expect(decryptKeyring(w.store.get('keyring')!, DECRYPTION_KEY)).toHaveLength(3);
  });

  it('throws before anything is sent when there is no keyring in storage', async () => {
    const w = makeWallet();
    w.store.delete('keyring');
    await expect(storeFor(w).persist(staged())).rejects.toMatchObject({ code: 'no_keyring' });
    expect(w.svc.log.filter((l) => l.method === 'PUT')).toHaveLength(0);
  });

  it('two persists at once for the same storage are serialized: both cards end up in the keyring', async () => {
    const w = makeWallet();
    const a = keyringOfferCardStore(w.write(), () => mlDsa44GenerateKeypair().secretKey), b = keyringOfferCardStore(w.write(), () => mlDsa44GenerateKeypair().secretKey);
    await Promise.all([a.persist(staged('ab'.repeat(32), '01'.repeat(32))), b.persist(staged('cd'.repeat(32), '02'.repeat(32)))]);
    expect(w.serviceEntries().map((e) => e.cardAddress).sort()).toEqual([w.walletId, '01'.repeat(32), '02'.repeat(32)].sort());
  });
});

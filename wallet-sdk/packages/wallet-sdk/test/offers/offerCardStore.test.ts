import { describe, it, expect, vi } from 'vitest';
import { cardIdFromScid, mlDsa44GetPublicKey } from '@membership-card-protocol/app-sdk';
import { mlDsa44GenerateKeypair } from '@membership-card-protocol/app-sdk';
import { cardSecretsToJson, newCardSecrets } from '../../../../../press-core/src/index.js';
import { didCardKeysOf } from '../../src/wallet/cardKeys.js';
import type { ObliviousProtocolTransport, StorageProvider } from '@membership-card-protocol/app-sdk';
import { decryptKeyring, encryptKeyring, computeKeyringId, cardKeysOf } from '../../src/wallet/keyring.js';
import { newWalletId } from '../../src/wallet/walletId.js';
import { KeyringSyncError, keyringEntryIsConsistent } from '../../src/wallet/keyringSync.js';
import { keyringOfferCardStore, type StagedOfferCard } from '../../src/offers/offerCardStore.js';
import { FakeWalletService } from '../helpers/fakeWalletService.js';

// The private card format's card has several keys (the card key, an update key, a receiving key, the recovery keys, the content key): one keyring entry
// holds them as typed `DidCardKeys` (`card`) under the card id, with the card's signing key as the entry's private key; the recovery secret keys are not kept (so recovery and the keyring merge read it as before).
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

// each card has its own real secrets; the staged card's ids are the DID's: the card id is the hash of the scid
// each card has its own real secrets; the staged card's ids are the DID's: the card id is the hash of the scid. The same (offer, n) is the same card.
const made = new Map<string, { staged: StagedOfferCard; secrets: ReturnType<typeof newCardSecrets> }>();
const staged = (offer = 'ab'.repeat(32), n = 1): StagedOfferCard => {
  const k = `${offer}/${n}`;
  if (!made.has(k)) {
    const scid = `QmScid000${n}`, secrets = newCardSecrets();
    made.set(k, { secrets, staged: { offer, scid, card: cardIdFromScid(scid), did_log: [{ versionId: '1-Qm' }], holder_key_ref: '1-Qm', secrets: cardSecretsToJson(secrets) } });
  }
  return made.get(k)!.staged;
};
const secretsOf = (offer = 'ab'.repeat(32), n = 1) => (staged(offer, n), made.get(`${offer}/${n}`)!.secrets);
const storeFor = (w: ReturnType<typeof makeWallet>, opts = {}) => keyringOfferCardStore(w.write(), opts);
const CARD1 = cardIdFromScid('QmScid0001'), CARD2 = cardIdFromScid('QmScid0002'), CARD3 = cardIdFromScid('QmScid0003');

describe('keyringOfferCardStore', () => {
  it('persists the card\'s keys as typed DidCardKeys under the card id, stored by the wallet service before it resolves, then cached', async () => {
    order.length = 0;
    const w = makeWallet();
    const s = secretsOf();
    await storeFor(w).persist(staged());
    expect(order).toEqual(['put:200', 'cache']);
    for (const entries of [w.serviceEntries(), decryptKeyring(w.store.get('keyring')!, DECRYPTION_KEY)]) {
      expect(entries.map((e) => e.cardAddress)).toEqual([w.walletId, CARD1]);
      const e = entries[1]!;
      expect(Array.from(e.privateKey)).toEqual(Array.from(s.keys.card.secretKey));
      expect('secrets' in e).toBe(false);
      expect(e.card).toMatchObject({ v: 1, kind: 'did-card-keys', card: CARD1, scid: 'QmScid0001', origin: { offer: 'ab'.repeat(32), holderKeyRef: '1-Qm' } });
      expect(Array.from(didCardKeysOf(entries, CARD1)!.content.key)).toEqual(Array.from(s.K));
      expect(keyringEntryIsConsistent(e)).toBe(true);
      // the recovery keys are not in the keyring: public halves only
      expect(Array.from(e.card!.recovery.signingPublicKey)).toEqual(Array.from(s.recovery.signing.publicKey));
      expect(JSON.stringify(e.card)).not.toContain(cardSecretsToJson(s).recovery.sk);
    }
    // recovery reads it as a card key of the keyring (public facts only)
    expect(cardKeysOf(w.serviceEntries(), w.walletId)).toEqual([{ cardAddress: CARD1, publicKey: mlDsa44GetPublicKey(s.keys.card.secretKey) }]);
  });

  it('hands the recovery secret keys to the caller (for paper) BEFORE the keyring is stored; if that fails, nothing is stored', async () => {
    order.length = 0;
    const w = makeWallet();
    const s = secretsOf();
    const got: Array<{ card: string; signing: Uint8Array; receiving: Uint8Array }> = [];
    await storeFor(w, { onRecoverySecrets: async (r: (typeof got)[number]) => { order.push('paper'); got.push(r); } }).persist(staged());
    expect(order).toEqual(['paper', 'put:200', 'cache']);
    expect(got[0]!.card).toBe(CARD1);
    expect(Array.from(got[0]!.signing)).toEqual(Array.from(s.recovery.signing.secretKey));
    expect(Array.from(got[0]!.receiving)).toEqual(Array.from(s.recKem.secretKey));

    const w2 = makeWallet();
    await expect(storeFor(w2, { onRecoverySecrets: async () => { throw new Error('paper flow cancelled'); } }).persist(staged('ee'.repeat(32), 2))).rejects.toThrow('paper flow cancelled');
    expect(w2.serviceEntries()).toHaveLength(1);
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

  it('finds the card an earlier attempt made for the same offer (its secrets rebuilt without the recovery secret keys), and none for another offer', async () => {
    const w = makeWallet();
    const s = storeFor(w);
    expect(await s.find('ab'.repeat(32))).toBeNull();
    await s.persist(staged());
    const found = (await s.find('ab'.repeat(32)))!;
    const want = staged();
    expect({ ...found, secrets: undefined }).toEqual({ ...want, secrets: undefined });
    const j = found.secrets as ReturnType<typeof cardSecretsToJson>, orig = want.secrets as typeof j;
    expect({ ...j, recovery: { pk: j.recovery.pk }, rec_kem: { pk: j.rec_kem.pk } }).toEqual({ ...orig, recovery: { pk: orig.recovery.pk }, rec_kem: { pk: orig.rec_kem.pk } });
    expect([j.recovery.sk, j.rec_kem.sk]).toEqual(['', '']);
    expect(await s.find('ee'.repeat(32))).toBeNull();
    // a second offer gets its own entry; the first is kept
    await s.persist(staged('ee'.repeat(32), 2));
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([w.walletId, CARD1, CARD2]);
    expect((await s.find('ee'.repeat(32)))!.card).toBe(CARD2);
  });

  it('persisting the same card again changes nothing; other keys under a used card id are refused', async () => {
    const w = makeWallet();
    const s = storeFor(w);
    await s.persist(staged());
    await s.persist(staged());
    expect(w.serviceEntries()).toHaveLength(2);
    const other = { ...staged(), secrets: cardSecretsToJson(newCardSecrets()) };
    await expect(s.persist(other)).rejects.toMatchObject({ code: 'keyring_conflict' });
  });

  it('refuses secrets that are not the card\'s (a card id that is not the hash of the identifier), and stores nothing', async () => {
    const w = makeWallet();
    await expect(storeFor(w).persist({ ...staged(), card: 'ab'.repeat(32) })).rejects.toMatchObject({ code: 'CARD_KEYS_CARD_ID' });
    await expect(storeFor(w).persist({ ...staged(), secrets: { v: 1 } })).rejects.toMatchObject({ code: 'CARD_KEYS_MALFORMED' });
    expect(w.svc.log.filter((l) => l.method === 'PUT')).toHaveLength(0);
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
    expect(w.serviceEntries().map((e) => e.cardAddress).sort()).toEqual([w.walletId, CARD1, '99'.repeat(32)].sort());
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
    await Promise.all([storeFor(w).persist(staged('ab'.repeat(32), 2)), storeFor(w).persist(staged('cd'.repeat(32), 3))]);
    expect(w.serviceEntries().map((e) => e.cardAddress).sort()).toEqual([w.walletId, CARD2, CARD3].sort());
  });
});

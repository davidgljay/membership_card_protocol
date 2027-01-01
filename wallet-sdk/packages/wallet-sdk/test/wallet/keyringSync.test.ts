import { newWalletId } from '../../src/wallet/walletId.js';
import { describe, it, expect } from 'vitest';
import { mlDsa44GenerateKeypair, keccak256 } from '@membership-card-protocol/app-sdk';
import type { StorageProvider } from '@membership-card-protocol/app-sdk';
import { encryptKeyring, decryptKeyring, computeKeyringId, type KeyringEntry } from '../../src/wallet/keyring.js';
import { syncKeyringWithService, mergeKeyringEntries, keyringEntryIsConsistent, KeyringSyncError } from '../../src/wallet/keyringSync.js';
import { FakeWalletService } from '../helpers/fakeWalletService.js';

const DK = new Uint8Array(32).fill(9);

function card(): KeyringEntry {
  const k = mlDsa44GenerateKeypair();
  return { cardAddress: keccak256(k.publicKey), privateKey: k.secretKey };
}

function copy(e: KeyringEntry): KeyringEntry {
  return { cardAddress: e.cardAddress, privateKey: e.privateKey.slice() };
}

/** The same address and public key, other private-key bytes (ML-DSA's signing seed K is not part of the public key). */
function sameAddressOtherBytes(e: KeyringEntry): KeyringEntry {
  const privateKey = e.privateKey.slice();
  privateKey[40] = privateKey[40]! ^ 0xff;
  return { cardAddress: e.cardAddress, privateKey };
}

function storage(): StorageProvider & { store: Map<string, Uint8Array> } {
  const store = new Map<string, Uint8Array>();
  return {
    store,
    get: async (k) => store.get(k),
    set: async (k, v) => {
      store.set(k, v.slice());
    },
    delete: async (k) => {
      store.delete(k);
    },
  };
}

function setup(local: KeyringEntry[], remote: KeyringEntry[], accountPublicKey: Uint8Array, walletId: string) {
  const svc = new FakeWalletService();
  const remoteBlob = encryptKeyring(remote, DK);
  svc.addAccount(
    {
      walletId,
      accountPublicKey,
      serviceSecret: new Uint8Array(32).fill(3),
      keyringId: computeKeyringId(remoteBlob),
      device: { credentialId: 'cred', publicKey: 'pk', wrapper: 'w' },
    },
    remoteBlob
  );
  const st = storage();
  st.store.set('keyring', encryptKeyring(local, DK));
  const sessionToken = svc.openSession(walletId);
  const opts = { transport: svc.transport, walletId, sessionToken, storageProvider: st, decryptionKey: DK };
  const serviceEntries = () => decryptKeyring(svc.keyrings.get(svc.accounts.get(walletId)!.keyringId)!, DK);
  const cacheEntries = () => decryptKeyring(st.store.get('keyring')!, DK);
  const puts = () => svc.log.filter((r) => r.method === 'PUT').length;
  return { svc, st, opts, serviceEntries, cacheEntries, puts };
}

function accountKey() {
  const k = mlDsa44GenerateKeypair();
  const walletId = newWalletId();
  return { walletId, publicKey: k.publicKey, entry: { cardAddress: walletId, privateKey: k.secretKey } as KeyringEntry };
}

describe('mergeKeyringEntries', () => {
  it('keeps every trusted entry as is; adds only valid entries at new addresses', () => {
    const p = accountKey();
    const x = card();
    const z = card();
    const bogus = { cardAddress: keccak256(mlDsa44GenerateKeypair().publicKey), privateKey: new Uint8Array(64) };
    const merged = mergeKeyringEntries([p.entry, x], [{ cardAddress: p.walletId, privateKey: card().privateKey }, sameAddressOtherBytes(x), bogus, z]);
    expect(merged.map((e) => e.cardAddress)).toEqual([p.walletId, x.cardAddress, z.cardAddress]);
    expect(merged[0]).toBe(p.entry);
    expect(merged[1]).toBe(x);
  });
});

describe('syncKeyringWithService', () => {
  it('local and service each hold a card the other lacks: the union is uploaded and cached', async () => {
    const p = accountKey();
    const a = card();
    const b = card();
    const w = setup([copy(p.entry), copy(a)], [copy(p.entry), copy(b)], p.publicKey, p.walletId);
    const r = await syncKeyringWithService(w.opts);
    expect(r.outcome).toBe('uploaded');
    const expected = [p.walletId, a.cardAddress, b.cardAddress].sort();
    expect(w.serviceEntries().map((e) => e.cardAddress).sort()).toEqual(expected);
    expect(w.cacheEntries().map((e) => e.cardAddress).sort()).toEqual(expected);
    expect([...r.cardAddresses].sort()).toEqual(expected);
    expect(computeKeyringId(w.st.store.get('keyring')!)).toBe(w.svc.accounts.get(p.walletId)!.keyringId);
  });

  it('zeroes the raw service-secret answer it reads the keyring_id from (it also carries service_secret and device_wrapper)', async () => {
    const p = accountKey();
    const w = setup([copy(p.entry)], [copy(p.entry), card()], p.publicKey, p.walletId);
    const answers: Uint8Array[] = [];
    const transport = {
      request: async (dest: Parameters<typeof w.svc.transport.request>[0], o: Parameters<typeof w.svc.transport.request>[1]) => {
        const r = await w.svc.transport.request(dest, o);
        if (o.path === `/accounts/${p.walletId}/service-secret`) answers.push(r.body);
        return r;
      },
    };
    await syncKeyringWithService({ ...w.opts, transport });
    expect(answers).toHaveLength(1);
    expect(answers[0]!.length).toBeGreaterThan(0);
    expect(answers[0]!.every((b) => b === 0)).toBe(true);
  });

  it('a valid service keyring that holds everything local and more is adopted without a PUT', async () => {
    const p = accountKey();
    const b = card();
    const w = setup([copy(p.entry)], [copy(p.entry), copy(b)], p.publicKey, p.walletId);
    const r = await syncKeyringWithService(w.opts);
    expect(r.outcome).toBe('adopted');
    expect(w.puts()).toBe(0);
    expect(w.cacheEntries().map((e) => e.cardAddress)).toEqual([p.walletId, b.cardAddress]);
  });

  it('is not adopted when its account-key entry is not the key of wallet_id: local entries win and the repaired keyring is uploaded', async () => {
    const p = accountKey();
    const b = card();
    const w = setup([copy(p.entry)], [{ cardAddress: p.walletId, privateKey: card().privateKey }, copy(b)], p.publicKey, p.walletId);
    const r = await syncKeyringWithService(w.opts);
    expect(r.outcome).toBe('uploaded');
    for (const entries of [w.serviceEntries(), w.cacheEntries()]) {
      expect(entries.map((e) => e.cardAddress)).toEqual([p.walletId, b.cardAddress]);
      expect(entries[0]!.privateKey).toEqual(p.entry.privateKey);
    }
  });

  it('is not adopted when an entry is malformed (its key is not an ML-DSA-44 key; an id can no longer be checked against a key, private_card_format.md section 4.0): that entry is left out', async () => {
    const p = accountKey();
    const b = card();
    const bogus = { cardAddress: keccak256(mlDsa44GenerateKeypair().publicKey), privateKey: new Uint8Array(64) };
    const w = setup([copy(p.entry)], [copy(p.entry), bogus, copy(b)], p.publicKey, p.walletId);
    const r = await syncKeyringWithService(w.opts);
    expect(r.outcome).toBe('uploaded');
    expect(w.serviceEntries().map((e) => e.cardAddress)).toEqual([p.walletId, b.cardAddress]);
    expect(w.cacheEntries().map((e) => e.cardAddress)).toEqual([p.walletId, b.cardAddress]);
  });

  it('is not adopted when it holds other bytes for a card this device has (even a working key): this device\'s bytes are kept', async () => {
    const p = accountKey();
    const x = card();
    const b = card();
    const theirs = sameAddressOtherBytes(x);
    expect(keyringEntryIsConsistent(theirs)).toBe(true);
    const w = setup([copy(p.entry), copy(x)], [copy(p.entry), theirs, copy(b)], p.publicKey, p.walletId);
    const r = await syncKeyringWithService(w.opts);
    expect(r.outcome).toBe('uploaded');
    const onService = w.serviceEntries();
    expect(onService.map((e) => e.cardAddress)).toEqual([p.walletId, x.cardAddress, b.cardAddress]);
    expect(onService[1]!.privateKey).toEqual(x.privateKey);
  });

  it('keyring_conflict when the two disagree on a card and this device\'s entry is malformed either; nothing is changed', async () => {
    const p = accountKey();
    const x = card();
    const w = setup([copy(p.entry), { cardAddress: x.cardAddress, privateKey: new Uint8Array(64) }], [copy(p.entry), copy(x)], p.publicKey, p.walletId);
    const before = w.svc.accounts.get(p.walletId)!.keyringId;
    const cacheBefore = w.st.store.get('keyring');
    const err = await syncKeyringWithService(w.opts).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KeyringSyncError);
    expect((err as KeyringSyncError).code).toBe('keyring_conflict');
    expect(w.puts()).toBe(0);
    expect(w.svc.accounts.get(p.walletId)!.keyringId).toBe(before);
    expect(w.st.store.get('keyring')).toEqual(cacheBefore);
  });
});

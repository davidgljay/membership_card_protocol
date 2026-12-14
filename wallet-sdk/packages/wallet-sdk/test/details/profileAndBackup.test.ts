// Plan step 1.11: per-card details profile, encrypted backup under decryption_key (holder_details.md §2).
import { describe, it, expect } from 'vitest';
import { randomBytes } from '@noble/hashes/utils.js';
import { bytesToBase64Url, keccak256, type ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import {
  DetailsProfileStore,
  selectFields,
  profileProblem,
  emptyProfileSet,
  encryptDetailsProfiles,
  decryptDetailsProfiles,
  computeDetailsBlobId,
  uploadDetailsBackup,
  fetchDetailsBackup,
  restoreDetailsBackup,
  hasPendingDetailsBackup,
  savePendingDetailsBackup,
  flushPendingDetailsBackup,
  type DetailsProfileSet,
} from '../../src/index.js';
import { memoryStorage, profile, OWN_CARD, stubDetailsService, json } from './helpers.js';

const set = (): DetailsProfileSet => ({ version: 1, profiles: { [OWN_CARD]: profile() } });

describe('DetailsProfileStore and selectFields', () => {
  it('round-trips a profile through StorageProvider and keeps profiles per card', async () => {
    const storage = memoryStorage();
    const store = new DetailsProfileStore(storage);
    expect(await store.getProfile(OWN_CARD)).toBeUndefined();
    await store.setProfile(profile());
    await store.setProfile({ ...profile(), card: 'other-card', fields: { display_name: { value: 'Different', share_default: 'on' } } });
    expect((await store.getProfile(OWN_CARD))!.fields['display_name']!.value).toBe('Ana');
    expect((await store.getProfile('other-card'))!.fields['display_name']!.value).toBe('Different');
    await store.deleteProfile(OWN_CARD);
    expect(await store.getProfile(OWN_CARD)).toBeUndefined();
    expect(await store.getProfile('other-card')).toBeDefined();
  });

  it('refuses to save an invalid profile (bad phone, unknown non-x- field, bad share_default)', async () => {
    const store = new DetailsProfileStore(memoryStorage());
    await expect(store.setProfile(profile({ phone: { value: '555-1234', share_default: 'on' } }))).rejects.toThrow(/E\.164/);
    await expect(store.setProfile(profile({ nickname: { value: 'x', share_default: 'on' } }))).rejects.toThrow(/x-/);
    await expect(store.setProfile(profile({ unit: { value: '4B', share_default: 'yes' as never } }))).rejects.toThrow(/share_default/);
    expect(profileProblem(profile({ 'x-shift': { value: 'night', share_default: 'on' } }))).toBeNull();
  });

  it('selectFields returns only the named fields, throws on an unknown one, and sends a photo as its reference only', () => {
    const p = profile({
      photo: {
        value: {
          image: 'SECRET-PLAINTEXT-IMAGE', blob_id: 'blob-secret-id',
          reference: { url: 'https://ws.example/photos/x', key: bytesToBase64Url(new Uint8Array(32)), sha256: bytesToBase64Url(new Uint8Array(32)), type: 'image/jpeg' },
        },
        share_default: 'on',
      },
    });
    expect(selectFields(p, ['display_name'])).toEqual({ display_name: 'Ana' });
    expect(() => selectFields(p, ['display_name', 'nope'])).toThrow(/no field/);
    const wire = JSON.stringify(selectFields(p, ['photo', 'display_name']));
    expect(wire).toContain('"url":"https://ws.example/photos/x"');
    expect(wire).not.toContain('SECRET-PLAINTEXT-IMAGE');
    expect(wire).not.toContain('blob-secret-id');
  });
});

describe('encrypted backup (wallet.md §7.11; wallet_backup_and_recovery.md Process 2a 9a, Process 3)', () => {
  it('is AES-GCM under decryption_key: round-trips, hides the content, differs each time, fails under another key or after tampering', () => {
    const key = randomBytes(32);
    const blob = encryptDetailsProfiles(set(), key);
    // Look for the plaintext JSON, not a 2-3 byte value: random ciphertext holds
    // short strings like "4B" by chance (about 1 run in 300), but never this.
    const latin = Buffer.from(blob).toString('latin1');
    const plain = JSON.stringify(set()); // the strings below do appear in plaintext
    for (const needle of ['"display_name"', '"value":"Ana"', '"value":"4B"']) expect(plain).toContain(needle);
    expect(latin).not.toContain('"display_name"');
    expect(latin).not.toContain('"value":"Ana"');
    expect(latin).not.toContain('"value":"4B"');
    expect(decryptDetailsProfiles(blob, key)).toEqual(set());
    expect(encryptDetailsProfiles(set(), key)).not.toEqual(blob); // fresh nonce
    expect(() => decryptDetailsProfiles(blob, randomBytes(32))).toThrow();
    const tampered = blob.slice();
    tampered[tampered.length - 1]! ^= 1;
    expect(() => decryptDetailsProfiles(tampered, key)).toThrow();
    expect(computeDetailsBlobId(blob)).toBe(keccak256(blob));
  });

  it('upload sends only ciphertext with the bearer token; the service never sees plaintext or the key', async () => {
    const { transport, state } = stubDetailsService();
    const key = randomBytes(32);
    const { detailsBlobId } = await uploadDetailsBackup({ transport, sessionToken: 'tok', cardHash: OWN_CARD, profiles: set(), decryptionKey: key });
    expect(state.seenAuth).toEqual(['Bearer tok']);
    const stored = state.details.get(OWN_CARD)!;
    expect(stored.id).toBe(detailsBlobId);
    const raw = JSON.stringify(state.requests);
    // Base64 ciphertext can spell "Ana" by chance; quoted JSON can't appear in it.
    expect(raw).not.toContain('display_name');
    expect(raw).not.toContain('\\"Ana\\"');
    expect(raw).not.toContain('"Ana"');
    expect(raw).not.toContain(bytesToBase64Url(key));
  });

  it('upload rejects a service that reports a different details_blob_id', async () => {
    const lying = { request: async () => json(200, { details_blob_id: 'deadbeef' }) } as unknown as ObliviousProtocolTransport;
    await expect(uploadDetailsBackup({ transport: lying, sessionToken: 't', cardHash: OWN_CARD, profiles: set(), decryptionKey: randomBytes(32) })).rejects.toThrow(/does not match/);
  });

  it('restore: restored, none, undecryptable (wrong key), unavailable (transport throws) — never a throw', async () => {
    const { transport } = stubDetailsService();
    const key = randomBytes(32);
    expect(await restoreDetailsBackup({ transport, cardHash: OWN_CARD, decryptionKey: key })).toEqual({ status: 'none' });
    await uploadDetailsBackup({ transport, sessionToken: 't', cardHash: OWN_CARD, profiles: set(), decryptionKey: key });
    const ok = await restoreDetailsBackup({ transport, cardHash: OWN_CARD, decryptionKey: key });
    expect(ok).toMatchObject({ status: 'restored', profiles: set() });
    expect(await restoreDetailsBackup({ transport, cardHash: OWN_CARD, decryptionKey: randomBytes(32) })).toMatchObject({ status: 'undecryptable' });
    const down = { request: async () => { throw new Error('offline'); } } as unknown as typeof transport;
    expect(await restoreDetailsBackup({ transport: down, cardHash: OWN_CARD, decryptionKey: key })).toMatchObject({ status: 'unavailable' });
    const serverError = { request: async () => json(500, {}) } as unknown as typeof transport;
    expect(await restoreDetailsBackup({ transport: serverError, cardHash: OWN_CARD, decryptionKey: key })).toMatchObject({ status: 'unavailable' });
  });

  it('a federation member that serves other bytes under the id is caught (content-addressed id)', async () => {
    const { transport, state } = stubDetailsService();
    await uploadDetailsBackup({ transport, sessionToken: 't', cardHash: OWN_CARD, profiles: set(), decryptionKey: randomBytes(32) });
    const stored = state.details.get(OWN_CARD)!;
    state.details.set(OWN_CARD, { id: stored.id, blob: bytesToBase64Url(new Uint8Array(40)) });
    await expect(fetchDetailsBackup(transport, OWN_CARD)).rejects.toThrow(/does not match/);
    expect(await restoreDetailsBackup({ transport, cardHash: OWN_CARD, decryptionKey: randomBytes(32) })).toMatchObject({ status: 'unavailable' });
  });

  it('a later upload replaces the earlier one (what a second device fetches is the newest)', async () => {
    const { transport } = stubDetailsService();
    const key = randomBytes(32);
    await uploadDetailsBackup({ transport, sessionToken: 't', cardHash: OWN_CARD, profiles: set(), decryptionKey: key });
    const edited = set();
    edited.profiles[OWN_CARD]!.fields['display_name']!.value = 'Ana M.';
    await uploadDetailsBackup({ transport, sessionToken: 't', cardHash: OWN_CARD, profiles: edited, decryptionKey: key });
    const r = await restoreDetailsBackup({ transport, cardHash: OWN_CARD, decryptionKey: key });
    expect(r.status === 'restored' && r.profiles.profiles[OWN_CARD]!.fields['display_name']!.value).toBe('Ana M.');
  });

  it('pending backup: held as ciphertext, sent once with a session, then forgotten', async () => {
    const { transport, state } = stubDetailsService();
    const storage = memoryStorage();
    const key = randomBytes(32);
    expect(await flushPendingDetailsBackup({ transport, storage, sessionToken: 't', cardHash: OWN_CARD })).toBe(false);
    await savePendingDetailsBackup(storage, encryptDetailsProfiles(set(), key));
    expect(await hasPendingDetailsBackup(storage)).toBe(true);
    expect(await flushPendingDetailsBackup({ transport, storage, sessionToken: 'tok2', cardHash: OWN_CARD })).toBe(true);
    expect(state.seenAuth).toEqual(['Bearer tok2']);
    expect(await hasPendingDetailsBackup(storage)).toBe(false);
    expect(await restoreDetailsBackup({ transport, cardHash: OWN_CARD, decryptionKey: key })).toMatchObject({ status: 'restored' });
  });

  it('an empty set is still a valid backup', () => {
    const key = randomBytes(32);
    expect(decryptDetailsProfiles(encryptDetailsProfiles(emptyProfileSet(), key), key)).toEqual(emptyProfileSet());
  });
});

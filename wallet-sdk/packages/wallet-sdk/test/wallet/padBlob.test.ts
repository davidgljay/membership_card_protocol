import { describe, it, expect } from 'vitest';
import { bucketSize, padToBucket } from '../../src/wallet/padBlob.js';
import { encryptKeyring, decryptKeyring } from '../../src/wallet/keyring.js';
import { encryptDetailsProfiles, decryptDetailsProfiles } from '../../src/details/backup.js';

describe('size buckets', () => {
  it('rounds up to 4 KiB then doubles', () => {
    expect(bucketSize(1)).toBe(4096);
    expect(bucketSize(4096)).toBe(4096);
    expect(bucketSize(4097)).toBe(8192);
    expect(bucketSize(9000)).toBe(16384);
  });
  it('pads with spaces and keeps the content', () => {
    const out = padToBucket(new TextEncoder().encode('{"a":1}'));
    expect(out.length).toBe(4096);
    expect(JSON.parse(new TextDecoder().decode(out))).toEqual({ a: 1 });
  });
  it('keyrings of one and several cards give the same ciphertext length and round-trip', () => {
    const key = new Uint8Array(32).fill(7);
    const entry = (n: number) => ({ cardAddress: 'a'.repeat(64).replace(/a/, String(n % 10)), privateKey: new Uint8Array(800).fill(n) });
    const one = encryptKeyring([entry(1)], key);
    const three = encryptKeyring([entry(1), entry(2)], key);
    expect(one.length).toBe(three.length);
    expect(decryptKeyring(three, key)).toHaveLength(2);
  });
  it('details blobs are padded and round-trip', () => {
    const key = new Uint8Array(32).fill(9);
    const set = { version: 1, profiles: {} } as never;
    const blob = encryptDetailsProfiles(set, key);
    expect(blob.length).toBe(12 + 4096 + 16);
    expect(decryptDetailsProfiles(blob, key).version).toBe(1);
  });
});

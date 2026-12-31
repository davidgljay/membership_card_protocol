import { describe, it, expect } from 'vitest';
import { gcm } from '@noble/ciphers/aes.js';
import { craftTwoKeyBlob } from './salamander';
import * as aead from '../src/aead';
import { randomBytes, enc, concat } from '../src/util';

describe('1. key-committing AEAD', () => {
  it('round-trips and rejects wrong key / tampering / wrong label / wrong aad', () => {
    const K = randomBytes(32), pt = enc.encode('hello card');
    const b = aead.seal(K, aead.LABEL.proof, pt, enc.encode('aad'));
    expect(aead.open(K, aead.LABEL.proof, b, enc.encode('aad'))).toEqual(pt);
    expect(() => aead.open(randomBytes(32), aead.LABEL.proof, b, enc.encode('aad'))).toThrow(/commitment/);
    expect(() => aead.open(K, aead.LABEL.content, b, enc.encode('aad'))).toThrow(/label/);
    expect(() => aead.open(K, aead.LABEL.proof, b, enc.encode('x'))).toThrow();
    for (const i of [0, 1, 5, 30, 60, b.length - 1]) { const t = b.slice(); t[i] ^= 1; expect(() => aead.open(K, aead.LABEL.proof, t, enc.encode('aad'))).toThrow(); }
    expect(b.length).toBe(pt.length + aead.OVERHEAD);
  });

  it('ADVERSARY: plain AES-GCM blob opens under two keys (invisible salamander); committing scheme rejects', () => {
    const K1 = randomBytes(32), K2 = randomBytes(32), nonce = randomBytes(12);
    // Attacker-chosen "card A" plaintext after one junk block (a format that ignores a 16-byte prefix pad).
    const cardA = enc.encode('{"card":"A: valid for press","v":1}'.padEnd(48, ' '));
    const blob = craftTwoKeyBlob(K1, K2, nonce, cardA);

    // Plain AES-GCM: BOTH keys authenticate the very same bytes.
    const p1 = gcm(K1, nonce).decrypt(blob);
    const p2 = gcm(K2, nonce).decrypt(blob);
    expect(new TextDecoder().decode(p1.subarray(16))).toContain('A: valid for press');
    expect(p2.length).toBe(p1.length);                       // opens under K2 as well
    expect(p1).not.toEqual(p2);                              // ...to different plaintext
    // Reader holding K2 would see attacker-influenced bytes where the press saw a valid card.

    // Committing scheme: wrap the same attack in our header. Two keys cannot share a commitment.
    const wrapped = (K: Uint8Array) => aead.seal(K, aead.LABEL.proof, p1);
    const b1 = wrapped(K1);
    expect(aead.open(K1, aead.LABEL.proof, b1)).toEqual(p1);
    expect(() => aead.open(K2, aead.LABEL.proof, b1)).toThrow(/commitment/);

    // Attacker rewrites the header commitment to commit(K2): then K2 passes the commit check but the AEAD
    // tag (keyed and AAD-bound to the header) fails, and K1 now fails the commit check. No blob opens under both.
    const forged = b1.slice(); forged.set(aead.keyCommitment(K2), 26);
    expect(() => aead.open(K2, aead.LABEL.proof, forged)).toThrow();
    expect(() => aead.open(K1, aead.LABEL.proof, forged)).toThrow(/commitment/);

    // Also: replaying the GCM collision as the *body* of our blob (attacker supplies body bytes directly)
    // cannot work: commit is fixed in header, and body must authenticate under HKDF-derived XChaCha keys.
    const grafted = concat(b1.subarray(0, aead.HEADER_LEN), blob);
    expect(() => aead.open(K1, aead.LABEL.proof, grafted)).toThrow();
    expect(() => aead.open(K2, aead.LABEL.proof, grafted)).toThrow();
  });
});

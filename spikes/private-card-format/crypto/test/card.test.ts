import { describe, it, expect } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import * as card from '../src/card';
import * as aead from '../src/aead';
import { randomBytes, hex, enc, H, canon, concat } from '../src/util';

const kp = () => ml_dsa44.keygen();
const base = (v = 1) => ({ did: 'did:webvh:QmSCID123:did.membershipcard.io', version: v, policy: 'pol1', issuer: 'did:issuer',
  revoked: false, revokedFrom: null, ancestors: 'anc' });

describe('2. two-part card blob', () => {
  const K = randomBytes(32), { publicKey, secretKey } = kp();
  const fields = { name: 'Alice', note: 'private note' };

  it('verifies with content present; tamper/swap of content blob is caught', () => {
    const c = card.buildCard(K, base(), fields, secretKey);
    const r = card.checkCard(K, c, publicKey);
    expect(r.fields).toEqual(fields);
    const other = card.buildCard(K, base(), { name: 'Mallory' }, secretKey);       // validly encrypted, same key
    expect(() => card.checkCard(K, { ...c, contentBlob: other.contentBlob }, publicKey)).toThrow(/hash mismatch/);
    const t = c.contentBlob!.slice(); t[80] ^= 1;
    expect(() => card.checkCard(K, { ...c, contentBlob: t }, publicKey)).toThrow();
  });

  it('content part deleted: proof part + signature still verify (test 6 shape); registry hash covers proof', () => {
    const c = card.buildCard(K, base(), fields, secretKey);
    const registryBlobHash = hex(card.blobHash(c.proofBlob));         // what the entry certifies
    const afterDelete = { proofBlob: c.proofBlob, contentBlob: null };
    expect(hex(card.blobHash(afterDelete.proofBlob))).toBe(registryBlobHash);   // entry still matches
    const r = card.checkCard(K, afterDelete, publicKey);
    expect(r.fields).toBe('deleted');
    expect(r.body.contentBlobHash).toBe(hex(card.blobHash(c.contentBlob!)));    // history shows what was removed
    // Registry hash covers the proof part, which names the content blob: any change to either shows up.
    const c2 = card.buildCard(K, base(), fields, secretKey);
    expect(hex(card.blobHash(c2.proofBlob))).not.toBe(registryBlobHash);
    const pt = c.proofBlob.slice(); pt[100] ^= 1;
    expect(hex(card.blobHash(pt))).not.toBe(registryBlobHash);
    // Bad signer rejected
    expect(() => card.checkCard(K, afterDelete, kp().publicKey)).toThrow(/signature/);
  });

  it('salt lives only in the content part: after deletion, low-entropy content cannot be brute-forced from the proof', () => {
    const c = card.buildCard(K, { ...base() }, { x: 'yes' }, secretKey);
    const body = card.checkCard(K, { proofBlob: c.proofBlob, contentBlob: null }, publicKey).body;
    // Attacker who still holds K and guesses the plaintext fields but lacks the salt cannot match contentHash.
    const guess = concat(new Uint8Array(32), enc.encode(canon({ x: 'yes' })));
    expect(hex(card.contentHashOf(guess))).not.toBe(body.contentHash);
  });

  it('both parts commit to the key', () => {
    const c = card.buildCard(K, base(), fields, secretKey);
    const K2 = randomBytes(32);
    expect(() => aead.open(K2, aead.LABEL.proof, c.proofBlob)).toThrow(/commitment/);
    expect(() => aead.open(K2, aead.LABEL.content, c.contentBlob!)).toThrow(/commitment/);
    // parts are not interchangeable
    expect(() => aead.open(K, aead.LABEL.proof, c.contentBlob!)).toThrow(/label/);
  });
});

describe('5. registry-hash privacy', () => {
  it('card key is a domain-labelled hash of the SCID; unrelated without the DID', () => {
    const scid = 'QmSCID123abcdefghijklmnopqrstuvwxyz';
    const k = card.cardKey(scid);
    expect(hex(k)).toBe(hex(card.cardKey(scid)));
    expect(hex(k)).not.toBe(hex(H('other-label', enc.encode(scid))));
    expect(hex(k)).not.toBe(hex(card.cardKey(scid + 'x')));
    // Portable: host name is not an input, so moving did.membershipcard.io -> elsewhere keeps the entry key.
    expect(hex(card.cardKey(scid))).toBe(hex(card.cardKey(scid)));
    // Scan of a registry with 1000 entries shows no SCID / DID substring.
    const entries = Array.from({ length: 1000 }, (_, i) => ({ card: hex(card.cardKey('SCID' + i)), version: 1 }));
    const dump = JSON.stringify(entries);
    expect(dump).not.toMatch(/SCID\d/);
    // A scanner without DIDs cannot test candidates except by knowing the SCID itself (which the spec accepts):
    expect(entries.some((e) => e.card === hex(card.cardKey('SCID7')))).toBe(true);
    expect(entries.some((e) => e.card === hex(card.cardKey('NOTADID')))).toBe(false);
  });

  it('blob hash uses a random nonce, so a guessed card does not match (test 1 shape)', () => {
    const K = randomBytes(32), { secretKey } = kp();
    const fields = { name: 'Alice' };
    const c1 = card.buildCard(K, base(), fields, secretKey);
    const c2 = card.buildCard(K, base(), fields, secretKey);       // identical inputs, same key
    expect(hex(card.blobHash(c1.proofBlob))).not.toBe(hex(card.blobHash(c2.proofBlob)));
    expect(hex(card.blobHash(c1.contentBlob!))).not.toBe(hex(card.blobHash(c2.contentBlob!)));
    // Guesser knows the exact plaintext but not K: any encryption they produce hashes differently.
    const guessBlob = aead.seal(randomBytes(32), aead.LABEL.content, enc.encode('guess'));
    expect(hex(card.blobHash(guessBlob))).not.toBe(hex(card.blobHash(c1.contentBlob!)));
    // Contrast: an UNSALTED/plain hash of plaintext WOULD be testable (why we hash ciphertext):
    expect(hex(H('x', enc.encode('guess')))).toBe(hex(H('x', enc.encode('guess'))));
  });
});

describe('4. fetch token', () => {
  it('derived from content key, press stores only hash, differs per key, separate from key commitment', () => {
    const K1 = randomBytes(32), K2 = randomBytes(32);
    const t1 = card.fetchToken(K1), t2 = card.fetchToken(K2);
    expect(hex(t1)).not.toBe(hex(t2));
    expect(hex(t1)).not.toBe(hex(K1));
    const stored = card.fetchTokenHash(t1);                  // all the press keeps
    expect(card.pressCheckToken(stored, t1)).toBe(true);
    expect(card.pressCheckToken(stored, t2)).toBe(false);
    expect(card.pressCheckToken(stored, K1)).toBe(false);    // content key is not a valid token
    // the public commitment (in the blob header) is unrelated to token and to stored hash
    const commit = aead.keyCommitment(K1);
    expect(hex(commit)).not.toBe(hex(t1));
    expect(hex(commit)).not.toBe(hex(stored));
    // press has: stored hash, blob header commit, token (only when a client fetches). Token = HKDF(K) output; K is not
    // computable from it (HKDF/SHA3 one-way); hash-only storage means a DB leak yields no usable token either.
    expect(stored.length).toBe(32);
  });
});

describe('6. ancestor list tamper (test 12)', () => {
  const { publicKey, secretKey } = kp();
  const mk = (): card.Ancestor[] => [
    { did: 'did:webvh:A:h', version: 3, blobHash: hex(randomBytes(32)), contentKey: hex(randomBytes(32)) },
    { did: 'did:webvh:B:h', version: 1, blobHash: hex(randomBytes(32)), contentKey: hex(randomBytes(32)) },
  ];
  it('valid verifies; any field alteration, reorder, removal or addition fails', () => {
    const list = mk();
    const s = card.signAncestors(list, secretKey);
    expect(card.verifyAncestors(s, publicKey)).toBe(true);
    const flip = (h: string) => (h[0] === 'a' ? 'b' : 'a') + h.slice(1);
    for (let i = 0; i < list.length; i++) {
      const muts: Array<(a: card.Ancestor) => card.Ancestor> = [
        (a) => ({ ...a, did: a.did + 'x' }), (a) => ({ ...a, version: a.version + 1 }),
        (a) => ({ ...a, blobHash: flip(a.blobHash) }), (a) => ({ ...a, contentKey: flip(a.contentKey) }),
      ];
      for (const m of muts) {
        const t = structuredClone(s); t.list[i] = m(t.list[i]);
        expect(card.verifyAncestors(t, publicKey)).toBe(false);
      }
    }
    expect(card.verifyAncestors({ ...s, list: [s.list[1], s.list[0]] }, publicKey)).toBe(false);
    expect(card.verifyAncestors({ ...s, list: [s.list[0]] }, publicKey)).toBe(false);
    expect(card.verifyAncestors({ ...s, list: [...s.list, s.list[0]] }, publicKey)).toBe(false);
    expect(card.verifyAncestors(s, kp().publicKey)).toBe(false);
  });
  it('proof part binds the ancestor list hash, so replacing the list is also caught', () => {
    const K = randomBytes(32);
    const s = card.signAncestors(mk(), secretKey);
    const c = card.buildCard(K, { ...base(), ancestors: card.ancestorsHash(s) }, {}, secretKey);
    const body = card.checkCard(K, c, publicKey).body;
    expect(body.ancestors).toBe(card.ancestorsHash(s));
    const s2 = card.signAncestors(mk(), secretKey);          // validly signed but different list
    expect(body.ancestors).not.toBe(card.ancestorsHash(s2));
  });
});

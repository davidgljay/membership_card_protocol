// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { aeadOpen, aeadSeal } from '../src/aead.js';
import { aadFor, aadHash, cardId, keyCommitment } from '../src/hash.js';
import { randomBytes, utf8, concat, hex } from '../src/bytes.js';
import { genRecipient, sealEnvelope, openEnvelope, findAndOpen, verifyDeterministicEnvelope, checkRecipientKey } from '../src/envelope.js';

const card = cardId('QmExampleScid0001');
const aad = aadFor('mcp-test-net', card, 3, 'proof');
const err = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string; message: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };

describe('key-committing AEAD (test 5, 86, 91)', () => {
  it('round-trips; wrong key, wrong aad, tampering fail', () => {
    const K = randomBytes(32), pt = utf8('hello');
    const s = aeadSeal(K, 'proof', aad, pt);
    expect(aeadOpen(K, 'proof', aad, s)).toEqual(pt);
    expect(err(() => aeadOpen(randomBytes(32), 'proof', aad, s))).toBe('KEY_COMMITMENT_MISMATCH');
    expect(err(() => aeadOpen(K, 'content', aad, s))).toBe('KEY_COMMITMENT_MISMATCH');
    const t = { ...s, ciphertext: s.ciphertext.slice() }; t.ciphertext[0]! ^= 1;
    expect(err(() => aeadOpen(K, 'proof', aad, t))).toBe('AEAD_FAILED');
  });
  it('the commitment covers the AAD (spike defect fixed): different AAD gives different commitment and refuses to open', () => {
    const K = randomBytes(32), nonce = randomBytes(24);
    const aad2 = aadFor('mcp-test-net', card, 4, 'proof');
    const a = aeadSeal(K, 'proof', aad, utf8('x'), nonce), b = aeadSeal(K, 'proof', aad2, utf8('x'), nonce);
    expect(hex(a.commitment)).not.toBe(hex(b.commitment));
    expect(err(() => aeadOpen(K, 'proof', aad2, a))).toBe('KEY_COMMITMENT_MISMATCH');
    // The commitment equals the PCF 4.0 formula exactly.
    expect(hex(a.commitment)).toBe(hex(keyCommitment(K, nonce, 'proof', aadHash(aad))));
  });
  it('mutation: a commitment of the spike form H(label, K) alone is refused', () => {
    const K = randomBytes(32), s = aeadSeal(K, 'proof', aad, utf8('x'));
    expect(err(() => aeadOpen(K, 'proof', aad, { ...s, commitment: new Uint8Array(32) }))).toBe('KEY_COMMITMENT_MISMATCH');
  });
  it('commitment differs per blob and per version (test 91)', () => {
    const K = randomBytes(32);
    const c = (v: number, label: string) => hex(aeadSeal(K, label, aadFor('n', card, v, label), utf8('x')).commitment);
    expect(new Set([c(1, 'proof'), c(1, 'proof'), c(2, 'proof'), c(1, 'content')]).size).toBe(4);
  });
});

describe('X-Wing envelopes (tests 90, 92, 96, 164 crypto part)', () => {
  const r = genRecipient(new Uint8Array(32).fill(5)), r2 = genRecipient(new Uint8Array(32).fill(6));
  const nonce = new Uint8Array(24).fill(2), K = new Uint8Array(32).fill(1);
  const ctx = { net: 'mcp-test-net', card, version: 3, nonce };
  it('opens, trial opening finds the right envelope, others return null', () => {
    const e1 = sealEnvelope(K, r.publicKey, ctx, 'random'), e2 = sealEnvelope(K, r2.publicKey, ctx, 'random');
    expect(openEnvelope(e1, r, ctx)).toEqual(K);
    expect(openEnvelope(e1, r2, ctx)).toBeNull();
    expect(findAndOpen([e2, e1], r, ctx)).toEqual(K);
    expect(findAndOpen([e2], r, ctx)).toBeNull();
  });
  it('wrong context (version, card, net) does not open', () => {
    const e = sealEnvelope(K, r.publicKey, ctx, 'deterministic');
    expect(openEnvelope(e, r, { ...ctx, version: 4 })).toBeNull();
    expect(openEnvelope(e, r, { ...ctx, net: 'other' })).toBeNull();
    expect(openEnvelope(e, r, { ...ctx, card: cardId('x') })).toBeNull();
  });
  it('certified-header envelopes are deterministic and recomputable; show-time envelopes are randomised (test 96)', () => {
    const a = sealEnvelope(K, r.publicKey, ctx, 'deterministic'), b = sealEnvelope(K, r.publicKey, ctx, 'deterministic');
    expect(a.sealed).toEqual(b.sealed); expect(a.tag).toEqual(b.tag);
    expect(verifyDeterministicEnvelope(a, K, r.publicKey, ctx)).toBe(true);
    const x = sealEnvelope(K, r.publicKey, ctx, 'random'), y = sealEnvelope(K, r.publicKey, ctx, 'random');
    expect(hex(x.sealed)).not.toBe(hex(y.sealed)); expect(hex(x.tag)).not.toBe(hex(y.tag));
    expect(verifyDeterministicEnvelope(x, K, r.publicKey, ctx)).toBe(false);
    // an envelope that opens to a different key than the commitment's key is not the recomputed one
    expect(verifyDeterministicEnvelope(a, new Uint8Array(32).fill(9), r.publicKey, ctx)).toBe(false);
  });
  it('two blobs for one recipient carry different tags (test 92: no grouping)', () => {
    const t1 = sealEnvelope(K, r.publicKey, { ...ctx, nonce: new Uint8Array(24).fill(3) }, 'deterministic').tag;
    const t2 = sealEnvelope(K, r.publicKey, { ...ctx, nonce: new Uint8Array(24).fill(4) }, 'deterministic').tag;
    expect(hex(t1)).not.toBe(hex(t2));
  });
  it('weak or malformed recipient key refused with a structured failure (test 96, 13 item 4)', () => {
    expect(err(() => checkRecipientKey(new Uint8Array(10)))).toBe('BAD_RECIPIENT_KEY');
    const bad = r.publicKey.slice(); bad[0] = 0xff; bad[1] = 0xff; bad[2] = 0xff; // coefficient 4095 >= 3329
    expect(err(() => sealEnvelope(K, bad, ctx, 'random'))).toBe('BAD_RECIPIENT_KEY');
    expect(err(() => sealEnvelope(new Uint8Array(16), r.publicKey, ctx, 'random'))).toBe('content key must be 32 bytes');
  });
  it('mutation: dropping either half of the hybrid would break opening (X25519 half tamper)', () => {
    const e = sealEnvelope(K, r.publicKey, ctx, 'random');
    const t = concat(e.sealed); t[1100] ^= 1; // inside the X-Wing ciphertext
    expect(openEnvelope({ tag: e.tag, sealed: t }, r, ctx)).toBeNull();
    const t2 = concat(e.sealed); t2[1119] ^= 1; // last byte of the X25519 ephemeral
    expect(openEnvelope({ tag: e.tag, sealed: t2 }, r, ctx)).toBeNull();
  });
});

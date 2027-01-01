import { describe, it, expect } from 'vitest';
import { keccak_256 } from '@noble/hashes/sha3';
import { checkWalletId } from '../src/routes/wallet-id.js';

const pub = Buffer.from(new Uint8Array(1312).map((_, i) => i % 251)).toString('base64url');
const derivedHex = Buffer.from(keccak_256(new Uint8Array(Buffer.from(pub, 'base64url')))).toString('hex');

describe('checkWalletId', () => {
  it('accepts random hex (with or without 0x) and base64url', () => {
    expect(checkWalletId('ab'.repeat(32), pub)).toBeNull();
    expect(checkWalletId(`0x${'cd'.repeat(32)}`, pub)).toBeNull();
    expect(checkWalletId(Buffer.alloc(32, 7).toString('base64url'), pub)).toBeNull();
  });
  it('refuses the wrong length or alphabet', () => {
    expect(checkWalletId('ab'.repeat(31), pub)).toMatch(/32 random bytes/);
    expect(checkWalletId('zz'.repeat(32), pub)).toMatch(/32 random bytes/);
  });
  it('refuses an id equal to keccak256 of the account key, in either encoding', () => {
    expect(checkWalletId(derivedHex, pub)).toMatch(/not derived/);
    expect(checkWalletId(`0x${derivedHex}`, pub)).toMatch(/not derived/);
    expect(checkWalletId(Buffer.from(derivedHex, 'hex').toString('base64url'), pub)).toMatch(/not derived/);
  });
});

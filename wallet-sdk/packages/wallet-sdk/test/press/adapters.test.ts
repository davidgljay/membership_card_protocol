import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mlDsa44GenerateKeypair, assembleAndSignTargetedOffer, mlDsa44Sign } from '@membership-card-protocol/app-sdk';
import { reviewTargetedOffer } from '../../src/offers/offerVerification.js';
import { readCard } from '../../src/cards/readCard.js';
import { ISSUER_CARD, PRESS_CARD, bundleFor, reviewOptions } from '../helpers/offerReview.js';

const SRC = join(dirname(fileURLToPath(import.meta.url)), '../../src');
/** The wallet-sdk call sites changed in step 6.2 (coupling table section 5: readCard, offerVerification, matrix discovery). */
const CHANGED = ['cards/readCard.ts', 'offers/offerVerification.ts', 'matrix/discovery.ts'];

/** Source with comments removed, so labelled legacy prose does not trip a scan. */
const code = (f: string) => readFileSync(join(SRC, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

describe('step 6.2 source scans, wallet-sdk (rows 272, 273)', () => {
  for (const f of CHANGED) {
    it(`${f}: no keccak256 of a public key, no card-content-v1, no ancestry_pubkeys, no Node Buffer`, () => {
      const c = code(f);
      expect(c).not.toMatch(/keccak256\s*\(/);
      expect(c).not.toMatch(/hkdfSha3256|card-content-v1/);
      expect(c).not.toMatch(/ancestry_pubkeys|ancestryPubkeys/);
      expect(c).not.toMatch(/\bBuffer\b/);
    });
    it(`${f}: no IPFS gateway and no chain RPC`, () => {
      const c = code(f);
      expect(c).not.toMatch(/ipfs|IPFS|gateway/i);
      expect(c).not.toMatch(/RpcProvider|IpfsProvider|readCardFields|ChainContext/);
      expect(c).not.toMatch(/arbitrum|ethers|viem/i);
    });
  }
});

describe('step 6.2 adapters return codes and structured values only (row 274)', () => {
  it('every offer rejection carries a lowercase code and a diagnostic reason; nothing is prompted or decided for a screen', async () => {
    const issuer = mlDsa44GenerateKeypair();
    const signer = { generateKey: async () => issuer.publicKey, sign: async (_i: string, m: Uint8Array) => mlDsa44Sign(issuer.secretKey, m), getPublicKey: async () => issuer.publicKey, delete: async () => {} };
    const offer = await assembleAndSignTargetedOffer({ secureKeyProvider: signer, issuerSigningKeyId: 'k', policyId: 'p', issuerCard: ISSUER_CARD, pressCard: PRESS_CARD, bundle: bundleFor(), fieldValues: {} });
    const outcomes = [
      await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { result: 'revoked' })),
      await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { result: 'unreadable' })),
      await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { presses: [] })),
      await reviewTargetedOffer(offer, reviewOptions(issuer.publicKey, { throws: true })),
    ];
    for (const o of outcomes) {
      expect(o.approved).toBe(false);
      if (o.approved) throw new Error('unreachable');
      expect(Object.keys(o).sort()).toEqual(['approved', 'code', 'reason']);
      expect(o.code).toMatch(/^[a-z_]+$/);
    }
  });

  it('readCard answers with a code and never throws for a missing or unreadable card', async () => {
    const never = async (): Promise<never> => { throw new Error('unused'); };
    const base = { registry: { status: never, entry: never, entries: never, subHead: never, appList: never }, blobs: { getBlob: never, getDidLog: never } };
    const none = await readCard('aa'.repeat(32), { ...base, keys: { keyFor: async () => null }, opener: { open: never } });
    expect(none).toEqual({ ok: false, code: 'KEY_MISSING' });
    const bad = await readCard('aa'.repeat(32), { ...base, keys: { keyFor: async () => new Uint8Array(32) }, opener: { open: async () => ({ code: 'AEAD_FAILED' }) } });
    expect(bad).toEqual({ ok: false, code: 'CARD_UNREADABLE', detail: 'AEAD_FAILED' });
  });
});

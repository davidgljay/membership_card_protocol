/**
 * Card issuance unit tests.
 * Tests: signCardDocument, publishCard, verifyIssuerSignature, verifyHolderSignature.
 */

import { describe, it, expect, vi } from 'vitest';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import {
  assembleCardDocument,
  assembleOpenOfferCardDocument,
  signCardDocument,
  publishCard,
  verifyIssuerSignature,
  verifyHolderSignature,
  policyAddressOf,
} from '../../src/functions/issuance.js';

import { canonicalize, canonicalizeExcluding } from '../../src/serialization.js';
import { createDecipheriv } from 'node:crypto';
import { hkdf } from '@noble/hashes/hkdf';
import { sha3_256 } from '@noble/hashes/sha3';
import { toBase64url, fromBase64url, keccak256 } from '../../src/functions/crypto.js';
import type { PressConfig } from '../../src/config.js';
import type { IssuerOffer } from '../../src/types.js';

// Generate a deterministic press keypair.
const pressSeed = new Uint8Array(32).fill(0x11);
const { secretKey: PRESS_SK, publicKey: PRESS_PK } = ml_dsa44.keygen(pressSeed);

// Generate issuer and holder keypairs.
const issuerSeed = new Uint8Array(32).fill(0x22);
const { secretKey: ISSUER_SK, publicKey: ISSUER_PK } = ml_dsa44.keygen(issuerSeed);
const holderSeed = new Uint8Array(32).fill(0x33);
const { secretKey: HOLDER_SK, publicKey: HOLDER_PK } = ml_dsa44.keygen(holderSeed);

// `issuer_card` must equal keccak256(ancestry_pubkeys[0]) — verifyIssuerSignature's
// binding check (`protocol-objects.md §1`: ancestry_pubkeys[0] is the new card's
// immediate parent, i.e. the issuer's own public key). Unprefixed, matching
// the convention `keccak256()` itself documents and that wallet-sdk's
// `offerVerification.ts` uses for this same comparison.
const ISSUER_CARD_ADDRESS = Buffer.from(keccak256(ISSUER_PK)).toString('hex');

const CONFIG = {
  PRESS_CARD_CID: 'bafybeipress',
  PRESS_MLDSA44_PRIVATE_KEY: PRESS_SK,
  PRESS_POLICY_CIDS: ['bafybeipolicy'],
  STALENESS_WINDOW_SECONDS: 300,
} as unknown as PressConfig;

function makeOffer(): IssuerOffer {
  const base = {
    policy_id: 'bafybeipolicy',
    issuer_card: ISSUER_CARD_ADDRESS,
    press_card: 'bafybeipress',
    issued_at: new Date().toISOString(),
    ancestry_pubkeys: [toBase64url(ISSUER_PK)],
    role: 'member',
  };
  const toSign = canonicalize(base);
  const sig = ml_dsa44.sign(toSign, ISSUER_SK);
  return {
    ...base,
    issuer_signature: toBase64url(sig),
  };
}

describe('assembleCardDocument', () => {
  it('includes protocol_version in the assembled document', () => {
    const offer = makeOffer();
    const holderSig = toBase64url(new Uint8Array(2420));
    const doc = assembleCardDocument(CONFIG, offer, toBase64url(HOLDER_PK), holderSig, [], '0.1');
    expect(doc['protocol_version']).toBe('0.1');
  });

  it('reflects the protocol_version provided by the caller', () => {
    const offer = makeOffer();
    const holderSig = toBase64url(new Uint8Array(2420));
    const doc = assembleCardDocument(CONFIG, offer, toBase64url(HOLDER_PK), holderSig, [], '0.2');
    expect(doc['protocol_version']).toBe('0.2');
  });

  it('includes all expected press fields alongside protocol_version', () => {
    const offer = makeOffer();
    const holderSig = toBase64url(new Uint8Array(2420));
    const doc = assembleCardDocument(CONFIG, offer, toBase64url(HOLDER_PK), holderSig, [], '0.1');
    expect(doc['press_card']).toBe(CONFIG.PRESS_CARD_CID);
    expect(doc['recipient_pubkey']).toBe(toBase64url(HOLDER_PK));
    expect(doc['protocol_version']).toBe('0.1');
    expect(doc['ancestry_pubkeys']).toEqual([]);
  });
});

describe('signCardDocument', () => {
  it('adds a valid press_signature to the card document', () => {
    // canonicalize imported at top of file
    const doc = { policy_id: 'p', issued_at: 'now', recipient_pubkey: toBase64url(HOLDER_PK) };
    const signed = signCardDocument(CONFIG, doc);
    expect(signed['press_signature']).toBeTruthy();
    const { press_signature: ps } = signed as { press_signature: string };
    const toVerify = canonicalizeExcluding(signed, ['press_signature']);
    expect(ml_dsa44.verify(fromBase64url(ps), toVerify, PRESS_PK)).toBe(true);
  });
});

describe('publishCard', () => {
  it('encrypts the card and uploads to IPFS', async () => {
    const mockCid = 'bafybeimock';
    let uploadedBytes: Uint8Array | null = null;
    const mockIpfs = {
      pinToIPFS: vi.fn().mockImplementation(async (bytes: Uint8Array) => {
        uploadedBytes = bytes;
        return mockCid;
      }),
    };

    const doc = {
      recipient_pubkey: toBase64url(HOLDER_PK),
      policy_id: 'bafybeipolicy',
      issued_at: new Date().toISOString(),
      press_signature: toBase64url(new Uint8Array(2420)),
    };

    const cid = await publishCard(doc, mockIpfs as import('../../src/ipfs/provider.js').IpfsPinningProvider);
    expect(cid).toBe(mockCid);

    // Verify the uploaded bytes can be decrypted back to the original doc.
    expect(uploadedBytes).not.toBeNull();
    const key = hkdf(sha3_256, HOLDER_PK, undefined, 'card-content-v1', 32);
    const nonce = uploadedBytes!.subarray(0, 12);
    const tag = uploadedBytes!.subarray(uploadedBytes!.length - 16);
    const ct = uploadedBytes!.subarray(12, uploadedBytes!.length - 16);
    const d = createDecipheriv('aes-256-gcm', key, nonce);
    d.setAuthTag(tag);
    const plain = Buffer.concat([d.update(ct), d.final()]);
    const decrypted = JSON.parse(plain.toString('utf8'));
    expect(decrypted.policy_id).toBe('bafybeipolicy');
  });
});

describe('verifyIssuerSignature', () => {
  it('returns true for a valid issuer signature', () => {
    const offer = makeOffer();
    expect(verifyIssuerSignature(offer)).toBe(true);
  });

  it('returns false when signature is tampered', () => {
    const offer = makeOffer();
    const badSig = toBase64url(new Uint8Array(2420).fill(0xff));
    const tampered = { ...offer, issuer_signature: badSig };
    expect(verifyIssuerSignature(tampered)).toBe(false);
  });

  it('returns false when ancestry_pubkeys is missing (no issuer public key to verify against)', () => {
    const offer = makeOffer();
    const { ancestry_pubkeys: _ap, ...withoutAncestry } = offer;
    expect(verifyIssuerSignature(withoutAncestry as IssuerOffer)).toBe(false);
  });

  it('returns false when ancestry_pubkeys[0] does not bind to issuer_card', () => {
    const offer = makeOffer();
    const wrongKey = ml_dsa44.keygen(new Uint8Array(32).fill(0x99)).publicKey;
    const tampered = { ...offer, ancestry_pubkeys: [toBase64url(wrongKey)] };
    expect(verifyIssuerSignature(tampered)).toBe(false);
  });
});

describe('verifyHolderSignature', () => {
  it('returns true for a valid holder signature', () => {
    const offer = makeOffer();
    const partialDoc: Record<string, unknown> = {
      ...offer,
      press_card: 'bafybeipress',
      recipient_pubkey: toBase64url(HOLDER_PK),
    };
    const toSign = canonicalizeExcluding(partialDoc, ['holder_signature', 'press_signature']);
    const sig = ml_dsa44.sign(toSign, HOLDER_SK);

    expect(verifyHolderSignature(partialDoc, toBase64url(sig))).toBe(true);
  });

  it('returns false when holder signature covers different bytes', () => {
    const holderSig = toBase64url(new Uint8Array(2420).fill(0xaa));
    expect(verifyHolderSignature({ recipient_pubkey: toBase64url(HOLDER_PK) }, holderSig)).toBe(false);
  });

  it('returns false when recipient_pubkey is missing from the document', () => {
    const holderSig = toBase64url(new Uint8Array(2420).fill(0xaa));
    expect(verifyHolderSignature({ some: 'doc' }, holderSig)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// D24 (protocol-objects.md §1, §1.0a, §1.0b): press_pubkey and open-offer cards
// ---------------------------------------------------------------------------

describe('press_pubkey (D24)', () => {
  it('assembleCardDocument adds the press ML-DSA-44 key, and press_signature verifies with it', () => {
    const offer = makeOffer();
    const doc = assembleCardDocument(CONFIG, offer, toBase64url(HOLDER_PK), 'sig', [toBase64url(ISSUER_PK)], '0.1');
    expect(doc['press_pubkey']).toBe(toBase64url(PRESS_PK));
    const signed = signCardDocument(CONFIG, doc);
    const ok = ml_dsa44.verify(
      fromBase64url(signed['press_signature'] as string),
      canonicalizeExcluding(signed, ['press_signature']),
      fromBase64url(signed['press_pubkey'] as string)
    );
    expect(ok).toBe(true);
  });
});

describe('assembleOpenOfferCardDocument (D24)', () => {
  function makeOpenOffer() {
    const base = {
      offer_type: 'open',
      policy_id: 'bafybeipolicy',
      press_card: 'bafybeipress',
      issuer_card: ISSUER_CARD_ADDRESS,
      issuer_pubkey: toBase64url(ISSUER_PK),
      max_acceptances: 10,
      proposed_fields: { tier: 'First 100', role: 'member' },
    };
    return { ...base, issuer_signature: toBase64url(ml_dsa44.sign(canonicalize(base), ISSUER_SK)) };
  }

  it('carries the verbatim offer and claim signature, flattens proposed_fields, and has no issuer/holder signature', () => {
    const offer = makeOpenOffer();
    const recipient = toBase64url(HOLDER_PK);
    const claimSig = toBase64url(ml_dsa44.sign(canonicalize({ offer, recipient_pubkey: recipient }), HOLDER_SK));
    const doc = assembleOpenOfferCardDocument(CONFIG, offer, recipient, claimSig, '0.1', '2026-12-11T00:00:00.000Z');
    expect(doc).toMatchObject({
      tier: 'First 100',
      role: 'member',
      policy_id: 'bafybeipolicy',
      issuer_card: ISSUER_CARD_ADDRESS,
      press_card: 'bafybeipress',
      issued_at: '2026-12-11T00:00:00.000Z',
      ancestry_pubkeys: [toBase64url(ISSUER_PK)],
      recipient_pubkey: recipient,
      protocol_version: '0.1',
      press_pubkey: toBase64url(PRESS_PK),
      open_offer: offer,
      claim_signature: claimSig,
    });
    expect(doc).not.toHaveProperty('issuer_signature');
    expect(doc).not.toHaveProperty('holder_signature');
    expect(doc).not.toHaveProperty('proposed_fields');
    // Both embedded signatures still verify against what was signed.
    const { issuer_signature, ...unsigned } = doc['open_offer'] as Record<string, unknown>;
    expect(ml_dsa44.verify(fromBase64url(issuer_signature as string), canonicalize(unsigned), ISSUER_PK)).toBe(true);
    expect(
      ml_dsa44.verify(fromBase64url(claimSig), canonicalize({ offer: doc['open_offer'], recipient_pubkey: recipient }), HOLDER_PK)
    ).toBe(true);
  });
});

// G7 / F13: a policy is a card, so its registry address is keccak256 of its
// recipient_pubkey, never of its CID.
describe('policyAddressOf', () => {
  const policyPk = ml_dsa44.keygen(new Uint8Array(32).fill(0x44)).publicKey;
  const expected = '0x' + Buffer.from(keccak256(policyPk)).toString('hex');
  const base = { policy_id: 'meta', field_definitions: {}, approved_presses: [], recipient_pubkey: toBase64url(policyPk) };

  it('derives the address from the policy card key', () => {
    expect(policyAddressOf(base)).toBe(expected);
  });

  it('keeps the address when the policy is edited (new CID, same key)', () => {
    const edited = { ...base, notes: ['edited'], allow_open_offers: true, valid_until: '2099-01-01T00:00:00Z' };
    expect(policyAddressOf(edited)).toBe(expected);
  });

  it('does not depend on the policy document bytes or CID', () => {
    const cidHash = '0x' + Buffer.from(keccak256(new TextEncoder().encode(JSON.stringify(base)))).toString('hex');
    expect(policyAddressOf(base)).not.toBe(cidHash);
  });

  it('rejects a policy with no recipient_pubkey (P-01)', () => {
    const { recipient_pubkey: _omit, ...noKey } = base;
    expect(() => policyAddressOf(noKey)).toThrow(/P-01/);
    try { policyAddressOf(noKey); } catch (e) { expect((e as { pressCode?: string }).pressCode).toBe('P-01'); }
  });

  it('rejects a recipient_pubkey that is not 1312 bytes', () => {
    expect(() => policyAddressOf({ ...base, recipient_pubkey: toBase64url(new Uint8Array(32)) })).toThrow(/P-01/);
    expect(() => policyAddressOf({ ...base, recipient_pubkey: 42 as unknown as string })).toThrow(/P-01/);
  });
});

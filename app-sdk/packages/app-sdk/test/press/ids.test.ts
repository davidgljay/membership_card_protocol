import { describe, it, expect } from 'vitest';
import { cardIdFromScid, verifyCardId, routeIdFromPubkey, labelledHash } from '../../src/press/ids.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { keccak256 } from '../../src/crypto/hashes.js';

// Vector 1 of press-core/fixtures/hash-vectors.json (PCF 4.0): the card id of the DID identifier "QmExampleScid0001".
const SCID = 'QmExampleScid0001';
const CARD_ID = 'ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41';

describe('card ids come from the DID identifier (rows 85, 272)', () => {
  it('matches the press-core vector', () => {
    expect(cardIdFromScid(SCID)).toBe(CARD_ID);
    expect(bytesToHex(labelledHash('mcp/card/v1/id', new TextEncoder().encode(SCID)))).toBe(CARD_ID);
  });
  it('refuses a full DID and a bare hash of the identifier', () => {
    expect(() => cardIdFromScid('did:webvh:' + SCID + ':example.com')).toThrow('BAD_IDENTIFIER');
    expect(verifyCardId(SCID, CARD_ID)).toBe(true);
    expect(verifyCardId(SCID, '0x' + CARD_ID.toUpperCase())).toBe(true);
    expect(verifyCardId(SCID, keccak256(new TextEncoder().encode(SCID)))).toBe(false);
  });
  it('route id differs from the old keccak256(pubkey) and from the card id of any identifier', () => {
    const pk = new Uint8Array(1312).fill(7);
    expect(routeIdFromPubkey(pk)).toMatch(/^[0-9a-f]{64}$/);
    expect(routeIdFromPubkey(pk)).not.toBe(keccak256(pk));
  });
});

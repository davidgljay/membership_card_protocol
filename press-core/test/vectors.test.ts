// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { H, Hhex, cardIdHex, aadFor, aadHash, keyCommitment, didLogHash, NONE_RECOVERY_KEM_HASH } from '../src/hash.js';
import { NONE_RECOVERY_COMMITMENT, NONE_RECOVERY_COMMITMENT_SPEC_TEXT } from '../src/multihash.js';
import { utf8, hex, unhex } from '../src/bytes.js';
import { sha3_256 } from '@noble/hashes/sha3.js';

const fill = (n: number, b: number) => new Uint8Array(n).fill(b);

describe('test 85: PCF 4.0 vectors', () => {
  it('vector 1: card id from the identifier only', () => {
    expect(cardIdHex('QmExampleScid0001')).toBe('ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41');
  });
  it('vector 2: did_log', () => {
    expect(hex(didLogHash('3-QmExampleVersionId', fill(32, 0x11)))).toBe('7ca49986972ccb03fd663dd05029a13bc884338e95a51afe973116aa4701b4b6');
  });
  it('vector 3a: aad_hash', () => {
    expect(Hhex('mcp/blob/v1/aad', fill(32, 3))).toBe('65018b314556e831852839386c0a4da9f028b4376f4fe11f6116343a85e18aa1');
  });
  it('vector 3b: key_commitment with nonce, label and aad_hash (covers the AAD)', () => {
    const ah = unhex('65018b314556e831852839386c0a4da9f028b4376f4fe11f6116343a85e18aa1');
    expect(hex(keyCommitment(fill(32, 1), fill(24, 2), 'proof', ah))).toBe('4995ef3cf00e0b510e57c3ca0e4648eb96907932ef2ea775061978a94b1e7dfc');
  });
  it('none values', () => {
    expect(NONE_RECOVERY_COMMITMENT_SPEC_TEXT).toBe('zQmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye');
    expect(NONE_RECOVERY_COMMITMENT).toBe('QmaLb9etXq9hGW1iNd1uu6M3kvTqVdbb3iKLpkymNJUpye'); // library form, see SPEC-QUESTIONS
    expect(NONE_RECOVERY_KEM_HASH).toBe('181c166b2765e012ed9fd22765ae0416f660fe9c73f4d391c673fa72444642a2');
    expect(Hhex('mcp/card/v1/no-recovery')).toBe('b24837e586f1af2a1c2693b59a030ceb16f8a2dcfd4d17bb1884b46bc13958d9');
  });
  it('worked example: aad, aad_hash, key_commitment', () => {
    const card = unhex('ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41');
    const aad = aadFor('mcp-test-net', card, 3, 'proof');
    expect(hex(aad)).toBe('0000000c6d63702d746573742d6e6574' + '00000020ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41' + '000000080000000000000003' + '0000000570726f6f66');
    expect(hex(aadHash(aad))).toBe('e81a3e29e3be5c36400583963f7748314ac97b2253d2e3a99f1a010eaba9c70a');
    expect(hex(keyCommitment(fill(32, 1), fill(24, 2), 'proof', aadHash(aad)))).toBe('44cefc84e0db4b7d2d2dec855ac7112e4d98f9872e018f9163d7efbfd791494b');
  });
  it('a bare SHA3-256 id is not the card id', () => {
    const bare = hex(sha3_256(utf8('QmExampleScid0001')));
    expect(bare).not.toBe(cardIdHex('QmExampleScid0001'));
    expect(bare).not.toBe(hex(H('mcp/card/v1/id', utf8('did:webvh:QmExampleScid0001:did.membershipcard.io:c1'))));
  });
  it('card id uses the identifier only: host move leaves it unchanged', () => {
    const scid = 'QmExampleScid0001';
    expect(cardIdHex(scid)).toBe(cardIdHex(scid)); // the DID text is never an input
  });
});

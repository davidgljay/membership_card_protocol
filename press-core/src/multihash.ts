// SPDX-License-Identifier: Apache-2.0
import { base58 } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { concat, utf8, u32be } from './bytes.js';

/**
 * did:webvh hash form as the pinned library writes and reads it: base58btc of 0x12 0x20 || SHA-256(input), with NO multibase prefix.
 * (PCF 3.2 writes the "none" value with a leading 'z'; the library refuses that text. See SPEC-QUESTIONS Q-none-prefix.)
 */
export const webvhHash = (input: Uint8Array): string => base58.encode(concat(new Uint8Array([0x12, 0x20]), sha256(input)));
const noneLabel = utf8('mcp/card/v1/no-recovery');
/** The "none" recovery commitment: multihash code with the labelled SHA3 value (no key can hash to it). */
export const NONE_RECOVERY_COMMITMENT: string =
  base58.encode(concat(new Uint8Array([0x12, 0x20]), sha3_256(concat(u32be(noneLabel.length), noneLabel))));
/** The same value exactly as PCF 3.2 and the 4.0 vector table print it (multibase prefix z). */
export const NONE_RECOVERY_COMMITMENT_SPEC_TEXT: string = 'z' + NONE_RECOVERY_COMMITMENT;

// SPDX-License-Identifier: Apache-2.0
import { base58 } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { concat, utf8, u32be } from './bytes.js';

/** did:webvh form: multibase 'z' + base58btc of 0x12 0x20 || SHA-256(input). */
export const webvhHash = (input: Uint8Array): string => 'z' + base58.encode(concat(new Uint8Array([0x12, 0x20]), sha256(input)));
const noneLabel = utf8('mcp/card/v1/no-recovery');
/** The "none" recovery commitment: multihash code with the labelled SHA3 value (no key can hash to it). */
export const NONE_RECOVERY_COMMITMENT: string =
  'z' + base58.encode(concat(new Uint8Array([0x12, 0x20]), sha3_256(concat(u32be(noneLabel.length), noneLabel))));

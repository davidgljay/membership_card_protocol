// SPDX-License-Identifier: Apache-2.0
// Key-committing AEAD (PCF 4.0). XChaCha20-Poly1305 with the key derived from (K, nonce, aad_hash)
// and an explicit commitment H("mcp/blob/v1/commit", K, nonce, label, aad_hash) that covers the AAD.
//
// Fixes the known defect of spikes/private-card-format/crypto/src/aead.ts (PCF 13 item 17): the
// spike committed to H("mcp/pcf/v1/key-commit", K) only, with no nonce, label or AAD.
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { FormatError, concat, ctEq, randomBytes } from './bytes.js';
import { aadHash, encKey, keyCommitment } from './hash.js';

export const NONCE_LEN = 24;
export const TAG_LEN = 16;

export interface Sealed { nonce: Uint8Array; commitment: Uint8Array; ciphertext: Uint8Array }

/** Encrypt `pt` under K for (label, aad). Returns the parts that go into the blob header and body. */
export function aeadSeal(K: Uint8Array, label: string, aad: Uint8Array, pt: Uint8Array, nonce: Uint8Array = randomBytes(NONCE_LEN)): Sealed {
  if (K.length !== 32) throw new RangeError('content key must be 32 bytes');
  if (nonce.length !== NONCE_LEN) throw new RangeError('nonce must be 24 bytes');
  const ah = aadHash(aad);
  const ek = encKey(K, nonce, ah);
  return { nonce, commitment: keyCommitment(K, nonce, label, ah), ciphertext: xchacha20poly1305(ek, nonce, aad).encrypt(pt) };
}

/** Decrypt. The commitment is checked BEFORE decrypting, against the AAD the caller expects. */
export function aeadOpen(K: Uint8Array, label: string, aad: Uint8Array, s: Sealed): Uint8Array {
  const ah = aadHash(aad);
  if (!ctEq(s.commitment, keyCommitment(K, s.nonce, label, ah))) throw new FormatError('KEY_COMMITMENT_MISMATCH');
  const ek = encKey(K, s.nonce, ah);
  try { return xchacha20poly1305(ek, s.nonce, aad).decrypt(s.ciphertext); }
  catch { throw new FormatError('AEAD_FAILED'); }
}
export { concat };

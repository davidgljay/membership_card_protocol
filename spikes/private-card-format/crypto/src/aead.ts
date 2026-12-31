/**
 * Key-committing AEAD: XChaCha20-Poly1305 + explicit key commitment in a header
 * that is OUTSIDE the plaintext, authenticated as AAD, and covered by any hash of the blob.
 *
 * blob = ver(1) | label(1) | nonce(24) | commit(32) | ciphertext | poly1305 tag(16)
 *   commit = SHA3-256("mcp/pcf/v1/key-commit", K)         (one-way; reveals nothing about K)
 *   encKey = HKDF-SHA3-256(K, salt=nonce, info="mcp/pcf/v1/enc"||label)
 *   AAD    = header(58 bytes) || caller aad
 * Open: recompute commit from the supplied K and compare BEFORE decrypting.
 * Two keys cannot share a blob because commit(K1)==commit(K2) would be a SHA3 collision.
 */
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { H, kdf, concat, ctEq, randomBytes } from './util';

export const VERSION = 1;
export const HEADER_LEN = 1 + 1 + 24 + 32; // 58
export const TAG_LEN = 16;
export const OVERHEAD = HEADER_LEN + TAG_LEN; // 74

export const LABEL = { proof: 1, content: 2, envelope: 3 } as const;

export const keyCommitment = (K: Uint8Array) => H('mcp/pcf/v1/key-commit', K);

export function seal(
  K: Uint8Array, label: number, pt: Uint8Array, aad: Uint8Array = new Uint8Array(), nonce: Uint8Array = randomBytes(24),
): Uint8Array {
  if (K.length !== 32) throw new Error('key must be 32 bytes');
  const header = concat(new Uint8Array([VERSION, label]), nonce, keyCommitment(K));
  const ek = kdf(K, nonce, 'mcp/pcf/v1/enc/' + label);
  const body = xchacha20poly1305(ek, nonce, concat(header, aad)).encrypt(pt);
  return concat(header, body);
}

export function open(K: Uint8Array, label: number, blob: Uint8Array, aad: Uint8Array = new Uint8Array()): Uint8Array {
  if (blob.length < OVERHEAD) throw new Error('blob too short');
  if (blob[0] !== VERSION) throw new Error('bad version');
  if (blob[1] !== label) throw new Error('bad label');
  const header = blob.subarray(0, HEADER_LEN);
  const nonce = blob.subarray(2, 26);
  const commit = blob.subarray(26, 58);
  if (!ctEq(commit, keyCommitment(K))) throw new Error('key commitment mismatch');
  const ek = kdf(K, nonce, 'mcp/pcf/v1/enc/' + label);
  return xchacha20poly1305(ek, nonce, concat(header, aad)).decrypt(blob.subarray(HEADER_LEN));
}

export const blobCommitment = (blob: Uint8Array) => blob.slice(26, 58);

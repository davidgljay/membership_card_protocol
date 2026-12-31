// SPDX-License-Identifier: Apache-2.0
// Key envelopes (PCF 4.0, 4.3): X-Wing (ML-KEM-768 + X25519) encapsulation, context bound, K wrapped
// with XChaCha20-Poly1305. Deterministic form for certified headers, randomised form for showing a card.
import { ml_kem768_x25519 as XWing } from '@noble/post-quantum/hybrid.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { FormatError, b64u, compareBytes, concat, ctEq, randomBytes, u64be, unb64u, utf8 } from './bytes.js';
import { H, L, kdf, recipientKeyHash } from './hash.js';
import { canonBytes } from './jcs.js';

export const XWING_PK_LEN = 1216;
export const XWING_CT_LEN = 1120;
export const SEALED_LEN = XWING_CT_LEN + 32 + 16; // KEM ciphertext || AEAD(K) (32 + tag)
export const MAX_ENVELOPES = 12;

export interface Recipient { publicKey: Uint8Array; secretKey: Uint8Array }
export interface Envelope { tag: Uint8Array; sealed: Uint8Array }

export function genRecipient(seed: Uint8Array = randomBytes(32)): Recipient {
  const k = XWing.keygen(seed.slice());
  return { publicKey: k.publicKey, secretKey: k.secretKey };
}

/**
 * Structured check of a recipient public key (PCF 13 item 4). The X-Wing public key is the ML-KEM-768 key
 * (1184 bytes: 1152 bytes of 12-bit coefficients plus a 32-byte seed) and the X25519 key (32 bytes).
 * The installed library accepts out-of-range coefficients, so we range-check them here.
 */
export function checkRecipientKey(pk: Uint8Array): void {
  if (pk.length !== XWING_PK_LEN) throw new FormatError('BAD_RECIPIENT_KEY', 'length');
  for (let i = 0; i < 1152; i += 3) {
    const a = pk[i]! | ((pk[i + 1]! & 0x0f) << 8);
    const b = (pk[i + 1]! >> 4) | (pk[i + 2]! << 4);
    if (a >= 3329 || b >= 3329) throw new FormatError('BAD_RECIPIENT_KEY', 'coefficient out of range');
  }
}

/** context = H("mcp/blob/v1/env", net, card id, version (u64be), recipient key hash), each a separate part. */
export function envContext(net: string, card: Uint8Array, version: number | bigint, rkh: Uint8Array): Uint8Array {
  return H(L.env, utf8(net), card, u64be(version), rkh);
}

function wrap(ss: Uint8Array, nonce: Uint8Array, context: Uint8Array) {
  const okm = kdf(ss, nonce, concat(utf8('mcp/blob/v1/wrap'), context), 56);
  return { wk: okm.slice(0, 32), wn: okm.slice(32, 56) };
}

/** Encapsulation randomness for the deterministic form: from H("mcp/blob/v1/env-seed", K, rkh, nonce). */
export function deterministicRandomness(K: Uint8Array, rkh: Uint8Array, nonce: Uint8Array): Uint8Array {
  const seed = H(L.envSeed, K, rkh, nonce);
  return kdf(seed, undefined, 'mcp/blob/v1/env-rand', 64);
}

export function sealEnvelope(
  K: Uint8Array, recipientPk: Uint8Array, ctx: { net: string; card: Uint8Array; version: number | bigint; nonce: Uint8Array },
  mode: 'deterministic' | 'random',
): Envelope {
  if (K.length !== 32) throw new RangeError('content key must be 32 bytes');
  checkRecipientKey(recipientPk);
  const rkh = recipientKeyHash(recipientPk);
  const rnd = mode === 'deterministic' ? deterministicRandomness(K, rkh, ctx.nonce) : randomBytes(64);
  const { cipherText, sharedSecret } = XWing.encapsulate(recipientPk, rnd.slice()); // library overwrites its seed: pass a copy
  const context = envContext(ctx.net, ctx.card, ctx.version, rkh);
  const { wk, wn } = wrap(sharedSecret, ctx.nonce, context);
  const wrapped = xchacha20poly1305(wk, wn, context).encrypt(K);
  return { tag: H(L.rcpt, ctx.nonce, sharedSecret), sealed: concat(cipherText, wrapped) };
}

/** Try one envelope with a recipient secret. Returns K, or null when the envelope is not for this recipient. */
export function openEnvelope(
  env: Envelope, r: Recipient, ctx: { net: string; card: Uint8Array; version: number | bigint; nonce: Uint8Array },
): Uint8Array | null {
  if (env.sealed.length !== SEALED_LEN) return null;
  const ct = env.sealed.subarray(0, XWING_CT_LEN);
  const ss = XWing.decapsulate(ct, r.secretKey);
  if (!ctEq(env.tag, H(L.rcpt, ctx.nonce, ss))) return null;
  const rkh = recipientKeyHash(r.publicKey);
  const context = envContext(ctx.net, ctx.card, ctx.version, rkh);
  const { wk, wn } = wrap(ss, ctx.nonce, context);
  try { return xchacha20poly1305(wk, wn, context).decrypt(env.sealed.subarray(XWING_CT_LEN)); } catch { return null; }
}

/** Trial opening: the recipient finds its envelope by trying each one (a header holds at most 12). */
export function findAndOpen(envs: Envelope[], r: Recipient, ctx: { net: string; card: Uint8Array; version: number | bigint; nonce: Uint8Array }): Uint8Array | null {
  for (const e of envs) { const k = openEnvelope(e, r, ctx); if (k) return k; }
  return null;
}

/** Reader-side check of a certified (deterministic) envelope: recomputable from K and the recipient public key alone. */
export function verifyDeterministicEnvelope(
  env: Envelope, K: Uint8Array, recipientPk: Uint8Array, ctx: { net: string; card: Uint8Array; version: number | bigint; nonce: Uint8Array },
): boolean {
  let again: Envelope;
  try { again = sealEnvelope(K, recipientPk, ctx, 'deterministic'); } catch { return false; }
  return ctEq(again.tag, env.tag) && ctEq(again.sealed, env.sealed);
}

/** Canonical envelope list: RFC 8785 JSON array of {tag, sealed}, sorted by decoded tag, base64url without padding. */
export function canonicalEnvelopeList(envs: Envelope[]): Uint8Array {
  if (envs.length > MAX_ENVELOPES) throw new FormatError('TOO_MANY_ENVELOPES');
  const sorted = [...envs].sort((a, b) => compareBytes(a.tag, b.tag));
  for (let i = 1; i < sorted.length; i++) if (compareBytes(sorted[i - 1]!.tag, sorted[i]!.tag) === 0) throw new FormatError('DUPLICATE_TAG');
  return canonBytes(sorted.map((e) => ({ tag: b64u(e.tag), sealed: b64u(e.sealed) })));
}
export const envelopesHash = (envs: Envelope[]) => H(L.envs, canonicalEnvelopeList(envs));
export const decodeEnvelope = (o: { tag: string; sealed: string }): Envelope => ({ tag: unb64u(o.tag), sealed: unb64u(o.sealed) });

/**
 * Readers refuse any version whose header lacks a correct envelope for a required recipient (PCF 4.3, 13 item 22).
 * "Correct" = exactly the deterministic envelope recomputed from K, so an issuer envelope that opens to another key
 * than the one the blob commits to fails here (test 90).
 */
export function checkRequiredEnvelopes(
  envs: Envelope[], K: Uint8Array, ctx: { net: string; card: Uint8Array; version: number | bigint; nonce: Uint8Array }, requiredPublicKeys: Uint8Array[],
): void {
  for (const pk of requiredPublicKeys) {
    const want = sealEnvelope(K, pk, ctx, 'deterministic');
    if (!envs.some((e) => ctEq(e.tag, want.tag) && ctEq(e.sealed, want.sealed))) throw new FormatError('ENVELOPE_MISSING');
  }
}

/**
 * PCF 13 item 1 and test 96: the content key is 32 random bytes. Only gross failures are checkable: wrong length, all one
 * byte, a short repeating pattern, or a counting sequence. A key that passes may still be weak; this is a guard, not a proof.
 */
export function checkContentKey(K: Uint8Array): void {
  if (K.length !== 32) throw new FormatError('WEAK_CONTENT_KEY', 'length');
  for (const period of [1, 2, 4, 8, 16]) {
    let rep = true; for (let i = period; i < 32; i++) if (K[i] !== K[i % period]) { rep = false; break; }
    if (rep) throw new FormatError('WEAK_CONTENT_KEY', `repeats every ${period} bytes`);
  }
  let seq = true; for (let i = 1; i < 32; i++) if (((K[i]! - K[i - 1]!) & 255) !== 1 && ((K[i - 1]! - K[i]!) & 255) !== 1) { seq = false; break; }
  if (seq) throw new FormatError('WEAK_CONTENT_KEY', 'counting sequence');
}

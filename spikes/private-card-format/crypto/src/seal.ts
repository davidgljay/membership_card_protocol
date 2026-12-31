/**
 * Hybrid ML-KEM-768 + X25519 seal of a 32-byte content key (HPKE-style, X-Wing-like combiner).
 *
 * envelope = ver(1) | mlkemCt(1088) | x25519 ephemeral pk(32) | committing-AEAD(wrapKey, key)  (=106 bytes)
 * wrapKey  = HKDF-SHA3-256(ssKEM || ssX, salt = H(kemCt, epk, recipient pks), info = "seal"||ctx)
 *
 * VERIFIABLE variant (sealDeterministic): the two encapsulation secrets (ML-KEM message m, X25519 ephemeral
 * secret) and the AEAD nonce are derived from the content key itself, so ANY holder of the content key can
 * recompute the envelope byte-for-byte and compare. noble ML-KEM supports deterministic encapsulate(pk, m).
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519';
import { H, kdf, concat, ctEq, randomBytes } from './util';
import * as aead from './aead';

export interface RecipientKeys { kemPk: Uint8Array; kemSk: Uint8Array; xPk: Uint8Array; xSk: Uint8Array }
export interface RecipientPub { kemPk: Uint8Array; xPk: Uint8Array }

export const ENV_VERSION = 1;
export const KEM_CT = 1088;
export const ENVELOPE_LEN = 1 + KEM_CT + 32 + aead.OVERHEAD + 32; // 1227

export function genRecipient(): RecipientKeys {
  const k = ml_kem768.keygen();
  const xSk = x25519.utils.randomPrivateKey();
  return { kemPk: k.publicKey, kemSk: k.secretKey, xPk: x25519.getPublicKey(xSk), xSk };
}
export const pub = (r: RecipientKeys): RecipientPub => ({ kemPk: r.kemPk, xPk: r.xPk });

function wrapKeyFor(ssK: Uint8Array, ssX: Uint8Array, kemCt: Uint8Array, epk: Uint8Array, rp: RecipientPub, ctx: Uint8Array) {
  const salt = H('mcp/pcf/v1/seal-salt', kemCt, epk, rp.kemPk, rp.xPk);
  return kdf(concat(ssK, ssX), salt, 'mcp/pcf/v1/seal/' + hexOf(ctx));
}
const hexOf = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

function sealWith(rp: RecipientPub, key: Uint8Array, ctx: Uint8Array, m: Uint8Array, ex: Uint8Array): Uint8Array {
  if (key.length !== 32) throw new Error('content key must be 32 bytes');
  const { cipherText: kemCt, sharedSecret: ssK } = ml_kem768.encapsulate(rp.kemPk, m);
  const epk = x25519.getPublicKey(ex);
  const ssX = x25519.getSharedSecret(ex, rp.xPk);
  const wk = wrapKeyFor(ssK, ssX, kemCt, epk, rp, ctx);
  // wk is unique per encapsulation, so a wk-derived nonce is safe.
  const nonce = kdf(wk, undefined, 'mcp/pcf/v1/seal-nonce', 24);
  const inner = aead.seal(wk, aead.LABEL.envelope, key, ctx, nonce);
  return concat(new Uint8Array([ENV_VERSION]), kemCt, epk, inner);
}

/** Randomised seal (fresh randomness; NOT recomputable by a reader). */
export const sealRandom = (rp: RecipientPub, key: Uint8Array, ctx: Uint8Array) =>
  sealWith(rp, key, ctx, randomBytes(32), randomBytes(32));

/** Derandomised seal: encapsulation secrets derived from (key, recipient, ctx). Recomputable by any key holder. */
export function sealDeterministic(rp: RecipientPub, key: Uint8Array, ctx: Uint8Array): Uint8Array {
  const seeds = kdf(key, H('mcp/pcf/v1/seal-seed-salt', rp.kemPk, rp.xPk), 'mcp/pcf/v1/seal-seed/' + hexOf(ctx), 64);
  return sealWith(rp, key, ctx, seeds.slice(0, 32), seeds.slice(32, 64));
}

/** Reader-side check: does this envelope open (for its recipient) to exactly `key`? Needs only pk + key, not sk. */
export function verifyEnvelope(env: Uint8Array, rp: RecipientPub, key: Uint8Array, ctx: Uint8Array): boolean {
  if (env.length !== ENVELOPE_LEN) return false;
  return ctEq(env, sealDeterministic(rp, key, ctx));
}

export function unseal(env: Uint8Array, r: RecipientKeys, ctx: Uint8Array): Uint8Array {
  if (env.length !== ENVELOPE_LEN || env[0] !== ENV_VERSION) throw new Error('bad envelope');
  const kemCt = env.subarray(1, 1 + KEM_CT);
  const epk = env.subarray(1 + KEM_CT, 1 + KEM_CT + 32);
  const inner = env.subarray(1 + KEM_CT + 32);
  const ssK = ml_kem768.decapsulate(kemCt, r.kemSk); // implicit rejection: wrong ct => garbage, caught by AEAD
  const ssX = x25519.getSharedSecret(r.xSk, epk);
  const wk = wrapKeyFor(ssK, ssX, kemCt, epk, pub(r), ctx);
  return aead.open(wk, aead.LABEL.envelope, inner, ctx);
}

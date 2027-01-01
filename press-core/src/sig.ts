// SPDX-License-Identifier: Apache-2.0
// ML-DSA-44 with the FIPS 204 context string = the label (PCF 4.0, "signature context").
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { canonBytes } from './jcs.js';
import { utf8, randomBytes } from './bytes.js';

export interface SigKey { publicKey: Uint8Array; secretKey: Uint8Array }
export const sigKeygen = (seed: Uint8Array = randomBytes(32)): SigKey => {
  const k = ml_dsa44.keygen(seed.slice());
  return { publicKey: k.publicKey, secretKey: k.secretKey };
};
/** `deterministic` is for fixtures only; production signing uses the library's hedged default. */
export const sign = (ctx: string, msg: Uint8Array, sk: Uint8Array, deterministic = false): Uint8Array =>
  ml_dsa44.sign(msg, sk, { context: utf8(ctx), ...(deterministic ? { extraEntropy: false as const } : {}) });
export function verify(ctx: string, msg: Uint8Array, sig: Uint8Array, pk: Uint8Array): boolean {
  try { return ml_dsa44.verify(sig, msg, pk, { context: utf8(ctx) }); } catch { return false; }
}
/** Sign / verify the RFC 8785 form of an object (the "signed body"). */
export const signObject = (ctx: string, o: unknown, sk: Uint8Array, deterministic = false) => sign(ctx, canonBytes(o), sk, deterministic);
export const verifyObject = (ctx: string, o: unknown, sig: Uint8Array, pk: Uint8Array) => verify(ctx, canonBytes(o), sig, pk);

// Invisible-salamander style key-collision construction for AES-GCM (Dodis et al. / Albertini et al.).
import { gcm, ecb } from '@noble/ciphers/aes.js';

const R = 0xe1n << 120n;
const toBI = (b: Uint8Array) => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);
const fromBI = (n: bigint) => { const o = new Uint8Array(16); for (let i = 15; i >= 0; i--) { o[i] = Number(n & 255n); n >>= 8n; } return o; };
export function gmul(X: bigint, Y: bigint): bigint {
  let Z = 0n, V = Y;
  for (let i = 0; i < 128; i++) {
    if ((X >> BigInt(127 - i)) & 1n) Z ^= V;
    V = V & 1n ? (V >> 1n) ^ R : V >> 1n;
  }
  return Z;
}
const gpow = (a: bigint, e: bigint) => { let r = 1n << 127n; let b = a; while (e) { if (e & 1n) r = gmul(r, b); b = gmul(b, b); e >>= 1n; } return r; };
const ginv = (a: bigint) => gpow(a, (1n << 128n) - 2n);
const Hkey = (K: Uint8Array) => toBI(ecb(K, { disablePadding: true }).encrypt(new Uint8Array(16)));
const maskE = (K: Uint8Array, nonce: Uint8Array) => {
  const j0 = new Uint8Array(16); j0.set(nonce); j0[15] = 1;
  return toBI(ecb(K, { disablePadding: true }).encrypt(j0));
};
function ghash(H: bigint, blocks: bigint[], lenBits: bigint) {
  let Y = 0n;
  for (const c of blocks) Y = gmul(Y ^ c, H);
  return gmul(Y ^ lenBits, H);
}
const keystream = (K: Uint8Array, nonce: Uint8Array, n: number) => gcm(K, nonce).encrypt(new Uint8Array(n)).slice(0, n);

/**
 * Returns ciphertext||tag that authenticates under BOTH K1 and K2 with the same nonce.
 * Block 0 of the ciphertext is the solved "salamander" block (junk under K1 and K2);
 * blocks 1.. decrypt under K1 to `plainAfterJunk` (attacker-chosen, multiple of 16 bytes).
 */
export function craftTwoKeyBlob(K1: Uint8Array, K2: Uint8Array, nonce: Uint8Array, plainAfterJunk: Uint8Array) {
  const n = 16 + plainAfterJunk.length;
  const ks1 = keystream(K1, nonce, n);
  const tail = plainAfterJunk.map((b, i) => b ^ ks1[16 + i]);
  const C = new Uint8Array(n); C.set(tail, 16);
  const m = n / 16, len = BigInt(n) * 8n;
  const blocks = (x: bigint) => { const bl: bigint[] = [x]; for (let i = 1; i < m; i++) bl.push(toBI(C.subarray(16 * i, 16 * i + 16))); return bl; };
  const H1 = Hkey(K1), H2 = Hkey(K2);
  const g1 = ghash(H1, blocks(0n), len) ^ maskE(K1, nonce);
  const g2 = ghash(H2, blocks(0n), len) ^ maskE(K2, nonce);
  // tag1(x) = g1 ^ x*H1^(m+1) ; tag2(x) = g2 ^ x*H2^(m+1)  (x is first block, H^m... times H for final multiply)
  const x = gmul(g1 ^ g2, ginv(gpow(H1, BigInt(m) + 1n) ^ gpow(H2, BigInt(m) + 1n)));
  const xb = fromBI(x);
  C.set(xb, 0);
  const tag = fromBI(ghash(H1, blocks(x), len) ^ maskE(K1, nonce));
  const out = new Uint8Array(n + 16); out.set(C); out.set(tag, n);
  return out;
}

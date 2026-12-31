// Shared helpers: library signers (ML-DSA via @interop/mldsa-multikey, Ed25519 via @noble/curves)
import { generate } from '@interop/mldsa-multikey';
import { signerFromExternalKey, deriveNextKeyHash } from '@interop/did-method-webvh';
import { ed25519 } from '@noble/curves/ed25519.js';
import { multibaseEncode, MultibaseEncoding } from '@interop/did-method-webvh';
import { gzipSync } from 'node:zlib';

export async function mldsaKey() {
  const kp = await generate({ algorithm: 'ML-DSA-44' });
  const signer = signerFromExternalKey({ publicKeyMultibase: kp.publicKeyMultibase, sign: kp.didKeySigner().sign });
  return { kp, pub: kp.publicKeyMultibase, signer };
}
export function ed25519Key() {
  const sk = ed25519.utils.randomSecretKey();
  const pk = ed25519.getPublicKey(sk);
  const pub = multibaseEncode(new Uint8Array([0xed, 0x01, ...pk]), MultibaseEncoding.BASE58_BTC);
  const signer = signerFromExternalKey({ publicKeyMultibase: pub, sign: async ({ data }) => ed25519.sign(data, sk) });
  return { pub, signer };
}
export const jsonl = (log) => log.map((e) => JSON.stringify(e)).join('\n') + '\n';
export const sizes = (log) => { const b = Buffer.from(jsonl(log)); return { entries: log.length, bytes: b.length, gzip: gzipSync(b).length }; };
export const results = [];
export async function step(name, fn) {
  try { const r = await fn(); results.push({ name, ok: true }); console.log('PASS', name); return r; }
  catch (e) { results.push({ name, ok: false, err: String(e?.stack || e).split('\n').slice(0, 4).join(' | ') }); console.log('FAIL', name, '\n   ', String(e?.message || e)); return undefined; }
}

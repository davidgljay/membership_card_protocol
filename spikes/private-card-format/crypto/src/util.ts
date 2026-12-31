import { sha3_256 } from '@noble/hashes/sha3';
import { hkdf } from '@noble/hashes/hkdf';
import { randomBytes } from '@noble/hashes/utils';

export const enc = new TextEncoder();
export const dec = new TextDecoder();
export { randomBytes };

export function concat(...a: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
}
export const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const unhex = (s: string) => new Uint8Array(s.match(/../g)?.map((h) => parseInt(h, 16)) ?? []);
export function ctEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

/** Domain-separated SHA3-256: label, then each part length-prefixed (unambiguous). */
export function H(label: string, ...parts: Uint8Array[]): Uint8Array {
  const l = enc.encode(label);
  return sha3_256(concat(u32(l.length), l, ...parts.flatMap((p) => [u32(p.length), p])));
}
/** HKDF-SHA3-256 */
export const kdf = (ikm: Uint8Array, salt: Uint8Array | undefined, info: string, len = 32) =>
  hkdf(sha3_256, ikm, salt, enc.encode(info), len);

/** Deterministic JSON (sorted keys, no floats). Stand-in for RFC 8785 (JCS); use a JCS lib in production. */
export function canon(v: unknown): string {
  if (v === null || typeof v === 'string' || typeof v === 'boolean') return JSON.stringify(v);
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('canon: integers only');
    return String(v);
  }
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canon(o[k])).join(',') + '}';
  }
  throw new Error('canon: unsupported');
}

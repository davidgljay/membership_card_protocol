// SPDX-License-Identifier: Apache-2.0
// Runtime-neutral byte helpers. No Buffer, no Node APIs.
import { base64urlnopad } from '@scure/base';

export const enc = new TextEncoder();
const strictDec = new TextDecoder('utf-8', { fatal: true });

export class FormatError extends Error {
  constructor(public readonly code: string, message?: string) { super(message ?? code); this.name = 'FormatError'; }
}

export function utf8(s: string): Uint8Array { return enc.encode(s); }
/** Strict UTF-8 decode: invalid sequences throw (and a BOM is kept, not stripped, so it fails JSON parsing). */
export function fromUtf8(b: Uint8Array): string {
  try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b); }
  catch { throw new FormatError('BAD_UTF8'); }
}
void strictDec;

export function concat(...a: Uint8Array[]): Uint8Array {
  let n = 0; for (const x of a) n += x.length;
  const out = new Uint8Array(n); let o = 0;
  for (const x of a) { out.set(x, o); o += x.length; }
  return out;
}
export const u32be = (n: number): Uint8Array => {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new RangeError('u32be');
  return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
};
export const u64be = (n: number | bigint): Uint8Array => {
  const v = BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) throw new RangeError('u64be');
  const out = new Uint8Array(8);
  for (let i = 7, x = v; i >= 0; i--, x >>= 8n) out[i] = Number(x & 255n);
  return out;
};
/** lp(x) = u32be(len(x)) || x */
export const lp = (x: Uint8Array): Uint8Array => concat(u32be(x.length), x);

export const hex = (b: Uint8Array): string => { let s = ''; for (const x of b) s += x.toString(16).padStart(2, '0'); return s; };
/** Strict lowercase hex decode. Odd length, upper case or non-hex characters throw. */
export function unhex(s: string, len?: number): Uint8Array {
  if (typeof s !== 'string' || s.length % 2 !== 0 || !/^[0-9a-f]*$/.test(s)) throw new FormatError('BAD_HEX');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  if (len !== undefined && out.length !== len) throw new FormatError('BAD_HEX_LENGTH');
  return out;
}
export const b64u = (b: Uint8Array): string => base64urlnopad.encode(b);
/** Strict unpadded base64url: no padding, no other alphabet, and trailing unused bits must be zero (R4-L4). */
export function unb64u(s: string): Uint8Array {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new FormatError('BAD_BASE64URL');
  let out: Uint8Array;
  try { out = base64urlnopad.decode(s); } catch { throw new FormatError('BAD_BASE64URL_BITS'); }
  // canonical form: re-encoding must give back the same text (rejects non-zero trailing bits)
  if (base64urlnopad.encode(out) !== s) throw new FormatError('BAD_BASE64URL_BITS');
  return out;
}
export function ctEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}
export const eqBytes = ctEq;
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}
export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}
export const zeros = (n: number) => new Uint8Array(n);

import { sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ed25519 } from '@noble/curves/ed25519.js';

export const hex = bytesToHex;
export const sha3hex = (b: Uint8Array | string) => bytesToHex(sha3_256(typeof b === 'string' ? utf8ToBytes(b) : b));
/** Canonical JSON for flat/nested objects of strings/numbers/null (sorted keys; RFC 8785 for this subset). */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  const o = v as Record<string, unknown>;
  return '{' + Object.keys(o).sort().map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
}
export const digest = (v: unknown) => sha3hex(canonical(v));

/** Spike signature stand-in: Ed25519 over canonical JSON. Real press: see press_registry.md. */
export class Signer {
  private sk: Uint8Array; readonly pub: string;
  constructor(seedHex: string) { this.sk = hexToBytes(seedHex); this.pub = bytesToHex(ed25519.getPublicKey(this.sk)); }
  sign(msg: unknown) { return bytesToHex(ed25519.sign(utf8ToBytes(canonical(msg)), this.sk)); }
}
export function verifySig(pub: string, msg: unknown, sig: string) {
  try { return ed25519.verify(hexToBytes(sig), utf8ToBytes(canonical(msg)), hexToBytes(pub)); } catch { return false; }
}

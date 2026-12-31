import { sha3_256 } from '@noble/hashes/sha3';
import { canonicalize } from '../canonicalize.js';

// Identifiers of the private card format (PCF 4.0, sub-card design 1.2). SHA-3 comes from @noble: workerd's node:crypto has none.
// No Node Buffer here: these run unchanged where Buffer is absent.
const enc = new TextEncoder();
const u32be = (n: number): Uint8Array => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const hexOf = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** H(label, p1, ...) = SHA3-256( u32be(len(label)) || label || for each part: u32be(len(p)) || p ). Same function as press-core `H`. */
export function labelledHash(label: string, ...parts: Uint8Array[]): Uint8Array {
  const l = enc.encode(label);
  const chunks = [u32be(l.length), l, ...parts.flatMap((p) => [u32be(p.length), p])];
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return sha3_256(out);
}

export const SCID_RE = /^[A-Za-z0-9]{1,128}$/;
/** Card id: the labelled hash of the DID identifier only (never of a public key), lowercase hex. */
export function cardIdFromScid(scid: string): string {
  if (!SCID_RE.test(scid)) throw new Error('BAD_IDENTIFIER');
  return hexOf(labelledHash('mcp/card/v1/id', enc.encode(scid)));
}
/** Route id of a sub-card (design 1.2, A2): replaces `keccak256(subcard_pubkey)`. */
export const routeIdFromPubkey = (subPublicKey: Uint8Array): string => hexOf(labelledHash('mcp/subcard/v1/route', subPublicKey));
/** Registry object id of a sub-card. */
export const subcardObj = (holderScid: string, subPublicKey: Uint8Array): string => hexOf(labelledHash('mcp/subcard/v1/reg-key', enc.encode(holderScid), subPublicKey));
/** Hash of a sub-card document, as the registry entry holds it (`doc`). */
export const subcardDocHash = (doc: unknown): string => hexOf(labelledHash('mcp/subcard/v1/doc', canonicalize(doc)));

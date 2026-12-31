import { sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex } from '@noble/hashes/utils.js';

// Identifiers of the private card format (PCF 4.0). No Node Buffer: this runs in browsers and under Hermes.
const u32be = (n: number): Uint8Array => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const lp = (b: Uint8Array): Uint8Array => { const o = new Uint8Array(4 + b.length); o.set(u32be(b.length)); o.set(b, 4); return o; };

/** H(label, p1, ...) = SHA3-256( u32be(len(label)) || label || for each part: u32be(len(p)) || p ). Same function as press-core `H`. */
export function labelledHash(label: string, ...parts: Uint8Array[]): Uint8Array {
  const l = new TextEncoder().encode(label);
  const chunks = [u32be(l.length), l, ...parts.map(lp)];
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return sha3_256(out);
}

/** A DID identifier (the SCID text), never a full DID (PCF 13 item 5). */
export const SCID_RE = /^[A-Za-z0-9]{1,128}$/;

/** Card id: the labelled hash of the DID identifier only, as lowercase hex. Never a hash of a public key. */
export function cardIdFromScid(scid: string): string {
  if (!SCID_RE.test(scid)) throw new Error('BAD_IDENTIFIER');
  return bytesToHex(labelledHash('mcp/card/v1/id', new TextEncoder().encode(scid)));
}
/** True only for the card id of that identifier. */
export const verifyCardId = (scid: string, cardId: string): boolean => SCID_RE.test(scid) && cardIdFromScid(scid) === cardId.toLowerCase().replace(/^0x/, '');

/** Route id of a sub-card (design 1.2, A2): replaces `keccak256(subcard_pubkey)`. */
export const routeIdFromPubkey = (subPublicKey: Uint8Array): string => bytesToHex(labelledHash('mcp/subcard/v1/route', subPublicKey));

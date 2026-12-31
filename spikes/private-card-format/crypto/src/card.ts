import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { H, enc, dec, concat, hex, unhex, canon, kdf, randomBytes, ctEq } from './util';
import * as aead from './aead';

// ---- registry-facing hashes -------------------------------------------------------------
export const cardKey = (scid: string) => H('mcp/pcf/v1/card-key', enc.encode(scid));
export const blobHash = (blob: Uint8Array) => H('mcp/pcf/v1/blob', blob);
export const entryDigest = (entry: unknown) => H('mcp/pcf/v1/entry', enc.encode(canon(entry)));

// ---- fetch token ------------------------------------------------------------------------
export const fetchToken = (K: Uint8Array) => kdf(K, undefined, 'mcp/pcf/v1/fetch-token');
export const fetchTokenHash = (token: Uint8Array) => H('mcp/pcf/v1/fetch-token-hash', token);
/** What the press does: it only holds fetchTokenHash. */
export const pressCheckToken = (stored: Uint8Array, presented: Uint8Array) => ctEq(stored, fetchTokenHash(presented));

// ---- two-part card ----------------------------------------------------------------------
export interface ProofBody {
  did: string; version: number; policy: string; issuer: string;
  revoked: boolean; revokedFrom: string | null;
  contentHash: string;       // salted hash of the content part PLAINTEXT (salt lives in content part)
  contentBlobHash: string;   // hash of the encrypted content part
  ancestors: string;         // hash of the signed ancestor list
}
export interface ProofPlain { body: ProofBody; sig: string }

export const contentHashOf = (contentPlain: Uint8Array) => H('mcp/pcf/v1/content-hash', contentPlain);
const signingBytes = (body: ProofBody) => H('mcp/pcf/v1/proof-sig', enc.encode(canon(body)));

export interface Card { proofBlob: Uint8Array; contentBlob: Uint8Array | null }

export function buildCard(
  K: Uint8Array, base: Omit<ProofBody, 'contentHash' | 'contentBlobHash'>, fields: unknown, signerSk: Uint8Array,
): Card {
  const salt = randomBytes(32);
  const contentPlain = concat(salt, enc.encode(canon(fields)));        // salt is INSIDE the content part
  const contentBlob = aead.seal(K, aead.LABEL.content, contentPlain);
  const body: ProofBody = { ...base, contentHash: hex(contentHashOf(contentPlain)), contentBlobHash: hex(blobHash(contentBlob)) };
  const proof: ProofPlain = { body, sig: hex(ml_dsa44.sign(signingBytes(body), signerSk)) };
  const proofBlob = aead.seal(K, aead.LABEL.proof, enc.encode(canon(proof)));
  return { proofBlob, contentBlob };
}

export function readProof(K: Uint8Array, proofBlob: Uint8Array, signerPk: Uint8Array): ProofBody {
  const p = JSON.parse(dec.decode(aead.open(K, aead.LABEL.proof, proofBlob))) as ProofPlain;
  if (!ml_dsa44.verify(unhex(p.sig), signingBytes(p.body), signerPk)) throw new Error('bad proof signature');
  return p.body;
}

/** Full check. contentBlob === null means it was deleted: proof + signature still verify. */
export function checkCard(K: Uint8Array, card: Card, signerPk: Uint8Array): { body: ProofBody; fields: unknown | 'deleted' } {
  const body = readProof(K, card.proofBlob, signerPk);
  if (card.contentBlob === null) return { body, fields: 'deleted' };
  if (hex(blobHash(card.contentBlob)) !== body.contentBlobHash) throw new Error('content blob hash mismatch');
  const plain = aead.open(K, aead.LABEL.content, card.contentBlob);
  if (hex(contentHashOf(plain)) !== body.contentHash) throw new Error('salted content hash mismatch');
  return { body, fields: JSON.parse(dec.decode(plain.subarray(32))) };
}

// ---- ancestor list ----------------------------------------------------------------------
export interface Ancestor { did: string; version: number; blobHash: string; contentKey: string }
export interface SignedAncestors { list: Ancestor[]; sig: string }
const ancBytes = (list: Ancestor[]) => H('mcp/pcf/v1/ancestors', enc.encode(canon(list)));
export const signAncestors = (list: Ancestor[], sk: Uint8Array): SignedAncestors =>
  ({ list, sig: hex(ml_dsa44.sign(ancBytes(list), sk)) });
export const verifyAncestors = (s: SignedAncestors, pk: Uint8Array) =>
  ml_dsa44.verify(unhex(s.sig), ancBytes(s.list), pk);
export const ancestorsHash = (s: SignedAncestors) => hex(H('mcp/pcf/v1/ancestors-hash', enc.encode(canon(s))));

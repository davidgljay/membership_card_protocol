// SPDX-License-Identifier: Apache-2.0
// PCF 4.0: the one labelled, length-prefixed hash and every named hash input.
import { sha3_256 } from '@noble/hashes/sha3.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { FormatError, concat, hex, lp, u32be, u64be, utf8 } from './bytes.js';
import { canonBytes } from './jcs.js';

/** H(label, p1, ...) = SHA3-256( u32be(len(label)) || label || for each part: u32be(len(p)) || p ). */
export function H(label: string, ...parts: Uint8Array[]): Uint8Array {
  const l = utf8(label);
  return sha3_256(concat(u32be(l.length), l, ...parts.map(lp)));
}
export const Hhex = (label: string, ...parts: Uint8Array[]): string => hex(H(label, ...parts));

/** HKDF-SHA3-256. */
export const kdf = (ikm: Uint8Array, salt: Uint8Array | undefined, info: Uint8Array | string, len = 32): Uint8Array =>
  hkdf(sha3_256, ikm, salt, typeof info === 'string' ? utf8(info) : info, len);

export const L = {
  id: 'mcp/card/v1/id', content: 'mcp/card/v1/content', aad: 'mcp/blob/v1/aad', commit: 'mcp/blob/v1/commit',
  envs: 'mcp/blob/v1/envs', blobProof: 'mcp/blob/v1/proof', blobContent: 'mcp/blob/v1/content',
  didLog: 'mcp/registry/v1/did-log', entry: 'mcp/registry/v1/entry', rcpt: 'mcp/blob/v1/rcpt',
  env: 'mcp/blob/v1/env', envSeed: 'mcp/blob/v1/env-seed', rkh: 'mcp/blob/v1/rkh', allow: 'mcp/blob/v1/allow',
  allowList: 'mcp/blob/v1/allow-list', statement: 'mcp/pres/v1/statement', fetchPub: 'mcp/fetch/v1/pub',
  delObj: 'mcp/deletion/v1/obj', delOrder: 'mcp/deletion/v1/order', noRecovery: 'mcp/card/v1/no-recovery',
  noRecoveryKem: 'mcp/card/v1/no-recovery-kem', recoveryKem: 'mcp/card/v1/recovery-kem', keyHash: 'mcp/card/v1/key',
  leaf: 'mcp/log/v1/leaf', govRecord: 'mcp/gov/v1/record',
} as const;

/** Signature contexts (FIPS 204 context string = the label). */
export const CTX = {
  proof: 'mcp/card/v1/proof', proofIssuer: 'mcp/card/v1/proof-issuer', update: 'mcp/card/v1/update',
  issuerApprove: 'mcp/card/v1/issuer-approve', holderApprove: 'mcp/card/v1/holder-approve',
  possession: 'mcp/card/v1/possession', successor: 'mcp/card/v1/successor', fetch: 'mcp/fetch/v1/proof',
  headerChallenge: 'mcp/header/v1/challenge', recoveryHold: 'mcp/recovery/v1/hold', issuedAck: 'mcp/issued/v1/ack',
  revocationOrder: 'mcp/revocation/v1/order', revocationCancel: 'mcp/revocation/v1/cancel',
  pending: 'mcp/registry/v1/pending', head: 'mcp/registry/v1/head', checkpoint: 'mcp/log/v1/checkpoint',
  receipt: 'mcp/log/v1/receipt', pres: 'mcp/pres/v1', deletionEnvelope: 'mcp/deletion/v1/envelope',
} as const;

/** A DID identifier (the SCID text), never a full DID (PCF 13 item 5, L5). */
export const SCID_RE = /^[A-Za-z0-9]{1,128}$/;
export function cardId(scid: string): Uint8Array {
  if (!SCID_RE.test(scid)) throw new FormatError('BAD_IDENTIFIER', 'a card id is made from the DID identifier only, not from a DID');
  return H(L.id, utf8(scid));
}
/** True only for the labelled hash of the identifier: a bare SHA3-256 id, or an id of the full DID text, is rejected (test 85). */
export const verifyCardId = (scid: string, idHex: string): boolean => SCID_RE.test(scid) && hex(cardId(scid)) === idHex;
export const cardIdHex = (scid: string): string => hex(cardId(scid));

export const contentCommit = (salt: Uint8Array, canonicalContentWithoutPadding: Uint8Array) =>
  H(L.content, salt, canonicalContentWithoutPadding);

/** AEAD context: lp(net) || lp(card id, 32) || lp(version, u64be) || lp(label). */
export function aadFor(net: string, card: Uint8Array, version: number | bigint, label: string): Uint8Array {
  if (card.length !== 32) throw new RangeError('card id must be 32 bytes');
  return concat(lp(utf8(net)), lp(card), lp(u64be(version)), lp(utf8(label)));
}
export const aadHash = (aad: Uint8Array) => H(L.aad, aad);

/** key_commitment = H("mcp/blob/v1/commit", K, nonce, label, aad_hash) (covers the AAD: spike defect fixed). */
export const keyCommitment = (K: Uint8Array, nonce: Uint8Array, label: string, aadH: Uint8Array) =>
  H(L.commit, K, nonce, utf8(label), aadH);

/** AEAD key = HKDF-SHA3-256(K, salt = nonce, info = "mcp/blob/v1/enc" || aad_hash). */
export const encKey = (K: Uint8Array, nonce: Uint8Array, aadH: Uint8Array) =>
  kdf(K, nonce, concat(utf8('mcp/blob/v1/enc'), aadH));

export const entryDigest = (entry: unknown): Uint8Array => H(L.entry, canonBytes(entry));
export const didLogHash = (versionId: string, blob: Uint8Array) => H(L.didLog, utf8(versionId), blob);
export const keyHash = (publicKey: Uint8Array) => H(L.keyHash, publicKey);
export const recipientKeyHash = (kemPublicKey: Uint8Array) => H(L.rkh, kemPublicKey);
export const recoveryKemHash = (xwingPublicKey: Uint8Array) => H(L.recoveryKem, xwingPublicKey);
export const NONE_RECOVERY_KEM_HASH = Hhex(L.noRecoveryKem);
/** Position-0 "none" recovery value in did:webvh multihash text form (base58btc multibase, prefix z). */
export { NONE_RECOVERY_COMMITMENT } from './multihash.js';

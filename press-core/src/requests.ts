// SPDX-License-Identifier: Apache-2.0
// Signed requests of PCF 4.0 / 4.4 / 6.3: the update header, the allowed-recipient list, the fetch key and
// fetch proof, key-possession proofs, and what a press that is not a reader can check without the content key.
import { FormatError, b64u, compareBytes, concat, ctEq, hex, unb64u, unhex } from './bytes.js';
import { CTX, H, L, entryDigest, keyHash } from './hash.js';
import { canonBytes } from './jcs.js';
import { type Envelope, envelopesHash } from './envelope.js';
import { type BlobHeader, blobHash, contentCiphertextLengthOk, proofCiphertextLengthOk, parseHeaderCore } from './blob.js';
import { fetchProofSchema, keyPossessionSchema, registryEntrySchema, updateHeaderSchema } from './objects.js';
import { isDate, validate } from './schema.js';
import { kdf } from './hash.js';
import { sigKeygen, signObject, verifyObject } from './sig.js';

// ---- allowed-recipient list (PCF 4.3, M13, R3-H1) ------------------------------------------------
export const allowEntry = (nonce: Uint8Array, recipientCard: Uint8Array) => H(L.allow, nonce, recipientCard);
export function allowListHash(nonce: Uint8Array, entries: Uint8Array[]): Uint8Array {
  if (nonce.length !== 16) throw new RangeError('allow_nonce must be 16 bytes');
  return H(L.allowList, nonce, ...[...entries].sort(compareBytes));
}
/** Readers recompute the list: every required recipient must be present or the update is refused (ALLOW_LIST_INCOMPLETE). */
export function checkAllowListComplete(entries: Uint8Array[], nonce: Uint8Array, required: Uint8Array[]): void {
  for (const r of required) {
    const want = allowEntry(nonce, r);
    if (!entries.some((e) => ctEq(e, want))) throw new FormatError('ALLOW_LIST_INCOMPLETE');
  }
}

// ---- fetch key, fetch proof (PCF 6.3) ------------------------------------------------------------
export const fetchKeyFor = (K: Uint8Array) => sigKeygen(kdf(K, undefined, 'mcp/fetch/v1/seed'));
export const fetchPubHash = (pk: Uint8Array) => H(L.fetchPub, pk);
/** Readers recompute what is registered: a fetch public key that does not derive from K is refused. */
export const fetchKeyDerivesFrom = (K: Uint8Array, registeredPk: Uint8Array) => ctEq(fetchKeyFor(K).publicKey, registeredPk);

export interface FetchProof { v: 1; kind: 'fetch'; net: string; press: string; card: string; purpose: 'blob' | 'status'; time: string; nonce: string | null }
export function signFetchProof(p: Omit<FetchProof, 'v' | 'kind'>, K: Uint8Array, deterministic = false): { proof: FetchProof; signature: string } {
  const proof: FetchProof = { v: 1, kind: 'fetch', ...p };
  validate(fetchProofSchema, proof);
  if ((proof.purpose === 'blob') !== (proof.nonce !== null)) throw new FormatError('BAD_FETCH_NONCE');
  return { proof, signature: b64u(signObject(CTX.fetch, proof, fetchKeyFor(K).secretKey, deterministic)) };
}
export interface FetchCheck { net: string; press: string; card: string; purpose: 'blob' | 'status'; now: number; windowSeconds?: number; publicKey: Uint8Array }
/** Pure checks of a fetch proof. Replay detection (nonce memory) belongs to the storage layer (step 5.2). */
export function checkFetchProof(p: unknown, signature: string, c: FetchCheck): FetchProof {
  validate(fetchProofSchema, p);
  const f = p as FetchProof;
  if (f.net !== c.net) throw new FormatError('FETCH_WRONG_NET');
  if (f.press !== c.press) throw new FormatError('FETCH_WRONG_PRESS');
  if (f.card !== c.card) throw new FormatError('FETCH_WRONG_CARD');
  if (f.purpose !== c.purpose) throw new FormatError('FETCH_WRONG_PURPOSE');
  if ((f.purpose === 'blob') !== (f.nonce !== null)) throw new FormatError('BAD_FETCH_NONCE');
  const t = Date.parse(f.time), w = (c.windowSeconds ?? 60) * 1000;
  if (!Number.isFinite(t) || Math.abs(c.now - t) > w) throw new FormatError('FETCH_EXPIRED');
  if (!verifyObject(CTX.fetch, f, unb64u(signature), c.publicKey)) throw new FormatError('FETCH_SIGNATURE_INVALID');
  return f;
}
/** A fetch proof must never travel in a URL (PCF 13 item 10): refuse a request whose URL carries one. */
export const urlCarriesFetchProof = (url: string) => /[?&;](proof|fetch|fetch_proof)=/i.test(url) || /\/v1\/card\/[^/?#]+\/(proof|fetch)\//.test(url);

// ---- key possession (PCF 4.0) ----------------------------------------------------------------------
export function signKeyPossession(net: string, card: string, version: number, role: 'sig' | 'update', newKey: { publicKey: Uint8Array; secretKey: Uint8Array }, deterministic = false) {
  const obj = { v: 1 as const, kind: 'key-possession' as const, net, card, version, role, key_hash: hex(keyHash(newKey.publicKey)) };
  return { role, key_hash: obj.key_hash, signature: b64u(signObject(CTX.possession, obj, newKey.secretKey, deterministic)) };
}
export function verifyKeyPossession(net: string, card: string, version: number, kp: { role: 'sig' | 'update'; key_hash: string; signature: string }, newPublicKey: Uint8Array): boolean {
  const obj = { v: 1, kind: 'key-possession', net, card, version, role: kp.role, key_hash: kp.key_hash };
  validate(keyPossessionSchema, obj);
  return hex(keyHash(newPublicKey)) === kp.key_hash && verifyObject(CTX.possession, obj, unb64u(kp.signature), newPublicKey);
}

// ---- update header (PCF 4.4) -------------------------------------------------------------------------
export interface UpdateHeader {
  v: 1; net: string; kind: 'update'; entry_digest: string; updater: string; key_ref: string; signer: 'current' | 'recovery';
  recovery_public_key?: string; update_kind: number; expires_at: string; fetch_pub_hash: string; allow_list_hash: string;
}
/**
 * The update header is visible to every press, so its `update_kind` must not tell a revocation (8xx, 9xx) from an
 * ordinary update (test 13; SPEC-QUESTIONS Q-update-kind). The real code lives inside the encrypted proof part.
 */
export const PUBLIC_UPDATE_KIND = 500;
export const publicUpdateKind = (_realCode: number): number => PUBLIC_UPDATE_KIND;

export function signUpdateHeader(h: UpdateHeader, sk: Uint8Array, deterministic = false): { header: UpdateHeader; signature: string } {
  validate(updateHeaderSchema, h);
  return { header: h, signature: b64u(signObject(CTX.update, h, sk, deterministic)) };
}

/** What a press that is NOT a reader can check: it never holds the content key. */
export interface PressUpdateInput {
  entry: unknown; header: UpdateHeader; headerSignature: string;
  proofBlob: { headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes: Envelope[] };
  contentBlob: { headerBytes: Uint8Array; ciphertext: Uint8Array } | null;
  updaterKey: Uint8Array;           // the updater's current key from the certified DID log
  fetchPublicKey: Uint8Array; allowEntries: Uint8Array[]; allowNonce: Uint8Array;
  net: string; now: number;
}
export function pressCheckUpdate(i: PressUpdateInput): void {
  validate(registryEntrySchema, i.entry);
  const e = i.entry as { net: string; blob: string; version: number };
  if (e.net !== i.net || i.header.net !== i.net) throw new FormatError('WRONG_NET');
  if (!verifyObject(CTX.update, i.header, unb64u(i.headerSignature), i.updaterKey)) throw new FormatError('UPDATE_SIGNATURE_INVALID');
  if (i.header.entry_digest !== hex(entryDigest(i.entry))) throw new FormatError('ENTRY_DIGEST_MISMATCH');
  if (Date.parse(i.header.expires_at) <= i.now) throw new FormatError('UPDATE_EXPIRED');
  const { header, length } = parseHeaderCore(i.proofBlob.headerBytes);
  if (length !== i.proofBlob.headerBytes.length || header.label !== 'proof') throw new FormatError('BAD_HEADER');
  if (!ctEq(envelopesHash(i.proofBlob.envelopes), (header as BlobHeader).envelopesHash!)) throw new FormatError('ENVELOPES_HASH_MISMATCH');
  if (!proofCiphertextLengthOk(i.proofBlob.ciphertext.length)) throw new FormatError('PROOF_NOT_PADDED');
  if (hex(blobHash('proof', i.proofBlob.headerBytes, i.proofBlob.ciphertext)) !== e.blob) throw new FormatError('BLOB_HASH_MISMATCH');
  if (i.contentBlob) {
    const c = parseHeaderCore(i.contentBlob.headerBytes);
    if (c.header.label !== 'content' || c.length !== i.contentBlob.headerBytes.length) throw new FormatError('BAD_HEADER');
    if (!contentCiphertextLengthOk(i.contentBlob.ciphertext.length)) throw new FormatError('CONTENT_NOT_PADDED');
  }
  if (hex(H(L.fetchPub, i.fetchPublicKey)) !== i.header.fetch_pub_hash) throw new FormatError('FETCH_KEY_MISMATCH');
  if (hex(allowListHash(i.allowNonce, i.allowEntries)) !== i.header.allow_list_hash) throw new FormatError('ALLOW_LIST_MISMATCH');
}
export { concat, canonBytes, unhex, isDate };

// SPDX-License-Identifier: Apache-2.0
// The two blobs of one card version (PCF 4.2, 4.3): the proof blob (header core + envelopes + ciphertext)
// and the content blob (header + ciphertext). Layouts are those of PCF 4.0 "Byte layouts".
import { FormatError, concat, ctEq, lp, utf8, unb64u, b64u } from './bytes.js';
import { aadFor, H, L } from './hash.js';
import { aeadOpen, aeadSeal, NONCE_LEN, TAG_LEN } from './aead.js';
import { type Envelope, canonicalEnvelopeList, envelopesHash } from './envelope.js';
import { parseCanonical } from './jcs.js';

export const BLOB_VERSION = 1;
export type BlobLabel = 'proof' | 'content';

export interface BlobHeader {
  ver: number; label: BlobLabel; nonce: Uint8Array; keyCommitment: Uint8Array; envelopesHash?: Uint8Array | undefined;
}

/** header core: ver (1) || lp(label) || nonce (24) || key_commitment (32) [|| envelopes_hash (32) for the proof blob]. */
export function headerCore(h: BlobHeader): Uint8Array {
  const parts = [new Uint8Array([h.ver]), lp(utf8(h.label)), h.nonce, h.keyCommitment];
  if (h.label === 'proof') {
    if (!h.envelopesHash) throw new FormatError('MISSING_ENVELOPES_HASH');
    parts.push(h.envelopesHash);
  } else if (h.envelopesHash) throw new FormatError('UNEXPECTED_ENVELOPES_HASH');
  return concat(...parts);
}
export function parseHeaderCore(b: Uint8Array): { header: BlobHeader; length: number } {
  if (b.length < 1 + 4) throw new FormatError('BAD_HEADER');
  const ver = b[0]!;
  if (ver !== BLOB_VERSION) throw new FormatError('BAD_BLOB_VERSION');
  const ll = (b[1]! << 24) | (b[2]! << 16) | (b[3]! << 8) | b[4]!;
  if (ll !== 5 && ll !== 7) throw new FormatError('BAD_LABEL');
  const label = new TextDecoder().decode(b.subarray(5, 5 + ll));
  if (label !== 'proof' && label !== 'content') throw new FormatError('BAD_LABEL');
  let o = 5 + ll;
  const need = NONCE_LEN + 32 + (label === 'proof' ? 32 : 0);
  if (b.length < o + need) throw new FormatError('BAD_HEADER');
  const nonce = b.slice(o, o + NONCE_LEN); o += NONCE_LEN;
  const keyCommitment = b.slice(o, o + 32); o += 32;
  const envelopesHash = label === 'proof' ? b.slice(o, o + 32) : undefined; if (label === 'proof') o += 32;
  return { header: { ver, label, nonce, keyCommitment, envelopesHash }, length: o };
}

export interface BuiltBlob {
  header: BlobHeader; headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes: Envelope[]; hash: Uint8Array;
}
export interface BlobIds { net: string; card: Uint8Array; version: number | bigint }

/** blob hash: H("mcp/blob/v1/proof", header core, proof ciphertext), or H("mcp/blob/v1/content", ...) for content. */
export const blobHash = (label: BlobLabel, headerBytes: Uint8Array, ciphertext: Uint8Array) =>
  H(label === 'proof' ? L.blobProof : L.blobContent, headerBytes, ciphertext);

export function buildBlob(K: Uint8Array, ids: BlobIds, label: BlobLabel, plaintext: Uint8Array, envelopes: Envelope[] = [], nonce?: Uint8Array): BuiltBlob {
  if (label === 'content' && envelopes.length) throw new FormatError('CONTENT_BLOB_HAS_NO_ENVELOPES');
  const aad = aadFor(ids.net, ids.card, ids.version, label);
  const s = aeadSeal(K, label, aad, plaintext, nonce);
  const header: BlobHeader = { ver: BLOB_VERSION, label, nonce: s.nonce, keyCommitment: s.commitment, envelopesHash: label === 'proof' ? envelopesHash(envelopes) : undefined };
  const headerBytes = headerCore(header);
  return { header, headerBytes, ciphertext: s.ciphertext, envelopes, hash: blobHash(label, headerBytes, s.ciphertext) };
}

export function openBlob(K: Uint8Array, ids: BlobIds, b: { headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes?: Envelope[] }): Uint8Array {
  const { header, length } = parseHeaderCore(b.headerBytes);
  if (length !== b.headerBytes.length) throw new FormatError('BAD_HEADER');
  if (header.label === 'proof') {
    if (!b.envelopes || !ctEq(envelopesHash(b.envelopes), header.envelopesHash!)) throw new FormatError('ENVELOPES_HASH_MISMATCH');
  }
  const aad = aadFor(ids.net, ids.card, ids.version, header.label);
  return aeadOpen(K, header.label, aad, { nonce: header.nonce, commitment: header.keyCommitment, ciphertext: b.ciphertext });
}

/** Wire form used by presses and the test fixtures: header core || u32 ciphertext length || ciphertext, envelopes apart. */
export const blobToJson = (b: BuiltBlob) => ({
  header: b64u(b.headerBytes), ciphertext: b64u(b.ciphertext),
  envelopes: b.envelopes.length ? parseCanonical(canonicalEnvelopeList(b.envelopes)) : [],
});
export { unb64u, TAG_LEN };

// ---- padding of the content part (PCF 4.2 "Padding", 13 item 7) ----------------------------------
export const PAD_STEP = 1024;

/** The padded plaintext length for a content part whose canonical form (with empty padding) is `baseLen` bytes. */
export const paddedLength = (baseLen: number) => Math.max(PAD_STEP, Math.ceil(baseLen / PAD_STEP) * PAD_STEP);

/** Ciphertext sizes a press accepts for a content blob: a whole number of steps plus the AEAD tag. */
export function contentCiphertextLengthOk(ciphertextLen: number): boolean {
  const pt = ciphertextLen - TAG_LEN;
  return pt >= PAD_STEP && pt % PAD_STEP === 0;
}

/** Same rule for the proof ciphertext (PCF 4.8 padding member, 0.9). */
export const proofCiphertextLengthOk = contentCiphertextLengthOk;

// SPDX-License-Identifier: Apache-2.0
// One card version: build and verify the proof part, content part, issuance block and ancestor list (PCF 4.2, 4.8).
import { FormatError, b64u, concat, ctEq, hex, unb64u, unhex, utf8, u64be, randomBytes } from './bytes.js';
import { type BuiltBlob, buildBlob, blobHash, openBlob, paddedLength, parseHeaderCore } from './blob.js';
import { canonBytes, canonicalize, type Json } from './jcs.js';
import { CTX, H, L, cardId, cardIdHex, contentCommit, entryDigest, didLogHash } from './hash.js';
import { type Envelope, checkContentKey, sealEnvelope } from './envelope.js';
import { contentPartSchema, proofPartSchema } from './objects.js';
import { parseObject } from './schema.js';
import { sign, verify, signObject } from './sig.js';
import { checkOfferCore, type OfferCore } from './offer.js';

export type ProofPart = {
  v: 1; net: string; scid: string; version: number; prev: string; policy: { scid: string; version: number }; issuer: { scid: string };
  valid_until: string | null; revoked: boolean; revoked_at: string | null; revoked_at_original: string | null; revocation_code: number | null;
  subcard_epoch: number; recovery_commitment: string | null; recovery_receiving_key: string | null;
  rotation_kind: 'routine' | 'compromised' | 'recovery'; compromised_since: string | null; successor: Json | null; replaces: string | null;
  update_code: number; key_possession: { role: 'sig' | 'update'; key_hash: string; signature: string }[];
  issuance_block: IssuanceBlock; ancestors: Ancestor[]; content_commit: string; content_ct_hash: string;
  updater_ref: { card: string; key_ref: string; signer: 'current' | 'recovery'; recovery_public_key?: string };
  updater_signature: string; issuer_signature: { key_ref: string; sig: string } | null;
  padding: string;
};
export type Ancestor = { card: string; scid: string; version: number; blob: string; key: string };
export type Terms = { net: string; scid: string; policy: { scid: string; version: number }; issuer: { scid: string }; subcard_epoch: number; content_commit: string; offer_id?: string };
export type IssuanceBlock =
  | { form: 'direct'; terms: Terms; issuer_signature: { key_ref: string; sig: string }; holder_signature: { key_ref: string; sig: string } }
  | { form: 'offer'; terms: Terms; offer_core: Json; holder_signature: { key_ref: string; sig: string } };
export type ContentPart = {
  v: 1; net: string; scid: string; version: number; salt: string; fields: Json; authors: Json;
  notes: { id: string; author: string; text: string }[]; padding: string;
};
export type ProofBody = Omit<ProofPart, 'content_ct_hash' | 'updater_signature' | 'issuer_signature' | 'padding'>;

/** Resolve the public key a signature names: (card id hex, key_ref). Null when unknown. */
export type KeyResolver = (card: string, keyRef: string, signer?: { signer: 'current' | 'recovery'; recovery_public_key?: string | undefined }) => Uint8Array | null;

export const signedBody = (p: ProofPart | (ProofBody & Partial<ProofPart>)): Uint8Array => {
  const { content_ct_hash: _a, updater_signature: _b, issuer_signature: _c, padding: _d, ...rest } = p as ProofPart; void _a; void _b; void _c; void _d;
  return canonBytes(rest);
};

// ---- content part -----------------------------------------------------------------------------
export function contentCommitOf(c: ContentPart): Uint8Array {
  const { padding: _p, ...rest } = c; void _p;
  return contentCommit(unb64u(c.salt), canonBytes(rest));
}
/** Pad inside the encrypted part: the padding field is zeros ('A' characters) up to the next size step. */
export function padContent(c: Omit<ContentPart, 'padding'>): ContentPart {
  const base = utf8(canonicalize({ ...c, padding: '' })).length;
  const target = paddedLength(base);
  return { ...c, padding: 'A'.repeat(target - base) };
}

/** Pad the proof part to a multiple of PAD_STEP so a revoked version is the same size as any other (PCF 4.8). */
export function padProof(p: Omit<ProofPart, 'padding'>): ProofPart {
  const base = utf8(canonicalize({ ...p, padding: '' })).length;
  return { ...p, padding: 'A'.repeat(paddedLength(base) - base) };
}

// ---- issuance block ---------------------------------------------------------------------------
export function signIssuanceDirect(terms: Terms, issuerSk: Uint8Array, issuerKeyRef: string, holderSk: Uint8Array, holderKeyRef: string, det = false): IssuanceBlock {
  return {
    form: 'direct', terms,
    issuer_signature: { key_ref: issuerKeyRef, sig: b64u(signObject(CTX.issuerApprove, terms, issuerSk, det)) },
    holder_signature: { key_ref: holderKeyRef, sig: b64u(signObject(CTX.holderApprove, terms, holderSk, det)) },
  };
}

export interface IssuanceCheck { keys: KeyResolver; /** was the issuer key valid when version 0 was certified? Default: yes. */ issuerKeyValidAtV0?: ((issuerCard: string, keyRef: string) => boolean) | undefined }

export function verifyIssuanceBlock(block: IssuanceBlock, ctx: { net: string; scid: string; policy: { scid: string; version: number }; issuer: { scid: string }; subcard_epochAtIssuance?: number }, chk: IssuanceCheck): void {
  const bad = (c: string): never => { throw new FormatError(c, 'issuance block'); };
  const t = block.terms;
  if (t.net !== ctx.net || t.scid !== ctx.scid || t.issuer.scid !== ctx.issuer.scid) bad('ISSUANCE_BLOCK_INVALID');
  const holderCard = cardIdHex(t.scid), issuerCard = cardIdHex(t.issuer.scid);
  const hk = chk.keys(holderCard, block.holder_signature.key_ref);
  if (!hk || !verify(CTX.holderApprove, canonBytes(t), unb64u(block.holder_signature.sig), hk)) bad('ISSUANCE_BLOCK_INVALID');
  if (block.form === 'direct') {
    const ik = chk.keys(issuerCard, block.issuer_signature.key_ref);
    if (!ik || !verify(CTX.issuerApprove, canonBytes(t), unb64u(block.issuer_signature.sig), ik)) bad('ISSUANCE_BLOCK_INVALID');
    if (chk.issuerKeyValidAtV0 && !chk.issuerKeyValidAtV0(issuerCard, block.issuer_signature.key_ref)) bad('ISSUANCE_BLOCK_INVALID');
    if (t.offer_id !== undefined) bad('ISSUANCE_BLOCK_INVALID');
  } else {
    // PCF 4.8 offer form. The offer core's own schema belongs to 5.4 (design document 2.5); only the checks
    // of 4.8 that need no core schema are made here: the id, the issuer and policy equality and the issuer signature.
    try { checkOfferCore(block.offer_core as unknown as OfferCore); } catch { return bad('ISSUANCE_BLOCK_INVALID'); }
    const core = block.offer_core as { issuer?: { scid?: string; key_ref?: string }; policy?: unknown; issuer_signature?: string } | null;
    if (!core || typeof core !== 'object' || !core.issuer || !core.issuer_signature || !core.issuer.key_ref) return bad('ISSUANCE_BLOCK_INVALID');
    if (t.offer_id !== hex(H('mcp/offer/v1/id', canonBytes(core)))) bad('ISSUANCE_BLOCK_INVALID');
    if (core.issuer.scid !== t.issuer.scid || canonicalize(core.policy) !== canonicalize(t.policy)) bad('ISSUANCE_BLOCK_INVALID');
    const { issuer_signature: sg, ...unsigned } = core;
    const ik = chk.keys(issuerCard, core.issuer.key_ref);
    if (!ik || !verify('mcp/offer/v1/issuer', canonBytes(unsigned), unb64u(sg), ik)) bad('ISSUANCE_BLOCK_INVALID');
    if (chk.issuerKeyValidAtV0 && !chk.issuerKeyValidAtV0(issuerCard, core.issuer.key_ref)) bad('ISSUANCE_BLOCK_INVALID');
  }
  if (t.policy.scid !== ctx.policy.scid) bad('ISSUANCE_BLOCK_INVALID');
}

/** "Readers refuse an update whose block differs from version 0's, and a block whose form differs." */
export function checkBlockEqualsV0(v0: IssuanceBlock, now: IssuanceBlock): void {
  if (canonicalize(v0) !== canonicalize(now)) throw new FormatError('ISSUANCE_BLOCK_CHANGED');
}

// ---- building ---------------------------------------------------------------------------------
export interface BuildInput {
  K: Uint8Array;
  body: Omit<ProofBody, 'content_commit'>;
  content: Omit<ContentPart, 'padding' | 'version' | 'net' | 'scid' | 'v'>;
  recipients: Uint8Array[];       // X-Wing public keys, one envelope each (deterministic form, certified header)
  updaterSk: Uint8Array;
  issuerSig?: { sk: Uint8Array; keyRef: string };
  nonces?: { proof?: Uint8Array; content?: Uint8Array };
  deterministicSignatures?: boolean;
  /** test vectors only: fixed keys fail the weak-key guard */
  allowWeakKey?: boolean;
}
export interface BuiltVersion {
  proof: ProofPart; content: ContentPart; proofBlob: BuiltBlob; contentBlob: BuiltBlob;
  entry: { kind: 'card'; net: string; obj: string; version: number; blob: string; did_log: string; prev: string };
  entryDigestBytes: Uint8Array;
}

export function buildVersion(inp: BuildInput, didLogVersionId: string): BuiltVersion {
  const { body } = inp;
  if (!inp.allowWeakKey) checkContentKey(inp.K);
  const card = cardId(body.scid);
  const ids = { net: body.net, card, version: body.version };
  const content = padContent({ v: 1, net: body.net, scid: body.scid, version: body.version, ...inp.content } as Omit<ContentPart, 'padding'>);
  const contentBlob = buildBlob(inp.K, ids, 'content', canonBytes(content), [], inp.nonces?.content);
  const base = { ...body, content_commit: hex(contentCommitOf(content)) } as ProofBody;
  const msg = signedBody(base);
  const det = inp.deterministicSignatures ?? false;
  const unpadded: Omit<ProofPart, 'padding'> = {
    ...base, content_ct_hash: hex(contentBlob.hash),
    updater_signature: b64u(sign(CTX.proof, msg, inp.updaterSk, det)),
    issuer_signature: inp.issuerSig ? { key_ref: inp.issuerSig.keyRef, sig: b64u(sign(CTX.proofIssuer, msg, inp.issuerSig.sk, det)) } : null,
  };
  // Pad the canonical proof part like the content part (PCF 4.8, Q-proof-length); padding is not signed.
  const proof: ProofPart = padProof(unpadded);
  // Envelopes in certified headers are deterministic (PCF 4.3), so the nonce is chosen first.
  const nonce = inp.nonces?.proof ?? randomBytes(24);
  const envs: Envelope[] = inp.recipients.map((pk) => sealEnvelope(inp.K, pk, { net: body.net, card, version: body.version, nonce }, 'deterministic'));
  const proofBlob = buildBlob(inp.K, ids, 'proof', canonBytes(proof), envs, nonce);
  const entry = {
    kind: 'card' as const, net: body.net, obj: hex(card), version: body.version, blob: hex(proofBlob.hash),
    did_log: hex(didLogHash(didLogVersionId, proofBlob.hash)), prev: body.prev,
  };
  return { proof, content, proofBlob, contentBlob, entry, entryDigestBytes: entryDigest(entry) };
}
export const ZERO_PREV = '00'.repeat(32);

// ---- verifying ---------------------------------------------------------------------------------
export interface VerifyInput {
  K: Uint8Array; net: string; card: Uint8Array; version: number;
  proofBlob: { headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes: Envelope[] };
  expectedBlobHash: Uint8Array;
  keys: KeyResolver; issuerKeyValidAtV0?: IssuanceCheck['issuerKeyValidAtV0'] | undefined;
  /** Does this version's policy require the issuer's signature on the proof body? Default false. */
  issuerSignatureRequired?: boolean;
}
export function verifyProofPart(v: VerifyInput): ProofPart {
  const hdr = parseHeaderCore(v.proofBlob.headerBytes);
  if (hdr.header.label !== 'proof') throw new FormatError('BAD_LABEL');
  if (!ctEq(blobHash('proof', v.proofBlob.headerBytes, v.proofBlob.ciphertext), v.expectedBlobHash)) throw new FormatError('BLOB_HASH_MISMATCH');
  const plain = openBlob(v.K, { net: v.net, card: v.card, version: v.version }, v.proofBlob);
  const proof = parseObject<ProofPart>(proofPartSchema, plain);
  // The AAD binds net, card id, version and label; the inner fields must agree (moved or re-encrypted proofs fail here).
  if (proof.net !== v.net) throw new FormatError('INNER_NET_MISMATCH');
  if (!ctEq(cardId(proof.scid), v.card)) throw new FormatError('INNER_CARD_MISMATCH');
  if (proof.version !== v.version) throw new FormatError('INNER_VERSION_MISMATCH');
  const up = proof.updater_ref;
  const uk = v.keys(up.card, up.key_ref, { signer: up.signer, recovery_public_key: up.recovery_public_key });
  if (!uk || !verify(CTX.proof, signedBody(proof), unb64u(proof.updater_signature), uk)) throw new FormatError('SIGNATURE_INVALID');
  if (proof.issuer_signature) {
    const ik = v.keys(cardIdHex(proof.issuer.scid), proof.issuer_signature.key_ref);
    if (!ik || !verify(CTX.proofIssuer, signedBody(proof), unb64u(proof.issuer_signature.sig), ik)) throw new FormatError('SIGNATURE_INVALID');
  } else if (v.issuerSignatureRequired) throw new FormatError('SIGNATURE_INVALID');
  if ((up.signer === 'recovery') !== (up.recovery_public_key !== undefined)) throw new FormatError('BAD_UPDATER_REF');
  if (proof.revoked !== (proof.revoked_at !== null) || proof.revoked !== (proof.revocation_code !== null)) throw new FormatError('BAD_REVOCATION_FIELDS');
  if (proof.compromised_since !== null && proof.rotation_kind === 'routine') throw new FormatError('BAD_ROTATION_FIELDS');
  verifyIssuanceBlock(proof.issuance_block, { net: proof.net, scid: proof.scid, policy: proof.policy, issuer: proof.issuer }, { keys: v.keys, issuerKeyValidAtV0: v.issuerKeyValidAtV0 });
  return proof;
}

export type ContentResult =
  | { kind: 'ok'; content: ContentPart } | { kind: 'deleted' } | { kind: 'content_missing' };

/** Test 87: the latest version's missing content is a failure; "deleted" only with a certified order for an older version. */
export function checkContent(
  K: Uint8Array, proof: ProofPart, ids: { net: string; card: Uint8Array; version: number },
  blob: { headerBytes: Uint8Array; ciphertext: Uint8Array } | null, opts: { isLatest: boolean; deletionCertified: boolean },
): ContentResult {
  if (blob === null) {
    if (!opts.isLatest && opts.deletionCertified) return { kind: 'deleted' };
    return { kind: 'content_missing' };
  }
  if (!ctEq(blobHash('content', blob.headerBytes, blob.ciphertext), unhex(proof.content_ct_hash, 32))) throw new FormatError('CONTENT_HASH_MISMATCH');
  const plain = openBlob(K, ids, blob);
  const content = parseObject<ContentPart>(contentPartSchema, plain);
  if (content.net !== proof.net || content.scid !== proof.scid || content.version !== proof.version) throw new FormatError('INNER_CONTENT_MISMATCH');
  if (!ctEq(contentCommitOf(content), unhex(proof.content_commit, 32))) throw new FormatError('CONTENT_COMMIT_MISMATCH');
  return { kind: 'ok', content };
}

// ---- ancestors (test 12, 89) ---------------------------------------------------------------------
export interface AncestorStore { get(card: string, version: number): { blobHash: Uint8Array; proofBlob: { headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes: Envelope[] } } | null }

/** Each listed ancestor must exist at that version with that blob hash, open under the listed key, and name the same DID and version inside. */
export function verifyAncestors(proof: ProofPart, store: AncestorStore, net: string): void {
  for (const a of proof.ancestors) {
    if (a.card !== cardIdHex(a.scid)) throw new FormatError('ANCESTOR_MISMATCH', 'card id');
    const got = store.get(a.card, a.version);
    if (!got) throw new FormatError('ANCESTOR_MISMATCH', 'unknown');
    if (hex(got.blobHash) !== a.blob) throw new FormatError('ANCESTOR_MISMATCH', 'blob hash');
    if (!ctEq(blobHash('proof', got.proofBlob.headerBytes, got.proofBlob.ciphertext), got.blobHash)) throw new FormatError('ANCESTOR_MISMATCH', 'stored blob');
    let inner: ProofPart;
    try { inner = parseObject<ProofPart>(proofPartSchema, openBlob(unb64u(a.key), { net, card: unhex(a.card, 32), version: a.version }, got.proofBlob)); }
    catch { throw new FormatError('ANCESTOR_MISMATCH', 'key'); }
    if (inner.scid !== a.scid || inner.version !== a.version) throw new FormatError('ANCESTOR_MISMATCH', 'inner');
  }
}
export { u64be, concat };

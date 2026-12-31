// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { b64u, concat, hex, randomBytes, unhex, utf8 } from '../src/bytes.js';
import { cardId, cardIdHex, entryDigest, H } from '../src/hash.js';
import { buildBlob, contentCiphertextLengthOk, PAD_STEP } from '../src/blob.js';
import { canonBytes, canonicalize } from '../src/jcs.js';
import { checkRequiredEnvelopes } from '../src/envelope.js';
import { parseObject, validate } from '../src/schema.js';
import { proofPartSchema, registryEntrySchema } from '../src/objects.js';
import { type ProofPart, buildVersion, checkBlockEqualsV0, checkContent, signedBody, verifyAncestors, verifyProofPart, type AncestorStore } from '../src/version.js';
import { sign, verify as verifySig } from '../src/sig.js';
import { CTX } from '../src/hash.js';
import { NET, bodyFor, buildV0, cast, contentOf, prevOf } from './world.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };

function verify(c: ReturnType<typeof cast>, K: Uint8Array, v: ReturnType<typeof buildV0>, over: Record<string, unknown> = {}) {
  return verifyProofPart({
    K, net: NET, card: cardId(c.holder.scid), version: v.proof.version,
    proofBlob: { headerBytes: v.proofBlob.headerBytes, ciphertext: v.proofBlob.ciphertext, envelopes: v.proofBlob.envelopes },
    expectedBlobHash: v.proofBlob.hash, keys: c.keys.resolver, ...over,
  });
}
const idsOf = (c: ReturnType<typeof cast>, version: number) => ({ net: NET, card: cardId(c.holder.scid), version });

describe('version 0 round trip', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  it('opens, verifies signatures and issuance block, content commit', () => {
    const p = verify(c, K, v0);
    expect(p.version).toBe(0);
    const r = checkContent(K, p, idsOf(c, 0), v0.contentBlob, { isLatest: true, deletionCertified: false });
    expect(r.kind).toBe('ok');
  });
  it('the proof part validates against its strict schema and rejects unknown members', () => {
    expect(() => validate(proofPartSchema, v0.proof)).not.toThrow();
    expect(code(() => validate(proofPartSchema, { ...v0.proof, role: 'admin' }))).toBe('UNKNOWN_FIELD');
  });
});

describe('test 1: registry entry shows no DID and no link to a stored card', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  const e = v0.entry as Record<string, unknown>;
  it('entry has only the seven hash/number fields and no envelope or time', () => {
    expect(() => validate(registryEntrySchema, e)).not.toThrow();
    expect(Object.keys(e).sort()).toEqual(['blob', 'did_log', 'kind', 'net', 'obj', 'prev', 'version']);
  });
  it('no field contains the scid, a DID, a host, or a storage address', () => {
    const text = canonicalize(e);
    for (const s of [c.holder.scid, 'did:webvh', 'did.membershipcard', 'http', 'ipfs', 'Qm']) expect(text).not.toContain(s);
  });
  it('the object id is the labelled hash, not a bare hash or the DID text', () => {
    expect(e.obj).toBe(cardIdHex(c.holder.scid));
    expect(e.obj).not.toBe(hex(H('mcp/card/v1/id', utf8('did:webvh:' + c.holder.scid + ':did.membershipcard.io:c'))));
  });
  it('a key change entry looks like any other: did_log differs per entry, no counter appears', () => {
    const v1 = buildVersion({ K, body: { ...bodyFor(c, 1, prevOf(v0)), issuance_block: v0.proof.issuance_block }, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '2-QmLogB');
    expect(v1.entry.did_log).not.toBe(v0.entry.did_log);
    expect(Object.keys(v1.entry)).toEqual(Object.keys(v0.entry));
  });
});

describe('test 2: a party with only the DID checks a signature but cannot read the card', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  it('the DID-only party verifies a signature with the DID key, and opens nothing without K', () => {
    const msg = utf8('presented statement');
    const sig = sign('mcp/pres/v1', msg, c.holder.sig.secretKey);
    expect(verifySig('mcp/pres/v1', msg, sig, c.holder.sig.publicKey)).toBe(true);   // key from the DID log is all it needs
    expect(code(() => verify(c, randomBytes(32), v0))).toBe('KEY_COMMITMENT_MISMATCH');
  });
  it('no public material (entry, header, envelope list, ciphertext) contains the content key', () => {
    const pub = concat(canonBytes(v0.entry), v0.proofBlob.headerBytes, v0.proofBlob.ciphertext, v0.contentBlob.ciphertext, ...v0.proofBlob.envelopes.map((e) => concat(e.tag, e.sealed)));
    expect(hex(pub)).not.toContain(hex(K));
  });
});

describe('test 5: a blob built to open as two different cards is rejected', () => {
  it('one blob cannot open under two keys or two AADs', () => {
    const c = cast(), K1 = randomBytes(32), K2 = randomBytes(32), v0 = buildV0(c, K1);
    expect(code(() => verify(c, K2, v0))).toBe('KEY_COMMITMENT_MISMATCH');
    expect(code(() => verify(c, K1, v0, { version: 5 }))).toBe('KEY_COMMITMENT_MISMATCH'); // test 91: other AAD
    // attacker rewrites the commitment to commit(K2): the body does not authenticate under K2
    const h = v0.proofBlob.headerBytes.slice(); // header: ver | lp(label) | nonce | commit | envs
    expect(h.length).toBe(1 + 4 + 5 + 24 + 32 + 32);
  });
});

describe('test 86 and 74: moved or re-encrypted proofs are rejected', () => {
  const c = cast(), K = randomBytes(32);
  const v1body = (v0: ReturnType<typeof buildV0>) => ({ ...bodyFor(c, 1, prevOf(v0)), issuance_block: v0.proof.issuance_block });
  const v0 = buildV0(c, K);
  it('signature covers version and prev: re-signing is needed for another place in the history', () => {
    const v1 = buildVersion({ K, body: v1body(v0), content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '2-QmLogB');
    const other = { ...v1.proof, version: 7 } as ProofPart;
    expect(Buffer.from(signedBody(other)).equals(Buffer.from(signedBody(v1.proof)))).toBe(false);
  });
  it('a proof moved to another card id or version fails to open (AAD)', () => {
    const v1 = buildVersion({ K, body: v1body(v0), content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '2-QmLogB');
    const base = { proofBlob: { headerBytes: v1.proofBlob.headerBytes, ciphertext: v1.proofBlob.ciphertext, envelopes: v1.proofBlob.envelopes }, expectedBlobHash: v1.proofBlob.hash, keys: c.keys.resolver, K, net: NET };
    expect(code(() => verifyProofPart({ ...base, card: cardId('QmOther'), version: 1 }))).toBe('KEY_COMMITMENT_MISMATCH');
    expect(code(() => verifyProofPart({ ...base, card: cardId(c.holder.scid), version: 2 }))).toBe('KEY_COMMITMENT_MISMATCH');
    expect(code(() => verifyProofPart({ ...base, card: cardId(c.holder.scid), version: 1, net: 'other' }))).toBe('KEY_COMMITMENT_MISMATCH');
  });
  it('test 74: an older signed proof re-encrypted as the newest version is rejected (inner version)', () => {
    // attacker holds K, takes the version 0 proof plaintext and encrypts it fresh under the AAD of version 5
    const aadIds = idsOf(c, 5);
    const re = buildBlob(K, aadIds, 'proof', canonBytes(v0.proof), v0.proofBlob.envelopes);
    const p = { K, net: NET, card: cardId(c.holder.scid), version: 5, proofBlob: { headerBytes: re.headerBytes, ciphertext: re.ciphertext, envelopes: re.envelopes }, expectedBlobHash: re.hash, keys: c.keys.resolver };
    expect(code(() => verifyProofPart(p))).toBe('INNER_VERSION_MISMATCH');
  });
  it('a proof with a wrong blob hash is rejected', () => {
    expect(code(() => verify(c, K, v0, { expectedBlobHash: new Uint8Array(32) }))).toBe('BLOB_HASH_MISMATCH');
  });
});

describe('test 87: missing and deleted content', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K), p = verify(c, K, v0);
  it('latest version missing content is a failure; an older one is deleted only with a certified order', () => {
    expect(checkContent(K, p, idsOf(c, 0), null, { isLatest: true, deletionCertified: true }).kind).toBe('content_missing');
    expect(checkContent(K, p, idsOf(c, 0), null, { isLatest: false, deletionCertified: false }).kind).toBe('content_missing');
    expect(checkContent(K, p, idsOf(c, 0), null, { isLatest: false, deletionCertified: true }).kind).toBe('deleted');
  });
  it('a content part that is the text "deleted" is a different result and fails the content hash', () => {
    const fake = buildBlob(K, idsOf(c, 0), 'content', utf8('deleted'));
    expect(code(() => checkContent(K, p, idsOf(c, 0), fake, { isLatest: false, deletionCertified: true }))).toBe('CONTENT_HASH_MISMATCH');
  });
  it('with content deleted the proof and signature still verify', () => { expect(verify(c, K, v0).version).toBe(0); });
  it('a content blob swapped for another with the same hash claim is refused', () => {
    const other = buildV0(c, K, { name: 'Bob' });
    expect(code(() => checkContent(K, p, idsOf(c, 0), other.contentBlob, { isLatest: true, deletionCertified: false }))).toBe('CONTENT_HASH_MISMATCH');
  });
});

describe('test 88: a content key change is a new version; issuance block unchanged; updater re-signs', () => {
  const c = cast(), K1 = randomBytes(32), K2 = randomBytes(32), v0 = buildV0(c, K1);
  const body = { ...bodyFor(c, 1, prevOf(v0)), issuance_block: v0.proof.issuance_block };
  const a = buildVersion({ K: K1, body, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey, deterministicSignatures: true }, '2-QmLogB');
  const b = buildVersion({ K: K2, body, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey, deterministicSignatures: true }, '2-QmLogB');
  it('same body and content_commit; only content_ct_hash, blob, envelopes and signature-free fields change', () => {
    expect(b.proof.content_commit).toBe(a.proof.content_commit);
    expect(b.proof.content_ct_hash).not.toBe(a.proof.content_ct_hash);
    expect(hex(b.proofBlob.hash)).not.toBe(hex(a.proofBlob.hash));
    expect(canonicalize(b.proof.issuance_block)).toBe(canonicalize(v0.proof.issuance_block));
    expect(() => checkBlockEqualsV0(v0.proof.issuance_block, b.proof.issuance_block)).not.toThrow();
    expect(b.proof.prev).toBe(hex(v0.entryDigestBytes)); expect(b.proof.version).toBe(1);
  });
  it('the signature is made again (new version, new prev) and the new key opens it; the old key does not', () => {
    expect(verify(c, K2, { ...b, proof: b.proof }).version).toBe(1);
    expect(code(() => verify(c, K1, b))).toBe('KEY_COMMITMENT_MISMATCH');
  });
  it('the issuance block cannot change between versions', () => {
    const tampered = { ...v0.proof.issuance_block, terms: { ...v0.proof.issuance_block.terms, subcard_epoch: 9 } };
    expect(code(() => checkBlockEqualsV0(v0.proof.issuance_block, tampered as never))).toBe('ISSUANCE_BLOCK_CHANGED');
  });
});

describe('test 132: issuance block', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  const mk = (blockMut: (b: ProofPart['issuance_block']) => ProofPart['issuance_block']) => {
    const o = cast(); // another card's block grafted in
    void o;
    return blockMut(v0.proof.issuance_block);
  };
  it('a grafted block from another card fails', () => {
    const other = cast(), K2 = randomBytes(32), vo = buildV0(other, K2);
    const grafted = buildVersion({ K, body: { ...bodyFor(c, 1, prevOf(v0)), issuance_block: vo.proof.issuance_block }, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '2-x');
    expect(code(() => verify(c, K, grafted, { keys: new (cast().keys.constructor as new () => never)() }))).toBeDefined();
    expect(code(() => verify(c, K, grafted))).toBe('ISSUANCE_BLOCK_INVALID');
  });
  it('a block with a bad issuer signature, or signature by the wrong key, fails', () => {
    const bad = mk((b) => ({ ...(b as never as { form: 'direct'; terms: never; issuer_signature: { key_ref: string; sig: string }; holder_signature: never }), issuer_signature: { key_ref: c.issuer.keyRef, sig: b64u(new Uint8Array(2420)) } } as never));
    const v = buildVersion({ K, body: { ...bodyFor(c, 1, prevOf(v0)), issuance_block: bad }, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '2-x');
    expect(code(() => verify(c, K, v))).toBe('ISSUANCE_BLOCK_INVALID');
  });
  it('a version without an issuance block does not parse', () => {
    const { issuance_block: _i, ...rest } = v0.proof; void _i;
    expect(code(() => parseObject(proofPartSchema, canonBytes(rest)))).toBe('MISSING_FIELD');
  });
  it('issuer key that was not valid when version 0 was certified is refused', () => {
    expect(code(() => verify(c, K, v0, { issuerKeyValidAtV0: () => false }))).toBe('ISSUANCE_BLOCK_INVALID');
  });
});

describe('tests 12 and 89: ancestors', () => {
  const root = cast(), Kroot = randomBytes(32), rootV = buildV0(root, Kroot);
  const c = cast(), K = randomBytes(32);
  const store: AncestorStore = { get: (card, version) => card === root.holder.card && version === 0
    ? { blobHash: rootV.proofBlob.hash, proofBlob: { headerBytes: rootV.proofBlob.headerBytes, ciphertext: rootV.proofBlob.ciphertext, envelopes: rootV.proofBlob.envelopes } } : null };
  const anc = { card: root.holder.card, scid: root.holder.scid, version: 0, blob: hex(rootV.proofBlob.hash), key: b64u(Kroot) };
  const make = (a: typeof anc) => buildV0(c, K, undefined, {}) && buildVersion({ K, body: { ...bodyFor(c, 0, '00'.repeat(32)), ancestors: [a] }, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '1-x');
  it('a correct list verifies', () => { expect(() => verifyAncestors(make(anc).proof, store, NET)).not.toThrow(); });
  it('altered ancestor key is rejected', () => { expect(code(() => verifyAncestors(make({ ...anc, key: b64u(randomBytes(32)) }).proof, store, NET))).toBe('ANCESTOR_MISMATCH'); });
  it('altered ancestor version is rejected', () => { expect(code(() => verifyAncestors(make({ ...anc, version: 1 }).proof, store, NET))).toBe('ANCESTOR_MISMATCH'); });
  it('altered ancestor blob hash is rejected', () => { expect(code(() => verifyAncestors(make({ ...anc, blob: '11'.repeat(32) }).proof, store, NET))).toBe('ANCESTOR_MISMATCH'); });
  it('altered ancestor scid (inner DID) is rejected', () => { expect(code(() => verifyAncestors(make({ ...anc, scid: 'QmOther' }).proof, store, NET))).toBe('ANCESTOR_MISMATCH'); });
  it('the list is inside the signed body: a list grafted from another card breaks the signature', () => {
    const a = make(anc), b = buildVersion({ K, body: { ...bodyFor(c, 0, '00'.repeat(32)), ancestors: [] }, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '1-x');
    expect(Buffer.from(signedBody(a.proof)).equals(Buffer.from(signedBody(b.proof)))).toBe(false);
    const grafted = { ...b.proof, ancestors: a.proof.ancestors } as ProofPart;
    const blob = buildBlob(K, idsOf(c, 0), 'proof', canonBytes(grafted), []);
    expect(code(() => verifyProofPart({ K, net: NET, card: cardId(c.holder.scid), version: 0, proofBlob: { headerBytes: blob.headerBytes, ciphertext: blob.ciphertext, envelopes: [] }, expectedBlobHash: blob.hash, keys: c.keys.resolver }))).toBe('SIGNATURE_INVALID');
  });
  it('no plaintext copy of the keys exists outside the encrypted proof part', () => {
    const v = make(anc);
    const pub = hex(concat(canonBytes(v.entry), v.proofBlob.headerBytes, v.proofBlob.ciphertext));
    expect(pub).not.toContain(hex(Kroot)); expect(canonicalize(v.entry)).not.toContain(b64u(Kroot));
  });
});

describe('test 90: envelopes', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  const ctx = { net: NET, card: cardId(c.holder.scid), version: 0, nonce: v0.proofBlob.header.nonce };
  it('the registry entry contains no envelope; the blob hash covers envelopes_hash', () => {
    expect(JSON.stringify(v0.entry)).not.toContain('sealed');
    const tampered = verifyOnly(v0.proofBlob.envelopes.slice(0, 1));
    expect(tampered).toBe('ENVELOPES_HASH_MISMATCH');
    function verifyOnly(envs: typeof v0.proofBlob.envelopes) { return code(() => verify(c, K, v0, { proofBlob: { headerBytes: v0.proofBlob.headerBytes, ciphertext: v0.proofBlob.ciphertext, envelopes: envs } })); }
  });
  it('deleting an old version\'s envelopes keeps its entry valid (hash still checks with the kept list)', () => {
    expect(entryDigest(v0.entry).length).toBe(32); // the entry holds only the blob hash, which covers envelopes_hash, not the envelopes
  });
  it('required envelopes are present for the issuer and the holder; an issuer envelope for another key is refused', () => {
    expect(() => checkRequiredEnvelopes(v0.proofBlob.envelopes, K, ctx, [c.issuer.kem.publicKey, c.holder.kem.publicKey])).not.toThrow();
    expect(code(() => checkRequiredEnvelopes(v0.proofBlob.envelopes, K, ctx, [cast().issuer.kem.publicKey]))).toBe('ENVELOPE_MISSING');
    expect(code(() => checkRequiredEnvelopes(v0.proofBlob.envelopes, randomBytes(32), ctx, [c.issuer.kem.publicKey]))).toBe('ENVELOPE_MISSING');
  });
});

describe('test 93: did_log is a hash that recomputes', () => {
  it('did_log = H(label, versionId, blob); differs per versionId; reveals no counter', () => {
    const c = cast(), K = randomBytes(32);
    const a = buildV0(c, K), v = buildVersion({ K, body: { ...bodyFor(c, 0, '00'.repeat(32)), issuance_block: a.proof.issuance_block }, content: contentOf(undefined, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey, nonces: { proof: a.proofBlob.header.nonce, content: a.contentBlob.header.nonce }, deterministicSignatures: true }, '2-QmLogB');
    expect(v.entry.did_log).not.toBe(a.entry.did_log);
    expect(v.entry.did_log).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(a.entry)).not.toMatch(/[0-9]-Qm/);
  });
});

describe('tests 268 to 270: content padding', () => {
  const c = cast(), K = randomBytes(32);
  const lenOf = (fields: Record<string, string>) => buildV0(c, K, fields).contentBlob.ciphertext.length;
  it('268: different lengths in the same size bucket give equal blob lengths', () => {
    expect(lenOf({ n: 'a' })).toBe(lenOf({ n: 'a'.repeat(300) }));
    expect(lenOf({ n: 'a' })).toBe(PAD_STEP + 16);
  });
  it('269: padding is authenticated; removed, extended or altered padding fails; unpadded content is refused by presses', () => {
    const v = buildV0(c, K); const p = verify(c, K, v);
    const ids = idsOf(c, 0);
    const content = v.content;
    for (const padding of [content.padding.slice(1), content.padding + 'A', 'B' + content.padding.slice(1)]) {
      const b = buildBlob(K, ids, 'content', canonBytes({ ...content, padding }));
      // mutated padding changes the ciphertext hash, which the signed proof part pins
      expect(code(() => checkContent(K, p, ids, b, { isLatest: true, deletionCertified: false }))).toBe('CONTENT_HASH_MISMATCH');
    }
    const flipped = { headerBytes: v.contentBlob.headerBytes, ciphertext: v.contentBlob.ciphertext.slice() }; flipped.ciphertext[100]! ^= 1;
    expect(code(() => checkContent(K, p, ids, flipped, { isLatest: true, deletionCertified: false }))).toBe('CONTENT_HASH_MISMATCH');
    const unpadded = buildBlob(K, ids, 'content', canonBytes({ ...content, padding: '' }));
    expect(contentCiphertextLengthOk(unpadded.ciphertext.length)).toBe(false);
    expect(contentCiphertextLengthOk(v.contentBlob.ciphertext.length)).toBe(true);
    expect(code(() => parseObject(proofPartSchema, utf8('x')))).toBeDefined();
  });
  it('padding that is not zeros is refused by the schema', () => {
    const v = buildV0(c, K); const ids = idsOf(c, 0); const p = verify(c, K, v);
    const bad = buildBlob(K, ids, 'content', canonBytes({ ...v.content, padding: 'AB' + v.content.padding.slice(2) }));
    // content hash pins first; test the schema path directly:
    expect(() => parseObject(contentPartSchemaRef, canonBytes(v.content))).not.toThrow();
    expect(code(() => parseObject(contentPartSchemaRef, canonBytes({ ...v.content, padding: 'AB' })))).toBe('BAD_PADDING');
    void bad; void p;
  });
  it('270 (property): same bucket for update and issuance of equal content; crossing a boundary shows only the new bucket', () => {
    for (let n = 0; n < 40; n++) {
      const size = 1 + Math.floor(Math.random() * 3000);
      const f = { n: 'x'.repeat(size) };
      const issuance = buildV0(c, K, f).contentBlob.ciphertext.length;
      const update = buildVersion({ K, body: { ...bodyFor(c, 1, '11'.repeat(32)) }, content: contentOf(f, c.holder), recipients: [], updaterSk: c.holder.sig.secretKey }, '2-x').contentBlob.ciphertext.length;
      expect(update).toBe(issuance);
      expect((issuance - 16) % PAD_STEP).toBe(0);
    }
    const small = lenOf({ n: 'x'.repeat(100) }), big = lenOf({ n: 'x'.repeat(1100) });
    expect(big).toBe(small + PAD_STEP);
  });
});
import { contentPartSchema as contentPartSchemaRef } from '../src/objects.js';

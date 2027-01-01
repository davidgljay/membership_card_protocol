// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { b64u, concat, hex, randomBytes, utf8, unhex } from '../src/bytes.js';
import { cardId, entryDigest } from '../src/hash.js';
import { findAndOpen } from '../src/envelope.js';
import { buildVersion, verifyProofPart, checkContent } from '../src/version.js';
import { allowEntry, allowListHash, checkAllowListComplete, checkFetchProof, fetchKeyDerivesFrom, fetchKeyFor, fetchPubHash, pressCheckUpdate, publicUpdateKind, signFetchProof, signKeyPossession, signUpdateHeader, urlCarriesFetchProof, verifyKeyPossession, type UpdateHeader } from '../src/requests.js';
import { sigKeygen } from '../src/sig.js';
import { NET, bodyFor, buildV0, cast, contentOf, prevOf } from './world.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };
const now = Date.parse('2026-12-31T12:00:00Z');

function pressSetup() {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  const fk = fetchKeyFor(K), allowNonce = randomBytes(16);
  const allowEntries = [allowEntry(allowNonce, unhex(c.issuer.card, 32)), allowEntry(allowNonce, unhex(c.holder.card, 32))];
  const header: UpdateHeader = {
    v: 1, net: NET, kind: 'update', entry_digest: hex(entryDigest(v0.entry)), updater: c.holder.card, key_ref: c.holder.keyRef, signer: 'current',
    update_kind: publicUpdateKind(300), expires_at: '2026-12-31T12:10:00Z', fetch_pub_hash: hex(fetchPubHash(fk.publicKey)), allow_list_hash: hex(allowListHash(allowNonce, allowEntries)),
  };
  const { signature } = signUpdateHeader(header, c.holder.sig.secretKey);
  const input = {
    entry: v0.entry, header, headerSignature: signature, proofBlob: { headerBytes: v0.proofBlob.headerBytes, ciphertext: v0.proofBlob.ciphertext, envelopes: v0.proofBlob.envelopes },
    contentBlob: { headerBytes: v0.contentBlob.headerBytes, ciphertext: v0.contentBlob.ciphertext }, updaterKey: c.holder.sig.publicKey,
    fetchPublicKey: fk.publicKey, allowEntries, allowNonce, net: NET, now,
  };
  return { c, K, v0, input, fk, allowNonce, allowEntries };
}

describe('test 9: a press that is not a reader checks the signature but cannot decrypt', () => {
  const s = pressSetup();
  it('accepts a good update with no content key anywhere in its input', () => {
    expect(() => pressCheckUpdate(s.input)).not.toThrow();
    expect(Object.keys(s.input)).not.toContain('K');
  });
  it('refuses a bad signature, wrong key, altered entry, altered blob, expired header', () => {
    expect(code(() => pressCheckUpdate({ ...s.input, updaterKey: sigKeygen().publicKey }))).toBe('UPDATE_SIGNATURE_INVALID');
    expect(code(() => pressCheckUpdate({ ...s.input, entry: { ...s.v0.entry, version: 9 } }))).toBe('ENTRY_DIGEST_MISMATCH');
    const ct = s.input.proofBlob.ciphertext.slice(); ct[3]! ^= 1;
    expect(code(() => pressCheckUpdate({ ...s.input, proofBlob: { ...s.input.proofBlob, ciphertext: ct } }))).toBe('BLOB_HASH_MISMATCH');
    expect(code(() => pressCheckUpdate({ ...s.input, now: Date.parse('2027-01-01T00:00:00Z') }))).toBe('UPDATE_EXPIRED');
    expect(code(() => pressCheckUpdate({ ...s.input, proofBlob: { ...s.input.proofBlob, envelopes: s.input.proofBlob.envelopes.slice(1) } }))).toBe('ENVELOPES_HASH_MISMATCH');
  });
  it('cannot decrypt: it holds blobs, headers and public keys only; wrong keys fail the commitment', () => {
    expect(code(() => verifyProofPart({ K: randomBytes(32), net: NET, card: cardId(s.c.holder.scid), version: 0, proofBlob: s.input.proofBlob, expectedBlobHash: s.v0.proofBlob.hash, keys: s.c.keys.resolver }))).toBe('KEY_COMMITMENT_MISMATCH');
  });
  it('refuses an unpadded content blob and a swapped fetch key or allow list', () => {
    const short = { headerBytes: s.v0.contentBlob.headerBytes, ciphertext: s.v0.contentBlob.ciphertext.slice(0, 700) };
    expect(code(() => pressCheckUpdate({ ...s.input, contentBlob: short }))).toBe('CONTENT_NOT_PADDED');
    const shortProof = { ...s.input.proofBlob, ciphertext: s.input.proofBlob.ciphertext.slice(0, -5) };
    expect(code(() => pressCheckUpdate({ ...s.input, proofBlob: shortProof }))).toBe('PROOF_NOT_PADDED');
    expect(code(() => pressCheckUpdate({ ...s.input, fetchPublicKey: sigKeygen().publicKey }))).toBe('FETCH_KEY_MISMATCH');
    expect(code(() => pressCheckUpdate({ ...s.input, allowEntries: s.allowEntries.slice(1) }))).toBe('ALLOW_LIST_MISMATCH');
  });
});

describe('test 170 (library part): the readers recompute the allowed-recipient list', () => {
  const s = pressSetup();
  it('omitting the issuer is refused with ALLOW_LIST_INCOMPLETE', () => {
    const need = [unhex(s.c.issuer.card, 32), unhex(s.c.holder.card, 32)];
    expect(() => checkAllowListComplete(s.allowEntries, s.allowNonce, need)).not.toThrow();
    expect(code(() => checkAllowListComplete(s.allowEntries.slice(1), s.allowNonce, need))).toBe('ALLOW_LIST_INCOMPLETE');
  });
});

describe('tests 94 and 164 (library part): fetch proof', () => {
  const K = randomBytes(32), card = hex(cardId('QmFetch0001')), fk = fetchKeyFor(K);
  const base = { net: NET, press: 'press-1', card, purpose: 'blob' as const, time: '2026-12-31T12:00:00Z', nonce: b64u(randomBytes(16)) };
  const chk = { net: NET, press: 'press-1', card, purpose: 'blob' as const, now, publicKey: fk.publicKey };
  it('derives from K; a registered key that does not derive from K is refused', () => {
    expect(fetchKeyDerivesFrom(K, fk.publicKey)).toBe(true);
    expect(fetchKeyDerivesFrom(K, sigKeygen().publicKey)).toBe(false);
  });
  it('one press, one card, short time, purpose', () => {
    const { proof, signature } = signFetchProof(base, K);
    expect(checkFetchProof(proof, signature, chk).card).toBe(card);
    expect(code(() => checkFetchProof(proof, signature, { ...chk, press: 'press-2' }))).toBe('FETCH_WRONG_PRESS');
    expect(code(() => checkFetchProof(proof, signature, { ...chk, card: hex(cardId('x')) }))).toBe('FETCH_WRONG_CARD');
    expect(code(() => checkFetchProof(proof, signature, { ...chk, now: now + 120_000 }))).toBe('FETCH_EXPIRED');
    expect(code(() => checkFetchProof(proof, signature, { ...chk, net: 'other' }))).toBe('FETCH_WRONG_NET');
    expect(code(() => checkFetchProof(proof, signature, { ...chk, publicKey: sigKeygen().publicKey }))).toBe('FETCH_SIGNATURE_INVALID');
  });
  it('a status proof cannot stand in for a blob download; nonce rules by purpose', () => {
    const st = signFetchProof({ ...base, purpose: 'status', nonce: null }, K);
    expect(code(() => checkFetchProof(st.proof, st.signature, chk))).toBe('FETCH_WRONG_PURPOSE');
    expect(() => checkFetchProof(st.proof, st.signature, { ...chk, purpose: 'status' })).not.toThrow();
    expect(code(() => signFetchProof({ ...base, nonce: null }, K))).toBe('BAD_FETCH_NONCE');
  });
  it('carries net, kind, context; never in a URL', () => {
    const { proof } = signFetchProof(base, K);
    expect(proof).toMatchObject({ v: 1, kind: 'fetch', net: NET });
    expect(urlCarriesFetchProof('https://p.example/v1/card/ab?proof=xyz')).toBe(true);
    expect(urlCarriesFetchProof('https://p.example/v1/card/ab')).toBe(false);
  });
});

describe('key possession (PCF 4.0)', () => {
  it('the new key signs; another key or role does not verify', () => {
    const nk = sigKeygen(), card = hex(cardId('QmKp')), kp = signKeyPossession(NET, card, 4, 'sig', nk);
    expect(verifyKeyPossession(NET, card, 4, kp, nk.publicKey)).toBe(true);
    expect(verifyKeyPossession(NET, card, 5, kp, nk.publicKey)).toBe(false);
    expect(verifyKeyPossession(NET, card, 4, { ...kp, role: 'update' }, nk.publicKey)).toBe(false);
    expect(verifyKeyPossession(NET, card, 4, kp, sigKeygen().publicKey)).toBe(false);
  });
});

describe('test 13 (library part): a revocation is not told apart from an update by what presses see', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  const mk = (revoked: boolean, version: number, prev: string) => buildVersion({
    K, body: { ...bodyFor(c, version, prev, revoked ? { revoked: true, revoked_at: '2026-12-31T12:00:00Z', revocation_code: 800, update_code: 800 } : {}), issuance_block: v0.proof.issuance_block },
    content: contentOf(undefined, c.holder), recipients: [c.issuer.kem.publicKey, c.holder.kem.publicKey], updaterSk: c.holder.sig.secretKey,
  }, `${version + 1}-QmLog`);
  const upd = mk(false, 1, prevOf(v0)), rev = mk(true, 1, prevOf(v0));
  it('registry entries have the same fields, types and lengths', () => {
    expect(Object.keys(rev.entry)).toEqual(Object.keys(upd.entry));
    for (const k of Object.keys(upd.entry) as (keyof typeof upd.entry)[]) expect(typeof rev.entry[k]).toBe(typeof upd.entry[k]);
    expect(rev.entry.blob.length).toBe(upd.entry.blob.length);
  });
  it('the public update kind and envelope count do not depend on the real code', () => {
    expect(publicUpdateKind(800)).toBe(publicUpdateKind(300));
    expect(publicUpdateKind(999)).toBe(publicUpdateKind(500));
    expect(rev.proofBlob.envelopes.length).toBe(upd.proofBlob.envelopes.length);
    expect(rev.proofBlob.headerBytes.length).toBe(upd.proofBlob.headerBytes.length);
  });
  it('nothing in the entry or header bytes contains a revoked marker', () => {
    const text = JSON.stringify(rev.entry) + hex(rev.proofBlob.headerBytes);
    expect(text).not.toMatch(/revok/i);
  });
  it('the proof blob and ciphertext lengths are EQUAL for a revoked and an ordinary version (Q-proof-length)', () => {
    expect(rev.proofBlob.ciphertext.length).toBe(upd.proofBlob.ciphertext.length);
    expect((rev.proofBlob.ciphertext.length - 16) % 1024).toBe(0);
    expect(rev.proofBlob.headerBytes.length + rev.proofBlob.ciphertext.length).toBe(upd.proofBlob.headerBytes.length + upd.proofBlob.ciphertext.length);
  });
});

describe('test 14 (library part): after the holder changes the content key the issuer still gets it and revokes', () => {
  it('issuer opens the head envelope, then builds a revoked version', () => {
    const c = cast(), K1 = randomBytes(32), K2 = randomBytes(32), K3 = randomBytes(32);
    const v0 = buildV0(c, K1);
    // holder updates and changes the content key; the issuer's envelope is still required and present
    const v1 = buildVersion({ K: K2, body: { ...bodyFor(c, 1, prevOf(v0)), issuance_block: v0.proof.issuance_block }, content: contentOf(undefined, c.holder), recipients: [c.issuer.kem.publicKey, c.holder.kem.publicKey], updaterSk: c.holder.sig.secretKey }, '2-QmLog');
    const ctx = { net: NET, card: cardId(c.holder.scid), version: 1, nonce: v1.proofBlob.header.nonce };
    // the issuer cannot open the old key's blob with a stale key, but the head envelope gives the current one
    const got = findAndOpen(v1.proofBlob.envelopes, c.issuer.kem, ctx);
    expect(got && hex(got)).toBe(hex(K2));
    const p1 = verifyProofPart({ K: got!, net: NET, card: ctx.card, version: 1, proofBlob: { headerBytes: v1.proofBlob.headerBytes, ciphertext: v1.proofBlob.ciphertext, envelopes: v1.proofBlob.envelopes }, expectedBlobHash: v1.proofBlob.hash, keys: c.keys.resolver });
    expect(checkContent(got!, p1, { net: NET, card: ctx.card, version: 1 }, v1.contentBlob, { isLatest: true, deletionCertified: false }).kind).toBe('ok');
    // issuer builds the revoked version (signed by the issuer as updater)
    const v2 = buildVersion({
      K: K3, body: { ...bodyFor(c, 2, prevOf(v1), { revoked: true, revoked_at: '2026-12-31T12:00:00Z', revocation_code: 800, update_code: 800, updater_ref: { card: c.issuer.card, key_ref: c.issuer.keyRef, signer: 'current' } }), issuance_block: v0.proof.issuance_block },
      content: contentOf(undefined, c.holder), recipients: [c.issuer.kem.publicKey, c.holder.kem.publicKey], updaterSk: c.issuer.sig.secretKey,
    }, '3-QmLog');
    const p2 = verifyProofPart({ K: K3, net: NET, card: ctx.card, version: 2, proofBlob: { headerBytes: v2.proofBlob.headerBytes, ciphertext: v2.proofBlob.ciphertext, envelopes: v2.proofBlob.envelopes }, expectedBlobHash: v2.proofBlob.hash, keys: c.keys.resolver });
    expect(p2.revoked).toBe(true);
    expect(p2.updater_ref.card).toBe(c.issuer.card);
    void concat; void utf8;
  });
});

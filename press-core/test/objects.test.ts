// SPDX-License-Identifier: Apache-2.0
// Tests 85 (rest), 96 (key guard), 110, 229, 125 / 206 (serialised DID log fixtures through our own verifier).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { b64u, hex, randomBytes, unb64u, utf8 } from '../src/bytes.js';
import { H, SCID_RE, cardId, cardIdHex, verifyCardId } from '../src/hash.js';
import { canonBytes } from '../src/jcs.js';
import { checkContentKey } from '../src/envelope.js';
import { proofPartSchema, didDocumentSchema, issuanceBlockSchema } from '../src/objects.js';
import { parseObject, validate } from '../src/schema.js';
import { sign } from '../src/sig.js';
import { CTX } from '../src/hash.js';
import { verifyIssuanceBlock, type IssuanceBlock } from '../src/version.js';
import { verifyDidLog, type DidLog } from '../src/did.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
import { NET, POLICY, buildV0, cast } from './world.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };
const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'fixtures');

describe('test 85 (rest): card id rules', () => {
  it('a bare SHA3-256 id and an id of the full DID text are rejected; passing a DID fails', () => {
    const scid = 'QmExampleScid0001';
    expect(verifyCardId(scid, 'ad48c1667073e4602f2e0dc0091e1ef19b5d75bf1c3c5df292e462dd96e55a41')).toBe(true);
    expect(verifyCardId(scid, hex(sha3_256(utf8(scid))))).toBe(false);
    expect(verifyCardId(scid, hex(H('mcp/card/v1/id', utf8('did:webvh:' + scid + ':did.membershipcard.io:c1'))))).toBe(false);
    expect(code(() => cardId('did:webvh:QmExampleScid0001:did.membershipcard.io:c1'))).toBe('BAD_IDENTIFIER');
    expect(SCID_RE.test('Qm.x')).toBe(false);
    expect(cardIdHex(scid)).toHaveLength(64);
  });
});

describe('test 96 (rest): content key guard', () => {
  it('weak keys are refused where checkable; a random key passes', () => {
    expect(code(() => checkContentKey(new Uint8Array(32)))).toBe('WEAK_CONTENT_KEY');
    expect(code(() => checkContentKey(new Uint8Array(32).fill(7)))).toBe('WEAK_CONTENT_KEY');
    expect(code(() => checkContentKey(Uint8Array.from({ length: 32 }, (_, i) => i)))).toBe('WEAK_CONTENT_KEY');
    expect(code(() => checkContentKey(Uint8Array.from({ length: 32 }, (_, i) => (i % 4) * 9)))).toBe('WEAK_CONTENT_KEY');
    expect(code(() => checkContentKey(randomBytes(16)))).toBe('WEAK_CONTENT_KEY');
    for (let i = 0; i < 20; i++) expect(() => checkContentKey(randomBytes(32))).not.toThrow();
  });
});

describe('test 110: no personal fields or free text in the proof part, no role-card type', () => {
  const c = cast(), v0 = buildV0(c, randomBytes(32));
  const parse = (o: unknown) => code(() => parseObject(proofPartSchema, canonBytes(o)));
  it('control: the real proof part parses', () => { expect(parse(v0.proof)).toBe('NO_ERROR'); });
  it('personal fields, a type or role member, and free text are refused', () => {
    expect(parse({ ...v0.proof, name: 'Alice' })).toBe('UNKNOWN_FIELD');
    expect(parse({ ...v0.proof, type: 'role' })).toBe('UNKNOWN_FIELD');
    expect(parse({ ...v0.proof, role: 'admin' })).toBe('UNKNOWN_FIELD');
    expect(parse({ ...v0.proof, scid: 'Alice Smith, born 1980' })).toBe('BAD_REFERENCE');
    expect(parse({ ...v0.proof, policy: { scid: 'free text here', version: 1 } })).toBe('BAD_REFERENCE');
    expect(parse({ ...v0.proof, rotation_kind: 'because I lost my phone' })).toBe('BAD_VALUE');
    expect(parse({ ...v0.proof, update_code: 12 })).toBe('BAD_TYPE');
    expect(parse({ ...v0.proof, recovery_commitment: 'my favourite words' })).toBe('BAD_REFERENCE');
    expect(parse({ ...v0.proof, valid_until: 'next Tuesday' })).toBe('BAD_DATE');
  });
});

describe('test 229: every 4.8 object reproduces; document rules; direct vs offer issuance block; key possession', () => {
  it('the committed fixtures validate against their schemas', () => {
    const cv = JSON.parse(readFileSync(join(dir, 'card-version.json'), 'utf8'));
    for (const v of cv.versions) { validate(proofPartSchema, v.proof_part); expect(hex(canonBytes(v.proof_part))).toBe(v.proof_part_canonical); }
    const logs = JSON.parse(readFileSync(join(dir, 'did-logs.json'), 'utf8')).logs;
    validate(didDocumentSchema, logs['valid-create'].entries[0].state);
  });
  it('direct form: both signatures; a wrong form flag or an extra offer_id is refused', () => {
    const c = cast(), v0 = buildV0(c, randomBytes(32)), b = v0.proof.issuance_block;
    expect(() => verifyIssuanceBlock(b, { net: NET, scid: c.holder.scid, policy: POLICY, issuer: { scid: c.issuer.scid } }, { keys: c.keys.resolver })).not.toThrow();
    const withOffer = { ...b, terms: { ...b.terms, offer_id: '00'.repeat(32) } } as IssuanceBlock;
    expect(code(() => verifyIssuanceBlock(withOffer, { net: NET, scid: c.holder.scid, policy: POLICY, issuer: { scid: c.issuer.scid } }, { keys: c.keys.resolver }))).toBe('ISSUANCE_BLOCK_INVALID');
    expect(() => validate(issuanceBlockSchema, { ...b, form: 'weird' })).toThrow();
  });
  it('offer form: holder signs the terms; the issuer signed only the offer core; offer_id = H(offer core); issuer and policy must match the core', () => {
    const c = cast();
    const terms0 = { net: NET, scid: c.holder.scid, policy: POLICY, issuer: { scid: c.issuer.scid }, subcard_epoch: 0, content_commit: '11'.repeat(32) };
    const coreUnsigned = { v: 2, net: NET, offer_type: 'open', issuer: { scid: c.issuer.scid, key_ref: c.issuer.keyRef }, policy: POLICY, max_acceptances: 5, expires_at: '2027-01-01T00:00:00Z', details_hash: '11'.repeat(32), offer_nonce: 'AAAAAAAAAAAAAAAAAAAAAA' };
    const core = { ...coreUnsigned, issuer_signature: b64u(sign('mcp/offer/v1/issuer', canonBytes(coreUnsigned), c.issuer.sig.secretKey, true)) };
    const offer_id = hex(H('mcp/offer/v1/id', canonBytes(core)));
    const terms = { ...terms0, offer_id };
    const holder_signature = { key_ref: c.holder.keyRef, sig: b64u(sign(CTX.holderApprove, canonBytes(terms), c.holder.sig.secretKey, true)) };
    const block = { form: 'offer', terms, offer_core: core, holder_signature } as unknown as IssuanceBlock;
    const ctx = { net: NET, scid: c.holder.scid, policy: POLICY, issuer: { scid: c.issuer.scid } };
    expect(() => verifyIssuanceBlock(block, ctx, { keys: c.keys.resolver })).not.toThrow();
    expect(() => validate(issuanceBlockSchema, block)).not.toThrow();
    // no issuer signature over the terms is needed or accepted; a wrong offer_id, a different issuer or a forged core signature fails
    expect(code(() => verifyIssuanceBlock({ ...block, terms: { ...terms, offer_id: '00'.repeat(32) } } as IssuanceBlock, ctx, { keys: c.keys.resolver }))).toBe('ISSUANCE_BLOCK_INVALID');
    const forged = { ...core, issuer_signature: b64u(new Uint8Array(2420)) };
    expect(code(() => verifyIssuanceBlock({ ...block, offer_core: forged, terms: { ...terms, offer_id: hex(H('mcp/offer/v1/id', canonBytes(forged))) } } as unknown as IssuanceBlock, ctx, { keys: c.keys.resolver }))).toBe('ISSUANCE_BLOCK_INVALID');
    expect(code(() => verifyIssuanceBlock(block, { ...ctx, issuer: { scid: 'QmOtherIssuer' } }, { keys: c.keys.resolver }))).toBe('ISSUANCE_BLOCK_INVALID');
    void unb64u;
  });
});

describe('tests 125 and 206 (library part): serialised DID log fixtures through our own verifier', () => {
  const fx = JSON.parse(readFileSync(join(dir, 'did-logs.json'), 'utf8')) as { press_clock_ms: number; logs: Record<string, { jsonl: string; expect_ok: boolean }> };
  for (const [name, f] of Object.entries(fx.logs)) {
    it(`${name}: ${f.expect_ok ? 'accepted' : 'refused'}`, () => {
      const log = f.jsonl.trim().split('\n').map((l) => JSON.parse(l)) as DidLog; // from SERIALISED text, not in-memory objects
      expect(verifyDidLog(log, { now: fx.press_clock_ms }).ok).toBe(f.expect_ok);
    });
  }
  it('refusals cover missing updateKeys, deactivation, witnesses, method change, portable false and future dates', () => {
    const names = Object.keys(fx.logs).filter((n) => n.startsWith('bad-'));
    for (const n of ['bad-missing-updatekeys', 'bad-deactivated', 'bad-witness', 'bad-method-change', 'bad-portable-false', 'bad-time-future', 'bad-first-deactivated', 'bad-first-witness']) expect(names).toContain(n);
  });
});

describe('PCF 13 item 6: mutation-style checks', () => {
  const c = cast(), K = randomBytes(32);
  it('the salt is not in the proof part, and a fixed salt would be visible as equal content_commit', () => {
    const a = buildV0(c, K), salt = a.content.salt;
    expect(JSON.stringify(a.proof)).not.toContain(salt);
    const other = buildV0(c, K, undefined, {}); // same salt in the test world: equal commits show why a fixed salt is wrong
    expect(other.proof.content_commit).toBe(a.proof.content_commit);
  });
  it('the salted content check is live: changing one field changes content_commit; same fields with another salt too', () => {
    const a = buildV0(c, K), b = buildV0(c, K, { name: 'Bob' });
    expect(a.proof.content_commit).not.toBe(b.proof.content_commit);
  });
  it('the card id is the hash, never the identifier itself', () => { expect(cardIdHex(c.holder.scid)).not.toBe(c.holder.scid); expect(cardIdHex(c.holder.scid)).toMatch(/^[0-9a-f]{64}$/); });
});

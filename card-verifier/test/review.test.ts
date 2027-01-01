// SPDX-License-Identifier: Apache-2.0
// Code review findings (security-review-code.md): M10 and the mutations that survived the existing suites.
import { describe, it, expect } from 'vitest';
import { scene } from './harness.js';
import { CardKeyResolver } from '../src/index.js';

describe('M10: registry reads are checked against their certificates and the card asked for', () => {
  it('a head that belongs to another card is refused', async () => {
    const s = await scene(); const a = await s.member('Alice', 61), b = await s.member('Bob', 62); s.keys.set(a, a.K);
    const headB = (await s.registry.status({ cards: [{ card: b.p.card }] }) as { ok: true; results: { head: unknown }[] }).results[0]!.head;
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.card === a.p.card ? { ...x, head: headB as never } : x));
    const r = await s.verifier.verifyCard(a.p.card);
    expect([r.result, r.reason]).toEqual(['invalid', 'HEAD_CARD_MISMATCH']);
  });
  it('an entry list whose certificate does not fit its entry, or whose versions are out of order, is refused', async () => {
    const s = await scene(); const a = await s.member('Alice', 61); s.keys.set(a, a.K);
    const b = await s.member('Bob', 62);
    const other = await s.registry.entries(b.p.card, 0);
    s.registry.mutateEntries = (obj, es) => (obj === a.p.card ? es.map((e) => ({ ...e, certificate: other[0]!.certificate })) : es);
    const r = await s.verifier.verifyCard(a.p.card);
    expect([r.result, r.reason]).toEqual(['invalid', 'REGISTRY_ENTRY_INVALID']);
    s.registry.mutateEntries = (obj, es) => (obj === a.p.card ? [{ ...other[0]! }, ...es] : es);
    expect((await s.verifier.verifyCard(a.p.card)).result).toBe('invalid');
  });
});

describe('mutations that survived (security-review-code.md section 5)', () => {
  it('HEAD_BLOB_MISMATCH: an older genuine version served under a newer head', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    await s.w.advance(1000); expect((await s.w.submit(m, { fields: { name: 'A2' }, authors: { name: m.p.card } })).ok).toBe(true);
    const old = { getDidLog: s.blobs.getDidLog.bind(s.blobs), getBlob: (req: { card: string; version?: number; proof: never }) => s.blobs.getBlob({ ...req, version: 0 }) };
    const r = await s.verifierWithBlobs(old as never).verifyCard(m.p.card);
    expect([r.result, r.reason]).toEqual(['invalid', 'HEAD_BLOB_MISMATCH']);
  });
  it('CardKeyResolver: a head with a bad certificate gives null', async () => {
    const s = await scene(); const m = await s.member('Alice', 61);
    const kr = new CardKeyResolver(s.cfg, { registry: s.registry, blobs: s.blobs });
    expect(await kr.signingKey(m.p.card, undefined, { scid: m.p.scid })).toEqual(m.p.sig.publicKey);
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.head ? { ...x, head: { ...x.head, certificate: { ...x.head.certificate, entry_digest: '00'.repeat(32) } } } : x));
    expect(await kr.signingKey(m.p.card, undefined, { scid: m.p.scid })).toBeNull();
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.head ? { ...x, head: { ...x.head, attestation: { ...x.head.attestation, signature: 'AAAA' } } } : x));
    expect(await kr.signingKey(m.p.card, undefined, { scid: m.p.scid })).toBeNull();
  });
});

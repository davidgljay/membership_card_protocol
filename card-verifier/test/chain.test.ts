// SPDX-License-Identifier: Apache-2.0
// Matrix rows (package ver): 213, 214, 215, 233, 250, 251, 252 and the chain half of 10: revocation and freeze of a card above, dated by version 0 certificate times.
import { describe, it, expect } from 'vitest';
import { scene, subIssuer } from './harness.js';

describe('chain validity with revocation dates (card_validation Stage 4, PCF 7.1 table)', () => {
  it('213: a member certified before the issuer\'s date stays valid however often it is updated; a card certified on or after it is ISSUED_AFTER_ISSUER_REVOKED', async () => {
    const s = await scene(); const { S, member } = await subIssuer(s);
    await s.w.advance(2000);
    const a = await member('Early', 80); s.keys.set(a, a.K);
    await s.w.advance(2000);
    const dateD = s.w.now;
    await s.w.advance(2000);
    const b = await member('Late', 81); s.keys.set(b, b.K);
    expect((await s.verifier.verifyCard(a.p.card)).result).toBe('valid');
    // the root (the card above) revokes S, dated D, between the two members
    expect((await s.w.submit(S, { updater: s.w.issuer.p, revoke: { at: dateD } })).ok).toBe(true);
    await s.w.advance(2000);
    const ra = await s.verifier.verifyCard(a.p.card);
    expect([ra.result, ra.reason]).toEqual(['valid', undefined]);
    expect(ra.chain.find((c) => c.card === S.p.card)?.revoked?.code).toBe(801);
    await s.w.advance(2000);
    expect((await s.w.submit(a, { fields: { name: 'A2' }, authors: { name: a.p.card } })).ok).toBe(true);   // updated later by its holder
    expect((await s.verifier.verifyCard(a.p.card)).result).toBe('valid');
    const rb = await s.verifier.verifyCard(b.p.card);
    expect([rb.result, rb.reason]).toEqual(['invalid', 'ISSUED_AFTER_ISSUER_REVOKED']);
  });

  it('214: while the issuer is frozen existing members are valid (a note), a card certified after the freeze is revocation_pending, and after a dated revocation it is invalid', async () => {
    const s = await scene(); const { S, member } = await subIssuer(s);
    await s.w.advance(2000);
    const before = await member('Before', 80); s.keys.set(before, before.K);
    await s.w.advance(2000);
    expect((await s.press.revocationOrder(s.w.freezeOrder(S, s.w.issuer))).ok).toBe(true);
    const frozenSince = s.w.now;
    await s.w.advance(2000);
    const after = await member('After', 81); s.keys.set(after, after.K);
    const rb = await s.verifier.verifyCard(before.p.card);
    expect(rb.result).toBe('valid'); expect(rb.notes).toContain('ANCESTOR_FROZEN_NOTE');
    const ra = await s.verifier.verifyCard(after.p.card);
    expect([ra.result, ra.reason]).toEqual(['revocation_pending', 'ISSUER_FROZEN_BEFORE_ISSUE']);
    await s.w.advance(2000);
    expect((await s.w.submit(S, { updater: s.w.issuer.p, revoke: { at: frozenSince } })).ok).toBe(true);
    expect((await s.verifier.verifyCard(before.p.card)).result).toBe('valid');
    const rc = await s.verifier.verifyCard(after.p.card);
    expect([rc.result, rc.reason]).toEqual(['invalid', 'ISSUED_AFTER_ISSUER_REVOKED']);
  });

  it('215, 251: a version signed by an issuer on or after her date is chain_unconfirmed; the holder\'s own later update does not clear it; a permitted party re-signing does', async () => {
    const s = await scene(); const { S, member } = await subIssuer(s);
    await s.w.advance(2000);
    const m = await member('Edited', 80); s.keys.set(m, m.K);
    const t0 = s.w.now;
    await s.w.advance(4000);
    expect((await s.w.submit(m, { updater: S.p, notes: [{ id: 'n1', author: S.p.card, text: 'edit by the issuer' }] })).ok).toBe(true);
    await s.w.advance(4000);
    expect((await s.w.submit(S, { updater: s.w.issuer.p, revoke: { at: t0 + 1000 } })).ok).toBe(true);   // backdated by the date-setting party
    await s.w.advance(2000);
    const r1 = await s.verifier.verifyCard(m.p.card);
    expect([r1.result, r1.reason]).toEqual(['chain_unconfirmed', 'EDIT_BY_REVOKED_ISSUER']);
    expect(r1.revoked).toBeUndefined();
    await s.w.advance(2000);
    expect((await s.w.submit(m, { fields: { name: 'by holder' }, authors: { name: m.p.card } })).ok).toBe(true);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('chain_unconfirmed');       // 251: the holder does not clear it
    await s.w.advance(2000);
    const fix = await s.w.submit(m, { updater: s.w.issuer.p, notes: [{ id: 'n2', author: s.w.issuer.p.card, text: 're-signed' }] });
    expect(fix.ok).toBe(true);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');                   // 251: a permitted party re-signing does
  });

  it('250: the governing date of a corrected revocation is the corrected one (the recovery key of the date-setting party); valid again when it moves after the member\'s issue', async () => {
    const s = await scene(); const { S, member } = await subIssuer(s);
    await s.w.advance(2000);
    const m = await member('Corrected', 80); s.keys.set(m, m.K);
    const t0 = s.w.now; await s.w.advance(4000);
    expect((await s.w.submit(S, { updater: s.w.issuer.p, revoke: { at: t0 - 1000 } })).ok).toBe(true);   // backdated before the member: invalid
    await s.w.advance(2000);
    const r1 = await s.verifier.verifyCard(m.p.card);
    expect([r1.result, r1.reason]).toEqual(['invalid', 'ISSUED_AFTER_ISSUER_REVOKED']);
    const rec = s.w.issuer.p.recovery.signing;
    const fix = await s.w.submit(S, { updater: s.w.issuer.p, keepRevoked: true, revokedAt: s.w.now, recoverySigner: rec.publicKey, signSecret: rec.secretKey, updaterKeyRef: s.w.issuer.p.log[s.w.issuer.p.log.length - 1]!.versionId });
    expect(fix.ok).toBe(true);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
  });

  it('252: a retired root: members certified before the date are valid and not CHAIN_NOT_TRUSTED, members certified on or after it are ISSUED_AFTER_ISSUER_REVOKED', async () => {
    const s = await scene();
    await s.w.advance(2000);
    const a = await s.member('Early', 90); s.keys.set(a, a.K);
    await s.w.advance(2000);
    const date = new Date(s.w.now).toISOString().replace(/\.\d{3}Z$/, 'Z');
    await s.w.advance(2000);
    const b = await s.member('Late', 91); s.keys.set(b, b.K);
    const v = s.verifierWith({ trustedRoots: [], retiredRoots: [{ card: s.w.issuer.p.card, effective_date: date }] });
    const ra = await v.verifyCard(a.p.card);
    expect([ra.result, ra.reason]).toEqual(['valid', undefined]);
    const rb = await v.verifyCard(b.p.card);
    expect([rb.result, rb.reason]).toEqual(['invalid', 'ISSUED_AFTER_ISSUER_REVOKED']);
    // and a root that is neither trusted nor retired is CHAIN_NOT_TRUSTED
    const none = s.verifierWith({ trustedRoots: [] });
    expect((await none.verifyCard(a.p.card)).reason).toBe('CHAIN_NOT_TRUSTED');
  });

  it('233: the issuer\'s key is dated from the issuer\'s registry entries, not from the DID log: a key whose log version began after version 0 was certified fails', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
    // the issuer's entry that carries log version 1 is dated after the member's version 0
    s.registry.mutateEntries = (obj, es) => (obj === s.w.issuer.p.card ? es.map((e) => ({ ...e, certificate: { ...e.certificate, time: '2099-01-01T00:00:00Z' } })) : es);
    const r = await s.verifier.verifyCard(m.p.card);
    expect([r.result, r.reason]).toEqual(['invalid', 'ISSUANCE_BLOCK_INVALID']);
  });
});

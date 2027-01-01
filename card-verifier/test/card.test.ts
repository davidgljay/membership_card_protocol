// SPDX-License-Identifier: Apache-2.0
// Matrix rows (package ver): 7, 10, 11, 26, 37, 114, 192, 205, 233 and the card half of 107 and 146. Registry and blobs come from the press-service Node adapter in process.
import { describe, it, expect } from 'vitest';
import { b64u, randomBytes, POLICY_FIELD, NO_EXPIRY } from '../../press-core/src/index.js';
import { scene, policyDoc } from './harness.js';
import { MemorySeen } from '../src/index.js';

describe('M2 (provisional owner-delegate decision 2): a card past its valid_until is `expired`, never `valid`', () => {
  it('valid before the date, `expired` after it with reason CARD_EXPIRED; a statement made before the date was still good', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }, { validUntil: s.w.now + 3_600_000 }); s.keys.set(m, m.K);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
    const before = s.w.now + 1000;
    await s.w.advance(2 * 3_600_000);
    const r = await s.verifier.verifyCard(m.p.card, { statementTime: before });
    expect([r.result, r.reason, r.was_valid_at]).toEqual(['expired', 'CARD_EXPIRED', true]);
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: s.w.now })).was_valid_at).toBe(false);
    // a revocation still wins over the date
    const rv = await s.w.submit(m, { updater: s.w.issuer.p, revoke: {}, validUntil: s.w.now - 3_600_000 }); expect(rv.ok).toBe(true);
    s.keys.set(m, m.K);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('revoked');
  });
});

describe('R3 (code review 5): a holder\'s revocation does not erase her card\'s expiry', () => {
  it('a statement signed after the expiry stays "not valid" once the holder revokes without repeating valid_until; one before it stays good', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }, { validUntil: s.w.now + 3_600_000 }); s.keys.set(m, m.K);
    const before = s.w.now + 1000;
    await s.w.advance(2 * 3_600_000);
    const after = s.w.now - 1_800_000;                                    // 30 minutes after the expiry, before the revocation
    const rv = await s.w.submit(m, { updater: m.p, revoke: {} }); expect(rv.ok).toBe(true);
    s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card, { statementTime: after });
    expect([r.result, r.was_valid_at]).toEqual(['revoked', false]);
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: before })).was_valid_at).toBe(true);
  });
});

describe('G7, J6 (code reviews 6 and 7): a revocation with a NEW content key does not erase the expiry, and does not turn "no expiry" into "unknown"', () => {
  it('the press refuses a revocation with a new key that leaves the date out, so the verifier is never given one; with the earlier date it keeps a statement before it good and one after it not', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }, { validUntil: s.w.now + 3_600_000 }); s.keys.set(m, m.K);
    const until = s.w.now + 3_600_000, before = s.w.now + 1000;
    await s.w.advance(2 * 3_600_000);
    const after = s.w.now - 1_800_000;
    expect((await s.w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32) })).ok).toBe(false);
    const rv = await s.w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: until }); expect(rv.ok).toBe(true);
    s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card, { statementTime: after });
    expect([r.result, r.was_valid_at]).toEqual(['revoked', false]);
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: before })).was_valid_at).toBe(true);
  });
  it('J6: a card that never had an expiry, revoked with a new key and the date NO_EXPIRY: a statement signed before the revocation stays good (it is not "unknown")', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }); s.keys.set(m, m.K);
    await s.w.advance(1000); const stmt = s.w.now; await s.w.advance(1000);
    expect((await s.w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: Date.parse(NO_EXPIRY) })).ok).toBe(true);
    s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card, { statementTime: stmt });
    expect([r.result, r.was_valid_at]).toEqual(['revoked', true]);
  });
});

describe('K4 (code review 8, W118): an edit after a revocation cannot make earlier statements invalid', () => {
  it('the newest version (an edit after the revocation) leaves the date out: the date of the revoked version counts, so a statement before the date stays good and one after it does not', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }, { validUntil: s.w.now + 3_600_000 }); s.keys.set(m, m.K);
    const until = s.w.now + 3_600_000, before = s.w.now + 1000;
    await s.w.advance(2 * 3_600_000);
    const after = s.w.now - 1_800_000;
    expect((await s.w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: until })).ok).toBe(true);
    s.keys.set(m, m.K);
    const edit = await s.w.submit(m, { updater: s.w.issuer.p, keepRevoked: true }); expect(edit.ok).toBe(true);   // the press accepts an edit of the revoked card that leaves the date out
    s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card, { statementTime: before });
    expect([r.result, r.was_valid_at]).toEqual(['revoked', true]);
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: after })).was_valid_at).toBe(false);
  });
  it('a card with NO_EXPIRY in the revoked version and a later edit without a date: a statement before the revocation stays good (not "unknown")', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }); s.keys.set(m, m.K);
    await s.w.advance(1000); const stmt = s.w.now; await s.w.advance(1000);
    expect((await s.w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: Date.parse(NO_EXPIRY) })).ok).toBe(true); s.keys.set(m, m.K);
    expect((await s.w.submit(m, { updater: s.w.issuer.p, keepRevoked: true })).ok).toBe(true); s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card, { statementTime: stmt });
    expect([r.result, r.was_valid_at]).toEqual(['revoked', true]);
  });
});

describe('J2 (code review 7): a revocation dated by a press clock that was ahead makes the card invalid at once', () => {
  it('the card reads `revoked` with the note REVOCATION_DATE_FUTURE, and a statement signed before the real revocation was still good', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }); s.keys.set(m, m.K);
    await s.w.advance(1000); const truth = s.w.now; const before = truth - 500;
    await s.w.press.setClock(truth + 20 * 86_400_000); await s.w.press.setOutside([truth]);
    const wired = { time: truth + 20 * 86_400_000 };
    const first = (await s.w.submit(m, { updater: s.w.issuer.p, revoke: { at: truth }, ...wired })) as { press_time?: string }; expect(first.press_time).toBeTruthy();
    expect((await s.w.submit(m, { updater: s.w.issuer.p, revoke: { at: Date.parse(first.press_time!) }, ...wired })).ok).toBe(true);
    await s.w.press.setClock(truth); await s.w.press.setOutside([truth]); s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card, { statementTime: before });
    // round 9 (K2, W122): while the date lies in the future, no statement is answered as good (it could be a thief's, dated after the real revocation)
    expect([r.result, r.reason, r.was_valid_at]).toEqual(['revoked', 'REVOKED', false]);
    expect(r.notes).toContain('REVOCATION_DATE_FUTURE');
  });
});

describe('K2 (code review 8, W122): a future revocation date never makes a later statement good', () => {
  it('a statement signed 4 days after the real revocation is not valid while the date is 20 days ahead; once the issuer moves the date to now, a statement before it is good again and one after it is not', async () => {
    const s = await scene(); const m = await s.member('Alice', 61, { name: 'Alice' }); s.keys.set(m, m.K);
    await s.w.advance(1000); const truth = s.w.now; const day = 86_400_000;
    await s.w.press.setClock(truth + 20 * day); await s.w.press.setOutside([truth]);
    const wired = { time: truth + 20 * day };
    const first = (await s.w.submit(m, { updater: s.w.issuer.p, revoke: { at: truth }, ...wired })) as { press_time?: string };
    expect((await s.w.submit(m, { updater: s.w.issuer.p, revoke: { at: Date.parse(first.press_time!) }, ...wired })).ok).toBe(true);
    await s.w.press.setClock(truth); await s.w.press.setOutside([truth]); s.keys.set(m, m.K);
    await s.w.advance(4 * day); await s.w.press.setOutside([s.w.now]); const theft = s.w.now;
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: theft })).was_valid_at).toBe(false);
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: truth - 500 })).was_valid_at).toBe(false);   // unknown is answered as no
    // the date-setting party's daily key moves the date back to now (W110); then the date places statements again
    const fix = await s.w.submit(m, { updater: s.w.issuer.p, keepRevoked: true, revokedAt: s.w.now }); expect(fix.ok).toBe(true); s.keys.set(m, m.K);
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: truth - 500 })).was_valid_at).toBe(true);
    expect((await s.verifier.verifyCard(m.p.card, { statementTime: theft })).was_valid_at).toBe(false);
  });
});

describe('M2 ancestors: 0.11 checks only the card shown (PCF intro, W68; SPEC-QUESTIONS Q-expired-ancestor)', () => {
  it('a card whose issuer is past its valid_until stays `valid`; the issuer itself, shown, is `expired`', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    const ex = await s.w.submit(s.w.issuer, { updater: s.w.issuer.p, validUntil: s.w.now + 3_600_000 }); expect(ex.ok).toBe(true);
    s.keys.set(s.w.issuer, s.w.issuer.K);
    await s.w.advance(2 * 3_600_000);
    expect((await s.verifier.verifyCard(s.w.issuer.p.card)).result).toBe('expired');
    const r = await s.verifier.verifyCard(m.p.card);
    expect([r.result, r.reason]).toEqual(['valid', undefined]);
  });
});

describe('card check (PCF 2.3, 10.1): one content key checks a card to the root', () => {
  it('10: a verifier holding only the member key reaches the root, reads the policy from the ancestor list, and is told valid', async () => {
    const s = await scene(); const m = await s.member('Alice', 61);
    s.keys.set(m, m.K);
    const r = await s.verifier.verifyCard(m.p.card);
    expect(r.result).toBe('valid');
    expect(r.reason).toBeUndefined();
    expect(r.version).toBe(0);
    expect(r.chain.map((c) => c.role).sort()).toEqual(['card', 'issuer', 'policy']);
    expect(r.policy_compliant).toBe(true);
    expect(Object.keys(r)).not.toContain('message');   // codes and names only
  });

  it('192: a fetch proof goes with the head lookup of the card and of every card above it; no signed answer is `unavailable`, never valid', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
    const asked = s.registry.statusCalls.flatMap((c) => c.cards);
    for (const card of [m.p.card, s.w.issuer.p.card, s.policyCard.p.card]) expect(asked.some((x) => x.card === card && x.proof)).toBe(true);
    // the press gives no signed answer for the member
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.card === m.p.card ? { ...x, pending: 'unavailable' as const } : x));
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('unavailable');
    // ... or for a card above it
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.card === s.w.issuer.p.card ? { ...x, pending: 'unavailable' as const } : x));
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('unavailable');
  });

  it('7: after a content key change a past viewer is told `unreadable`, whether or not the card was then revoked; never an older version', async () => {
    for (const revoke of [false, true]) {
      const s = await scene(); const m = await s.member('Alice', 61); const oldK = m.K; s.keys.set(m, oldK);
      expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
      await s.w.advance(1000);
      const r = await s.w.submit(m, { newK: randomBytes(32), ...(revoke ? { updater: s.w.issuer.p, revoke: {}, validUntil: Date.parse(NO_EXPIRY) } : {}) });
      expect(r.ok).toBe(true);
      const res = await s.verifier.verifyCard(m.p.card);
      expect(res.result).toBe('unreadable');
      expect(res.version).toBeUndefined();            // no fallback to the version it could read
      expect(res.revoked).toBeUndefined();
    }
  });

  it('26: a primary shown without its current key does not open and nothing falls back', async () => {
    const s = await scene(); const m = await s.member('Alice', 61);
    const none = await s.verifier.verifyCard(m.p.card);
    expect(none.result).toBe('unreadable'); expect(none.reason).toBe('NO_KEY');
    s.keys.set(m, randomBytes(32));
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('unreadable');
  });

  it('11: after the issuer changes its key a member whose wallet collected it proves; without it the result is chain_unconfirmed', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    await s.w.advance(1000);
    const newK = randomBytes(32);
    expect((await s.w.submit(s.w.issuer, { newK })).ok).toBe(true);
    const stale = await s.verifier.verifyCard(m.p.card);
    expect(stale.result).toBe('chain_unconfirmed'); expect(stale.reason).toBe('ANCESTOR_KEY_STALE');
    s.keys.set(s.w.issuer, newK);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
  });

  it('37, 205: a certificate or staple is not proof of state: the verifier makes a live head lookup and an old version is `not_latest`', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    const before = s.registry.statusCalls.length;
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
    expect(s.registry.statusCalls.length).toBeGreaterThan(before);
    await s.w.advance(1000);
    expect((await s.w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } })).ok).toBe(true);
    const old = await s.verifier.verifyCard(m.p.card, { offeredVersion: 0 });
    expect(old.result).toBe('not_latest');
    const staple = { entry: m.lastWire!.entry };
    expect((await s.verifier.verifyCard(m.p.card, { staple } as never)).result).toBe('valid');   // ignored; the live head decides
  });

  it('114: a card issued under a deleted policy version returns issuance_policy_unavailable, never valid', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('valid');
    await s.w.advance(1000);
    expect((await s.w.submit(s.policyCard, { fields: { [POLICY_FIELD]: policyDoc(s.w) } as never })).ok).toBe(true);
    await s.w.advance(1000);
    const d = await s.press.deletionOrder(s.w.deletionReq(s.policyCard, s.policyCard, [0]));
    expect(d.ok).toBe(true);
    const r = await s.verifier.verifyCard(m.p.card);
    expect(r.result).toBe('issuance_policy_unavailable');
    expect(r.reason).toBe('POLICY_UNKNOWN');
  });

});

describe('presses and certificates (Stage 5, press_registry 5.7, 7)', () => {
  it('a certificate with a bad commit signature, a wrong digest or an unknown press is `invalid` CERT_INVALID', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    s.registry.mutateStatus = (rs) => rs.map((x) => (x.card === m.p.card && x.head ? { ...x, head: { ...x.head, certificate: { ...x.head.certificate, commits: [{ ...x.head.certificate.commits[0]!, press: 'press-evil' }] } } } : x));
    const r = await s.verifier.verifyCard(m.p.card);
    expect(r.result).toBe('invalid'); expect(r.reason).toBe('CERT_INVALID');
  });
  it('a stale head attestation is `unavailable` (CERT_STALE)', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    const v = s.verifierWith({ maxHeadAgeMs: 1000, now: () => s.w.now + 600_000 });
    const r = await v.verifyCard(m.p.card);
    expect(r.result).toBe('unavailable'); expect(r.reason).toBe('CERT_STALE');
  });
});
describe('results (PCF 7.1): priority and memory', () => {
  it('107: the highest version seen is remembered: a lower head is invalid, and a card seen revoked that appears unrevoked is invalid', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    const mem = new MemorySeen(); mem.record(m.p.card, 5, false);
    const lower = await s.verifierWith({ memory: mem }).verifyCard(m.p.card);
    expect(lower.result).toBe('invalid'); expect(lower.reason).toBe('VERSION_REGRESSION');
    const mem2 = new MemorySeen(); mem2.record(m.p.card, 0, true);
    const cleared = await s.verifierWith({ memory: mem2 }).verifyCard(m.p.card);
    expect(cleared.result).toBe('invalid'); expect(cleared.reason).toBe('REVOCATION_CLEARED');
  });
  it('146: governance_expired and governance_unwitnessed are reachable and rank above valid; priority applies', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.verifierWith({ governance: { expired: true } }).verifyCard(m.p.card)).result).toBe('governance_expired');
    expect((await s.verifierWith({ governance: { unwitnessed: true } }).verifyCard(m.p.card)).result).toBe('governance_unwitnessed');
    expect((await s.verifierWith({ governance: { expired: true, unwitnessed: true } }).verifyCard(m.p.card)).result).toBe('governance_expired');
  });
  it('146: unavailable when the registry cannot be reached; content_missing when the latest content part is missing', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    const down = new (await import('../src/index.js')).CardVerifier({ registry: { ...s.registry, status: async () => { throw new Error('network'); } } as never, blobs: s.blobs, keys: s.keys }, s.cfg);
    expect((await down.verifyCard(m.p.card)).result).toBe('unavailable');
    const gone = new (await import('../src/index.js')).CardVerifier({ registry: s.registry, blobs: { getDidLog: (c: string, a?: never) => s.blobs.getDidLog(c, a), getBlob: async (r: any) => { const x = await s.blobs.getBlob(r) as any; return x.ok && !r.version && r.card === m.p.card ? { ...x, content_blob: null, content_status: 'missing' } : x; } } as never, keys: s.keys }, s.cfg);
    expect((await gone.verifyCard(m.p.card)).result).toBe('content_missing');
  });
  it('146: a frozen card is revocation_pending; a revoked one is revoked with its date and code', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    expect((await s.press.revocationOrder(s.w.freezeOrder(m, s.w.issuer))).ok).toBe(true);
    expect((await s.verifier.verifyCard(m.p.card)).result).toBe('revocation_pending');
    expect((await s.verifierWith({ governance: { unwitnessed: true } }).verifyCard(m.p.card)).result).toBe('governance_unwitnessed');
    const s2 = await scene(); const m2 = await s2.member('Bob', 62); s2.keys.set(m2, m2.K);
    await s2.w.advance(1000);
    expect((await s2.w.submit(m2, { updater: s2.w.issuer.p, revoke: {} })).ok).toBe(true);
    const r = await s2.verifier.verifyCard(m2.p.card);
    expect(r.result).toBe('revoked'); expect(r.revoked?.code).toBe(801); expect(typeof r.revoked?.at).toBe('string');
    expect((await s2.verifierWith({ governance: { expired: true } }).verifyCard(m2.p.card)).result).toBe('revoked');
  });
  it('107: a refused fetch proof with a changed head is unreadable, never a network error', async () => {
    const s = await scene(); const m = await s.member('Alice', 61); s.keys.set(m, m.K);
    await s.w.advance(1000);
    await s.w.submit(m, { newK: randomBytes(32) });
    const r = await s.verifier.verifyCard(m.p.card);
    expect(r.result).toBe('unreadable'); expect(r.reason).toBe('ACCESS_REFUSED');
  });
});
void b64u;

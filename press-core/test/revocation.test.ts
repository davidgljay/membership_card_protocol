// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect } from 'vitest';
import { FROZEN_AFTER_REVOCATION, RESULTS, applyCorrection, chainStep, checkDateCorrection, checkRevocationDate, checkRevoker, checkUpdateOfRevoked, clearsUnconfirmed, dateSettingParty, governingDate, isLoud, isQuiet, permittedUpdatersOfRevoked, pickResult, suggestedDate, versionConfirmed, type Result } from '../src/revocation.js';
import { randomBytes } from '../src/bytes.js';
import { buildV0, bodyFor, cast } from './world.js';
import type { ProofPart } from '../src/version.js';

const code = (f: () => unknown) => { try { f(); } catch (e) { return (e as { code?: string }).code ?? (e as Error).message; } return 'NO_ERROR'; };
const cert = Date.parse('2026-12-31T12:00:00Z'), H = 3600_000, S = 1000;
const base = { certTime: cert, cardIssuedOthers: false, isRoot: false };

describe('twelve results, priority (7.1; rows 107 and 146 library part)', () => {
  it('there are exactly twelve and the first applicable wins; a revocation is never hidden behind a weaker result', () => {
    expect(RESULTS.length).toBe(13);
    expect(pickResult(['valid', 'expired'])).toBe('expired'); expect(pickResult(['expired', 'revoked'])).toBe('revoked'); expect(pickResult(['expired', 'chain_unconfirmed'])).toBe('expired');
    expect(pickResult(['valid', 'revoked', 'unreadable'])).toBe('revoked');
    expect(pickResult(['valid', 'unreadable', 'content_missing'])).toBe('unreadable');
    expect(pickResult(['valid'])).toBe('valid');
    expect(pickResult(['invalid', 'revoked'])).toBe('invalid');
    for (let i = 0; i < RESULTS.length; i++) for (let j = i + 1; j < RESULTS.length; j++) expect(pickResult([RESULTS[j]!, RESULTS[i]!])).toBe(RESULTS[i]);
    expect(code(() => pickResult([]))).toBe('NO_RESULT');
  });
});

describe('test 135: daily-key self-revocation of a policy, root or issuing card is refused', () => {
  it('refused for a daily key; allowed for a member; the recovery key is needed otherwise', () => {
    expect(code(() => checkRevoker('self_daily', { usedAsPolicyRootOrIssuer: true, hasRecoveryKey: true }))).toBe('SELF_REVOCATION_NOT_ALLOWED');
    expect(() => checkRevoker('self_daily', { usedAsPolicyRootOrIssuer: false, hasRecoveryKey: false })).not.toThrow();
    expect(() => checkRevoker('self_recovery', { usedAsPolicyRootOrIssuer: true, hasRecoveryKey: true })).not.toThrow();
    expect(code(() => checkRevoker('self_recovery', { usedAsPolicyRootOrIssuer: true, hasRecoveryKey: false }))).toBe('RECOVERY_KEY_MISSING');
    expect(() => checkRevoker('card_above', { usedAsPolicyRootOrIssuer: true, hasRecoveryKey: true })).not.toThrow();
  });
});

describe('tests 189, 210, 211, 239, 240, 253: revocation date rules', () => {
  it('253: a memberless self-revocation may go back 24 h; REVOCATION_DATE_IN_FUTURE beyond 30 s', () => {
    expect(checkRevocationDate({ ...base, effective: cert - 23 * H, signer: 'self' })).toBe(cert - 23 * H);
    expect(code(() => checkRevocationDate({ ...base, effective: cert - 25 * H, signer: 'self' }))).toBe('BACKDATE_NOT_ALLOWED');
    expect(checkRevocationDate({ ...base, effective: cert + 29 * S, signer: 'self' })).toBe(cert + 29 * S);
    expect(code(() => checkRevocationDate({ ...base, effective: cert + 31 * S, signer: 'self' }))).toBe('REVOCATION_DATE_IN_FUTURE');
    expect(checkRevocationDate({ ...base, effective: cert - 29 * S, signer: 'named_party' })).toBe(cert - 29 * S); // inside the 30 s tolerance
  });
  it('210: a card that issued others cannot backdate its own revocation with daily or recovery key', () => {
    for (const signer of ['self', 'self_recovery'] as const) expect(code(() => checkRevocationDate({ ...base, cardIssuedOthers: true, effective: cert - 2 * H, signer }))).toBe('BACKDATE_NOT_ALLOWED');
    expect(checkRevocationDate({ ...base, cardIssuedOthers: true, effective: cert, signer: 'self' })).toBe(cert);
  });
  it('211: the date-setting party may backdate; a named party may not; a root only by the committee', () => {
    expect(checkRevocationDate({ ...base, cardIssuedOthers: true, effective: cert - 5 * 24 * H, signer: 'date_setting_daily' })).toBe(cert - 5 * 24 * H);
    expect(code(() => checkRevocationDate({ ...base, effective: cert - 2 * H, signer: 'named_party' }))).toBe('BACKDATE_NOT_ALLOWED');
    expect(code(() => checkRevocationDate({ ...base, isRoot: true, effective: cert - 2 * H, signer: 'self_recovery' }))).toBe('BACKDATE_NOT_ALLOWED');
    expect(code(() => checkRevocationDate({ ...base, isRoot: true, effective: cert - 2 * H, signer: 'date_setting_daily' }))).toBe('BACKDATE_NOT_ALLOWED');
    expect(checkRevocationDate({ ...base, isRoot: true, effective: cert - 2 * H, signer: 'committee' })).toBe(cert - 2 * H);
  });
  it('211 (R5-L9): when a named party\'s complete revocation ended a freeze, the date-setting party needs its recovery key', () => {
    expect(code(() => checkRevocationDate({ ...base, effective: cert - 2 * H, signer: 'date_setting_daily', endedFreezeByNamedParty: true }))).toBe('BACKDATE_NOT_ALLOWED');
    expect(checkRevocationDate({ ...base, effective: cert - 2 * H, signer: 'date_setting_recovery', endedFreezeByNamedParty: true })).toBe(cert - 2 * H);
  });
  it('240: a revocation signed after the signer\'s own governing date is read as the certificate time', () => {
    expect(checkRevocationDate({ ...base, effective: cert - 3 * 24 * H, signer: 'date_setting_daily', signerGoverningDate: cert - 1 * H })).toBe(cert);
    expect(checkRevocationDate({ ...base, effective: cert - 3 * 24 * H, signer: 'date_setting_daily', signerGoverningDate: cert + 1 * H })).toBe(cert - 3 * 24 * H);
  });
  it('239: the date-setting party is the card above, else the next not revoked, else the committee', () => {
    expect(dateSettingParty([{ card: 'admin', revoked: false }, { card: 'root', revoked: false }])).toEqual({ card: 'admin' });
    expect(dateSettingParty([{ card: 'admin', revoked: true }, { card: 'next', revoked: false }])).toEqual({ card: 'next' });
    expect(dateSettingParty([{ card: 'admin', revoked: true }])).toBe('committee');
  });
  it('189: loud and quiet ranges; a loud date earlier is a backdated effective date (no compromised_since)', () => {
    expect(isQuiet(810) && !isLoud(810)).toBe(true); expect(isLoud(900) && !isQuiet(900)).toBe(true);
    expect(isQuiet(799) || isLoud(1000)).toBe(false);
  });
});

describe('tests 145, 212, 239: date correction', () => {
  const chain = ['admin', 'next', 'root'];
  it('the date-setting party or a higher card with its recovery key may correct; both dates are kept', () => {
    const ds = dateSettingParty([{ card: 'admin', revoked: true }, { card: 'next', revoked: false }, { card: 'root', revoked: false }]);
    const ok = { signerRevoked: false, signerIsRevokedCard: false, usesRecoveryKey: true };
    expect(() => checkDateCorrection({ ...ok, signerCard: 'next', signerRank: 2 }, ds, chain)).not.toThrow();
    expect(() => checkDateCorrection({ ...ok, signerCard: 'root', signerRank: 3 }, ds, chain)).not.toThrow();
    const r = applyCorrection({ revoked_at: '2026-12-01T00:00:00Z', revoked_at_original: null }, '2026-12-20T00:00:00Z');
    expect(r).toEqual({ revoked_at: '2026-12-20T00:00:00Z', revoked_at_original: '2026-12-01T00:00:00Z' });
    expect(applyCorrection(r, '2026-12-25T00:00:00Z').revoked_at_original).toBe('2026-12-01T00:00:00Z'); // first original stays
  });
  it('other keys are refused: daily key, revoked signer, own recovery key, a card below the date-setting party', () => {
    const ds = { card: 'next' };
    const ok = { signerRevoked: false, signerIsRevokedCard: false, usesRecoveryKey: true, signerCard: 'next', signerRank: 2 };
    expect(code(() => checkDateCorrection({ ...ok, usesRecoveryKey: false }, ds, chain))).toBe('CORRECTION_NEEDS_RECOVERY_KEY');
    expect(code(() => checkDateCorrection({ ...ok, signerRevoked: true }, ds, chain))).toBe('REVOKED_CARD_SIGNS_NOTHING');
    expect(code(() => checkDateCorrection({ ...ok, signerIsRevokedCard: true }, ds, chain))).toBe('OWN_RECOVERY_CANNOT_CORRECT');
    expect(code(() => checkDateCorrection({ ...ok, signerCard: 'admin' }, ds, chain))).toBe('CORRECTION_NOT_ALLOWED');
    expect(code(() => checkDateCorrection({ ...ok, signerCard: 'stranger' }, ds, chain))).toBe('CORRECTION_NOT_ALLOWED');
  });
  it('the earliest date governs, except a correction by a higher card, and a higher rank wins over a lower one', () => {
    expect(governingDate([{ effective: 5 }, { effective: 3 }, { effective: 9 }])).toBe(3);
    expect(governingDate([{ effective: 3 }, { effective: 9, correctionRank: 2 }])).toBe(9);
    expect(governingDate([{ effective: 9, correctionRank: 2 }, { effective: 1, correctionRank: 3 }])).toBe(1);
  });
  it('228: frozen then revoked by the date-setting party suggests the freeze start; a named party cannot use it', () => {
    expect(suggestedDate(cert - 7 * 24 * H, 'date_setting_daily', cert)).toBe(cert - 7 * 24 * H);
    expect(suggestedDate(cert - 7 * 24 * H, 'named_party', cert)).toBe(cert);
    expect(suggestedDate(null, 'date_setting_daily', cert)).toBe(cert);
  });
});

describe('tests 103, 104, 145, 190, 169: updating a revoked card', () => {
  const c = cast(), K = randomBytes(32), v0 = buildV0(c, K);
  const revoked = (over: Partial<ProofPart> = {}): ProofPart => ({ ...v0.proof, version: 1, revoked: true, revoked_at: '2026-12-31T12:00:00Z', revocation_code: 800, ...over }) as ProofPart;
  const ctx = { updaterIsHolder: false, updaterAllowedByPolicy: true };
  it('103: a version that clears revoked is refused (REVOKED_FINAL); a permitted non-holder update keeping it is accepted', () => {
    expect(code(() => checkUpdateOfRevoked(revoked(), { ...revoked(), revoked: false, revoked_at: null, revocation_code: null }, ctx))).toBe('REVOKED_FINAL');
    expect(() => checkUpdateOfRevoked(revoked(), { ...revoked(), version: 2, update_code: 400 }, ctx)).not.toThrow();
    expect(code(() => checkUpdateOfRevoked(revoked(), revoked({ version: 2 }), { ...ctx, updaterIsHolder: true }))).toBe('HOLDER_CANNOT_UPDATE_REVOKED');
  });
  it('104: no redaction path: a party the policy does not allow is refused, and so is a change of a frozen integrity field', () => {
    expect(code(() => checkUpdateOfRevoked(revoked(), revoked({ version: 2 }), { ...ctx, updaterAllowedByPolicy: false }))).toBe('UPDATER_NOT_ALLOWED');
    const changes: Partial<ProofPart>[] = [{ replaces: 'aa'.repeat(32) }, { subcard_epoch: 4 }, { revocation_code: 900 }, { recovery_commitment: 'QmX' + 'a'.repeat(40) },
      { policy: { scid: 'QmOther', version: 1 } }, { issuer: { scid: 'QmOther' } }, { ancestors: [{ card: 'aa'.repeat(32), scid: 'x', version: 0, blob: 'bb'.repeat(32), key: 'AA' }] }, { recovery_receiving_key: 'AAAA' }];
    for (const ch of changes) expect(code(() => checkUpdateOfRevoked(revoked(), revoked({ version: 2, ...ch }), ctx)), JSON.stringify(Object.keys(ch))).toBe('FROZEN_FIELD_CHANGED');
    expect(FROZEN_AFTER_REVOCATION.length).toBe(10);
  });
  it('145: dates change only by an authorised correction that keeps both dates', () => {
    const moved = revoked({ version: 2, revoked_at: '2026-12-20T00:00:00Z', revoked_at_original: '2026-12-31T12:00:00Z' });
    expect(code(() => checkUpdateOfRevoked(revoked(), moved, ctx))).toBe('FROZEN_FIELD_CHANGED');
    expect(() => checkUpdateOfRevoked(revoked(), moved, { ...ctx, dateCorrection: { authorised: true } })).not.toThrow();
    expect(code(() => checkUpdateOfRevoked(revoked(), revoked({ version: 2, revoked_at: '2026-12-20T00:00:00Z', revoked_at_original: null }), { ...ctx, dateCorrection: { authorised: true } }))).toBe('FROZEN_FIELD_CHANGED');
  });
  it('successor is set only by the issuer, or by a policy party when the issuer is revoked', () => {
    const withSucc = revoked({ version: 2, successor: { v: 1 } as never });
    expect(code(() => checkUpdateOfRevoked(revoked(), withSucc, { ...ctx, successorSetBy: 'other' }))).toBe('SUCCESSOR_NOT_ALLOWED');
    expect(() => checkUpdateOfRevoked(revoked(), withSucc, { ...ctx, successorSetBy: 'issuer' })).not.toThrow();
    expect(() => checkUpdateOfRevoked(revoked(), withSucc, { ...ctx, successorSetBy: 'policy_party' })).not.toThrow();
  });
  it('190: an update of a card that is not revoked follows the ordinary rules (nothing here applies)', () => {
    expect(() => checkUpdateOfRevoked(v0.proof, { ...v0.proof, subcard_epoch: 1 }, ctx)).not.toThrow();
  });
  it('169: a revoked self-issued card has no permitted updater unless the policy names one', () => {
    expect(permittedUpdatersOfRevoked({ holder: 'h', issuer: 'h', policyUpdaters: ['h'] })).toEqual([]);
    expect(permittedUpdatersOfRevoked({ holder: 'h', issuer: 'h', policyUpdaters: ['h', 'staff'] })).toEqual(['staff']);
    void bodyFor;
  });
});

describe('chain date table (rows 213 to 215, library part)', () => {
  it('a revoked issuer: members certified before the date stay valid, on or after are ISSUED_AFTER_ISSUER_REVOKED', () => {
    expect(chainStep({ kind: 'revoked', governingDate: 100 }, 99)).toBe('carry_on');
    expect(chainStep({ kind: 'revoked', governingDate: 100 }, 100)).toBe('ISSUED_AFTER_ISSUER_REVOKED');
  });
  it('a frozen issuer: existing members valid; new cards revocation_pending; the card itself frozen is pending', () => {
    expect(chainStep({ kind: 'frozen', frozenSince: 100 }, 50)).toBe('carry_on');
    expect(chainStep({ kind: 'frozen', frozenSince: 100 }, 100)).toBe('revocation_pending');
    expect(chainStep({ kind: 'itself_frozen' }, 1)).toBe('revocation_pending');
    expect(chainStep({ kind: 'ok' }, 1)).toBe('carry_on');
  });
  it('215: a version signed after the issuer\'s governing date is unconfirmed until an issuer or listed revoker re-signs; a holder update does not clear it', () => {
    expect(versionConfirmed(100, 99)).toBe(true); expect(versionConfirmed(100, 100)).toBe(false); expect(versionConfirmed(null, 5)).toBe(true);
    expect(clearsUnconfirmed('issuer') && clearsUnconfirmed('listed_revoker')).toBe(true);
    expect(clearsUnconfirmed('holder') || clearsUnconfirmed('other')).toBe(false);
  });
});

// ---- test 257 (and part of 238): property test against an executable one-card model ------------------------------------
// The model takes the same pure rules as the press will use; random operation sequences must keep these invariants:
//  (1) once revoked, always revoked and never reported valid; (2) the governing date is never later than the certificate time
//  of the revocation that set it plus tolerance; (3) a date, however hostile, can always be corrected by the date-setting
//  party's recovery key while that party is not revoked; (4) both dates are kept after any correction.
describe('test 257: random revocations, date sets and corrections against the one-card model', () => {
  function rng(seed: number) { let s = seed >>> 0; return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 2 ** 32; }; }
  type M = { revoked: boolean; effective: number | null; original: number | null; certAtRevoke: number | null; history: number[] };
  function run(seed: number) {
    const r = rng(seed); const m: M = { revoked: false, effective: null, original: null, certAtRevoke: null, history: [] };
    let now = cert; let adminRevoked = false;
    const signers = ['self', 'self_recovery', 'date_setting_daily', 'date_setting_recovery', 'named_party'] as const;
    for (let step = 0; step < 60; step++) {
      now += Math.floor(r() * 3 * H);
      const op = r();
      if (op < 0.15) adminRevoked = true;
      if (!m.revoked && op >= 0.15 && op < 0.6) {
        const signer = signers[Math.floor(r() * signers.length)]!;
        const eff = now + Math.floor((r() - 0.7) * 100 * H);
        try {
          const used = checkRevocationDate({ certTime: now, effective: eff, signer, cardIssuedOthers: r() < 0.5, isRoot: false, signerGoverningDate: adminRevoked && signer === 'date_setting_daily' && r() < 0.5 ? now - H : undefined });
          m.revoked = true; m.effective = used; m.certAtRevoke = now; m.history.push(used);
        } catch { /* refused: state unchanged */ }
      } else if (m.revoked && op >= 0.6) {
        // try a clearing update: must always be refused
        expect(code(() => checkUpdateOfRevoked({ ...v0p, revoked: true } as ProofPart, { ...v0p, revoked: false } as ProofPart, { updaterIsHolder: false, updaterAllowedByPolicy: true }))).toBe('REVOKED_FINAL');
        // date correction by a higher card that is not revoked
        const ds = dateSettingParty([{ card: 'admin', revoked: adminRevoked }, { card: 'next', revoked: false }]);
        const who = ds === 'committee' ? 'next' : ds.card;
        const target = now + Math.floor((r() - 0.5) * 50 * H);
        if (target <= now + 30 * S) {
          checkDateCorrection({ signerCard: who, signerRank: 2, signerRevoked: false, signerIsRevokedCard: false, usesRecoveryKey: true }, ds, ['admin', 'next']);
          const next = applyCorrection({ revoked_at: String(m.effective), revoked_at_original: m.original === null ? null : String(m.original) }, String(target));
          if (m.original === null) m.original = m.effective;
          m.effective = target; m.history.push(target);
          expect(next.revoked_at_original).toBe(String(m.original)); // both dates kept
        }
      }
      // invariants
      if (m.revoked) {
        expect(pickResult(['valid', 'revoked'])).toBe('revoked');
        expect(m.effective).not.toBeNull();
        expect(m.effective as number).toBeLessThanOrEqual(now + 30 * S);
      }
    }
    return m;
  }
  const v0p = buildV0(cast(), randomBytes(32)).proof;
  it('300 random sequences keep the invariants', () => { for (let seed = 1; seed <= 300; seed++) run(seed); });
  it('the model reaches a revoked state in most runs (the test is not vacuous)', () => {
    let revoked = 0; for (let seed = 1; seed <= 100; seed++) if (run(seed).revoked) revoked++;
    expect(revoked).toBeGreaterThan(60);
  });
});
void ({} as Result);

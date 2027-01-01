// SPDX-License-Identifier: Apache-2.0
// Step 5.3, pure part: governance record, committee, delays, swap routes, expiry, limited-key lists
// (matrix rows 119, 120 (rules), 140, 141, 143, 197, 223, 247; list rules of 227).
import { describe, expect, it } from 'vitest';
import {
  DAY_MS, activeGovernance, allowedUnderRecord, appListHash, certTimeAcceptable, checkRecordShape, classifyChange, didMethodAccepted, effectiveTime, expiryAlerts, formatAccepted,
  isUnwitnessed, keyRefOf, loginListHash, newCommitteeKeys, quorum, recordHash, sigKeygen, signAppList, signListWitness, signLoginList, signRecertifiedList, signGapRecord, signRecord,
  signRecordWitness, standbyListedLongEnough, statusAllowance, usableSites, verifierQueries, verifyAppList, verifyGapRecord, verifyLoginList, verifyRecertifiedList, verifyRecordAgainst,
  verifyRecordWitness, b64u, hex, H, type Checkpoint, type GovRecord, type Press, type StandbyPress,
} from '../src/index.js';

const NET = 'mcp-test-net', T0 = Date.parse('2026-12-31T00:00:00Z');
const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const committee = newCommitteeKeys(3), holder = sigKeygen(), appKey = sigKeygen(), loginKey = sigKeygen();
const pressKey = (id: string): Press => ({ press_id: id, alg: 'ML-DSA-44', public_key: b64u(sigKeygen().publicKey), attest_key: keyRefOf(sigKeygen()), url: `https://${id}.example`, operator: 'op-' + id });
const P1 = pressKey('press-1'), P2 = pressKey('press-2');
const standby = (id: string, listed = 1): StandbyPress => { const p = pressKey(id); return { press_id: id, alg: 'ML-DSA-44', public_key: p.public_key, attest_key: p.attest_key, listed_in_version: listed }; };
const SB = standby('standby-1');
const cp = (press: string, size: number): Checkpoint => ({ v: 1, kind: 'checkpoint', net: NET, press, tree_size: size, root: '00'.repeat(32), issued_at: iso(T0), signature: b64u(new Uint8Array(10)) });
const base = (over: Partial<GovRecord> = {}): Omit<GovRecord, 'signatures'> => ({
  v: 1, net: NET, version: 1, prev_record: null, alg: 'ML-DSA-44',
  committee: { members: committee.map((c) => ({ key_id: c.key_id, alg: 'ML-DSA-44' as const, public_key: b64u(c.publicKey) })), threshold: 2 },
  presses: [P1], f: 0, root_policies: ['QmRoot1'], retired_roots: [], app_list: { key: keyRefOf(appKey), min_version: 1, min_hash: '00'.repeat(32), max_age_days: 30 },
  login_sites: { key: keyRefOf(loginKey), min_version: 1, min_hash: '00'.repeat(32), max_age_days: 30 }, did_hosts: ['did.example.com'],
  auditors: [{ id: 'holder', alg: 'ML-DSA-44', public_key: b64u(holder.publicKey), url: 'https://holder.example' }], retired_presses: [], swap: null, standby_presses: [],
  min_format: '0.9', did_methods: [{ method: 'did:webvh:1.1', update_key_algs: ['ML-DSA-44'] }], unwitnessed_delay_days: 21, limits: { versions_per_card: 1000 },
  protocol_version: 'alpha-1', rules: { version: 'r1', digest: '11'.repeat(32) }, not_before: iso(T0), expires_at: iso(T0 + 90 * DAY_MS), ...over,
});
const sign2 = (r: Omit<GovRecord, 'signatures'>, idx = [0, 1]) => signRecord(r, idx.map((i) => committee[i]!));
const next = (prev: GovRecord, over: Partial<GovRecord> = {}, idx = [0, 1]) =>
  sign2({ ...base(prev), ...prev, version: prev.version + 1, prev_record: recordHash(prev), not_before: iso(T0 + DAY_MS), expires_at: iso(T0 + 61 * DAY_MS), ...over } as Omit<GovRecord, 'signatures'>, idx);
const v1 = sign2(base({ standby_presses: [SB] }));

describe('governance record format and verification (PR 8.1)', () => {
  it('a record has the exact fields, 90 days at most, q from n and f, a 2-of-3 committee and one press in alpha', () => {
    checkRecordShape(v1);
    expect(quorum(1, 0)).toBe(1); expect(quorum(6, 1)).toBe(4); expect(quorum(3, 0)).toBe(2); expect(verifierQueries(6, 1)).toBe(4); expect(verifierQueries(1, 0)).toBe(1);
    expect(() => checkRecordShape({ ...v1, expires_at: iso(T0 + 91 * DAY_MS) })).toThrow(/GOV_EXPIRY_TOO_LONG/);
    expect(() => checkRecordShape({ ...v1, committee: { ...v1.committee, threshold: 1 } })).toThrow(/GOV_COMMITTEE_SHAPE/);
    expect(() => checkRecordShape({ ...v1, presses: [] })).toThrow(/GOV_PRESS_LIST/);
    expect(() => checkRecordShape({ ...v1, extra: 1 } as never)).toThrow();
    expect(() => checkRecordShape({ ...v1, f: 1 })).toThrow(/GOV_F_TOO_LARGE/);
    expect(recordHash(v1)).toMatch(/^[0-9a-f]{64}$/);
    // the hash does not depend on which two signed
    expect(recordHash(sign2(base({ standby_presses: [SB] }), [1, 2]))).toBe(recordHash(v1));
  });
  it('119: a record signed by fewer than 2 of 3 committee keys is rejected; repeats and strangers count nothing', () => {
    const r2 = next(v1, { not_before: iso(T0 + DAY_MS) });
    expect(() => verifyRecordAgainst(v1, next(v1, {}, [0]))).toThrow(/GOV_TOO_FEW_SIGNATURES/);
    const dup = next(v1, {}, [0]); dup.signatures.push(dup.signatures[0]!);
    expect(() => verifyRecordAgainst(v1, dup)).toThrow(/GOV_TOO_FEW_SIGNATURES/);
    const stranger = signRecord({ ...base(v1), version: 2, prev_record: recordHash(v1) }, [committee[0]!, { key_id: 'committee-2', secretKey: sigKeygen().secretKey }]);
    expect(() => verifyRecordAgainst(v1, stranger)).toThrow(/GOV_TOO_FEW_SIGNATURES/);
    expect(verifyRecordAgainst(v1, r2).renewal).toBe(true);
    expect(() => verifyRecordAgainst(v1, { ...r2, prev_record: '22'.repeat(32) })).toThrow(/GOV_PREV_RECORD/);
    expect(() => verifyRecordAgainst(v1, { ...r2, version: 3 })).toThrow(/GOV_VERSION/);
  });
  it('119: the app-list key and the login-site key cannot change presses, roots or the committee (they are not committee members)', () => {
    const evil = signRecord({ ...base(v1), version: 2, prev_record: recordHash(v1), presses: [P1, P2], root_policies: ['QmEvil'] }, [{ key_id: 'app-list', secretKey: appKey.secretKey }, { key_id: 'login', secretKey: loginKey.secretKey }]);
    expect(() => verifyRecordAgainst(v1, evil)).toThrow(/GOV_TOO_FEW_SIGNATURES/);
    // even under the committee's key ids, a signature by the app key is not a committee signature
    const forged = signRecord({ ...base(v1), version: 2, prev_record: recordHash(v1), presses: [P1, P2] }, [{ key_id: 'committee-1', secretKey: appKey.secretKey }, { key_id: 'committee-2', secretKey: loginKey.secretKey }]);
    expect(() => verifyRecordAgainst(v1, forged)).toThrow(/GOV_TOO_FEW_SIGNATURES/);
  });
  it('classifies what adds trust (delay) and what reduces it (at once): 141', () => {
    const adds: [string, Partial<GovRecord>][] = [
      ['presses', { presses: [P1, P2] }], ['committee', { committee: { ...v1.committee, members: [...v1.committee.members, { key_id: 'c4', alg: 'ML-DSA-44', public_key: b64u(sigKeygen().publicKey) }] } }],
      ['root_policies', { root_policies: ['QmRoot1', 'QmRoot2'] }], ['rules', { rules: { version: 'r2', digest: '22'.repeat(32) } }],
      ['app_list_key', { app_list: { ...v1.app_list, key: keyRefOf(sigKeygen()) } }], ['login_sites_key', { login_sites: { ...v1.login_sites, key: keyRefOf(sigKeygen()) } }],
      ['did_hosts', { did_hosts: ['did.example.com', 'other.example'] }], ['auditors', { auditors: [{ id: 'new', alg: 'ML-DSA-44', public_key: b64u(sigKeygen().publicKey), url: 'https://x' }] }],
      ['limits', { limits: { versions_per_card: 2000 } }], ['standby_presses', { standby_presses: [SB, standby('s2')] }],
      ['did_methods', { did_methods: [...v1.did_methods, { method: 'did:webvh:1.1', update_key_algs: ['Ed25519'] }] }],
    ];
    for (const [k, over] of adds) { const n = next(v1, over); expect(classifyChange(v1, n).trustAdding, k).toContain(k); }
    expect(classifyChange(v1, next(v1, { f: 1, presses: [P1, P2, pressKey('p3'), pressKey('p4')] })).trustAdding).toContain('f');
    const two = next(v1, { presses: [P1, P2] });
    const removal = next(two, { presses: [P2] });
    expect(classifyChange(two, removal)).toMatchObject({ trustAdding: [], trustReducing: ['presses'], renewal: false });
    expect(classifyChange(v1, next(v1, { limits: { versions_per_card: 500 } })).trustAdding).toEqual([]);
  });
});

describe('delay counted from the independent holder (140, 141, 143, 223)', () => {
  const two = next(v1, { presses: [P1, P2] });   // adds a press
  const ch = classifyChange(v1, two);
  it('140: a record backdated by its signer takes effect only after the holder time stamp plus 7 days', () => {
    const backdated = next(v1, { presses: [P1, P2], not_before: iso(T0 - 60 * DAY_MS), expires_at: iso(T0 + 20 * DAY_MS) });
    const seen = T0 + 10 * DAY_MS, w = signRecordWitness(NET, recordHash(backdated), seen, holder.secretKey);
    expect(verifyRecordWitness(w, backdated, holder.publicKey)).toBe(true);
    expect(effectiveTime(backdated, ch, { witness: w, firstSeen: seen }, holder.publicKey, seen)).toBe(seen + 7 * DAY_MS);
    // a receipt by another key (not the holder named in the PREVIOUS record) is not a receipt
    const wrong = signRecordWitness(NET, recordHash(backdated), seen, sigKeygen().secretKey);
    expect(isUnwitnessed(backdated, ch, { witness: wrong }, holder.publicKey, seen)).toBe(true);
  });
  it('141: renewal, removal and built-in records count at once; additions wait', () => {
    expect(effectiveTime(two, ch, { firstSeen: T0 }, holder.publicKey, T0)).toBe(T0 + DAY_MS > T0 + 21 * DAY_MS ? 0 : Math.max(Date.parse(two.not_before), T0 + 21 * DAY_MS));
    const renew = next(v1, {}); const rc = classifyChange(v1, renew);
    expect(effectiveTime(renew, rc, { firstSeen: T0 }, holder.publicKey, T0)).toBe(Number.NEGATIVE_INFINITY);
    const rem = next(two, { presses: [P2] }); expect(effectiveTime(rem, classifyChange(two, rem), { firstSeen: T0 }, holder.publicKey, T0)).toBe(Number.NEGATIVE_INFINITY);
    expect(effectiveTime(two, ch, { builtIn: true }, holder.publicKey, T0)).toBe(Number.NEGATIVE_INFINITY);
  });
  it('143: with the holder offline the change still happens after the fallback delay (21 days from first sight)', () => {
    const seen = T0 + DAY_MS;
    expect(effectiveTime(two, ch, { firstSeen: seen }, holder.publicKey, seen)).toBe(seen + 21 * DAY_MS);
    const view = (now: number) => activeGovernance([{ pkg: { record: v1, witness: [] }, ev: { builtIn: true } }, { pkg: { record: two, witness: [] }, ev: { firstSeen: seen } }], now, recordHash(v1), () => holder.publicKey);
    expect(view(seen + 20 * DAY_MS).record.version).toBe(1);
    expect(view(seen + 20 * DAY_MS).unwitnessed).toEqual([2]);
    expect(view(seen + 21 * DAY_MS).record.version).toBe(2);
  });
  it('223: a receipt dated in the future is ignored; a late receipt counts from its date; whatever the receipts say, 21 days at most', () => {
    const seen = T0 + DAY_MS;
    const future = signRecordWitness(NET, recordHash(two), seen + 365 * DAY_MS, holder.secretKey);
    expect(effectiveTime(two, ch, { witness: future, firstSeen: seen }, holder.publicKey, seen)).toBe(seen + 21 * DAY_MS);
    const late = signRecordWitness(NET, recordHash(two), seen - 30 * DAY_MS, holder.secretKey);
    expect(effectiveTime(two, ch, { witness: late, firstSeen: seen }, holder.publicKey, seen)).toBe(Math.max(Date.parse(two.not_before), seen - 23 * DAY_MS));
    const edge = signRecordWitness(NET, recordHash(two), seen + 4 * 60_000, holder.secretKey);   // within 5 minutes: counts
    expect(effectiveTime(two, ch, { witness: edge, firstSeen: seen }, holder.publicKey, seen)).toBe(Math.min(seen + 4 * 60_000 + 7 * DAY_MS, seen + 21 * DAY_MS));
  });
  it('removals of a later, not-yet-effective record count at once; the previous record keeps the trust-adding part', () => {
    const seen = T0 + DAY_MS;
    const three = next(two, { presses: [P2], root_policies: [] });
    const view = activeGovernance([{ pkg: { record: v1, witness: [] }, ev: { builtIn: true } }, { pkg: { record: two, witness: [] }, ev: { firstSeen: seen } }, { pkg: { record: three, witness: [] }, ev: { firstSeen: seen } }], seen + DAY_MS, recordHash(v1), () => holder.publicKey);
    expect(view.record.version).toBe(1); expect(view.removedPresses).toContain('press-1'); expect(view.removedRoots).toEqual(['QmRoot1']);
    expect(() => activeGovernance([{ pkg: { record: two, witness: [] }, ev: { builtIn: true } }], seen, recordHash(v1), () => null)).toThrow(/GOV_GENESIS_MISMATCH/);
  });
});

describe('emergency swap routes (PR 8.2; 247)', () => {
  const final = cp('press-1', 100);
  const swapRec = (route: 'holder' | 'committee-3', idx: number[], over: Partial<GovRecord> = {}) => next(v1, {
    presses: [{ ...P2, press_id: 'standby-1', public_key: SB.public_key, attest_key: SB.attest_key }], standby_presses: [], retired_presses: [{ press_id: 'press-1', key: P1.public_key, final_checkpoint: final }],
    swap: { remove: 'press-1', add: 'standby-1', reason: 'lost', route, final_checkpoint: final }, ...over,
  }, idx);
  it('holder route: 2 of 3 and a holder receipt; effective as soon as the holder has time-stamped it (no 7 days)', () => {
    const r = swapRec('holder', [0, 1]); const ch = verifyRecordAgainst(v1, r);
    expect(ch.trustAdding).toContain('presses');
    const seen = T0 + 3 * DAY_MS, w = signRecordWitness(NET, recordHash(r), seen, holder.secretKey);
    expect(effectiveTime(r, ch, { witness: w, firstSeen: seen }, holder.publicKey, seen)).toBe(Math.max(Date.parse(r.not_before), seen));
    expect(standbyListedLongEnough(T0, true, T0 + 7 * DAY_MS)).toBe(true); expect(standbyListedLongEnough(T0, true, T0 + 6 * DAY_MS)).toBe(false);
    expect(standbyListedLongEnough(T0, false, T0 + 20 * DAY_MS)).toBe(false); expect(standbyListedLongEnough(T0, false, T0 + 21 * DAY_MS)).toBe(true);
  });
  it('committee-3: all three keys, no receipt, accepted after expiry with new dates; two keys cannot use it', () => {
    const r = swapRec('committee-3', [0, 1, 2], { not_before: iso(T0 + 200 * DAY_MS), expires_at: iso(T0 + 260 * DAY_MS) });
    expect(verifyRecordAgainst(v1, r).swapOnly).toBe(true);
    expect(() => verifyRecordAgainst(v1, swapRec('committee-3', [0, 1]))).toThrow(/GOV_COMMITTEE3_NEEDS_ALL/);
    const view = activeGovernance([{ pkg: { record: v1, witness: [] }, ev: { builtIn: true } }, { pkg: { record: r, witness: [] }, ev: { firstSeen: T0 + 200 * DAY_MS } }], T0 + 200 * DAY_MS, recordHash(v1), () => null);
    expect(view.record.version).toBe(2);
  });
  it('committee-3 may change nothing but the swap and the dates', () => {
    expect(() => verifyRecordAgainst(v1, swapRec('committee-3', [0, 1, 2], { root_policies: ['QmEvil'] }))).toThrow(/GOV_COMMITTEE3_ONLY_SWAP/);
    expect(() => verifyRecordAgainst(v1, swapRec('committee-3', [0, 1, 2], { committee: { ...v1.committee, threshold: 2, members: v1.committee.members.slice(0, 3).map((m, i) => (i === 0 ? { ...m, public_key: b64u(sigKeygen().publicKey) } : m)) } }))).toThrow(/GOV_COMMITTEE3_ONLY_SWAP/);
  });
  it('a swap must name a listed standby, an active press, the same key, and retire the removed press', () => {
    expect(() => verifyRecordAgainst(v1, swapRec('holder', [0, 1], { swap: { remove: 'press-1', add: 'nobody', reason: 'lost', route: 'holder', final_checkpoint: final } }))).toThrow(/GOV_SWAP_STANDBY_NOT_LISTED/);
    expect(() => verifyRecordAgainst(v1, swapRec('holder', [0, 1], { swap: { remove: 'ghost', add: 'standby-1', reason: 'lost', route: 'holder', final_checkpoint: cp('ghost', 1) } }))).toThrow(/GOV_SWAP_REMOVE_UNKNOWN/);
    expect(() => verifyRecordAgainst(v1, swapRec('holder', [0, 1], { retired_presses: [] }))).toThrow(/GOV_SWAP_NOT_RETIRED/);
    expect(() => verifyRecordAgainst(v1, swapRec('holder', [0, 1], { presses: [P1, P2] }))).toThrow(/GOV_SWAP_PRESS_LIST/);
  });
});

describe('expiry (120) and format rules (197)', () => {
  it('after expiry only trust-reducing actions and recovery rotations work; alerts at 30, 14 and 3 days; 90 days at most', () => {
    const r = v1, exp = Date.parse(r.expires_at);
    expect(allowedUnderRecord(r, exp - 1, 'trust_adding')).toEqual({ ok: true });
    expect(allowedUnderRecord(r, exp + 1, 'trust_adding')).toEqual({ ok: false, code: 'governance_expired' });
    expect(allowedUnderRecord(r, exp + 120 * DAY_MS, 'trust_reducing')).toEqual({ ok: true });
    expect(allowedUnderRecord(r, exp + 120 * DAY_MS, 'recovery_rotation')).toEqual({ ok: true });
    expect(expiryAlerts(r, exp - 31 * DAY_MS)).toEqual([]); expect(expiryAlerts(r, exp - 30 * DAY_MS)).toEqual([30]);
    expect(expiryAlerts(r, exp - 10 * DAY_MS)).toEqual([30, 14]); expect(expiryAlerts(r, exp - 2 * DAY_MS)).toEqual([30, 14, 3]);
    expect(certTimeAcceptable(r, exp + DAY_MS, 'trust_reducing')).toBe(true); expect(certTimeAcceptable(r, exp + DAY_MS, 'trust_adding')).toBe(false);
    expect(certTimeAcceptable(r, exp + DAY_MS, 'recovery_rotation')).toBe(true); expect(certTimeAcceptable(r, T0 - 1, 'trust_reducing')).toBe(false);
    expect(certTimeAcceptable(r, exp - 1, 'trust_adding', exp - 2)).toBe(false);   // only up to the time the next record took effect
  });
  it('197: min_format refuses earlier formats; only a record lists the Ed25519 fallback', () => {
    expect(formatAccepted(v1, '0.9')).toBe(true); expect(formatAccepted(v1, '0.10')).toBe(true); expect(formatAccepted(v1, '0.8')).toBe(false); expect(formatAccepted(v1, '0.5')).toBe(false);
    expect(didMethodAccepted(v1, 'did:webvh:1.1', 'ML-DSA-44')).toBe(true); expect(didMethodAccepted(v1, 'did:webvh:1.1', 'Ed25519')).toBe(false);
  });
});

describe('limited-key lists (119, 227)', () => {
  const mkApp = (version: number, prev: string | null, exp: number) => signAppList({ v: 1, net: NET, list_version: version, gov_version: 1, prev, apps: [{ scid: 'QmApp' + version, key: 'k' }], expires_at: iso(exp) }, appKey.secretKey);
  const a1 = mkApp(1, null, T0 + 20 * DAY_MS), a2 = mkApp(2, appListHash(a1), T0 + 20 * DAY_MS);
  const rec = (l: typeof a1, minV = 1) => ({ ...v1, app_list: { ...v1.app_list, min_version: minV, min_hash: appListHash(l) } });
  it('a list is signed by its own key, chains by prev, is above the minimum, unexpired, and not older than the holder\'s', () => {
    verifyAppList(a1, { now: T0, rec: rec(a1) }); verifyAppList(a2, { now: T0, rec: rec(a1), prev: a1 });
    expect(() => verifyAppList({ ...a1, apps: [] }, { now: T0, rec: rec(a1) })).toThrow(/LIST_SIGNATURE/);
    expect(() => verifyAppList(signAppList({ ...a1, apps: [] } as never, committee[0]!.secretKey), { now: T0, rec: rec(a1) })).toThrow(/LIST_SIGNATURE/); // not the committee key either
    expect(() => verifyAppList(a1, { now: T0 + 21 * DAY_MS, rec: rec(a1) })).toThrow(/LIST_EXPIRED/);
    expect(() => verifyAppList(a1, { now: T0, rec: rec(a2, 2) })).toThrow(/LIST_BELOW_MINIMUM/);
    expect(() => verifyAppList(a2, { now: T0, rec: rec(a1, 2) })).toThrow(/LIST_MINIMUM_HASH/);
    expect(() => verifyAppList(a1, { now: T0, rec: rec(a1), holderVersion: 2 })).toThrow(/LIST_OLDER_THAN_HOLDER/);
    expect(() => verifyAppList(a2, { now: T0, rec: rec(a1), prev: { ...a1, list_version: 5 } })).toThrow(/LIST_CHAIN/);
    expect(() => verifyAppList(mkApp(1, null, T0 + 40 * DAY_MS), { now: T0, rec: rec(mkApp(1, null, T0 + 40 * DAY_MS)) })).toThrow(/LIST_TOO_LONG/);
  });
  it('a new login site counts only once the holder has had its list for 24 hours; a holder that cannot be reached adds nothing; own status allowance', () => {
    const l1 = signLoginList({ v: 1, net: NET, list_version: 1, gov_version: 1, prev: null, sites: [{ origin: 'https://a.example', added_at: iso(T0), status_per_hour: 5000 }], expires_at: iso(T0 + 20 * DAY_MS) }, loginKey.secretKey);
    const l2 = signLoginList({ v: 1, net: NET, list_version: 2, gov_version: 1, prev: loginListHash(l1), sites: [...l1.sites, { origin: 'https://b.example', added_at: iso(T0 - 365 * DAY_MS) }], expires_at: iso(T0 + 20 * DAY_MS) }, loginKey.secretKey);
    const w1 = signListWitness(NET, 'login', 1, loginListHash(l1), T0, holder.secretKey), w2 = signListWitness(NET, 'login', 2, loginListHash(l2), T0 + 10 * DAY_MS, holder.secretKey);
    const now = T0 + 10 * DAY_MS + 23 * 3_600_000;
    // backdating added_at does not skip the day: only the holder's seen_at counts
    expect(usableSites({ list: l2, witness: w2 }, [{ list: l1, witness: w1 }], now, true).map((s) => s.origin)).toEqual(['https://a.example']);
    expect(usableSites({ list: l2, witness: w2 }, [{ list: l1, witness: w1 }], now + 3_600_000, true).map((s) => s.origin)).toEqual(['https://a.example', 'https://b.example']);
    expect(usableSites({ list: l2, witness: null }, [{ list: l1, witness: w1 }], now + 5 * DAY_MS, false).map((s) => s.origin)).toEqual(['https://a.example']);
    expect(statusAllowance(l2.sites, 'https://a.example')).toBe(5000); expect(statusAllowance(l2.sites, 'https://b.example')).toBe(600); expect(statusAllowance(l2.sites, 'https://c.example')).toBe(600);
    verifyLoginList(l1, { now: T0, rec: { ...v1, login_sites: { ...v1.login_sites, min_hash: loginListHash(l1) } } });
  });
});

describe('recertified list and gap record are committee acts (PR 8.2, 10.1)', () => {
  it('need the threshold of the committee in force', () => {
    const l = signRecertifiedList({ v: 1, kind: 'recertified-list', net: NET, swap_version: 2, batch: 1, entries: [hex(H('x'))] }, [committee[0]!, committee[2]!]);
    expect(verifyRecertifiedList(l, v1)).toBe(true);
    expect(verifyRecertifiedList(signRecertifiedList({ ...l, signatures: undefined } as never, [committee[0]!]), v1)).toBe(false);
    const g = signGapRecord({ v: 1, kind: 'gap-record', net: NET, press: 'press-1', from_position: 10, to_position: 20, from_checkpoint: cp('press-1', 10), to_checkpoint: cp('press-1', 20), cards: ['aa'.repeat(32)], restore_command: 'cc'.repeat(32) }, [committee[1]!, committee[2]!]);
    expect(verifyGapRecord(g, v1)).toBe(true); expect(verifyGapRecord({ ...g, cards: [] }, v1)).toBe(false);
  });
});

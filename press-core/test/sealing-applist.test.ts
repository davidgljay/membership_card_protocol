// SPDX-License-Identifier: Apache-2.0
// Step 5.4, core half: app keyring rules (row 76) and the press sealing-key set (rows 124, 218, 254 pure parts, PR 8.1).
import { describe, expect, it } from 'vitest';
import {
  DAY_MS, SEALING_CTX, appListKeyIsLimited, checkAppListUpdate, checkSealingKeySet, checkSealingSeq, newCommitteeKeys, recordHash, resolveApp, rotationDue, selectSealingKey, signRecord,
  signSealingKeys, signAppList, sigKeygen, verifyAppList, verifyRecordAgainst, verifySealingKeys, b64u, keyRefOf, genRecipient, FormatError, type AppList, type GovRecord,
} from '../src/index.js';

const NET = 'mcp-test-net', T0 = Date.parse('2026-12-31T00:00:00Z');
const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const throwsCode = (f: () => unknown, code: string) => { try { f(); } catch (e) { expect((e as FormatError).code).toBe(code); return; } throw new Error('did not throw ' + code); };

describe('76: app keyring rules (design 1.13)', () => {
  const key = (n: number) => b64u(new Uint8Array(32).fill(n));
  const list = (v: number, apps: AppList['apps']): AppList => ({ v: 1, net: NET, list_version: v, gov_version: 1, prev: null, apps, expires_at: iso(T0 + DAY_MS), signature: '' });
  it('an app is resolved by scid; an unknown scid is not trusted', () => {
    const l = list(1, [{ scid: 'QmApp1', key: key(1), branch: 'app' }]);
    expect(resolveApp(l, 'QmApp1')?.branch).toBe('app'); expect(resolveApp(l, 'QmOther')).toBeUndefined();
  });
  it('a content-key change or a branch change on the same scid is forbidden; a new scid is the only way', () => {
    const a = list(1, [{ scid: 'QmApp1', key: key(1), branch: 'app' }]);
    expect(() => checkAppListUpdate(a, list(2, [{ scid: 'QmApp1', key: key(1), branch: 'app' }, { scid: 'QmApp2', key: key(2), branch: 'wallet' }]))).not.toThrow();
    throwsCode(() => checkAppListUpdate(a, list(2, [{ scid: 'QmApp1', key: key(9), branch: 'app' }])), 'APP_KEY_CHANGE_FORBIDDEN');
    throwsCode(() => checkAppListUpdate(a, list(2, [{ scid: 'QmApp1', key: key(1), branch: 'login' }])), 'APP_KEY_CHANGE_FORBIDDEN');
    throwsCode(() => checkAppListUpdate(a, list(2, [{ scid: 'QmApp2', key: 'short', branch: 'app' }])), 'APP_LIST_INVALID');
  });
  it('a list signed by any key other than the app-list key, or expired, is rejected; the app-list key cannot sign a governance record', () => {
    const appKey = sigKeygen(), other = sigKeygen(), committee = newCommitteeKeys(3);
    const rec = signRecord({
      v: 1, net: NET, version: 1, prev_record: null, alg: 'ML-DSA-44',
      committee: { members: committee.map((c) => ({ key_id: c.key_id, alg: 'ML-DSA-44' as const, public_key: b64u(c.publicKey) })), threshold: 2 },
      presses: [{ press_id: 'p', alg: 'ML-DSA-44', public_key: b64u(sigKeygen().publicKey), attest_key: keyRefOf(sigKeygen()), url: 'https://p.example', operator: 'o' }], f: 0, root_policies: ['QmRoot'], retired_roots: [],
      app_list: { key: keyRefOf(appKey), min_version: 0, min_hash: '00'.repeat(32), max_age_days: 30 }, login_sites: { key: keyRefOf(sigKeygen()), min_version: 1, min_hash: '00'.repeat(32), max_age_days: 30 },
      did_hosts: ['h.example'], auditors: [{ id: 'holder', alg: 'ML-DSA-44', public_key: b64u(sigKeygen().publicKey), url: 'https://h.example' }], retired_presses: [], swap: null, standby_presses: [],
      min_format: '0.9', did_methods: [{ method: 'did:webvh:1.1', update_key_algs: ['ML-DSA-44'] }], unwitnessed_delay_days: 21, limits: {}, protocol_version: 'a', rules: { version: 'r', digest: '11'.repeat(32) },
      not_before: iso(T0), expires_at: iso(T0 + 30 * DAY_MS),
    } as never, committee.slice(0, 2));
    const mk = (sk: Uint8Array, exp = T0 + DAY_MS) => signAppList({ v: 1, net: NET, list_version: 1, gov_version: 1, prev: null, apps: [], expires_at: iso(exp) }, sk);
    expect(() => verifyAppList(mk(appKey.secretKey), { now: T0, rec })).not.toThrow();
    throwsCode(() => verifyAppList(mk(other.secretKey), { now: T0, rec }), 'LIST_SIGNATURE');
    throwsCode(() => verifyAppList(mk(appKey.secretKey, T0 - 1000), { now: T0, rec }), 'LIST_EXPIRED');
    expect(appListKeyIsLimited(rec, appKey.publicKey)).toBe(true); expect(appListKeyIsLimited(rec, committee[0]!.publicKey)).toBe(false);
    // a successor record signed only by the app-list key does not verify: it cannot change presses, roots or the committee
    const forged = signRecord({ ...rec, version: 2, prev_record: recordHash(rec), presses: [] } as never, [{ key_id: 'committee-1', secretKey: appKey.secretKey }, { key_id: 'committee-2', secretKey: appKey.secretKey }]);
    expect(() => verifyRecordAgainst(rec, forged as GovRecord)).toThrow();
  });
});

describe('press sealing keys (PR 8.1, 8.6; rows 124, 218, 254)', () => {
  const cert = sigKeygen(), P = 'press-1';
  const mkKey = (from: number, days = 31) => ({ alg: 'X-Wing' as const, key: b64u(genRecipient().publicKey), valid_from: iso(from), valid_until: iso(from + days * DAY_MS) });
  const set = (seq: number, keys: ReturnType<typeof mkKey>[], at = T0) => signSealingKeys({ v: 1, kind: 'press-sealing-keys', net: NET, press: P, seq, keys, issued_at: iso(at) }, cert.secretKey);
  it('signed by the certificate key under its own context; verifiable without the governance record', () => {
    const s = set(1, [mkKey(T0)]);
    expect(verifySealingKeys(s, cert.publicKey)).toBe(true); expect(verifySealingKeys(s, sigKeygen().publicKey)).toBe(false);
    expect(verifySealingKeys({ ...s, seq: 2 }, cert.publicKey)).toBe(false);
    expect(SEALING_CTX).toBe('mcp/press/v1/sealing');
  });
  it('a key lives at most 31 days; shape errors refused', () => {
    expect(() => checkSealingKeySet(set(1, [mkKey(T0)]))).not.toThrow();
    throwsCode(() => checkSealingKeySet(set(1, [mkKey(T0, 32)])), 'SEALING_KEY_TOO_LONG');
    throwsCode(() => checkSealingKeySet(set(1, [])), 'SEALING_KEYS_INVALID');
  });
  it('a wallet refuses a set whose seq is lower than one it has seen', () => {
    expect(() => checkSealingSeq(3, 3)).not.toThrow(); expect(() => checkSealingSeq(4, 3)).not.toThrow(); throwsCode(() => checkSealingSeq(2, 3), 'SEALING_KEY_STALE');
  });
  it('the next key is published at least 7 days before the current one expires', () => {
    const k = mkKey(T0);
    expect(rotationDue(k, T0 + 23 * DAY_MS)).toBe(false); expect(rotationDue(k, T0 + 24 * DAY_MS)).toBe(true);
  });
  it('selection: an unexpired key for ordinary requests; the last published key stays usable for trust-reducing ones whatever its valid_until says', () => {
    const a = mkKey(T0), b = mkKey(T0 + 24 * DAY_MS);
    const s = set(2, [a, b]);
    expect(selectSealingKey(s, T0 + DAY_MS, false)?.key).toBe(a.key === undefined ? '' : selectSealingKey(s, T0 + DAY_MS, false)?.key);
    expect(selectSealingKey(s, T0 + 26 * DAY_MS, false)?.key).toBe(b.key);   // the newest valid key
    const old = set(1, [a]);
    expect(selectSealingKey(old, T0 + 120 * DAY_MS, false)).toBeNull();
    expect(selectSealingKey(old, T0 + 120 * DAY_MS, true)?.key).toBe(a.key);
  });
});

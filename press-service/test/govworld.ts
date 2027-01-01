// SPDX-License-Identifier: Apache-2.0
// Governance fixtures for the press-service tests: committee keys, a holder, genesis record for the test press, helpers.
import {
  DAY_MS, b64u, keyRefOf, newCommitteeKeys, recordHash, signRecord, sigKeygen, type GovRecord, type Press, type StandbyPress, type SigKey, type Checkpoint,
} from '../../press-core/src/index.js';
import { PRESS_ID, NET, T0 } from './world.js';
import { iso } from '../src/util.js';

export const committee = newCommitteeKeys(3);
export const appKey = sigKeygen(), loginKey = sigKeygen();
export type Keys = { cert: Uint8Array; attest: Uint8Array };
export const pressEntry = (id: string, k: Keys, url = 'https://press.example'): Press => ({ press_id: id, alg: 'ML-DSA-44', public_key: b64u(k.cert), attest_key: { alg: 'ML-DSA-44', public_key: b64u(k.attest) }, url, operator: 'op' });
export const standbyEntry = (id: string, k: Keys, listed = 1): StandbyPress => ({ press_id: id, alg: 'ML-DSA-44', public_key: b64u(k.cert), attest_key: { alg: 'ML-DSA-44', public_key: b64u(k.attest) }, listed_in_version: listed });
export function genesis(opts: { presses: Press[]; standby?: StandbyPress[]; holderPk: Uint8Array; f?: number; notBefore?: number; days?: number; version?: number; over?: Partial<GovRecord> }): GovRecord {
  const nb = opts.notBefore ?? T0 - DAY_MS;
  return signRecord({
    v: 1, net: NET, version: 1, prev_record: null, alg: 'ML-DSA-44',
    committee: { members: committee.map((c) => ({ key_id: c.key_id, alg: 'ML-DSA-44' as const, public_key: b64u(c.publicKey) })), threshold: 2 },
    presses: opts.presses, f: opts.f ?? 0, root_policies: ['QmRoot'], retired_roots: [],
    app_list: { key: keyRefOf(appKey), min_version: 1, min_hash: '00'.repeat(32), max_age_days: 30 }, login_sites: { key: keyRefOf(loginKey), min_version: 1, min_hash: '00'.repeat(32), max_age_days: 30 },
    did_hosts: ['example.com'], auditors: [{ id: 'holder', alg: 'ML-DSA-44', public_key: b64u(opts.holderPk), url: 'https://holder.example' }], retired_presses: [], swap: null,
    standby_presses: opts.standby ?? [], min_format: '0.9', did_methods: [{ method: 'did:webvh:1.1', update_key_algs: ['ML-DSA-44'] }], unwitnessed_delay_days: 21, limits: {},
    protocol_version: 'alpha-1', rules: { version: 'r1', digest: '11'.repeat(32) }, not_before: iso(nb), expires_at: iso(nb + (opts.days ?? 90) * DAY_MS), ...(opts.over ?? {}),
  }, committee.slice(0, 2));
}
export function nextRecord(prev: GovRecord, over: Partial<GovRecord>, signers: { key_id: string; secretKey: Uint8Array }[] = committee.slice(0, 2)): GovRecord {
  return signRecord({ ...prev, version: prev.version + 1, prev_record: recordHash(prev), swap: null, ...over } as Omit<GovRecord, 'signatures'>, signers);
}
export const chainMap = (...rs: GovRecord[]) => new Map(rs.map((r) => [r.version, r]));
export { PRESS_ID, NET };
export type { SigKey, Checkpoint };

// SPDX-License-Identifier: Apache-2.0
// The verifier's view of the governance record chain (press_registry.md 8.1, 8.2, 8.5; plan 6.3 rows 142, 188, 230 and the beta path of 6.4).
// One function turns a chain of committee-signed records, with the independent holder's receipts, into what the verifier checks against: the
// presses and the `q` of each record, the trusted roots, the DID hosts, the expiry and the unwitnessed fallback. Adding a press is a new record in
// the chain; no card, DID or verifier code changes. All rules (delays, receipts, swaps) are press-core's; nothing here re-implements them.
import {
  FormatError, activeGovernance, b64u, cardIdHex, inValidity, isExpired, quorum, recordHash, unb64u, usableSites, verifyAppList, verifyListWitness, verifyLoginList,
  type ActiveView, type ChainEntry, type Evidence, type GovRecord, type ListWitness, type LoginList, type LoginSite, type RecordPackage,
} from '../../press-core/src/index.js';
import type { GovernanceState, PressTrust, VerifierConfig } from './types.js';

export interface GovernanceChain {
  /** the records in order from version 1, each with the holder's receipts that travel with it, and what this install knows (`builtIn`, `firstSeen`) */
  records: { pkg: RecordPackage; ev?: Evidence }[];
  /** `H` of version 1: shipped with the software (PR 8.1) */
  genesisHash: string;
}
export interface GovernanceView {
  active: ActiveView; state: GovernanceState; presses: PressTrust[]; trustedRoots: string[]; retiredRoots: { card: string; effective_date: string }[]; didHosts: string[];
  /** the active record has expired: only trust-reducing results are final (`governance_expired`) */
  expired: boolean;
  /** the independent holder named in the record before the active one (version 1 names it: PR 8.1), or null */
  holder: Uint8Array | null;
}
const holderOf = (r: GovRecord): Uint8Array | null => (r.auditors[0] ? unb64u(r.auditors[0].public_key) : null);
const rootCard = (scid: string): string => { try { return cardIdHex(scid); } catch { return scid; } };

/** What counts at `now`. Throws a FormatError (`GOV_*`) on a broken chain: a verifier with no valid record trusts nothing. */
export function governanceView(chain: GovernanceChain, now: number): GovernanceView {
  const entries: ChainEntry[] = chain.records.map((r) => ({ pkg: r.pkg, ev: r.ev ?? {} }));
  const active = activeGovernance(entries, now, chain.genesisHash, holderOf);
  const rec = active.record;
  const upto = entries.slice(0, active.index + 1).map((e) => e.pkg.record);
  // keys of every press listed in a record that counts, so an old certificate and a head attestation from any of them can be checked; a press removed
  // by a later record counts at once as removed (a certificate it made counts only with a checkpoint proof: not built, so it fails closed)
  const removed = new Set(active.removedPresses);
  const byId = new Map<string, PressTrust>();
  for (const r of upto) for (const p of r.presses) if (!removed.has(p.press_id)) byId.set(p.press_id, { id: p.press_id, cert: unb64u(p.public_key), attest: unb64u(p.attest_key.public_key) });
  const rules: NonNullable<GovernanceState['rules']> = {}, windows: NonNullable<GovernanceState['windows']> = {};
  for (const r of upto) {
    rules[r.version] = { presses: r.presses.map((p) => p.press_id).filter((id) => !removed.has(id)), q: quorum(r.presses.length, r.f) };
    windows[r.version] = { from: Date.parse(r.not_before), until: Date.parse(r.expires_at) };
  }
  const expired = isExpired(rec, now);
  const state: GovernanceState = { rules, windows, expired, unwitnessed: active.unwitnessed.includes(rec.version) };
  return {
    active, state, presses: [...byId.values()], expired,
    trustedRoots: rec.root_policies.filter((x) => !active.removedRoots.includes(x)).map(rootCard),
    retiredRoots: rec.retired_roots.map((x) => ({ card: rootCard(x.scid), effective_date: x.effective_date })),
    didHosts: rec.did_hosts.filter((h) => !active.removedDidHosts.includes(h)),
    holder: active.index > 0 ? holderOf(entries[active.index - 1]!.pkg.record) : holderOf(rec),
  };
}

/** A verifier config whose press list, quorum rules, roots, hosts, expiry and witness state follow the record chain at the verifier's own clock. */
export function configFromGovernance(base: Omit<VerifierConfig, 'presses' | 'trustedRoots' | 'governance' | 'q'> & Partial<Pick<VerifierConfig, 'trustedRoots'>>, chain: GovernanceChain | (() => GovernanceChain)): VerifierConfig {
  const at = () => governanceView(typeof chain === 'function' ? chain() : chain, base.now());
  const cfg: VerifierConfig = {
    ...base, presses: [], trustedRoots: base.trustedRoots ?? [],
    governance: () => at().state,
    // M7: the app list is checked against the key the active record names
    appListVerifier: base.appListVerifier ?? ((l) => { try { verifyAppList(l, { now: base.now(), rec: at().active.record }); return true; } catch { return false; } }),
  };
  // presses, roots and hosts are read per use too: defined as getters so a new record applies to the next check
  Object.defineProperties(cfg, {
    presses: { get: () => at().presses, enumerable: true },
    trustedRoots: { get: () => (base.trustedRoots ?? at().trustedRoots), enumerable: true },
    retiredRoots: { get: () => at().retiredRoots, enumerable: true },
    didHosts: { get: () => base.didHosts ?? at().didHosts, enumerable: true },
  });
  return cfg;
}

/**
 * Login sites a verifier may use now (PR 8.1, row 230): the current list is checked against the record (signature, minimum, expiry, the lifetime cap
 * from the holder's receipt), each receipt against the holder named in the record, and a new site counts only 24 hours after its `seen_at`.
 * A verifier that cannot reach the holder keeps the previous list and adds nothing new.
 */
export function usableLoginSites(rec: GovRecord, current: { list: LoginList; witness: ListWitness | null }, history: { list: LoginList; witness: ListWitness | null }[], now: number, holderReachable: boolean): LoginSite[] {
  const holder = holderOf(rec);
  const sound = (w: ListWitness | null, l: LoginList) => (w && holder && w.net === rec.net && w.list === 'login' && w.list_version === l.list_version && verifyListWitness(w, holder) ? w : null);
  verifyLoginList(current.list, { now, rec, witness: sound(current.witness, current.list), ...(history.length ? { prev: history[history.length - 1]!.list } : {}) });
  const clean = (x: { list: LoginList; witness: ListWitness | null }) => ({ list: x.list, witness: sound(x.witness, x.list) });
  return usableSites(clean(current), history.map(clean), now, holderReachable);
}
void FormatError; void inValidity; void recordHash; void b64u;

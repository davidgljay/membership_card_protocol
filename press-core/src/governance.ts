// SPDX-License-Identifier: Apache-2.0
// Governance record (PR 8.1, 8.2, 8.5), witness receipts, limited-key lists, swap rules. Pure functions: time and evidence are
// passed in, nothing reads a clock (step 5.3). Questions: SPEC-QUESTIONS Q-record-hash, Q-list-age, Q-effective-merge.
import { FormatError, b64u, hex, unb64u } from './bytes.js';
import { H } from './hash.js';
import { canonBytes } from './jcs.js';
import { sigKeygen, signObject, verifyObject } from './sig.js';
import { arr, b64u as sB64u, date, hex32, int, lit, nullable, obj, oneOfLit, opt, re, str, any, validate, type S } from './schema.js';

export const GOV_CTX = {
  record: 'mcp/gov/v1/record', witness: 'mcp/gov/v1/witness', appList: 'mcp/gov/v1/app-list', loginList: 'mcp/gov/v1/login-list',
  listWitness: 'mcp/gov/v1/list-witness', recertified: 'mcp/gov/v1/recertified-list', gap: 'mcp/gov/v1/gap', sealing: 'mcp/press/v1/sealing',
} as const;
export const GOV_LABEL = { record: 'mcp/gov/v1/record', appList: 'mcp/gov/v1/app-list', loginList: 'mcp/gov/v1/login-list' } as const;
export const DAY_MS = 86_400_000;
export const MAX_RECORD_DAYS = 90, TRUST_DELAY_DAYS = 7, DEFAULT_UNWITNESSED_DAYS = 21, FUTURE_RECEIPT_SLACK_MS = 5 * 60_000, LIST_WITNESS_HOURS = 24;

// ---- shapes ----------------------------------------------------------------------------------------------------------------
export interface KeyRef { alg: 'ML-DSA-44'; public_key: string }
export interface Press { press_id: string; alg: 'ML-DSA-44'; public_key: string; attest_key: KeyRef; url: string; operator: string }
export interface StandbyPress { press_id: string; alg: 'ML-DSA-44'; public_key: string; attest_key: KeyRef; listed_in_version: number }
export interface Checkpoint { v: 1; kind: 'checkpoint'; net: string; press: string; tree_size: number; root: string; issued_at: string; signature: string }
export interface LimitedKey { key: KeyRef; min_version: number; min_hash: string; max_age_days: number }
export interface Swap {
  remove: string; add: string; reason: 'lost' | 'stolen' | 'planned'; route: 'holder' | 'committee-3'; final_checkpoint: Checkpoint;
}
export interface GovRecord {
  v: 1; net: string; version: number; prev_record: string | null; alg: 'ML-DSA-44';
  committee: { members: { key_id: string; alg: 'ML-DSA-44'; public_key: string }[]; threshold: number };
  presses: Press[]; f: number; root_policies: string[]; retired_roots: { scid: string; effective_date: string }[];
  app_list: LimitedKey; login_sites: LimitedKey; did_hosts: string[];
  auditors: { id: string; alg: 'ML-DSA-44'; public_key: string; url: string }[];
  retired_presses: { press_id: string; key: string; final_checkpoint: Checkpoint }[];
  swap: Swap | null; standby_presses: StandbyPress[];
  min_format: string; did_methods: { method: string; update_key_algs: string[] }[]; unwitnessed_delay_days: number;
  limits: Record<string, number>; protocol_version: string; rules: { version: string; digest: string };
  not_before: string; expires_at: string; signatures: { key_id: string; alg: 'ML-DSA-44'; sig: string }[];
}
export interface RecordPackage { record: GovRecord; witness: RecordWitness[] }
export interface RecordWitness { v: 1; kind: 'record-witness'; net: string; record_hash: string; seen_at: string; signature: string }
export interface ListWitness { v: 1; kind: 'list-witness'; net: string; list: 'app' | 'login'; list_version: number; list_hash: string; seen_at: string; signature: string }

const keyRef: S = obj({ alg: lit('ML-DSA-44'), public_key: sB64u() });
const limitedKey: S = obj({ key: keyRef, min_version: int(0), min_hash: hex32, max_age_days: int(1, 365) });
const checkpointS: S = obj({ v: lit(1), kind: lit('checkpoint'), net: str(64), press: str(128), tree_size: int(0), root: hex32, issued_at: date, signature: sB64u() });
export const govRecordSchema: S = obj({
  v: lit(1), net: re(/^[A-Za-z0-9._-]{1,64}$/, 64), version: int(1), prev_record: nullable(hex32), alg: lit('ML-DSA-44'),
  committee: obj({ members: arr(obj({ key_id: str(64), alg: lit('ML-DSA-44'), public_key: sB64u() }), 16), threshold: int(1, 16) }),
  presses: arr(obj({ press_id: str(128), alg: lit('ML-DSA-44'), public_key: sB64u(), attest_key: keyRef, url: str(256), operator: str(128) }), 32),
  f: int(0, 10), root_policies: arr(str(128), 64), retired_roots: arr(obj({ scid: str(128), effective_date: date }), 64),
  app_list: limitedKey, login_sites: limitedKey, did_hosts: arr(str(256), 64),
  auditors: arr(obj({ id: str(64), alg: lit('ML-DSA-44'), public_key: sB64u(), url: str(256) }), 8),
  retired_presses: arr(obj({ press_id: str(128), key: sB64u(), final_checkpoint: checkpointS }), 64),
  swap: nullable(obj({ remove: str(128), add: str(128), reason: oneOfLit('lost', 'stolen', 'planned'), route: oneOfLit('holder', 'committee-3'), final_checkpoint: checkpointS })),
  standby_presses: arr(obj({ press_id: str(128), alg: lit('ML-DSA-44'), public_key: sB64u(), attest_key: keyRef, listed_in_version: int(1) }), 8),
  min_format: str(32), did_methods: arr(obj({ method: str(64), update_key_algs: arr(str(32), 8) }), 8), unwitnessed_delay_days: int(1, 365),
  limits: any, protocol_version: str(64), rules: obj({ version: str(64), digest: hex32 }),
  not_before: date, expires_at: date, signatures: arr(obj({ key_id: str(64), alg: lit('ML-DSA-44'), sig: sB64u() }), 16),
});

// ---- hashing and signing -----------------------------------------------------------------------------------------------------
const bodyOf = (r: GovRecord): Omit<GovRecord, 'signatures'> => { const { signatures: _s, ...rest } = r; void _s; return rest; };
/** The record's hash is over the record WITHOUT its signatures, so it does not depend on which two of three signed (Q-record-hash). */
export const recordHash = (r: GovRecord): string => hex(H(GOV_LABEL.record, canonBytes(bodyOf(r))));
/** q from n and f (PR 4): floor((n+f)/2)+1. Never set by hand. */
export const quorum = (n: number, f: number): number => Math.floor((n + f) / 2) + 1;
export const verifierQueries = (n: number, f: number): number => n - quorum(n, f) + f + 1;
export function signRecord(r: Omit<GovRecord, 'signatures'> & { signatures?: GovRecord['signatures'] }, signers: { key_id: string; secretKey: Uint8Array }[]): GovRecord {
  const body = bodyOf({ ...r, signatures: [] } as GovRecord);
  return { ...body, signatures: signers.map((s) => ({ key_id: s.key_id, alg: 'ML-DSA-44' as const, sig: b64u(signObject(GOV_CTX.record, body, s.secretKey)) })) };
}
/** How many DISTINCT members of `committee` signed the record body. Unknown key ids, repeats and wrong signatures count nothing. */
export function countCommitteeSignatures(r: GovRecord, committee: GovRecord['committee']): number {
  const body = bodyOf(r), seen = new Set<string>();
  for (const s of r.signatures) {
    const m = committee.members.find((x) => x.key_id === s.key_id);
    if (!m || seen.has(s.key_id)) continue;
    if (verifyObject(GOV_CTX.record, body, unb64u(s.sig), unb64u(m.public_key))) seen.add(s.key_id);
  }
  return seen.size;
}

// ---- one record's own shape ------------------------------------------------------------------------------------------------------
/** Checks that need no previous record: schema, 90 day cap, committee shape, presses, q from n and f. Throws FormatError(code). */
export function checkRecordShape(r: GovRecord): void {
  validate(govRecordSchema, r);
  const nb = Date.parse(r.not_before), ex = Date.parse(r.expires_at);
  if (!(ex > nb)) throw new FormatError('GOV_BAD_DATES');
  if (ex - nb > MAX_RECORD_DAYS * DAY_MS) throw new FormatError('GOV_EXPIRY_TOO_LONG');
  const ids = new Set(r.committee.members.map((m) => m.key_id)), keys = new Set(r.committee.members.map((m) => m.public_key));
  if (ids.size !== r.committee.members.length || keys.size !== r.committee.members.length) throw new FormatError('GOV_COMMITTEE_DUPLICATE');
  if (r.committee.members.length < 3 || r.committee.threshold < 2 || r.committee.threshold > r.committee.members.length) throw new FormatError('GOV_COMMITTEE_SHAPE');
  const pids = new Set(r.presses.map((p) => p.press_id));
  if (r.presses.length < 1 || pids.size !== r.presses.length) throw new FormatError('GOV_PRESS_LIST');
  if (r.presses.length === 2 && r.f === 0) { /* allowed but poor (PR 1.3): q = 2 */ }
  if (r.f > 0 && r.presses.length < 3 * r.f + 1) throw new FormatError('GOV_F_TOO_LARGE');
  for (const s of r.standby_presses) if (pids.has(s.press_id)) throw new FormatError('GOV_STANDBY_IS_ACTIVE');
  if ((r.version === 1) !== (r.prev_record === null)) throw new FormatError('GOV_PREV_RECORD');
  if (r.swap) {
    if (r.swap.final_checkpoint.press !== r.swap.remove) throw new FormatError('GOV_SWAP_CHECKPOINT');
  }
}
export const isExpired = (r: GovRecord, now: number): boolean => now > Date.parse(r.expires_at);
export const inValidity = (r: GovRecord, t: number): boolean => t >= Date.parse(r.not_before) && t <= Date.parse(r.expires_at);

// ---- what changed ---------------------------------------------------------------------------------------------------------------
export interface Change { renewal: boolean; trustAdding: string[]; trustReducing: string[]; swapOnly: boolean }
const sortedJ = (x: unknown) => hex(canonBytes(x));
const setOf = <T>(xs: T[], k: (x: T) => string) => new Set(xs.map(k));
const added = <T>(next: T[], prev: T[], k: (x: T) => string) => { const p = setOf(prev, k); return next.filter((x) => !p.has(k(x))); };
const limitKeys = (r: GovRecord) => Object.keys(r.limits);
/** Classifies the difference between two consecutive records (PR 8.2). Looser limits and every added trust count as trust-adding. */
export function classifyChange(prev: GovRecord, next: GovRecord): Change {
  const add: string[] = [], red: string[] = [];
  const pk = (p: { press_id: string }) => p.press_id;
  if (added(next.presses, prev.presses, pk).length) add.push('presses');
  if (added(prev.presses, next.presses, pk).length) red.push('presses');
  const mk = (m: { key_id: string; public_key: string }) => m.key_id + ':' + m.public_key;
  if (added(next.committee.members, prev.committee.members, mk).length) add.push('committee');
  if (next.committee.threshold < prev.committee.threshold) add.push('committee_threshold');
  if (added(prev.committee.members, next.committee.members, mk).length) red.push('committee');
  if (added(next.root_policies, prev.root_policies, (x) => x).length) add.push('root_policies');
  if (added(prev.root_policies, next.root_policies, (x) => x).length) red.push('root_policies');
  if (next.rules.digest !== prev.rules.digest || next.rules.version !== prev.rules.version) add.push('rules');
  if (sortedJ(next.app_list.key) !== sortedJ(prev.app_list.key)) add.push('app_list_key');
  if (sortedJ(next.login_sites.key) !== sortedJ(prev.login_sites.key)) add.push('login_sites_key');
  if (added(next.did_hosts, prev.did_hosts, (x) => x).length) add.push('did_hosts');
  if (added(prev.did_hosts, next.did_hosts, (x) => x).length) red.push('did_hosts');
  if (added(next.auditors, prev.auditors, (a) => a.id + ':' + a.public_key).length) add.push('auditors');
  if (added(next.standby_presses, prev.standby_presses, pk).length) add.push('standby_presses');
  if (next.f !== prev.f) add.push('f');
  if (added(next.did_methods, prev.did_methods, (d) => d.method + '|' + d.update_key_algs.join(',')).length) add.push('did_methods');
  for (const k of new Set([...limitKeys(prev), ...limitKeys(next)])) {
    const a = prev.limits[k], b = next.limits[k];
    if (b !== undefined && (a === undefined || b > a)) add.push('limits'); // a looser (higher) or new limit adds trust
  }
  if (next.min_format < prev.min_format) add.push('min_format');
  const neutral = (r: GovRecord) => ({ ...bodyOf(r), version: 0, prev_record: null, not_before: '', expires_at: '' });
  const renewal = sortedJ(neutral(next)) === sortedJ(neutral(prev));
  return { renewal, trustAdding: [...new Set(add)], trustReducing: [...new Set(red)], swapOnly: false };
}

// ---- the chain -----------------------------------------------------------------------------------------------------------------
/**
 * Verifies `next` against `prev`: version +1, hash link, threshold of the PREVIOUS committee (committee-3 route: all of it), and the rules
 * of the swap route. `now` is only used for the rule "a renewal and an emergency swap are accepted after the previous record expired";
 * every other record is refused once `prev` expired (it cannot be signed in a lapsed network? no: a record is a committee act,
 * it only needs the signatures; the expiry applies to certificates). Throws FormatError.
 */
export function verifyRecordAgainst(prev: GovRecord, next: GovRecord, opts: { holderRouteWitnessed?: boolean } = {}): Change {
  void opts;
  checkRecordShape(next);
  if (next.net !== prev.net) throw new FormatError('GOV_NET_CHANGED');
  if (next.version !== prev.version + 1) throw new FormatError('GOV_VERSION');
  if (next.prev_record !== recordHash(prev)) throw new FormatError('GOV_PREV_RECORD');
  const n = countCommitteeSignatures(next, prev.committee);
  const ch = classifyChange(prev, next);
  if (next.swap?.route === 'committee-3') {
    if (n < prev.committee.members.length || prev.committee.members.length < 3) throw new FormatError('GOV_COMMITTEE3_NEEDS_ALL');
    checkSwap(prev, next);
    if (!swapChangesOnlySwap(prev, next)) throw new FormatError('GOV_COMMITTEE3_ONLY_SWAP');
    return { ...ch, swapOnly: true };
  }
  if (n < prev.committee.threshold) throw new FormatError('GOV_TOO_FEW_SIGNATURES');
  if (next.swap) checkSwap(prev, next);
  return ch;
}
/** The swap object must name an active press and a listed standby, and the press list must change by exactly that swap. */
export function checkSwap(prev: GovRecord, next: GovRecord): void {
  const s = next.swap; if (!s) return;
  if (!prev.presses.some((p) => p.press_id === s.remove)) throw new FormatError('GOV_SWAP_REMOVE_UNKNOWN');
  const sb = prev.standby_presses.find((p) => p.press_id === s.add);
  if (!sb) throw new FormatError('GOV_SWAP_STANDBY_NOT_LISTED');
  const want = prev.presses.filter((p) => p.press_id !== s.remove).map((p) => p.press_id).concat(s.add).sort();
  if (JSON.stringify(next.presses.map((p) => p.press_id).sort()) !== JSON.stringify(want)) throw new FormatError('GOV_SWAP_PRESS_LIST');
  const np = next.presses.find((p) => p.press_id === s.add)!;
  if (np.public_key !== sb.public_key || sortedJ(np.attest_key) !== sortedJ(sb.attest_key)) throw new FormatError('GOV_SWAP_KEY_MISMATCH');
  if (!next.retired_presses.some((r) => r.press_id === s.remove && sortedJ(r.final_checkpoint) === sortedJ(s.final_checkpoint))) throw new FormatError('GOV_SWAP_NOT_RETIRED');
  if (next.f !== prev.f) throw new FormatError('GOV_SWAP_CHANGES_F');
}
/** committee-3 may change nothing except the swap and the dates (PR 8.2). */
export function swapChangesOnlySwap(prev: GovRecord, next: GovRecord): boolean {
  const s = next.swap!;
  const strip = (r: GovRecord, isNext: boolean) => {
    const b: Record<string, unknown> = { ...bodyOf(r), version: 0, prev_record: null, not_before: '', expires_at: '', swap: null };
    b.presses = (r.presses as Press[]).filter((p) => p.press_id !== s.remove && p.press_id !== s.add);
    b.standby_presses = (r.standby_presses as StandbyPress[]).filter((p) => p.press_id !== s.add);
    b.retired_presses = (r.retired_presses).filter((p) => p.press_id !== s.remove);
    void isNext; return b;
  };
  return sortedJ(strip(prev, false)) === sortedJ(strip(next, true));
}

// ---- witness receipts and effective times ----------------------------------------------------------------------------------------
export function signRecordWitness(net: string, recordHashHex: string, seenAtMs: number, holderSk: Uint8Array): RecordWitness {
  const body = { v: 1 as const, kind: 'record-witness' as const, net, record_hash: recordHashHex, seen_at: new Date(Math.floor(seenAtMs / 1000) * 1000).toISOString().replace('.000Z', 'Z') };
  return { ...body, signature: b64u(signObject(GOV_CTX.witness, body, holderSk)) };
}
export function verifyRecordWitness(w: RecordWitness, r: GovRecord, holderPk: Uint8Array): boolean {
  const { signature, ...rest } = w;
  return w.net === r.net && w.record_hash === recordHash(r) && verifyObject(GOV_CTX.witness, rest, unb64u(signature), holderPk);
}
export function signListWitness(net: string, list: 'app' | 'login', version: number, listHashHex: string, seenAtMs: number, holderSk: Uint8Array): ListWitness {
  const body = { v: 1 as const, kind: 'list-witness' as const, net, list, list_version: version, list_hash: listHashHex, seen_at: new Date(Math.floor(seenAtMs / 1000) * 1000).toISOString().replace('.000Z', 'Z') };
  return { ...body, signature: b64u(signObject(GOV_CTX.listWitness, body, holderSk)) };
}
export function verifyListWitness(w: ListWitness, holderPk: Uint8Array): boolean {
  const { signature, ...rest } = w;
  return verifyObject(GOV_CTX.listWitness, rest, unb64u(signature), holderPk);
}

export interface Evidence {
  /** the independent holder's receipt, if the client has one */
  witness?: RecordWitness | null | undefined;
  /** when this client first saw the record; `builtIn` records count as seen long ago (a new install does not start its own 21 days) */
  firstSeen?: number; builtIn?: boolean;
}
/**
 * The time from which the TRUST-ADDING part of `rec` counts for a client (PR 8.1, 8.2, tests 140, 141, 143, 223):
 * the later of `not_before` and receipt `seen_at` + 7 days (a receipt more than 5 minutes ahead of the client's clock is ignored),
 * and never later than `firstSeen` + `unwitnessed_delay_days` (21 by default). A renewal, a removal and a built-in record count at once.
 * Returns -Infinity for "at once". `holderPk` is the holder named in the PREVIOUS record.
 */
export function effectiveTime(rec: GovRecord, change: Change, ev: Evidence, holderPk: Uint8Array | null, clientNow: number): number {
  if (ev.builtIn || change.renewal || change.trustAdding.length === 0) return Number.NEGATIVE_INFINITY;
  const nb = Date.parse(rec.not_before), delay = (rec.swap ? 0 : TRUST_DELAY_DAYS) * DAY_MS;
  const candidates: number[] = [];
  const w = ev.witness;
  if (w && holderPk && verifyRecordWitness(w, rec, holderPk)) {
    const seen = Date.parse(w.seen_at);
    if (seen <= clientNow + FUTURE_RECEIPT_SLACK_MS) candidates.push(Math.max(nb, seen + delay));
  }
  if (ev.firstSeen !== undefined) candidates.push(Math.max(nb, ev.firstSeen + rec.unwitnessed_delay_days * DAY_MS));
  return candidates.length ? Math.min(...candidates) : Number.POSITIVE_INFINITY;
}
/** True when the record adds trust, has no usable holder receipt and is therefore running on the fallback (`governance_unwitnessed`). */
export function isUnwitnessed(rec: GovRecord, change: Change, ev: Evidence, holderPk: Uint8Array | null, clientNow: number): boolean {
  if (ev.builtIn || change.renewal || change.trustAdding.length === 0) return false;
  const w = ev.witness;
  return !(w && holderPk && verifyRecordWitness(w, rec, holderPk) && Date.parse(w.seen_at) <= clientNow + FUTURE_RECEIPT_SLACK_MS);
}

export interface ChainEntry { pkg: RecordPackage; ev: Evidence }
export interface ActiveView {
  /** the latest record whose trust-adding part already counts */
  record: GovRecord; index: number;
  /** presses removed by later records that are not yet fully effective: removals count at once */
  removedPresses: string[]; removedRoots: string[]; removedDidHosts: string[];
  /** a later record is waiting for its delay */
  pending: { version: number; effectiveAt: number }[]; unwitnessed: number[];
}
/**
 * Verifies the whole chain (version 1 must equal `genesisHash`) and says which record's trust-adding part counts at `now`.
 * Trust-reducing parts of every verified later record count at once (removals), exactly as PR 8.2 says.
 */
export function activeGovernance(chain: ChainEntry[], now: number, genesisHash: string, holderOf: (r: GovRecord) => Uint8Array | null): ActiveView {
  if (chain.length === 0) throw new FormatError('GOV_EMPTY');
  const first = chain[0]!.pkg.record;
  checkRecordShape(first);
  if (first.version !== 1 || recordHash(first) !== genesisHash) throw new FormatError('GOV_GENESIS_MISMATCH');
  let active = 0; const pending: ActiveView['pending'] = [], unwitnessed: number[] = [];
  const removed = { p: new Set<string>(), r: new Set<string>(), d: new Set<string>() };
  let blocked = false;
  for (let i = 1; i < chain.length; i++) {
    const prev = chain[i - 1]!.pkg.record, cur = chain[i]!.pkg.record;
    const ch = verifyRecordAgainst(prev, cur);
    const holder = holderOf(prev);
    const eff = cur.swap?.route === 'committee-3' ? Number.NEGATIVE_INFINITY : effectiveTime(cur, ch, { ...chain[i]!.ev, witness: chain[i]!.pkg.witness[0] ?? chain[i]!.ev.witness }, holder, now);
    if (isUnwitnessed(cur, ch, { ...chain[i]!.ev, witness: chain[i]!.pkg.witness[0] ?? chain[i]!.ev.witness }, holder, now) && cur.swap?.route !== 'committee-3') unwitnessed.push(cur.version);
    if (!blocked && eff <= now) active = i;
    else { blocked = true; pending.push({ version: cur.version, effectiveAt: eff }); }
    if (blocked) {
      const base = chain[active]!.pkg.record;
      for (const p of base.presses) if (!cur.presses.some((x) => x.press_id === p.press_id)) removed.p.add(p.press_id);
      for (const x of base.root_policies) if (!cur.root_policies.includes(x)) removed.r.add(x);
      for (const x of base.did_hosts) if (!cur.did_hosts.includes(x)) removed.d.add(x);
    }
  }
  return { record: chain[active]!.pkg.record, index: active, removedPresses: [...removed.p], removedRoots: [...removed.r], removedDidHosts: [...removed.d], pending, unwitnessed };
}

/** Standby rule (PR 8.2): listed in an earlier record at least 7 days before the swap (21 without a witness). */
export function standbyListedLongEnough(listedEffectiveAt: number, listedWitnessed: boolean, swapTime: number): boolean {
  return swapTime - listedEffectiveAt >= (listedWitnessed ? TRUST_DELAY_DAYS : DEFAULT_UNWITNESSED_DAYS) * DAY_MS;
}

// ---- expiry (PR 8.5) -------------------------------------------------------------------------------------------------------------
export type ActionClass = 'trust_adding' | 'trust_reducing' | 'recovery_rotation';
export type GovCheck = { ok: true } | { ok: false; code: 'governance_expired' };
/** After the record expired only trust-reducing actions and recovery-key rotations are allowed. */
export function allowedUnderRecord(r: GovRecord, now: number, action: ActionClass): GovCheck {
  if (!isExpired(r, now) || action !== 'trust_adding') return { ok: true };
  return { ok: false, code: 'governance_expired' };
}
/** Operator alerts 30, 14 and 3 days before expiry (PR 8.5): the alert levels that are due now. */
export function expiryAlerts(r: GovRecord, now: number): (30 | 14 | 3)[] {
  const left = Date.parse(r.expires_at) - now;
  return ([30, 14, 3] as const).filter((d) => left <= d * DAY_MS && left > -Infinity);
}
/** A certificate time counts under `rec` (PR 5.7, 10): inside its validity, or later when trust-reducing / a recovery rotation. */
export function certTimeAcceptable(rec: GovRecord, t: number, action: ActionClass, nextEffectiveAt?: number): boolean {
  if (t < Date.parse(rec.not_before)) return false;
  if (nextEffectiveAt !== undefined && t >= nextEffectiveAt) return false;
  return t <= Date.parse(rec.expires_at) || action !== 'trust_adding';
}

// ---- format and DID methods (PR 8.1, PCF 4.7; test 197) ------------------------------------------------------------------------------
const verKey = (s: string) => s.split('.').map((x) => Number(x));
export function formatAccepted(rec: GovRecord, objectFormat: string): boolean {
  const a = verKey(objectFormat), b = verKey(rec.min_format);
  for (let i = 0; i < Math.max(a.length, b.length); i++) { const x = a[i] ?? 0, y = b[i] ?? 0; if (x !== y) return x > y; }
  return true;
}
export const didMethodAccepted = (rec: GovRecord, method: string, alg: string): boolean => rec.did_methods.some((d) => d.method === method && d.update_key_algs.includes(alg));

// ---- limited-key lists (PR 8.1; tests 119, 227) ------------------------------------------------------------------------------------------
/** `requester_did` and `requester_pubkey` bind a login request to the site (login-requester-binding.md, option A); a site without them cannot be used for login. */
export interface LoginSite { origin: string; added_at: string; status_per_hour?: number; requester_did?: string; requester_pubkey?: string }
export interface LoginList { v: 1; net: string; list_version: number; gov_version: number; prev: string | null; sites: LoginSite[]; expires_at: string; signature: string }
/** An app of the keyring (design 1.13): the card's scid, its content key (base64url, 32 bytes), its branch and parent. `key` is the content key. */
export interface AppEntry { scid: string; key: string; parent?: string; branch?: 'wallet' | 'app' | 'login' }
export interface AppList { v: 1; net: string; list_version: number; gov_version: number; prev: string | null; apps: AppEntry[]; expires_at: string; signature: string }
const hashList = (label: string, l: { signature: string }) => { const { signature: _s, ...rest } = l; void _s; return hex(H(label, canonBytes(rest))); };
/** The list hash covers the list WITHOUT its signature (Q-record-hash). */
export const appListHash = (l: AppList): string => hashList(GOV_LABEL.appList, l);
export const loginListHash = (l: LoginList): string => hashList(GOV_LABEL.loginList, l);
const withoutSig = (l: { signature: string }) => { const { signature: _s, ...rest } = l; void _s; return rest; };
export const signAppList = (l: Omit<AppList, 'signature'>, sk: Uint8Array): AppList => ({ ...l, signature: b64u(signObject(GOV_CTX.appList, l, sk)) });
export const signLoginList = (l: Omit<LoginList, 'signature'>, sk: Uint8Array): LoginList => ({ ...l, signature: b64u(signObject(GOV_CTX.loginList, l, sk)) });
export interface ListCheckCtx { now: number; rec: GovRecord; /** the newest list version the independent holder shows, when known */ holderVersion?: number; witness?: ListWitness | null; prev?: AppList | LoginList | null }
function checkList(kind: 'app' | 'login', l: AppList | LoginList, c: ListCheckCtx): void {
  const lim = kind === 'app' ? c.rec.app_list : c.rec.login_sites, ctx = kind === 'app' ? GOV_CTX.appList : GOV_CTX.loginList;
  if (l.v !== 1 || l.net !== c.rec.net) throw new FormatError('LIST_NET');
  if (!verifyObject(ctx, withoutSig(l), unb64u(l.signature), unb64u(lim.key.public_key))) throw new FormatError('LIST_SIGNATURE');
  if (l.list_version < lim.min_version) throw new FormatError('LIST_BELOW_MINIMUM');
  const h = kind === 'app' ? appListHash(l as AppList) : loginListHash(l as LoginList);
  if (l.list_version === lim.min_version && h !== lim.min_hash) throw new FormatError('LIST_MINIMUM_HASH');
  if (c.now > Date.parse(l.expires_at)) throw new FormatError('LIST_EXPIRED');
  if (c.holderVersion !== undefined && l.list_version < c.holderVersion) throw new FormatError('LIST_OLDER_THAN_HOLDER');
  // the list's own lifetime cap: expires_at at most max_age_days after the holder first saw it (or now, without a receipt) (Q-list-age)
  const base = c.witness ? Date.parse(c.witness.seen_at) : c.now;
  if (Date.parse(l.expires_at) > base + lim.max_age_days * DAY_MS) throw new FormatError('LIST_TOO_LONG');
  if (c.prev && (l.prev !== (kind === 'app' ? appListHash(c.prev as AppList) : loginListHash(c.prev as LoginList)) || l.list_version !== c.prev.list_version + 1)) throw new FormatError('LIST_CHAIN');
}
export const verifyAppList = (l: AppList, c: ListCheckCtx) => checkList('app', l, c);
export const verifyLoginList = (l: LoginList, c: ListCheckCtx) => checkList('login', l, c);
/**
 * Sites a verifier may use now (PR 8.1): present in the current list, and first seen by the independent holder at least 24 hours ago.
 * `history` are earlier lists with the holder's receipts. A verifier that cannot reach the holder (`holderReachable` false) keeps the
 * previous list and adds nothing new.
 */
export function usableSites(current: { list: LoginList; witness: ListWitness | null }, history: { list: LoginList; witness: ListWitness | null }[], now: number, holderReachable: boolean): LoginSite[] {
  const old = (w: ListWitness | null) => !!w && now - Date.parse(w.seen_at) >= LIST_WITNESS_HOURS * 3_600_000;
  if (!holderReachable && !old(current.witness)) { const last = [...history].reverse().find((h) => old(h.witness)); return last ? last.list.sites : []; }
  const firstSeen = new Map<string, boolean>();
  for (const h of [...history, current]) for (const s of h.list.sites) if (!firstSeen.get(s.origin) && old(h.witness)) firstSeen.set(s.origin, true);
  return current.list.sites.filter((s) => firstSeen.get(s.origin));
}
export const DEFAULT_STATUS_PER_HOUR = 600;
/** A site's own status-lookup allowance (R5-M4); a site without one gets the default of PR 10.2. */
export const statusAllowance = (sites: LoginSite[], origin: string, dflt = DEFAULT_STATUS_PER_HOUR): number => sites.find((s) => s.origin === origin)?.status_per_hour ?? dflt;

// ---- recertified list and gap record (PR 8.2, 10.1) ----------------------------------------------------------------------------------------
export interface RecertifiedList { v: 1; kind: 'recertified-list'; net: string; swap_version: number; batch: number; entries: string[]; signatures: { key_id: string; alg: 'ML-DSA-44'; sig: string }[] }
export interface GapRecord { v: 1; kind: 'gap-record'; net: string; press: string; from_position: number; to_position: number; from_checkpoint: Checkpoint; to_checkpoint: Checkpoint; cards: string[];
  /** round 8 (K7, W119): the hash of the operator's restore command that closed this press; a record made for an earlier restore is refused, so it cannot be replayed with a new operator command */
  restore_command: string;
  /** round 6 (G1): a restore that ends before the journal head the holder signed (`JOURNAL_BEHIND_HOLDER`) has lost private rows, such as a freeze, that no public log shows. The record then names the lost journal rows
   *  (`from_row` is the first row after the restored journal, `to_row` the holder's signed head) and the cards whose freeze may be lost; each issuer is told to send her orders again. */
  lost_private?: { from_row: number; to_row: number; freezes: { card: string }[];
    /** round 7 (J4): with `freezes: []` the committee must SAY that it knows of none lost (`none_lost: true`, inside what it signs); an empty list alone is refused. Provisional, unconfirmed by the owner. */
    none_lost?: true };
  signatures: { key_id: string; alg: 'ML-DSA-44'; sig: string }[] }
function signMany<T extends { signatures: unknown }>(ctx: string, o: Omit<T, 'signatures'>, signers: { key_id: string; secretKey: Uint8Array }[]): T {
  return { ...o, signatures: signers.map((s) => ({ key_id: s.key_id, alg: 'ML-DSA-44' as const, sig: b64u(signObject(ctx, o, s.secretKey)) })) } as unknown as T;
}
function countSigs(ctx: string, o: { signatures: { key_id: string; sig: string }[] }, committee: GovRecord['committee']): number {
  const { signatures, ...body } = o as { signatures: { key_id: string; sig: string }[] } & Record<string, unknown>; const seen = new Set<string>();
  for (const s of signatures) { const m = committee.members.find((x) => x.key_id === s.key_id); if (m && !seen.has(s.key_id) && verifyObject(ctx, body, unb64u(s.sig), unb64u(m.public_key))) seen.add(s.key_id); }
  return seen.size;
}
export const signRecertifiedList = (o: Omit<RecertifiedList, 'signatures'>, signers: { key_id: string; secretKey: Uint8Array }[]) => signMany<RecertifiedList>(GOV_CTX.recertified, o, signers);
export const verifyRecertifiedList = (l: RecertifiedList, rec: GovRecord): boolean => l.kind === 'recertified-list' && l.net === rec.net && countSigs(GOV_CTX.recertified, l, rec.committee) >= rec.committee.threshold;
export const signGapRecord = (o: Omit<GapRecord, 'signatures'>, signers: { key_id: string; secretKey: Uint8Array }[]) => signMany<GapRecord>(GOV_CTX.gap, o, signers);
export const verifyGapRecord = (g: GapRecord, rec: GovRecord): boolean => g.kind === 'gap-record' && g.net === rec.net && countSigs(GOV_CTX.gap, g, rec.committee) >= rec.committee.threshold;

// ---- helpers for tests and operators ---------------------------------------------------------------------------------------------------------
export const newCommitteeKeys = (n = 3) => Array.from({ length: n }, (_, i) => ({ key_id: `committee-${i + 1}`, ...sigKeygen() }));
export { b64u };
export const keyRefOf = (k: { publicKey: Uint8Array }): KeyRef => ({ alg: 'ML-DSA-44', public_key: b64u(k.publicKey) });
void opt; void hex32;

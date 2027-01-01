// SPDX-License-Identifier: Apache-2.0
// Shared helpers of the press service: the request context, refusals, DID key lookup, certificates, counters and state.
import {
  CTX, FormatError, H, L, aeadOpen, aeadSeal, b64u, canonBytes, entryDigest, fromMultikey, hex, signObject, unb64u, unhex, utf8,
  type DidLog, type EntryInfo, type Recipient,
} from '../../press-core/src/index.js';
import { Overlay, type Tx } from './storage.js';
import { appendLeaf, currentTree } from './merkle.js';
import { CTX_APPROVAL, CTX_COMMIT, leafHashOf } from './verify.js';
import { DEFAULT_LIMITS, type OfferEntryT, type SubcardEntryT, type CardState, type Certificate, type DeletionEntry, type Freeze, type HeadAttestation, type Limits, type PendingAnswer, type PressConfig, type RegistryEntry } from './types.js';
import { DAY, HOUR, MIN, iso, pad10, secs } from './util.js';
import { OP_CLASS, allowed, refusalCode, type OpName, type PressState } from './state.js';

export interface SealKey { seq: number; pub: string; sec: string; valid_from: number; valid_until: number }
export class Refuse extends Error {
  constructor(public readonly code: string, public readonly detail?: string, public readonly pressTime?: string, public real?: string) { super(code); }
}
/** Request context: the write buffer, the press time, and whether the requester has passed the permission check (PCF 7.2 item 12). */
export class Ctx {
  authed = false;
  /** the sealing keys of this press, loaded at the start of the request (design: monthly rotation) */
  sealKeys: SealKey[] = [];
  /** which key opened the last sealed key: used to refuse an expired key for an ordinary request */
  sealUsed: { seq: number; expired: boolean } | null = null;
  /** the stored press state, read at the start of the request (state.ts) */
  state: PressState = 'OPEN';
  /** the adopted governance version (PR 8.2): certificates and attestations name it */
  govVersion: number;
  constructor(readonly tx: Overlay, readonly now: number, readonly cfg: PressConfig, govVersion?: number) { this.govVersion = govVersion ?? cfg.govVersion; }
  /** The one gate: this operation's class against the state (OP_CLASS). Public codes; they carry the press time. */
  gate(op: OpName): void { if (!allowed(this.state, OP_CLASS[op])) throw new Refuse(refusalCode(this.state), undefined, iso(this.now), refusalCode(this.state)); }
  /** The specific code only after the permission check; the generic REFUSED before it. */
  fail(code: string, detail?: string): never { throw new Refuse(this.authed ? code : 'REFUSED', this.authed ? detail : undefined, undefined, code + (detail ? ':' + detail : '')); }
  /** A refusal caused by the press clock (a date or expiry): the code as `fail` gives it, and always the press time, so a wallet whose clock is the right one can retry (round 6, G5). */
  failTime(code: string, detail?: string): never { throw new Refuse(this.authed ? code : 'REFUSED', this.authed ? detail : undefined, iso(this.now), code + (detail ? ':' + detail : '')); }
  /** Failures that carry no secret about the card whatever the requester (wrong clock). */
  failPublic(code: string): never { throw new Refuse(code, undefined, iso(this.now)); }
  limits(): Limits { return { ...DEFAULT_LIMITS, ...(this.cfg.limits ?? {}) }; }
  async alarm(kind: string, detail: Record<string, unknown> = {}) {
    const n = ((await this.tx.get<number>('meta/alarm_seq')) ?? 0) + 1;
    await this.tx.putSticky('meta/alarm_seq', n);
    await this.tx.putSticky(`alarm/${pad10(n)}`, { kind, time: iso(this.now), ...detail });
  }
  /** Sticky counter: counts even when the request is refused afterwards. Returns the new count. */
  async bump(key: string, ttlMs: number): Promise<number> {
    const cur = await this.tx.get<{ n: number; exp: number }>(key);
    const n = (cur && cur.exp > this.now ? cur.n : 0) + 1;
    await this.tx.putSticky(key, { n, exp: cur && cur.exp > this.now ? cur.exp : this.now + ttlMs });
    return n;
  }
  async peek(key: string): Promise<number> {
    const cur = await this.tx.get<{ n: number; exp: number }>(key);
    return cur && cur.exp > this.now ? cur.n : 0;
  }
}

// ---- DID document access ------------------------------------------------------------------------------------------
type Vm = { id: string; publicKeyMultibase: string };
const vm = (s: EntryInfo['state'], prefix: string) => (s.verificationMethod as Vm[]).find((v) => v.id.startsWith(prefix))!.publicKeyMultibase;
export const sigKeyOfState = (s: EntryInfo['state']): Uint8Array => fromMultikey(vm(s, '#sig-'));
export const kemKeyOfState = (s: EntryInfo['state']): Uint8Array => unb64u(vm(s, '#kem-').slice(1));
export const lastState = (log: DidLog) => log[log.length - 1]!.state as EntryInfo['state'];
export const currentSigKey = (log: DidLog): Uint8Array => sigKeyOfState(lastState(log));
/** The key a `key_ref` (a DID log versionId) names. */
export function keyAt(log: DidLog | undefined, keyRef: string): Uint8Array | null {
  const e = log?.find((x) => x.versionId === keyRef);
  if (!e) return null;
  try { return sigKeyOfState(e.state as EntryInfo['state']); } catch { return null; }
}
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
/** key_ref must name the CURRENT key of the log (retired keys sign nothing, PCF 4.0 H5, 13 item 16). */
export function currentKeyFor(log: DidLog | undefined, keyRef: string): Uint8Array | null {
  if (!log) return null;
  const k = keyAt(log, keyRef);
  return k && eq(k, currentSigKey(log)) ? k : null;
}

// ---- state ------------------------------------------------------------------------------------------------------------
export const freshState = (): CardState => ({ revoked: false, issuing: false, freeze: null, cooldown_card: 0, cooldown_by: {}, notice_seq: 0, deletions: [], hold: null, recoveries: 0, post_rev: { versions: 0, corrections: 0, first_link_used: false } });
/** Load the card state and settle an expired freeze (the cooldown starts when it ends without a revocation). */
export async function loadState(c: Ctx, card: string): Promise<CardState> {
  const st = (await c.tx.get<CardState>(`c/${card}/st`)) ?? freshState();
  if (st.freeze && c.now >= st.freeze.until) {
    await endFreeze(c, card, st, st.freeze.until, true);
    await c.tx.put(`c/${card}/st`, st);
  }
  return st;
}
export async function endFreeze(c: Ctx, card: string, st: CardState, at: number, startCooldown: boolean) {
  const f = st.freeze; if (!f) return;
  st.freeze = null;
  if (startCooldown) { const until = at + c.limits().cooldown_days * DAY; st.cooldown_card = Math.max(st.cooldown_card, until); st.cooldown_by[f.signer_card] = until; }
  await c.tx.delete(`fz/${f.signer_card}/${card}`);
}
export const pendingOf = (st: CardState) => st.freeze;
/**
 * A notice goes to one of a card's queues (security, issuance, keys). A security notice is never dropped: when the queue is full it is
 * kept as a compact stub from the reserve and the operator is alarmed (PCF 7.2, design 1.11, test 193).
 */
export async function notice(c: Ctx, card: string, st: CardState, kind: string, extra: Record<string, unknown> = {}, queue: 'security' | 'issuance' | 'keys' = 'security', roundToDay = false) {
  st.notice_seq += 1;
  st.queues = st.queues ?? {};
  const n = (st.queues[queue] = (st.queues[queue] ?? 0) + 1);
  const at = roundToDay ? Math.floor(c.now / DAY) * DAY : c.now;   // K6 (W121): a notice that would match a public certificate time carries the day only
  const full = n > c.limits().mailbox_items_per_queue;
  if (full && n === c.limits().mailbox_items_per_queue + 1) await c.alarm('mailbox_queue_full', { card, queue });
  await c.tx.put(`n/${card}/${pad10(st.notice_seq)}`, full ? { kind, queue, time: iso(at), stub: true } : { kind, queue, time: iso(at), ...extra });
}

// ---- certificates -------------------------------------------------------------------------------------------------------
/** The certificate time never goes backwards (PR 10). */
export async function certTime(c: Ctx, trustReducing: boolean): Promise<number> {
  const last = (await c.tx.get<number>('meta/last_time')) ?? 0;
  if (trustReducing && last > c.now) { await c.alarm('clock_behind_last_certified', { last: iso(last) }); }
  return Math.max(secs(c.now), last);
}
export async function certify(c: Ctx, kind: Certificate['kind'], entry: RegistryEntry | DeletionEntry | SubcardEntryT | OfferEntryT, version: number, time: number, re?: { original_leaf: string; time: string }): Promise<Certificate> {
  const cfg = c.cfg, clock = iso(time), digest = hex(entryDigest(entry));
  const sig = (ctx: string, o: unknown) => b64u(signObject(ctx, o, cfg.certKey.secretKey));
  const cert: Certificate = {
    v: 1, net: cfg.net, gov_version: c.govVersion, kind, obj: entry.obj, version, entry, entry_digest: digest, round: 0,
    commits: [{ press: cfg.pressId, alg: 'ML-DSA-44', clock, sig: sig(CTX_COMMIT, { net: cfg.net, gov_version: c.govVersion, obj: entry.obj, version, entry_digest: digest, round: 0, clock }) }],
    approvals: [{ press: cfg.pressId, alg: 'ML-DSA-44', sig: sig(CTX_APPROVAL, { net: cfg.net, gov_version: c.govVersion, entry_digest: digest }) }],
    time: re?.time ?? clock, recertified: !!re, original_leaf: re?.original_leaf ?? null, log: [],
  };
  const leaf = await appendLeaf(c.tx, leafHashOf(cert));
  cert.log.push({ press: cfg.pressId, tree_size: leaf.tree_size, leaf_index: leaf.leaf_index, root: leaf.root,
    sig: sig(CTX.receipt, { net: cfg.net, press: cfg.pressId, tree_size: leaf.tree_size, leaf_index: leaf.leaf_index, root: leaf.root }) });
  if (c.state === 'OPEN') await c.tx.put('meta/last_time', time);   // a press that is not OPEN never moves it (round 6, G6)
  await c.tx.put(`log/c/${pad10(leaf.leaf_index)}`, cert);
  return cert;
}
export async function attestation(c: Ctx, entry: RegistryEntry | SubcardEntryT | OfferEntryT, as_of: number): Promise<HeadAttestation> {
  const t = await currentTree(c.tx);
  const body = { v: 1 as const, net: c.cfg.net, kind: entry.kind, obj: entry.obj, version: entry.version, entry_digest: hex(entryDigest(entry)), as_of: iso(as_of),
    gov_version: c.govVersion, press: c.cfg.pressId, tree_size: t.tree_size, root: t.root };
  return { ...body, signature: b64u(signObject(CTX.head, body, c.cfg.attestKey.secretKey)) };
}
export function pendingAnswer(c: Ctx, card: string, f: Freeze | null): PendingAnswer {
  const body = { v: 1 as const, kind: 'revocation-pending' as const, net: c.cfg.net, card, pending: f !== null,
    frozen_since: f ? iso(f.since) : null, freeze_until: f ? iso(f.until) : null, press: c.cfg.pressId, as_of: iso(c.now) };
  return { ...body, signature: b64u(signObject(CTX.pending, body, c.cfg.attestKey.secretKey)) };
}

// ---- the allowed-recipient list is encrypted at rest (PCF 4.3, test 160) ---------------------------------------------------
export function sealAllow(storageKey: Uint8Array, card: string, list: { nonce: string; entries: string[] }) {
  const s = aeadSeal(storageKey, 'allow', utf8(card), canonBytes(list));
  return { nonce: b64u(s.nonce), commitment: b64u(s.commitment), ct: b64u(s.ciphertext) };
}
export function openAllow(storageKey: Uint8Array, card: string, rec: { nonce: string; commitment: string; ct: string }): { nonce: string; entries: string[] } {
  return JSON.parse(new TextDecoder().decode(aeadOpen(storageKey, 'allow', utf8(card), { nonce: unb64u(rec.nonce), commitment: unb64u(rec.commitment), ciphertext: unb64u(rec.ct) })));
}
export { CTX, FormatError, H, L, HOUR, MIN, DAY, hex, unhex, b64u, unb64u, type Recipient, type Tx };

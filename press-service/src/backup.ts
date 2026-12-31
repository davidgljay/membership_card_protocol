// SPDX-License-Identifier: Apache-2.0
// Off-site backup of the press store through the journal (PR 10.1, 13): rows are cut into contiguous segments, each encrypted under a
// key the press does not keep with the store, listed in a manifest signed by the press certificate key. Shipping runs OUTSIDE the
// transaction (nothing is awaited inside it). Restore verifies, replays in order and compares the end with the latest checkpoint.
// Append-only (press state redesign, W95+): a segment and a manifest are written under a new name and never replaced; the newest manifest wins. Nothing can shrink it.
import { H, L, aeadOpen, aeadSeal, b64u, canonBytes, hex, signObject, unb64u, unhex, utf8, verifyObject, type Checkpoint } from '../../press-core/src/index.js';
import { PressService, applyJournal } from './press.js';
import { CTX_HEAD_ACK, verifyCheckpoint } from './holder.js';
import { checkOperatorCommand, commandHash, type OperatorCommand, type StoredState } from './state.js';
import type { Storage } from './storage.js';
import { iso, pad10 } from './util.js';

export interface OffsiteStore {
  /** Create only: a name that exists is never replaced (`OFFSITE_EXISTS`). The copy is append-only. */
  put(name: string, bytes: Uint8Array): Promise<void>; get(name: string): Promise<Uint8Array | undefined>; list(): Promise<string[]>;
  /** drop a segment that a newer generation has replaced (its rows held content a deletion order has since removed); never a manifest */
  remove?(name: string): Promise<void>;
}

/** An off-site store in memory, for tests. `down` makes it refuse; `stolen` exposes what an attacker holding the bucket sees. */
export class MemoryOffsite implements OffsiteStore {
  readonly files = new Map<string, Uint8Array>(); down = false;
  async put(n: string, b: Uint8Array) { if (this.down) throw new Error('OFFSITE_DOWN'); if (this.files.has(n)) throw new Error('OFFSITE_EXISTS'); this.files.set(n, b.slice()); }
  async get(n: string) { if (this.down) throw new Error('OFFSITE_DOWN'); return this.files.get(n)?.slice(); }
  async list() { if (this.down) throw new Error('OFFSITE_DOWN'); return [...this.files.keys()].sort(); }
  async remove(n: string) { if (this.down) throw new Error('OFFSITE_DOWN'); if (n.startsWith('manifest-')) throw new Error('OFFSITE_APPEND_ONLY'); this.files.delete(n); }
}

export const CTX_MANIFEST = 'mcp/backup/v1/manifest';
type Row = { seq: number; time: string; ops: Array<{ k: string; v?: unknown; del?: true; tombstone?: true }> };
export interface Manifest { v: 1; kind: 'backup-manifest'; net: string; press: string; /** the manifests of one press are numbered; the newest is the one a restore reads */ seq: number; head: number; at: string; segments: { name: string; from: number; to: number; hash: string; gen: number }[]; signature?: string }
const SEG = 200;
const aadOf = (net: string, press: string, from: number, to: number, gen: number) => utf8(`${net}|${press}|${from}|${to}|${gen}`);
const manifestName = (seq: number) => `manifest-${pad10(seq)}`;

/** The key that encrypts segments is NOT the storage key and is not kept with the store (M10): the operator holds it with the off-site credentials. */
export const backupKeyFrom = (seed: Uint8Array): Uint8Array => H('mcp/backup/v1/key', seed);

/** Claim detail is dropped from the journal once it is no longer needed (PR 13): rows of `claim/` keys older than the retry window are removed before shipping. */
export const dropClaimDetail = (rows: Row[], retainSeq = 0): Row[] => rows.map((r) => ({ ...r, ops: r.ops.filter((o) => !(o.k.startsWith('claim/') && r.seq <= retainSeq)) }));

export class Backup {
  constructor(private svc: Pick<PressService, 'backupState' | 'backupRecord' | 'exportJournal'>, private offsite: OffsiteStore, private key: Uint8Array, private net: string, private press: string, private certSecret: Uint8Array, private opts: { claimRetainSeq?: () => number } = {}) {}

  private chain: Promise<unknown> = Promise.resolve();
  /** One shipment at a time (security-review-code-5, B1): an older manifest must never replace a newer one. */
  ship(now: number): Promise<boolean> {
    const run = this.chain.then(() => this.shipOnce(now), () => this.shipOnce(now));
    this.chain = run.catch(() => undefined);
    return run;
  }

  /**
   * Ship everything not yet shipped, and re-ship segments that hold a scrubbed row. Returns false when the off-site store cannot be reached.
   * A press that is CLOSED (an empty store, or one waiting for a restore to be completed) writes nothing off-site at all (B2).
   */
  private async shipOnce(now: number): Promise<boolean> {
    const st = await this.svc.backupState();
    if (st.state === 'CLOSED' || st.head === 0) return false;
    const prior = st.manifest as Manifest | null;
    const man: Manifest = prior ?? { v: 1, kind: 'backup-manifest', net: this.net, press: this.press, seq: 0, head: 0, at: iso(now), segments: [] };
    try {
      const plan: { from: number; to: number; gen: number }[] = [];
      for (const s of man.segments) if (st.dirty.some((d) => d >= s.from && d <= s.to)) plan.push({ from: s.from, to: s.to, gen: s.gen + 1 });
      for (let from = st.shipped + 1; from <= st.head; from += SEG) plan.push({ from, to: Math.min(st.head, from + SEG - 1), gen: 0 });
      const segs = [...man.segments], superseded: string[] = [];
      for (const p of plan) {
        const { rows } = await this.svc.exportJournal(p.from, p.to - p.from + 1);
        const part = dropClaimDetail(rows.filter((r) => r.seq >= p.from && r.seq <= p.to) as Row[], this.opts.claimRetainSeq?.() ?? 0);
        const plain = canonBytes({ v: 1, net: this.net, press: this.press, from: p.from, to: p.to, rows: part } as never);
        const sealed = aeadSeal(this.key, 'backup', aadOf(this.net, this.press, p.from, p.to, p.gen), plain);
        const bytes = canonBytes({ nonce: b64u(sealed.nonce), commitment: b64u(sealed.commitment), ct: b64u(sealed.ciphertext) } as never);
        const hash = hex(H('mcp/backup/v1/seg', bytes));
        // a new name every time: a failed shipment leaves unused segments behind, never a segment that something else has to replace
        const name = `seg-${pad10(p.from)}-${pad10(p.to)}-g${p.gen}-${hash.slice(0, 8)}`;
        await this.offsite.put(name, bytes);
        const entry = { name, from: p.from, to: p.to, hash, gen: p.gen };
        const i = segs.findIndex((x) => x.from === p.from && x.to === p.to);
        if (i >= 0) { superseded.push(segs[i]!.name); segs[i] = entry; } else segs.push(entry);
      }
      let seq = Math.max(st.mseq ?? 0, man.seq ?? 0) + 1, manifest: Manifest | null = null;
      for (let tries = 0; tries < 8 && !manifest; tries++, seq++) {
        const body: Manifest = { v: 1, kind: 'backup-manifest', net: this.net, press: this.press, seq, head: st.head, at: iso(now), segments: [...segs].sort((a, b) => a.from - b.from) };
        const signed = { ...body, signature: b64u(signObject(CTX_MANIFEST, body as never, this.certSecret)) };
        try { await this.offsite.put(manifestName(seq), canonBytes(signed as never)); manifest = signed; }
        catch (e) { if (!/OFFSITE_EXISTS/.test(String((e as Error).message))) throw e; }   // a manifest of an earlier, unrecorded attempt: take the next number
      }
      if (!manifest) throw new Error('MANIFEST_NUMBER');
      await this.svc.backupRecord({ shipped: st.head, manifest, failing: null, cleanedDirty: st.dirty });
      for (const n of superseded) { try { await this.offsite.remove?.(n); } catch { /* a segment that stays is old ciphertext; the next shipment tries again */ } }
      return true;
    } catch {
      await this.svc.backupRecord({ shipped: st.shipped, manifest: st.manifest, failing: st.failing ?? { since: now } });
      return false;
    }
  }
}

export interface RestoreResult { rows: number; head: number; treeSize: number; closed: boolean; reason?: string }
/** What the independent holder signed: `{net, press, head}` under CTX_HEAD_ACK. Read from a file; nobody types a number. */
export interface HolderHead { net: string; press: string; head: number; signature: string }
export interface RestoreInput {
  /** the latest checkpoint, as the holder counter-signed it (a file) */ checkpoint: Checkpoint | null;
  /** the holder's signed journal head (a file) */ head: HolderHead | null | undefined;
  /** the operator's signed `restore` command */ command: OperatorCommand | null | undefined;
  operatorKey: Uint8Array; holderKey: Uint8Array;
  /** the press clock */ now: number;
}

/**
 * Restore: an operator ceremony. The press is stopped, the store is empty, and the operator's signed command, the holder's signed head and the latest
 * checkpoint come as files. Everything is checked first; the rows and the state are then written in ONE step, the state last: DEGRADED when every
 * comparison passed (the health test opens it), CLOSED otherwise. A refusal before the step writes nothing, so the store is still empty and still CLOSED.
 * A store that is not empty is refused, except to repeat this same command's own unfinished attempt.
 */
export async function restoreFromOffsite(store: Storage, offsite: OffsiteStore, key: Uint8Array, id: { net: string; press: string; certPublicKey: Uint8Array }, input: RestoreInput): Promise<RestoreResult> {
  const refuse = (reason: string): RestoreResult => ({ rows: 0, head: 0, treeSize: 0, closed: true, reason });
  const bad = checkOperatorCommand(input.command, 'restore', id, input.operatorKey, input.now);
  if (bad) return refuse(bad);
  const latest = input.checkpoint;
  // C9: nothing is opened without a checkpoint to compare with (an old copy would bring back a revoked card or lose a freeze), and it must be the press's own
  if (!latest) return refuse('CHECKPOINT_REQUIRED');
  if (!verifyCheckpoint(latest, id.certPublicKey) || latest.net !== id.net || latest.press !== id.press) return refuse('CHECKPOINT_SIGNATURE');
  // security-review-code-2 (C9): nor without the journal head the holder signed (a head of 0 is no acknowledgement: a press that ever shipped has a head above 0)
  const h = input.head;
  let headOk = false;
  try { headOk = !!h && h.net === id.net && h.press === id.press && Number.isInteger(h.head) && h.head >= 1 && verifyObject(CTX_HEAD_ACK, { net: h.net, press: h.press, head: h.head }, unb64u(h.signature), input.holderKey); } catch { headOk = false; }
  if (!headOk) return refuse('HOLDER_HEAD_REQUIRED');
  return restoreBody(store, offsite, key, id, latest, h!.head, input.command!);
}

async function restoreBody(store: Storage, offsite: OffsiteStore, key: Uint8Array, id: { net: string; press: string; certPublicKey: Uint8Array }, latest: Checkpoint, witnessedHead: number, cmd: OperatorCommand): Promise<RestoreResult> {
  const names = (await offsite.list()).filter((n) => /^manifest-\d{10}$/.test(n)).sort();
  const newest = names.at(-1);
  if (!newest) throw new Error('NO_MANIFEST');
  const mraw = await offsite.get(newest);
  if (!mraw) throw new Error('NO_MANIFEST');
  const man = JSON.parse(new TextDecoder().decode(mraw)) as Manifest;
  const { signature, ...body } = man;
  if (!signature || man.net !== id.net || man.press !== id.press || !verifyObject(CTX_MANIFEST, body as never, unb64u(signature), id.certPublicKey)) throw new Error('MANIFEST_SIGNATURE');
  const rows: Row[] = []; let expect = 1;
  for (const s of man.segments) {
    if (s.from !== expect) throw new Error(`SEGMENT_GAP:${expect}:${s.from}`);
    const bytes = await offsite.get(s.name); if (!bytes) throw new Error('SEGMENT_MISSING:' + s.name);
    if (hex(H('mcp/backup/v1/seg', bytes)) !== s.hash) throw new Error('SEGMENT_HASH:' + s.name);
    const w = JSON.parse(new TextDecoder().decode(bytes)) as { nonce: string; commitment: string; ct: string };
    const plain = aeadOpen(key, 'backup', aadOf(id.net, id.press, s.from, s.to, s.gen), { nonce: unb64u(w.nonce), commitment: unb64u(w.commitment), ciphertext: unb64u(w.ct) });
    const seg = JSON.parse(new TextDecoder().decode(plain)) as { rows: Row[] };
    rows.push(...seg.rows); expect = s.to + 1;
  }
  const { rootFromLeaves } = await import('./merkle.js');
  const cmdId = commandHash(cmd);
  return store.transaction(async (tx) => {
    // an empty store, or this same command's own unfinished attempt (its marker is there and no state was ever written); nothing else
    const mark = await tx.get<{ command: string }>('meta/restore');
    const empty = (await tx.list('', 1)).length === 0;
    if (!empty && !(mark && mark.command === cmdId && !(await tx.get('meta/state')))) throw new Error('STORE_NOT_EMPTY');
    // the marker first, the state LAST: until the state is written the store reads as CLOSED, whatever step a crash stops at
    await tx.put('meta/restore', { command: cmdId });
    await applyJournal(tx, rows);
    await tx.put('meta/backup', { shipped: man.head, manifest: man, failing: null, mseq: man.seq });
    const f = (await tx.get<{ size: number }>('meta/frontier')) ?? { size: 0 };
    let closed = false, reason: string | undefined;
    // C9: a freeze or hold is in no public log, so the tree size cannot show it was lost; the head the holder signed can
    if (man.head < witnessedHead) { closed = true; reason = 'JOURNAL_BEHIND_HOLDER'; }
    else if (f.size < latest.tree_size) { closed = true; reason = 'JOURNAL_SHORTER_THAN_CHECKPOINT'; }
    else {
      // M11: the log may be longer than the checkpoint; the root of its first `tree_size` leaves must still equal the checkpoint root
      const leaves = (await tx.list<string>('log/leaf/')).map(([, v]) => v).slice(0, latest.tree_size);
      if (rootFromLeaves(leaves) !== latest.root) { closed = true; reason = 'ROOT_DIFFERS_FROM_CHECKPOINT'; }
    }
    const at = iso(Date.parse(cmd.at));
    if (closed) await tx.put('meta/closed', { reason, restored_size: f.size, need: latest.tree_size, checkpoint: latest });
    await tx.put('meta/state', (closed ? { state: 'CLOSED', since: at, reason } : { state: 'DEGRADED', since: at, reason: 'restore' }) satisfies StoredState);
    return { rows: rows.length, head: man.head, treeSize: f.size, closed, reason } as RestoreResult;
  });
}
void unhex; void L;

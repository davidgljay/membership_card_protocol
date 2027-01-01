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
export interface Manifest { v: 1; kind: 'backup-manifest'; net: string; press: string; /** the manifests of one press are numbered; the newest is the one a restore reads */ seq: number; head: number; at: string; segments: { name: string; from: number; to: number; hash: string; gen: number; /** size of the plain segment (J1: merges are limited by bytes) */ bytes?: number }[]; signature?: string }
const SEG = 200;
const aadOf = (net: string, press: string, from: number, to: number, gen: number) => utf8(`${net}|${press}|${from}|${to}|${gen}`);
const manifestName = (seq: number) => `manifest-${pad10(seq)}`;
const MANIFEST_NAME = /^manifest-(\d{10})$/;
/** Round 6 (G3): the manifest holds at most about this many segments (older ones are merged into larger ones, up to MAX_SPAN rows each), so one stored value cannot grow with the number of shipments. */
const COMPACT_AT = 64, MAX_SPAN = 10_000;
/** Round 7 (J1): a segment holds at most about this many bytes of rows (one row more at the most), and rows are read PAGE_ROWS at a time, so a shipment never holds more than one segment in memory. The manifest then lists up to about 600 segments (about 2.4 GB of journal) before a value limit of 128 KiB; past that a list of segment lists is needed (SPEC-QUESTIONS). */
const MAX_SEG_BYTES = 4 * 1024 * 1024, PAGE_ROWS = 50;
/** Round 6 (G2): every off-site call has a limit; a manifest number counts above what the store lists, within this bound of the last recorded one (a stray name far above is ignored). */
const OFFSITE_CALL_LIMIT_MS = 20_000, STRAY_MANIFEST_BOUND = 1000;

/** The key that encrypts segments is NOT the storage key and is not kept with the store (M10): the operator holds it with the off-site credentials. */
export const backupKeyFrom = (seed: Uint8Array): Uint8Array => H('mcp/backup/v1/key', seed);

/** Claim detail is dropped from the journal once it is no longer needed (PR 13): rows of `claim/` keys older than the retry window are removed before shipping. */
export const dropClaimDetail = (rows: Row[], retainSeq = 0): Row[] => rows.map((r) => ({ ...r, ops: r.ops.filter((o) => !(o.k.startsWith('claim/') && r.seq <= retainSeq)) }));

/** a segment as planned for this shipment: `name` set = already off-site and unchanged; otherwise it is written now, replacing the segments in `supersedes` */
interface Ent { from: number; to: number; gen: number; name?: string; hash?: string; bytes?: number; supersedes: string[] }

export interface BackupOptions { claimRetainSeq?: () => number; /** limit of one off-site call (ms) */ limitMs?: number; /** rows of a new segment */ seg?: number; /** merge segments when more than this many */ compactAt?: number; /** most rows of a merged segment */ maxSpan?: number; /** most bytes of a segment (rows as JSON) */ maxBytes?: number }

export class Backup {
  constructor(private svc: Pick<PressService, 'backupState' | 'backupRecord' | 'exportJournal'>, private offsite: OffsiteStore, private key: Uint8Array, private net: string, private press: string, private certSecret: Uint8Array, private opts: BackupOptions = {}) {}

  private chain: Promise<unknown> = Promise.resolve();
  /** One shipment at a time (security-review-code-5, B1): an older manifest must never replace a newer one. */
  ship(now: number): Promise<boolean> {
    const run = this.chain.then(() => this.shipOnce(now), () => this.shipOnce(now));
    this.chain = run.catch(() => undefined);
    return run;
  }
  /** Round 6 (G8): does the off-site store already hold a manifest? `init` refuses a press whose copy is not empty (a signed init by mistake must not start a shorter history beside it). */
  async hasManifest(): Promise<boolean> { return (await this.limited(this.offsite.list())).some((n) => MANIFEST_NAME.test(n)); }

  /** one off-site call with a limit: a store that answers late cannot hold the shipment line (G2). The call may still land later; every name is create-only, so a late write cannot harm. */
  private limited<T>(p: Promise<T>): Promise<T> {
    let t: ReturnType<typeof setTimeout>;
    return Promise.race([p, new Promise<never>((_, rej) => { t = setTimeout(() => rej(new Error('OFFSITE_TIMEOUT')), this.opts.limitMs ?? OFFSITE_CALL_LIMIT_MS); })]).finally(() => clearTimeout(t));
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
    // Round 7 (J1): a failed merge must not stop new rows from being shipped. The first attempt compacts; when anything in it fails, a second one writes only the new rows.
    const first = await this.attempt(st, man, prior, now, true);
    if (first.ok) return true;
    if (first.merged && (await this.attempt(st, man, prior, now, false)).ok) return true;
    await this.svc.backupRecord({ shipped: st.shipped, manifest: st.manifest, failing: st.failing ?? { since: now } });
    return false;
  }

  /** The rows [from, ...] of the journal as one segment: read a page at a time, stopped by bytes as well as rows (J1); `to` is at least `minTo` and at most `maxTo`. */
  private async cut(from: number, minTo: number, maxTo: number, maxBytes: number): Promise<{ rows: Row[]; to: number }> {
    const rows: Row[] = []; let bytes = 0, next = from, done = false;
    while (!done && next <= maxTo) {
      const got = (await this.svc.exportJournal(next, Math.min(PAGE_ROWS, maxTo - next + 1))).rows as Row[];
      if (!got.length) break;
      for (const r of got) {
        if (r.seq < next || r.seq > maxTo) continue;
        const size = JSON.stringify(r).length;
        if (rows.length && r.seq > minTo && bytes + size > maxBytes) { done = true; break; }
        rows.push(r); bytes += size; next = r.seq + 1;
      }
    }
    return { rows, to: rows.length ? rows.at(-1)!.seq : from - 1 };
  }

  private async attempt(st: Awaited<ReturnType<Backup['svc']['backupState']>>, man: Manifest, prior: Manifest | null, now: number, compact: boolean): Promise<{ ok: boolean; merged: boolean }> {
    const seg = this.opts.seg ?? SEG, compactAt = this.opts.compactAt ?? COMPACT_AT, maxSpan = this.opts.maxSpan ?? MAX_SPAN, maxBytes = this.opts.maxBytes ?? MAX_SEG_BYTES;
    let merged = false;
    try {
      // 1. plan: which segments are rewritten (scrubbed rows), which are merged (by bytes as well as rows, J1), and where the new rows start
      let ents: Ent[] = man.segments.map((s) => ({ ...s, supersedes: [] }));
      ents = ents.map((e) => (st.dirty.some((d) => d >= e.from && d <= e.to) ? { from: e.from, to: e.to, gen: e.gen + 1, bytes: e.bytes, supersedes: [e.name!] } : e));
      let tail: { from: number; supersedes: string[]; minTo: number; gen: number } | null = null;
      if (st.head > st.shipped) {
        const last = ents.at(-1);
        if (last && last.to === st.shipped && last.to - last.from + 1 < seg && (last.bytes ?? maxBytes) < maxBytes) {   // fill the partial last segment instead of adding one per shipment
          ents.pop(); tail = { from: last.from, supersedes: [...last.supersedes, ...(last.name ? [last.name] : [])], minTo: last.to, gen: last.gen + 1 };
        } else tail = { from: st.shipped + 1, supersedes: [], minTo: st.shipped, gen: 0 };
      }
      while (compact && ents.length > compactAt) {
        // the first run of neighbours (two or more) whose rows and bytes fit together; a segment of unknown size is never merged
        let i = 0, j = -1;
        for (; i + 1 < ents.length; i++) {
          let bytes = ents[i]!.bytes ?? Infinity, k = i;
          while (k + 1 < ents.length && ents[k + 1]!.to - ents[i]!.from + 1 <= maxSpan && bytes + (ents[k + 1]!.bytes ?? Infinity) <= maxBytes) { k++; bytes += ents[k]!.bytes ?? Infinity; }
          if (k > i) { j = k; break; }
        }
        if (j < 0) break;
        const run = ents.slice(i, j + 1); merged = true;
        ents.splice(i, run.length, { from: run[0]!.from, to: run.at(-1)!.to, gen: Math.max(...run.map((e) => e.gen)) + 1, supersedes: run.flatMap((e) => [...e.supersedes, ...(e.name ? [e.name] : [])]) });
      }
      // 2. nothing new and the last shipment recorded: probe that the store answers, write no manifest (G3)
      if (!tail && !ents.some((e) => !e.name) && prior && !st.failing && st.head === st.shipped) { await this.limited(this.offsite.list()); return { ok: true, merged }; }
      // 3. write the new segments (create-only, new names), one at a time: only one segment's rows are in memory at once
      const segs: Manifest['segments'] = [], superseded: string[] = [];
      const write = async (from: number, minTo: number, maxTo: number, gen: number, sup: string[]) => {
        const { rows, to } = await this.cut(from, minTo, maxTo, maxBytes);
        if (to < minTo) throw new Error('JOURNAL_ROWS_MISSING');
        const part = dropClaimDetail(rows, this.opts.claimRetainSeq?.() ?? 0);
        const plain = canonBytes({ v: 1, net: this.net, press: this.press, from, to, rows: part } as never);
        const sealed = aeadSeal(this.key, 'backup', aadOf(this.net, this.press, from, to, gen), plain);
        const bytes = canonBytes({ nonce: b64u(sealed.nonce), commitment: b64u(sealed.commitment), ct: b64u(sealed.ciphertext) } as never);
        const hash = hex(H('mcp/backup/v1/seg', bytes));
        // a new name every time: a failed shipment leaves unused segments behind, never a segment that something else has to replace
        const name = `seg-${pad10(from)}-${pad10(to)}-g${gen}-${hash.slice(0, 8)}`;
        await this.limited(this.offsite.put(name, bytes));
        segs.push({ name, from, to, hash, gen, bytes: plain.length }); superseded.push(...sup);
        return to;
      };
      for (const e of ents) {
        if (e.name) { segs.push({ name: e.name, from: e.from, to: e.to, hash: e.hash!, gen: e.gen, ...(e.bytes !== undefined ? { bytes: e.bytes } : {}) }); continue; }
        await write(e.from, e.to, e.to, e.gen, e.supersedes);
      }
      if (tail) {
        let from = tail.from, first = true;
        while (from <= st.head) {
          const to = await write(from, first ? tail.minTo : from, Math.min(st.head, from + seg - 1), first ? tail.gen : 0, first ? tail.supersedes : []);
          from = to + 1; first = false;
        }
      }
      // 4. the manifest, numbered above every manifest the store lists (G2): attempts whose answer was late and unrecorded cannot use up the numbers
      const base = Math.max(st.mseq ?? 0, man.seq ?? 0);
      const listed = (await this.limited(this.offsite.list())).map((n) => MANIFEST_NAME.exec(n)).filter((m): m is RegExpExecArray => !!m).map((m) => Number(m[1])).filter((n) => n <= base + STRAY_MANIFEST_BOUND);
      let seq = Math.max(base, ...listed) + 1, manifest: Manifest | null = null;
      for (let tries = 0; tries < 8 && !manifest; tries++, seq++) {
        const body: Manifest = { v: 1, kind: 'backup-manifest', net: this.net, press: this.press, seq, head: st.head, at: iso(now), segments: segs };
        const signed = { ...body, signature: b64u(signObject(CTX_MANIFEST, body as never, this.certSecret)) };
        try { await this.limited(this.offsite.put(manifestName(seq), canonBytes(signed as never))); manifest = signed; }
        catch (e) { if (!/OFFSITE_EXISTS/.test(String((e as Error).message))) throw e; }   // a manifest of an earlier, unrecorded attempt that landed late: take the next number
      }
      if (!manifest) throw new Error('MANIFEST_NUMBER');
      await this.svc.backupRecord({ shipped: st.head, manifest, failing: null, cleanedDirty: st.dirty });
      // Round 7 (J8): the shipment is recorded. Old segments are removed together, within ONE limit, never one after the other; what stays is old ciphertext.
      if (superseded.length) {
        const rm = this.offsite.remove?.bind(this.offsite);
        if (rm) { try { await this.limited(Promise.allSettled(superseded.map((n) => rm(n)))); } catch { /* the rest stays */ } }
      }
      return { ok: true, merged };
    } catch { return { ok: false, merged }; }
  }
}

export interface RestoreResult { rows: number; head: number; treeSize: number; closed: boolean; reason?: string;
  /** round 8 (K7, W119): the hash of the restore command that made this state; a gap record must name it */
  restore_command?: string }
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
  // Round 6 (G8, G9): the newest manifest that is valid counts. A stray or damaged file with a higher number is skipped; every manifest is checked against its own segments, and the rows
  // must run from 1 to the manifest's head (the head a signed manifest names is not trusted without them). A press behind the holder's head still closes (below).
  const names = (await offsite.list()).filter((n) => MANIFEST_NAME.test(n)).sort().reverse();
  if (!names.length) throw new Error('NO_MANIFEST');
  let man: Manifest | undefined, rows: Row[] = [], firstError: Error | undefined;
  for (const name of names) {
    try { const got = await loadManifest(offsite, key, id, name); man = got.man; rows = got.rows; break; }
    catch (e) { firstError ??= e as Error; }
  }
  if (!man) throw firstError ?? new Error('NO_MANIFEST');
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
    if (closed) await tx.put('meta/closed', { reason, restored_size: f.size, need: latest.tree_size, checkpoint: latest, restored_head: man.head, witnessed_head: witnessedHead, restore_command: cmdId });
    await tx.put('meta/state', (closed ? { state: 'CLOSED', since: at, reason } : { state: 'DEGRADED', since: at, reason: 'restore' }) satisfies StoredState);
    return { rows: rows.length, head: man.head, treeSize: f.size, closed, reason, restore_command: cmdId } as RestoreResult;
  });
}
/** Read one manifest and the rows of its segments, or throw. The signature, every segment's hash and key, and the rows' first and last number are checked. */
async function loadManifest(offsite: OffsiteStore, key: Uint8Array, id: { net: string; press: string; certPublicKey: Uint8Array }, name: string): Promise<{ man: Manifest; rows: Row[] }> {
  const mraw = await offsite.get(name);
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
  // G9: the head the manifest names must be what the rows reach: the first row is number 1, they run without a gap, and the last is the head
  if (!Number.isInteger(man.head) || rows.length !== man.head || (rows.length > 0 && (rows[0]!.seq !== 1 || rows.at(-1)!.seq !== man.head)) || expect - 1 !== man.head) throw new Error('MANIFEST_HEAD_MISMATCH');
  return { man, rows };
}
void unhex; void L;

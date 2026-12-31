// SPDX-License-Identifier: Apache-2.0
// Off-site backup of the press store through the journal (PR 10.1, 13): rows are cut into contiguous segments, each encrypted under a
// key the press does not keep with the store, listed in a manifest signed by the press certificate key. Shipping runs OUTSIDE the
// transaction (nothing is awaited inside it). Restore verifies, replays in order and compares the end with the latest checkpoint.
import { H, L, aeadOpen, aeadSeal, b64u, canonBytes, hex, signObject, unb64u, unhex, utf8, verifyObject, type Checkpoint } from '../../press-core/src/index.js';
import { PressService, applyJournal } from './press.js';
import type { Storage } from './storage.js';
import { iso, pad10 } from './util.js';

export interface OffsiteStore { put(name: string, bytes: Uint8Array): Promise<void>; get(name: string): Promise<Uint8Array | undefined>; list(): Promise<string[]> }

/** An off-site store in memory, for tests. `down` makes it refuse; `stolen` exposes what an attacker holding the bucket sees. */
export class MemoryOffsite implements OffsiteStore {
  readonly files = new Map<string, Uint8Array>(); down = false;
  async put(n: string, b: Uint8Array) { if (this.down) throw new Error('OFFSITE_DOWN'); this.files.set(n, b.slice()); }
  async get(n: string) { if (this.down) throw new Error('OFFSITE_DOWN'); return this.files.get(n)?.slice(); }
  async list() { if (this.down) throw new Error('OFFSITE_DOWN'); return [...this.files.keys()].sort(); }
}

export const CTX_MANIFEST = 'mcp/backup/v1/manifest';
type Row = { seq: number; time: string; ops: Array<{ k: string; v?: unknown; del?: true; tombstone?: true }> };
export interface Manifest { v: 1; kind: 'backup-manifest'; net: string; press: string; head: number; at: string; segments: { name: string; from: number; to: number; hash: string; gen: number }[]; signature?: string }
const SEG = 200;
const segName = (from: number, to: number) => `seg-${pad10(from)}-${pad10(to)}`;
const aadOf = (net: string, press: string, from: number, to: number, gen: number) => utf8(`${net}|${press}|${from}|${to}|${gen}`);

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

  /** Ship everything not yet shipped, and re-ship segments that hold a scrubbed row. Returns false when the off-site store cannot be reached. */
  private async shipOnce(now: number): Promise<boolean> {
    const st = await this.svc.backupState();
    const man: Manifest = (st.manifest as Manifest | null) ?? { v: 1, kind: 'backup-manifest', net: this.net, press: this.press, head: 0, at: iso(now), segments: [] };
    try {
      const plan: { from: number; to: number; gen: number }[] = [];
      for (const s of man.segments) if (st.dirty.some((d) => d >= s.from && d <= s.to)) plan.push({ from: s.from, to: s.to, gen: s.gen + 1 });
      for (let from = st.shipped + 1; from <= st.head; from += SEG) plan.push({ from, to: Math.min(st.head, from + SEG - 1), gen: 0 });
      const segs = [...man.segments];
      for (const p of plan) {
        const { rows } = await this.svc.exportJournal(p.from, p.to - p.from + 1);
        const part = dropClaimDetail(rows.filter((r) => r.seq >= p.from && r.seq <= p.to) as Row[], this.opts.claimRetainSeq?.() ?? 0);
        const plain = canonBytes({ v: 1, net: this.net, press: this.press, from: p.from, to: p.to, rows: part } as never);
        const sealed = aeadSeal(this.key, 'backup', aadOf(this.net, this.press, p.from, p.to, p.gen), plain);
        const bytes = canonBytes({ nonce: b64u(sealed.nonce), commitment: b64u(sealed.commitment), ct: b64u(sealed.ciphertext) } as never);
        const name = segName(p.from, p.to);
        await this.offsite.put(name, bytes);
        const entry = { name, from: p.from, to: p.to, hash: hex(H('mcp/backup/v1/seg', bytes)), gen: p.gen };
        const i = segs.findIndex((s) => s.from === p.from && s.to === p.to);
        if (i >= 0) segs[i] = entry; else segs.push(entry);
      }
      const body: Manifest = { v: 1, kind: 'backup-manifest', net: this.net, press: this.press, head: st.head, at: iso(now), segments: segs.sort((a, b) => a.from - b.from) };
      const manifest = { ...body, signature: b64u(signObject(CTX_MANIFEST, body as never, this.certSecret)) };
      await this.offsite.put('manifest', canonBytes(manifest as never));
      await this.svc.backupRecord({ shipped: st.head, manifest, failing: null, cleanedDirty: st.dirty });
      return true;
    } catch {
      await this.svc.backupRecord({ shipped: st.shipped, manifest: st.manifest, failing: st.failing ?? { since: now } });
      return false;
    }
  }
}

export interface RestoreResult { rows: number; head: number; treeSize: number; closed: boolean; reason?: string }

/** Rebuild a press store from the off-site copy. Every failure keeps the press closed; nothing is guessed (PR 10.1). */
export async function restoreFromOffsite(
  store: Storage, offsite: OffsiteStore, key: Uint8Array, id: { net: string; press: string; certPublicKey: Uint8Array },
  latest: Checkpoint | null, witnessedHead?: number | null,
): Promise<RestoreResult> {
  // security-review-code-3 (C9): every refusal, including an error, leaves the store marked closed first; it opens only by a restore that succeeds
  const refuse = async (reason: string): Promise<RestoreResult> => { await store.put('meta/closed', { reason, restored_size: 0, need: latest?.tree_size ?? 0, checkpoint: latest }); return { rows: 0, head: 0, treeSize: 0, closed: true, reason }; };
  // C9: nothing is opened without a checkpoint to compare with: an old copy would bring back a revoked card or lose a freeze
  if (!latest) return refuse('CHECKPOINT_REQUIRED');
  // security-review-code-2 (C9): nor without the journal head the holder was given, or a freeze made after the last shipment is lost without a word
  // (a head of 0 is no acknowledgement: a press that ever shipped has a head above 0)
  if (typeof witnessedHead !== 'number' || !Number.isInteger(witnessedHead) || witnessedHead < 1) return refuse('HOLDER_HEAD_REQUIRED');
  try { return await restoreBody(store, offsite, key, id, latest, witnessedHead); }
  catch (e) { await refuse(String((e as Error).message ?? e)); throw e; }
}

async function restoreBody(store: Storage, offsite: OffsiteStore, key: Uint8Array, id: { net: string; press: string; certPublicKey: Uint8Array }, latest: Checkpoint, witnessedHead: number): Promise<RestoreResult> {
  const mraw = await offsite.get('manifest');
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
  // S5 (code review 4, W92): the head behind the holder is known before anything is loaded, and the store is closed in the same transaction that loads the
  // rows, so a crash after it can never leave the press open; it is opened only at the end, once every check has passed
  const pending = { reason: 'RESTORE_IN_PROGRESS', restored_size: 0, need: latest.tree_size, checkpoint: latest };
  await store.transaction(async (tx) => {
    await tx.put('meta/closed', pending);
    await applyJournal(tx, rows);
    await tx.put('meta/backup', { shipped: man.head, manifest: man, failing: null });
  });
  const f = (await store.get<{ size: number }>('meta/frontier')) ?? { size: 0 };
  let closed = false, reason: string | undefined;
  // C9: a freeze or hold is in no public log, so the tree size cannot show it was lost; the head the holder was given can
  if (man.head < witnessedHead) { closed = true; reason = 'JOURNAL_BEHIND_HOLDER'; }
  else if (latest && f.size < latest.tree_size) { closed = true; reason = 'JOURNAL_SHORTER_THAN_CHECKPOINT'; }
  else if (latest) {
    // M11: the log may be longer than the checkpoint; the root of its first `tree_size` leaves must still equal the checkpoint root
    const { rootFromLeaves } = await import('./merkle.js');
    const leaves = (await store.transaction((tx) => tx.list<string>('log/leaf/'))).map(([, v]) => v).slice(0, latest.tree_size);
    if (rootFromLeaves(leaves) !== latest.root) { closed = true; reason = 'ROOT_DIFFERS_FROM_CHECKPOINT'; }
  }
  if (closed) await store.put('meta/closed', { reason, restored_size: f.size, need: latest.tree_size, checkpoint: latest });
  else await store.delete('meta/closed');
  return { rows: rows.length, head: man.head, treeSize: f.size, closed, reason };
}
void unhex; void L;

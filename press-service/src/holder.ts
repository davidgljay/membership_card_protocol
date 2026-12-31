// SPDX-License-Identifier: Apache-2.0
// The independent holder (PR 3.2, 8.1, 10): keeps a full copy of each press's public log, checks that every checkpoint extends the last,
// counter-signs it, time-stamps records. A stub for tests and for the operator's side of the restore and swap drills; it is NOT part of
// the press (the press must not control it).
import { H, b64u, canonBytes, hex, sigKeygen, signObject, unb64u, verifyObject, signRecordWitness, type Checkpoint, type RecordWitness, type SigKey, type GovRecord, recordHash } from '../../press-core/src/index.js';
import { consistencyProof, mth, verifyConsistency } from './merkle.js';
import { iso } from './util.js';

export const CTX_WITNESS = 'mcp/log/v1/witness', CTX_MISCONDUCT = 'mcp/log/v1/misconduct';
/** what the holder signs over `{net, press, head}` when it acknowledges a journal head; the restore reads the newest one from a file */
export const CTX_HEAD_ACK = 'mcp/backup/v1/journal-head-ack';
export interface CheckpointWitness { v: 1; kind: 'witness'; net: string; checkpoint_hash: string; press: string; seen_at: string; consistent_from: number; signature: string }
export interface Misconduct { v: 1; kind: 'misconduct'; net: string; press: string; reason: 'inconsistent' | 'equivocation'; old_checkpoint: Checkpoint; new_checkpoint: Checkpoint; signature: string }
export const checkpointHash = (c: Checkpoint): string => hex(H('mcp/log/v1/checkpoint-hash', canonBytes(c)));
export const checkpointBody = (c: Checkpoint) => { const { signature: _s, ...b } = c; void _s; return b; };
export const verifyCheckpoint = (c: Checkpoint, pressPk: Uint8Array): boolean => verifyObject('mcp/log/v1/checkpoint', checkpointBody(c), unb64u(c.signature), pressPk);
export const verifyCheckpointWitness = (w: CheckpointWitness, holderPk: Uint8Array): boolean => { const { signature, ...b } = w; return verifyObject(CTX_WITNESS, b, unb64u(signature), holderPk); };
export const verifyMisconduct = (m: Misconduct, holderPk: Uint8Array): boolean => { const { signature, ...b } = m; return verifyObject(CTX_MISCONDUCT, b, unb64u(signature), holderPk); };

export class IndependentHolder {
  readonly key: SigKey;
  /** full copy of each press's public log: leaf hashes in order */
  readonly leaves = new Map<string, string[]>();
  /** the card each leaf is about (certificates in the copy name their card; PR 10.1 R3-M13) */
  readonly cards = new Map<string, string[]>();
  readonly checkpoints = new Map<string, Checkpoint[]>();      // counter-signed, in order
  readonly witnesses: CheckpointWitness[] = [];
  readonly misconduct: Misconduct[] = [];
  readonly records: { record: GovRecord; witness: RecordWitness }[] = [];
  constructor(readonly net: string, seed?: Uint8Array, public now: () => number = () => Date.now()) { this.key = sigKeygen(seed); }
  get publicKey() { return this.key.publicKey; }
  last(press: string): Checkpoint | null { const l = this.checkpoints.get(press); return l && l.length ? l[l.length - 1]! : null; }
  /** The press sends its checkpoint with the certificates (leaf hashes) it holds; the holder counter-signs after a consistency check. */
  submit(press: string, pressPk: Uint8Array, cp: Checkpoint, leaves: string[], cards?: string[]): { ok: true; witness: CheckpointWitness } | { ok: false; code: string; misconduct?: Misconduct } {
    if (cp.net !== this.net || cp.press !== press || !verifyCheckpoint(cp, pressPk)) return { ok: false, code: 'CHECKPOINT_SIGNATURE' };
    const have = this.leaves.get(press) ?? [];
    const copy = leaves.length >= have.length ? leaves : have;
    if (leaves.length < cp.tree_size || mth(leaves.slice(0, cp.tree_size)) !== cp.root) return { ok: false, code: 'CHECKPOINT_NOT_IN_LOG_COPY' };
    const prev = this.last(press);
    if (prev) {
      const proof = consistencyProof(leaves.slice(0, cp.tree_size), prev.tree_size);
      const extends_ = cp.tree_size >= prev.tree_size && prev.tree_size <= leaves.length && mth(leaves.slice(0, prev.tree_size)) === prev.root && verifyConsistency(prev.tree_size, cp.tree_size, prev.root, cp.root, proof);
      if (!extends_) {
        const body = { v: 1 as const, kind: 'misconduct' as const, net: this.net, press, reason: 'inconsistent' as const, old_checkpoint: prev, new_checkpoint: cp };
        const m: Misconduct = { ...body, signature: b64u(signObject(CTX_MISCONDUCT, body, this.key.secretKey)) };
        this.misconduct.push(m);
        return { ok: false, code: 'CHECKPOINT_INCONSISTENT', misconduct: m };
      }
    }
    this.leaves.set(press, copy.slice(0, Math.max(copy.length, cp.tree_size)));
    if (cards && cards.length >= (this.cards.get(press)?.length ?? 0)) this.cards.set(press, cards.slice());
    const body = { v: 1 as const, kind: 'witness' as const, net: this.net, checkpoint_hash: checkpointHash(cp), press, seen_at: iso(this.now()), consistent_from: prev?.tree_size ?? 0 };
    const w: CheckpointWitness = { ...body, signature: b64u(signObject(CTX_WITNESS, body, this.key.secretKey)) };
    (this.checkpoints.get(press) ?? this.checkpoints.set(press, []).get(press)!).push(cp);
    this.witnesses.push(w);
    return { ok: true, witness: w };
  }
  /** C9: the highest journal head a press has told us (signed by its certificate key). A restore whose journal ends before it opens closed. */
  readonly journalHeads = new Map<string, number>();
  recordJournalHead(press: string, pressPk: Uint8Array, note: { v: 1; kind: 'journal-head'; net: string; press: string; head: number; at: string; signature: string }): boolean {
    const { signature, ...body } = note;
    if (note.net !== this.net || note.press !== press || !Number.isInteger(note.head) || !verifyObject('mcp/backup/v1/journal-head', body, unb64u(signature), pressPk)) return false;
    this.journalHeads.set(press, Math.max(this.journalHeads.get(press) ?? 0, note.head));
    return true;
  }
  journalHead(press: string): number | null { return this.journalHeads.get(press) ?? null; }
  /** The head as a signed file for the restore ceremony (`HolderHead`): nobody types a number. */
  signedHead(press: string): { net: string; press: string; head: number; signature: string } | null {
    const head = this.journalHeads.get(press); if (head === undefined) return null;
    return { net: this.net, press, head, signature: b64u(signObject(CTX_HEAD_ACK, { net: this.net, press, head }, this.key.secretKey)) };
  }
  /** Time-stamp a governance record at first publication (PR 8.1). A second look returns the first receipt. */
  witnessRecord(r: GovRecord): RecordWitness {
    const h = recordHash(r), seen = this.records.find((x) => recordHash(x.record) === h);
    if (seen) return seen.witness;
    const w = signRecordWitness(this.net, h, this.now(), this.key.secretKey);
    this.records.push({ record: r, witness: w });
    return w;
  }
}

/**
 * The exact card ids of a lost range: every leaf in the holder's full copy beyond what the restored journal holds names its card (PR 10.1, R3-M13).
 * Returns the cards (once each, in log order) and the lost leaf hashes the restored press needs to rebuild the checkpointed root.
 */
export function gapCards(h: IndependentHolder, press: string, restoredSize: number, toSize: number): { cards: string[]; leaves: string[] } {
  const leaves = (h.leaves.get(press) ?? []).slice(restoredSize, toSize), who = (h.cards.get(press) ?? []).slice(restoredSize, toSize);
  if (leaves.length !== toSize - restoredSize || who.length !== leaves.length) throw new Error('HOLDER_COPY_INCOMPLETE');
  return { cards: [...new Set(who)], leaves };
}

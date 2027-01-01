// SPDX-License-Identifier: Apache-2.0
// Append-only Merkle log (PR 3.2): RFC 6962 shape (left-heavy tree, root = fold of the perfect subtrees). Leaf hash is the
// spec's H("mcp/log/v1/leaf", ...); the interior-node hash label is ours (SPEC-QUESTIONS Q-node-hash).
import { H, hex, unhex } from '../../press-core/src/index.js';
import type { Tx } from './storage.js';

const NODE = 'mcp/log/v1/node', EMPTY = 'mcp/log/v1/empty';
export interface Frontier { size: number; peaks: { n: number; h: string }[] }
export const emptyRoot = (): string => hex(H(EMPTY));
export const node = (l: string, r: string) => hex(H(NODE, unhex(l, 32), unhex(r, 32)));
export function rootOf(f: Frontier): string {
  if (f.peaks.length === 0) return emptyRoot();
  let acc = f.peaks[f.peaks.length - 1]!.h;
  for (let i = f.peaks.length - 2; i >= 0; i--) acc = node(f.peaks[i]!.h, acc);
  return acc;
}
export async function appendLeaf(tx: Tx, leafHash: string): Promise<{ leaf_index: number; tree_size: number; root: string }> {
  const f = (await tx.get<Frontier>('meta/frontier')) ?? { size: 0, peaks: [] };
  const index = f.size;
  f.peaks.push({ n: 1, h: leafHash });
  while (f.peaks.length >= 2 && f.peaks[f.peaks.length - 1]!.n === f.peaks[f.peaks.length - 2]!.n) {
    const b = f.peaks.pop()!, a = f.peaks.pop()!;
    f.peaks.push({ n: a.n + b.n, h: node(a.h, b.h) });
  }
  f.size += 1;
  await tx.put('meta/frontier', f);
  await tx.put(`log/leaf/${String(index).padStart(10, '0')}`, leafHash);
  return { leaf_index: index, tree_size: f.size, root: rootOf(f) };
}
export async function currentTree(tx: Tx): Promise<{ tree_size: number; root: string }> {
  const f = (await tx.get<Frontier>('meta/frontier')) ?? { size: 0, peaks: [] };
  return { tree_size: f.size, root: rootOf(f) };
}
/** Root of the first `n` leaves, from the stored leaf hashes (used to recompute and check). */
export function rootFromLeaves(leaves: string[]): string {
  const f: Frontier = { size: 0, peaks: [] };
  for (const l of leaves) {
    f.peaks.push({ n: 1, h: l });
    while (f.peaks.length >= 2 && f.peaks[f.peaks.length - 1]!.n === f.peaks[f.peaks.length - 2]!.n) {
      const b = f.peaks.pop()!, a = f.peaks.pop()!; f.peaks.push({ n: a.n + b.n, h: node(a.h, b.h) });
    }
    f.size++;
  }
  return rootOf(f);
}

// ---- proofs (RFC 6962 2.1) over a list of leaf hashes: inclusion and consistency (PR 3.2, tests 115, 148) --------------------------
const split = (n: number) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
/** Merkle tree hash of leaves[0..n) in the same shape as `appendLeaf` (left-heavy). */
export function mth(leaves: string[]): string {
  if (leaves.length === 0) return emptyRoot();
  if (leaves.length === 1) return leaves[0]!;
  const k = split(leaves.length);
  return node(mth(leaves.slice(0, k)), mth(leaves.slice(k)));
}
export function inclusionProof(leaves: string[], m: number): string[] {
  if (leaves.length <= 1) return [];
  const k = split(leaves.length);
  return m < k ? [...inclusionProof(leaves.slice(0, k), m), mth(leaves.slice(k))] : [...inclusionProof(leaves.slice(k), m - k), mth(leaves.slice(0, k))];
}
function rootFromPath(leaf: string, m: number, n: number, path: string[]): string | null {
  if (n === 1) return path.length === 0 ? leaf : null;
  if (path.length === 0) return null;
  const k = split(n), sib = path[path.length - 1]!, rest = path.slice(0, -1);
  const sub = rootFromPath(leaf, m < k ? m : m - k, m < k ? k : n - k, rest);
  return sub === null ? null : m < k ? node(sub, sib) : node(sib, sub);
}
/** True when `leaf` is leaf number `m` of the tree of size `n` with root `root`. */
export const verifyInclusion = (leaf: string, m: number, n: number, path: string[], root: string): boolean => m >= 0 && m < n && rootFromPath(leaf, m, n, path) === root;
export function consistencyProof(leaves: string[], m: number): string[] {
  const sub = (mm: number, d: string[], b: boolean): string[] => {
    if (mm === d.length) return b ? [] : [mth(d)];
    const k = split(d.length);
    return mm <= k ? [...sub(mm, d.slice(0, k), b), mth(d.slice(k))] : [...sub(mm - k, d.slice(k), false), mth(d.slice(0, k))];
  };
  return m === 0 || m === leaves.length ? [] : sub(m, leaves, true);
}
/** True when `newRoot` (size n) extends `oldRoot` (size m): the log only grew. */
export function verifyConsistency(m: number, n: number, oldRoot: string, newRoot: string, proof: string[]): boolean {
  if (m === n) return oldRoot === newRoot && proof.length === 0;
  if (m === 0) return proof.length === 0;
  if (m > n) return false;
  const rec = (mm: number, nn: number, b: boolean, p: string[]): { o: string; n: string } | null => {
    if (mm === nn) { if (b) return p.length === 0 ? { o: oldRoot, n: oldRoot } : null; return p.length === 1 ? { o: p[0]!, n: p[0]! } : null; }
    if (p.length === 0) return null;
    const k = split(nn), sib = p[p.length - 1]!, rest = p.slice(0, -1);
    if (mm <= k) { const s = rec(mm, k, b, rest); return s ? { o: s.o, n: node(s.n, sib) } : null; }
    const s = rec(mm - k, nn - k, false, rest); return s ? { o: node(sib, s.o), n: node(sib, s.n) } : null;
  };
  const r = rec(m, n, true, proof);
  return !!r && r.o === oldRoot && r.n === newRoot;
}

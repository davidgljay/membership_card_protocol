// SPDX-License-Identifier: Apache-2.0
// Append-only Merkle log (PR 3.2): RFC 6962 shape (left-heavy tree, root = fold of the perfect subtrees). Leaf hash is the
// spec's H("mcp/log/v1/leaf", ...); the interior-node hash label is ours (SPEC-QUESTIONS Q-node-hash).
import { H, hex, unhex } from '../../press-core/src/index.js';
import type { Tx } from './storage.js';

const NODE = 'mcp/log/v1/node', EMPTY = 'mcp/log/v1/empty';
export interface Frontier { size: number; peaks: { n: number; h: string }[] }
export const emptyRoot = (): string => hex(H(EMPTY));
const node = (l: string, r: string) => hex(H(NODE, unhex(l, 32), unhex(r, 32)));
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

// SPDX-License-Identifier: Apache-2.0
// Runtime-neutral storage the press service needs. Values are JSON-compatible (strings, numbers, booleans, arrays, plain
// objects): bytes are base64url strings. `transaction` MUST be atomic and isolated: nothing else may interleave between its
// first read and its commit, and the closure awaits nothing but storage (no fetch, no timer: PCF/PR 3.1, spike finding).
export interface Tx {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  /** entries whose key starts with the prefix, ascending by key */
  list<T = unknown>(prefix: string, limit?: number): Promise<Array<[string, T]>>;
}
export interface Storage extends Tx {
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T>;
}

export const DELETED = Symbol('deleted');

/**
 * Write buffer over a Tx. Reads see the buffer. `ov` is applied only when the request succeeds; `sticky` writes (rate counters,
 * alarms) are applied even when the request is refused. Nothing reaches the underlying store until `flush`.
 */
export class Overlay implements Tx {
  readonly ov = new Map<string, unknown | typeof DELETED>();
  readonly sticky = new Map<string, unknown | typeof DELETED>();
  constructor(readonly inner: Tx) {}
  async get<T>(k: string): Promise<T | undefined> {
    if (this.ov.has(k)) { const v = this.ov.get(k); return v === DELETED ? undefined : (structuredClone(v) as T); }
    return this.inner.get<T>(k);
  }
  async put(k: string, v: unknown) { this.ov.set(k, structuredClone(v)); }
  async delete(k: string) { this.ov.set(k, DELETED); }
  async putSticky(k: string, v: unknown) { const c = structuredClone(v); this.ov.set(k, c); this.sticky.set(k, c); }
  async list<T>(prefix: string): Promise<Array<[string, T]>> {
    const base = new Map<string, T>(await this.inner.list<T>(prefix));
    for (const [k, v] of this.ov) if (k.startsWith(prefix)) { if (v === DELETED) base.delete(k); else base.set(k, structuredClone(v) as T); }
    return [...base.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  }
  /** the writes of a successful request, in insertion order */
  successOps(): Array<{ k: string; v?: unknown; del?: true }> {
    return [...this.ov].map(([k, v]) => (v === DELETED ? { k, del: true as const } : { k, v }));
  }
  stickyOps(): Array<{ k: string; v?: unknown; del?: true }> {
    return [...this.sticky].map(([k, v]) => (v === DELETED ? { k, del: true as const } : { k, v }));
  }
}
export async function applyOps(tx: Tx, ops: Array<{ k: string; v?: unknown; del?: true }>) {
  for (const o of ops) { if (o.del) await tx.delete(o.k); else await tx.put(o.k, o.v); }
}

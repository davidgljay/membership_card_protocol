// SPDX-License-Identifier: Apache-2.0
import { b64u, randomBytes } from '../../press-core/src/index.js';
import type { NonceStore, SeenStore } from './types.js';

/** In-memory default of the per-card memory (PCF 7.1): a real verifier keeps this across restarts. */
export class MemorySeen implements SeenStore {
  private v = new Map<string, number>(); private r = new Set<string>();
  highest(card: string) { return this.v.get(card); }
  seenRevoked(card: string) { return this.r.has(card); }
  record(card: string, version: number, revoked: boolean) {
    if (version > (this.v.get(card) ?? -1)) this.v.set(card, version);
    if (revoked) this.r.add(card);
  }
}
export class MemoryNonces implements NonceStore {
  private open = new Set<string>();
  issue() { const n = b64u(randomBytes(16)); this.open.add(n); return n; }
  consume(n: string) { return this.open.delete(n); }
}

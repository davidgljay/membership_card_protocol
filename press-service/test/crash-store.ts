// SPDX-License-Identifier: Apache-2.0
import { SqliteStorage } from '../adapters/node.js';
import type { Storage, Tx } from '../src/storage.js';

/** a store whose every write is durable at once and which throws at the Nth write: no rollback, the worst a crash can do */
export class CrashStore implements Storage {
  writes = 0; crashAt = Infinity;
  constructor(readonly inner = new SqliteStorage(':memory:')) {}
  private tick() { if (++this.writes >= this.crashAt) throw new Error('CRASH'); }
  get = <T>(k: string) => this.inner.get<T>(k);
  list = <T>(p: string, limit?: number) => this.inner.list<T>(p, limit);
  put = async (k: string, v: unknown) => { this.tick(); await this.inner.put(k, v); };
  delete = async (k: string) => { this.tick(); await this.inner.delete(k); };
  transaction = async <T>(fn: (tx: Tx) => Promise<T>): Promise<T> => fn(this);
  async state() { return ((await this.inner.get<{ state: string }>('meta/state'))?.state) ?? 'CLOSED'; }
}


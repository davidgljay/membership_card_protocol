import Database from 'better-sqlite3';
import { deserialize, serialize } from 'node:v8';
import { casViaTransaction, type Storage, type Tx } from '../core/storage.js';
import { Signer } from '../core/crypto.js';
import { PressCore } from '../core/press.js';
import type { TestHooks } from '../core/types.js';

/** SQLite-backed storage. better-sqlite3 is synchronous, so a promise-chain mutex serialises whole
 *  transactions (the core's closures are async). Values use v8 structured serialization (keeps Uint8Array). */
export class SqliteStorage implements Storage {
  private db: Database.Database;
  private chain: Promise<unknown> = Promise.resolve();
  constructor(path = ':memory:') {
    this.db = new Database(path);
    this.db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v BLOB NOT NULL) WITHOUT ROWID');
  }
  private raw: Tx = {
    get: async <T>(k: string) => { const r = this.db.prepare('SELECT v FROM kv WHERE k=?').get(k) as { v: Buffer } | undefined; return r ? (deserialize(r.v) as T) : undefined; },
    put: async (k, v) => { this.db.prepare('INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)').run(k, serialize(v)); },
    delete: async (k) => { this.db.prepare('DELETE FROM kv WHERE k=?').run(k); },
    list: async <T>(p: string) => (this.db.prepare("SELECT k,v FROM kv WHERE substr(k,1,?)=? ORDER BY k").all(p.length, p) as Array<{ k: string; v: Buffer }>).map(({ k, v }) => [k, deserialize(v) as T] as [string, T]),
  };
  private locked<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn);
    this.chain = run.catch(() => undefined);
    return run;
  }
  get = <T>(k: string) => this.locked(() => this.raw.get<T>(k));
  put = (k: string, v: unknown) => this.locked(() => this.raw.put(k, v));
  delete = (k: string) => this.locked(() => this.raw.delete(k));
  list = <T>(p: string) => this.locked(() => this.raw.list<T>(p));
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T> {
    return this.locked(async () => {
      this.db.exec('BEGIN IMMEDIATE');
      try { const r = await fn(this.raw); this.db.exec('COMMIT'); return r; }
      catch (e) { this.db.exec('ROLLBACK'); throw e; }
    });
  }
  compareAndSet(k: string, expected: unknown, next: unknown) { return casViaTransaction(this, k, expected, next); }
  wipe() { this.db.exec('DELETE FROM kv'); }
  close() { this.db.close(); }
}

export class NodePress extends PressCore implements TestHooks {
  private offset: number | null = null;
  private store: SqliteStorage;
  constructor(seedHex: string, path = ':memory:') {
    const storage = new SqliteStorage(path);
    let self: NodePress;
    super({ storage, signer: new Signer(seedHex), clock: () => self.offset ?? Date.now() });
    self = this; this.store = storage;
  }
  async setClock(ms: number | null) { this.offset = ms; }
  rawGet(k: string) { return this.store.get(k); }
  rawPut(k: string, v: unknown) { return this.store.put(k, v); }
  rawList(p: string) { return this.store.list(p); }
  async wipe() { this.store.wipe(); }
}

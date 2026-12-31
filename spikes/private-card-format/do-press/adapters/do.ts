/// <reference types="@cloudflare/workers-types" />
import { DurableObject } from 'cloudflare:workers';
import { casViaTransaction, type Storage, type Tx } from '../core/storage.js';
import { Signer } from '../core/crypto.js';
import { PressCore } from '../core/press.js';
import type { DeletionOrder, Dump, RevocationOrder, TestHooks, UpdateReq } from '../core/types.js';

function wrapTx(t: { get(k: string): Promise<any>; put(k: string, v: any): Promise<void>; delete(k: string): Promise<any>; list(o: any): Promise<Map<string, any>> }): Tx {
  return {
    get: (k) => t.get(k),
    put: (k, v) => t.put(k, v),
    delete: async (k) => { await t.delete(k); },
    // DO list() returns at most all matching keys; ascending by default. (128-key limit applies to get/put/delete batches, not list.)
    list: async (p) => [...(await t.list({ prefix: p })).entries()],
  };
}
export class DOStorage implements Storage {
  private base: Tx;
  constructor(private st: DurableObjectStorage) { this.base = wrapTx(st as any); }
  get = this.b('get'); put = this.b('put'); delete = this.b('delete'); list = this.b('list');
  private b<K extends keyof Tx>(k: K): Tx[K] { return ((...a: any[]) => (this.base as any)[k](...a)) as any; }
  /** DO transaction: closure runs atomically against the DO's own storage; throwing rolls back. */
  transaction<T>(fn: (tx: Tx) => Promise<T>) { return this.st.transaction((t) => fn(wrapTx(t as any))); }
  compareAndSet(k: string, e: unknown, n: unknown) { return casViaTransaction(this, k, e, n); }
}

export interface Env { PRESS: DurableObjectNamespace<PressDO>; PRESS_SEED: string }

/** One Durable Object == the single alpha press (n=1, f=0). Methods are exposed over DO RPC. */
export class PressDO extends DurableObject<Env> implements TestHooks {
  private core: PressCore;
  private clockOverride: number | null = null;
  private storage_: DOStorage;
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.storage_ = new DOStorage(ctx.storage);
    this.core = new PressCore({ storage: this.storage_, signer: new Signer(env.PRESS_SEED), clock: () => this.clockOverride ?? Date.now() });
    // Fail closed on cold start: nothing is served until any init (e.g. loading config) finished.
    ctx.blockConcurrencyWhile(async () => { /* e.g. await migrate(); no-op in spike */ });
  }
  update(r: UpdateReq) { return this.core.update(r); }
  head(c: string) { return this.core.head(c); }
  entry(c: string, v: number) { return this.core.entry(c, v); }
  getBlob(c: string, v: number) { return this.core.getBlob(c, v); }
  placeRevocationOrder(o: RevocationOrder) { return this.core.placeRevocationOrder(o); }
  executeRevocationOrder(c: string, r: { blob: Uint8Array; did_log: Uint8Array }) { return this.core.executeRevocationOrder(c, r); }
  deletionOrder(o: DeletionOrder) { return this.core.deletionOrder(o); }
  verify(c: string) { return this.core.verify(c); }
  exportAll() { return this.core.exportAll(); }
  exportDeletionJournal() { return this.core.exportDeletionJournal(); }
  importAll(d: Dump) { return this.core.importAll(d); }
  replayDeletions(j: DeletionOrder[]) { return this.core.replayDeletions(j); }
  pubkey() { return this.core.pubkey(); }
  // test hooks
  async setClock(ms: number | null) { this.clockOverride = ms; }
  rawGet(k: string) { return this.storage_.get(k); }
  rawPut(k: string, v: unknown) { return this.storage_.put(k, v); }
  rawList(p: string) { return this.storage_.list(p); }
  async wipe() { await this.ctx.storage.deleteAll(); }
}

// Minimal Worker front door: all traffic for the alpha press goes to ONE named DO.
export default {
  async fetch(req: Request, env: Env) {
    const stub = env.PRESS.get(env.PRESS.idFromName('alpha-press'));
    const u = new URL(req.url);
    if (u.pathname === '/pubkey') return new Response(await stub.pubkey());
    return new Response('not found', { status: 404 });
  },
};

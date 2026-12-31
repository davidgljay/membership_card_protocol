/** private_card_format.md §4.1 */
export interface Entry { card: string; version: number; blob: string; did_log: string; prev: string | null }
/** Alpha n=1, f=0, q=1: one signature. `time` is the press clock (certified time). */
export interface Certificate { entry: string; time: number; press: string; sig: string }
export interface Certified { entry: Entry; cert: Certificate }
export interface UpdateReq { card: string; version: number; prev: string | null; blob: Uint8Array; did_log: Uint8Array }
export type ErrCode =
  | 'tie-lost' | 'version-gap' | 'bad-prev' | 'order-pending' | 'clock-regression' | 'no-order'
  | 'latest-not-deletable' | 'no-such-version' | 'no-such-card' | 'deleted' | 'bad-request';
export type Result<T = {}> = ({ ok: true } & T) | { ok: false; code: ErrCode; msg: string };
export interface RevocationOrder { card: string; id: string; ttlMs: number }
export interface DeletionOrder { id: string; card: string; versions: number[] }
export type Dump = Array<[string, unknown]>;

/** Everything the tests call. Implemented by the core directly (Node) and by RPC stub (Durable Object). */
export interface PressApi {
  update(r: UpdateReq): Promise<Result<{ cert: Certificate; entry: Entry }>>;
  head(card: string): Promise<Certified | null>;
  entry(card: string, version: number): Promise<Certified | null>;
  getBlob(card: string, version: number): Promise<Result<{ blob: Uint8Array }>>;
  placeRevocationOrder(o: RevocationOrder): Promise<Result<{ expires: number }>>;
  executeRevocationOrder(card: string, revoked: { blob: Uint8Array; did_log: Uint8Array }): Promise<Result<{ cert: Certificate; entry: Entry }>>;
  deletionOrder(o: DeletionOrder): Promise<Result<{ deleted: number[] }>>;
  verify(card: string): Promise<{ ok: boolean; errors: string[] }>;
  exportAll(): Promise<Dump>;
  exportDeletionJournal(): Promise<DeletionOrder[]>;
  importAll(d: Dump): Promise<number>;
  replayDeletions(j: DeletionOrder[]): Promise<{ applied: number; skipped: number }>;
  pubkey(): Promise<string>;
}
/** Test-only hooks (never exposed in production worker routes). */
export interface TestHooks {
  setClock(ms: number | null): Promise<void>;
  rawGet(k: string): Promise<unknown>;
  rawPut(k: string, v: unknown): Promise<void>;
  rawList(prefix: string): Promise<Array<[string, unknown]>>;
  wipe(): Promise<void>;
}

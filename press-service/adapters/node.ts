// SPDX-License-Identifier: Apache-2.0
// Node adapter: SQLite storage (better-sqlite3) with a promise-chain mutex and BEGIN IMMEDIATE, around the same PressService.
import Database from 'better-sqlite3';
import { unhex } from '../../press-core/src/index.js';
import { PressService } from '../src/press.js';
import { assertNoPublicSeeds, configFromSeeds, genesisFromSeeds, type Seeds } from '../src/config.js';
import type { GovRecord } from '../../press-core/src/index.js';
import type { Storage, Tx } from '../src/storage.js';
import { Shipper, type HolderEndpoint } from '../src/production.js';
import type { Hooks, PolicyProvider, PolicyView } from '../src/types.js';

/** better-sqlite3 is synchronous, so a promise-chain mutex serialises whole transactions (the core's closures are async). Values are JSON text. */
export class SqliteStorage implements Storage {
  private db: Database.Database;
  private chain: Promise<unknown> = Promise.resolve();
  constructor(path = ':memory:') {
    this.db = new Database(path);
    this.db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID');
  }
  private raw: Tx = {
    get: async <T>(k: string) => { const r = this.db.prepare('SELECT v FROM kv WHERE k=?').get(k) as { v: string } | undefined; return r ? (JSON.parse(r.v) as T) : undefined; },
    put: async (k, v) => { this.db.prepare('INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)').run(k, JSON.stringify(v)); },
    delete: async (k) => { this.db.prepare('DELETE FROM kv WHERE k=?').run(k); },
    list: async <T>(p: string) => (this.db.prepare('SELECT k,v FROM kv WHERE substr(k,1,?)=? ORDER BY k').all(p.length, p) as Array<{ k: string; v: string }>).map(({ k, v }) => [k, JSON.parse(v) as T] as [string, T]),
  };
  private locked<T>(fn: () => Promise<T>): Promise<T> { const run = this.chain.then(fn, fn); this.chain = run.catch(() => undefined); return run; }
  get = <T>(k: string) => this.locked(() => this.raw.get<T>(k));
  put = (k: string, v: unknown) => this.locked(() => this.raw.put(k, v));
  delete = (k: string) => this.locked(() => this.raw.delete(k));
  list = <T>(p: string) => this.locked(() => this.raw.list<T>(p));
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T> {
    return this.locked(async () => {
      this.db.exec('BEGIN IMMEDIATE');
      try { const r = await fn(this.raw); this.db.exec('COMMIT'); return r; } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    });
  }
  wipe() { this.db.exec('DELETE FROM kv'); }
  close() { this.db.close(); }
}

/** No injected policies: the press reads each policy from the ancestor list of the proof part that names it (PCF 10.1). */
export const noInjectedPolicies: PolicyProvider = () => null;

/** What a production Node press needs besides its keys (C8). Without all four it answers PRESS_NOT_CONFIGURED to every call but `publicKeys`. */
export interface ProductionControls {
  /** the built-in governance record (or `GENESIS` in the seeds) */
  genesis?: GovRecord;
  /** times from sources outside this machine, for the clock-skew rule */
  outside?: () => number[];
  /** the off-site shipper; also run after every trust-reducing action (C9) */
  backup?: { ship(now: number): Promise<boolean> };
  /** the link that hands the independent holder the journal head after every shipment and every trust-reducing action (C9) */
  holder?: HolderEndpoint;
  /** the cadence in milliseconds (checkpoints, sealing-key rotation, shipping); started in the constructor. 0 = no timer, and the press does not serve */
  tickMs?: number;
}
/** The production Node press: no test hooks. With `debug` false it refuses the public test keys (C7) and serves only when `ctl` is complete (C8). */
export class NodePress extends PressService {
  private timer: ReturnType<typeof setInterval> | null = null;
  /** C8 (code review 3): resolves once the startup check (one shipment, one holder acknowledgement) has been tried; `true` when it worked */
  ready: Promise<boolean> = Promise.resolve(true);
  private startupOk = true;
  private shipNow: (now: number) => Promise<boolean> = async () => true;
  /** run the startup check again (the timer does this until it works) */
  async confirmStartup(): Promise<boolean> { try { this.startupOk = this.startupOk || (await this.shipNow(this.cfg.hooks.now())); if (this.startupOk) await this.markStartupOk(); } catch { /* stays closed */ } return this.startupOk; }
  constructor(seeds: Seeds, path = ':memory:', hooks: Hooks = { now: () => Date.now(), outside: () => [] }, policies: PolicyProvider = noInjectedPolicies, protected sqlite = new SqliteStorage(path), debug = false, ctl: ProductionControls = {}) {
    if (!debug) assertNoPublicSeeds(seeds);
    if (!debug && ctl.outside) hooks = { ...hooks, outside: ctl.outside };
    let shipper: { ship(now: number): Promise<boolean> } | undefined; let self: NodePress | undefined;
    if (!debug && ctl.backup && ctl.holder) {
      const inner = ctl.backup, holder = ctl.holder;
      const run = (now: number) => (shipper ??= new Shipper(self!, inner, holder)).ship(now);
      hooks = { ...hooks, onTrustReducing: () => { void run(hooks.now()); } };
      ctl = { ...ctl, backup: { ship: run } };
    }
    super(configFromSeeds(seeds, hooks, policies, debug), sqlite);
    self = this;
    if (debug) return;
    const genesis = ctl.genesis ?? genesisFromSeeds(seeds);
    if (genesis) this.cfg.genesis = genesis;
    const tickMs = ctl.tickMs ?? 60_000;
    if (tickMs > 0) {
      this.timer = setInterval(() => { void this.tick().then(() => (this.startupOk ? ctl.backup?.ship(hooks.now()) : this.confirmStartup())).catch(() => undefined); }, tickMs);
      (this.timer as { unref?: () => void }).unref?.();
    }
    // R2: a silent outside clock does not close the press; it refuses ordinary writes and lets trust-reducing ones clamp (`outsideRequired`)
    this.cfg.outsideRequired = !!ctl.outside;
    if (ctl.backup && ctl.holder) {
      this.shipNow = (now) => ctl.backup!.ship(now); this.startupOk = false;
      this.ready = this.confirmStartup();
    }
    this.cfg.requireControls = () => [
      ...(this.cfg.genesis ? [] : ['genesis']), ...(ctl.outside ? [] : ['outside_clock']), ...(ctl.backup ? [] : ['backup']), ...(ctl.holder ? [] : ['holder_link']), ...(this.timer ? [] : ['timer']),
      ...(this.startupOk ? [] : ['startup_check']),
    ];
  }
  /** stop the timer (tests, shutdown) */
  stop() { if (this.timer) { clearInterval(this.timer); this.timer = null; } }
}

/** Test-only subclass: injectable clock and outside time, policies, raw store access, wipe. Not on the production class. */
export class TestNodePress extends NodePress {
  private offset: number | null = null; private outsideList: number[] = []; private policies = new Map<string, PolicyView>();
  constructor(seeds: Seeds, path = ':memory:') {
    let self: TestNodePress;
    super(seeds, path, { now: () => self.offset ?? Date.now(), outside: () => self.outsideList }, (p) => self.policies.get(`${p.scid}/${p.version}`) ?? null, new SqliteStorage(path), true);
    self = this;
  }
  async setClock(ms: number | null) { this.offset = ms; }
  async setOutside(list: number[]) { this.outsideList = list; }
  async setOutsideRequired(on: boolean) { this.cfg.outsideRequired = on; }
  /** S4: simulate a restarted press whose startup check has not passed again; `passedBefore` says whether it had passed on this store */
  async setStartupHold(on: boolean, passedBefore: boolean) { this.cfg.requireControls = on ? () => ['startup_check'] : undefined; if (passedBefore) await this.markStartupOk(); else await this.sqlite.delete('meta/startup_ok'); }
  async setGenesis(r: import('../../press-core/src/index.js').GovRecord | null) { this.cfg.genesis = r ?? undefined; }
  async setLimits(l: Partial<import('../src/types.js').Limits>) { this.cfg.limits = l; }
  async setGateways(list: string[]) { this.cfg.gatewayAddrs = list; }
  /** test 71: an update runs between the stateless check of a claim and its transaction */
  async setRace(req: import('../src/types.js').UpdateRequest | null) { this.cfg.afterPrecheck = req ? async () => { this.cfg.afterPrecheck = undefined; const r = await this.submitUpdate(req); if (!r.ok) throw new Error('race update failed ' + JSON.stringify(r)); } : undefined; }
  async setPolicy(scid: string, version: number, view: PolicyView) { this.policies.set(`${scid}/${version}`, view); }
  rawGet(k: string) { return this.sqlite.get(k); }
  rawPut(k: string, v: unknown) { return this.sqlite.put(k, v); }
  rawList(p: string) { return this.sqlite.list(p); }
  async rawJournalReplay(rows: never[]) { const { applyJournal } = await import('../src/press.js'); await this.sqlite.transaction((tx) => applyJournal(tx, rows)); }
  async reseed(seeds: import('../src/config.js').Seeds) { const { applySeeds } = await import('../src/config.js'); applySeeds(this.cfg, seeds); }
  async restoreFromFiles(files: [string, Uint8Array][], keyHex: string, latest: import('../../press-core/src/index.js').Checkpoint | null, from?: { press: string; certPublicKey: Uint8Array }, witnessedHead?: number | null) {
    const { MemoryOffsite, restoreFromOffsite } = await import('../src/backup.js');
    const off = new MemoryOffsite(); for (const [n, b] of files) off.files.set(n, b);
    try { return await restoreFromOffsite(this.sqlite, off, unhex(keyHex, 32), { net: this.cfg.net, press: from?.press ?? this.cfg.pressId, certPublicKey: from?.certPublicKey ?? this.cfg.certKey.publicKey }, latest, witnessedHead); } catch (e) { return { rows: 0, head: 0, treeSize: 0, closed: true, reason: String((e as Error).message), error: String((e as Error).message) }; }
  }
  async wipe() { this.sqlite.wipe(); }
  async hasHook(name: string) { return name in this; }
}

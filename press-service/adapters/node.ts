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
import type { PressState } from '../src/state.js';
import { TEST_HOLDER, TEST_OPERATOR, holderHead, operatorCommand } from '../test/operator.js';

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
    list: async <T>(p: string, limit?: number) => (this.db.prepare('SELECT k,v FROM kv WHERE substr(k,1,?)=? ORDER BY k LIMIT ?').all(p.length, p, limit ?? -1) as Array<{ k: string; v: string }>).map(({ k, v }) => [k, JSON.parse(v) as T] as [string, T]),
  };
  private locked<T>(fn: () => Promise<T>): Promise<T> { const run = this.chain.then(fn, fn); this.chain = run.catch(() => undefined); return run; }
  get = <T>(k: string) => this.locked(() => this.raw.get<T>(k));
  put = (k: string, v: unknown) => this.locked(() => this.raw.put(k, v));
  delete = (k: string) => this.locked(() => this.raw.delete(k));
  list = <T>(p: string, limit?: number) => this.locked(() => this.raw.list<T>(p, limit));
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

/** What a production Node press needs besides its keys (C8). Without all of it the program does not start (there is no half-configured state). */
export interface ProductionControls {
  /** the built-in governance record (or `GENESIS` in the seeds) */
  genesis?: GovRecord;
  /** times from sources outside this machine (the `Date` headers of three providers): only the health test reads them */
  outside?: () => number[];
  /** refreshes `outside` (called by the cadence, before the health test) */
  refreshOutside?: () => Promise<void>;
  /** the off-site shipper; also run after every trust-reducing action (C9) */
  backup?: { ship(now: number): Promise<boolean>; /** G8: does the off-site copy hold a manifest? `init` refuses then */ hasManifest?(): Promise<boolean> };
  /** the link that hands the independent holder the journal head after every shipment and every trust-reducing action (C9) */
  holder?: HolderEndpoint;
  /** the independent holder's public key: its signed head is an input of the restore */
  holderKey?: Uint8Array;
  /** the cadence in milliseconds (checkpoints, sealing-key rotation, shipping, the health test); started in the constructor. 0 = no timer, and the press does not start */
  tickMs?: number;
}
/** What a production press lacks; any of it stops the program at start. */
export const missingSettings = (cfgHas: { genesis: boolean; operator: boolean; outside: boolean; backup: boolean; holder: boolean; holderKey: boolean; timer: boolean }): string[] =>
  Object.entries({ genesis: cfgHas.genesis, operator_key: cfgHas.operator, outside_clock: cfgHas.outside, backup: cfgHas.backup, holder_link: cfgHas.holder, holder_key: cfgHas.holderKey, timer: cfgHas.timer }).filter(([, ok]) => !ok).map(([k]) => k);

/**
 * The production Node press: no test hooks. With `debug` false it refuses the public test keys (C7) and does not start without its settings. Its state is the
 * stored one (state.ts): an empty store is CLOSED until the operator's `init` or `restore`; the cadence runs the health test and moves it between OPEN and DEGRADED.
 */
export class NodePress extends PressService {
  private timer: ReturnType<typeof setInterval> | null = null;
  /** resolves when the first cadence cycle (shipment, health test) has run; `true` when the press is OPEN after it */
  ready: Promise<boolean> = Promise.resolve(true);
  private cycleNow: () => Promise<void> = async () => undefined;
  /** one turn of the cadence: refresh the outside times, ship, run the health test. The state it leaves is stored. */
  async cycle(): Promise<PressState> { await this.cycleNow(); return this.assess(); }
  constructor(seeds: Seeds, path = ':memory:', hooks: Hooks = { now: () => Date.now(), outside: () => [] }, policies: PolicyProvider = noInjectedPolicies, protected sqlite = new SqliteStorage(path), debug = false, ctl: ProductionControls = {}) {
    if (!debug) assertNoPublicSeeds(seeds);
    if (!debug) {
      const missing = missingSettings({ genesis: !!(ctl.genesis ?? genesisFromSeeds(seeds)), operator: !!seeds.OPERATOR_PUBLIC_KEY, outside: !!ctl.outside, backup: !!ctl.backup, holder: !!ctl.holder, holderKey: !!ctl.holderKey, timer: (ctl.tickMs ?? 60_000) > 0 });
      if (missing.length) throw new Error('MISSING_SETTINGS:' + missing.join(','));
    }
    if (!debug && ctl.outside) hooks = { ...hooks, outside: ctl.outside };
    let shipper: Shipper | undefined; let self: NodePress | undefined;
    if (!debug && ctl.backup && ctl.holder) {
      const inner = ctl.backup, holder = ctl.holder;
      const run = (now: number) => (shipper ??= new Shipper(self!, inner, holder)).ship(now);
      hooks = { ...hooks, onTrustReducing: () => { void run(hooks.now()).then(() => self!.assess()).catch(() => undefined); } };
      ctl = { ...ctl, backup: { ship: run, ...(inner.hasManifest ? { hasManifest: () => inner.hasManifest!() } : {}) } };
    }
    super(configFromSeeds(seeds, hooks, policies, debug), sqlite);
    self = this;
    if (debug) return;
    const genesis = ctl.genesis ?? genesisFromSeeds(seeds);
    if (genesis) this.cfg.genesis = genesis;
    if (ctl.backup?.hasManifest) this.cfg.initGuard = () => ctl.backup!.hasManifest!();
    this.cfg.outsideRequired = true; this.cfg.minSources = 2; this.cfg.shipRequired = true; this.cfg.holderKey = ctl.holderKey;
    this.cycleNow = async () => { await Promise.allSettled([ctl.refreshOutside?.(), this.tick()]); await ctl.backup!.ship(hooks.now()); };
    const tickMs = ctl.tickMs ?? 60_000;
    this.timer = setInterval(() => { void this.cycle().catch(() => undefined); }, tickMs);
    (this.timer as { unref?: () => void }).unref?.();
    this.startupHold = true;   // round 6 (G6): a stored OPEN is not trusted until the first health test has run
    this.ready = this.cycle().then((s) => s === 'OPEN', () => false).finally(() => { this.startupHold = false; });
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
    this.cfg.holderKey = TEST_HOLDER.publicKey;
  }
  /** the tests stand in for the cadence: whatever changes the inputs of the health test runs it */
  async setClock(ms: number | null) { this.offset = ms; await this.assess(); }
  async setOutside(list: number[]) { this.outsideList = list; await this.assess(); }
  async setOutsideRequired(on: boolean) { this.cfg.outsideRequired = on; await this.assess(); }
  /** the shipment half of the health test: on = a shipment with the holder's acknowledgement worked just now; off = none has */
  async setShipOk(on: boolean) { this.cfg.shipRequired = true; if (on) await this.noteShipment(this.cfg.hooks.now()); else await this.clearShipment(); await this.assess(); }
  async applyGap(...a: Parameters<PressService['applyGap']>) { const r = await super.applyGap(...a); await this.assess(); return r; }
  /** `init` with the test operator's key, then the health test */
  async testInit() { const r = await this.init(operatorCommand('init', this.cfg.net, this.cfg.pressId, this.cfg.hooks.now())); await this.assess(); return r; }
  async setGenesis(r: import('../../press-core/src/index.js').GovRecord | null) { this.cfg.genesis = r ?? undefined; }
  async setLimits(l: Partial<import('../src/types.js').Limits>) { this.cfg.limits = l; }
  async setGateways(list: string[]) { this.cfg.gatewayAddrs = list; }
  async setInitGuard(fn: (() => Promise<boolean>) | null) { this.cfg.initGuard = fn ?? undefined; }
  /** test 71: an update runs between the stateless check of a claim and its transaction */
  async setRace(req: import('../src/types.js').UpdateRequest | null) { this.cfg.afterPrecheck = req ? async () => { this.cfg.afterPrecheck = undefined; const r = await this.submitUpdate(req); if (!r.ok) throw new Error('race update failed ' + JSON.stringify(r)); } : undefined; }
  async setPolicy(scid: string, version: number, view: PolicyView) { this.policies.set(`${scid}/${version}`, view); }
  rawGet(k: string) { return this.sqlite.get(k); }
  rawPut(k: string, v: unknown) { return this.sqlite.put(k, v); }
  rawList(p: string) { return this.sqlite.list(p); }
  async rawJournalReplay(rows: never[]) { const { applyJournal } = await import('../src/press.js'); await this.sqlite.transaction((tx) => applyJournal(tx, rows)); }
  async reseed(seeds: import('../src/config.js').Seeds) { const { applySeeds } = await import('../src/config.js'); applySeeds(this.cfg, seeds); }
  /** the restore ceremony with the test operator's command and the test holder's signed head (`witnessedHead` stands for the file the holder would hand over) */
  async restoreFromFiles(files: [string, Uint8Array][], keyHex: string, latest: import('../../press-core/src/index.js').Checkpoint | null, from?: { press: string; certPublicKey: Uint8Array }, witnessedHead?: number | null) {
    const { MemoryOffsite, restoreFromOffsite } = await import('../src/backup.js');
    const off = new MemoryOffsite(); for (const [n, b] of files) off.files.set(n, b);
    const press = from?.press ?? this.cfg.pressId;
    try {
      const r = await restoreFromOffsite(this.sqlite, off, unhex(keyHex, 32), { net: this.cfg.net, press, certPublicKey: from?.certPublicKey ?? this.cfg.certKey.publicKey },
        { checkpoint: latest, head: typeof witnessedHead === 'number' ? holderHead(this.cfg.net, press, witnessedHead) : null, command: operatorCommand('restore', this.cfg.net, press, this.cfg.hooks.now()), operatorKey: TEST_OPERATOR.publicKey, holderKey: TEST_HOLDER.publicKey, now: this.cfg.hooks.now() });
      await this.assess(); return r;
    } catch (e) { return { rows: 0, head: 0, treeSize: 0, closed: true, reason: String((e as Error).message), error: String((e as Error).message) }; }
  }
  async wipe() { this.sqlite.wipe(); }
  async hasHook(name: string) { return name in this; }
}

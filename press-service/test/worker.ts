/// <reference types="@cloudflare/workers-types" />
// Test entry for the DO project: the production class plus a subclass with test hooks (clock, outside time, policies, raw access, wipe).
// Spec item 13-11 / test 125: these hooks are NOT on the production class (test/suite.ts checks it).
import { PressDO } from '../adapters/do.js';
import { handleHttp } from '../src/http.js';
import { unhex } from '../../press-core/src/index.js';
import type { PolicyView } from '../src/types.js';
import { TEST_HOLDER, TEST_OPERATOR, holderHead, operatorCommand } from './operator.js';

export { PressDO };
const registry = new Map<string, Map<string, PolicyView>>();
export class TestPressDO extends PressDO {
  private offset: number | null = null;
  private outsideList: number[] = [];
  constructor(ctx: DurableObjectState, env: import('../adapters/do.js').Env) {
    const name = ctx.id.toString();
    super(ctx, env, (p) => registry.get(name)?.get(`${p.scid}/${p.version}`) ?? null, true);
    this.hooks.now = () => this.offset ?? Date.now();
    this.hooks.outside = () => this.outsideList;
    this.svc.cfg.holderKey = TEST_HOLDER.publicKey; this.svc.cfg.operatorKey = TEST_OPERATOR.publicKey;
    registry.set(name, registry.get(name) ?? new Map());
  }
  /** the tests stand in for the cadence: whatever changes the inputs of the health test runs it */
  async setClock(ms: number | null) { this.offset = ms; await this.svc.assess(); }
  async setOutside(list: number[]) { this.outsideList = list; await this.svc.assess(); }
  async setOutsideRequired(on: boolean) { this.svc.cfg.outsideRequired = on; await this.svc.assess(); }
  async setShipOk(on: boolean) { this.svc.cfg.shipRequired = true; if (on) await this.svc.noteShipment(this.hooks.now()); else await this.svc.clearShipment(); await this.svc.assess(); }
  async applyGap(...a: Parameters<PressDO['applyGap']>) { const r = await this.svc.applyGap(...a); await this.svc.assess(); return r; }
  async testInit() { const r = await this.svc.init(operatorCommand('init', this.svc.cfg.net, this.svc.cfg.pressId, this.hooks.now())); await this.svc.assess(); return r; }
  async setGenesis(r: import('../../press-core/src/index.js').GovRecord | null) { this.svc.cfg.genesis = r ?? undefined; }
  async setLimits(l: Partial<import('../src/types.js').Limits>) { this.svc.cfg.limits = l; }
  async setGateways(list: string[]) { this.svc.cfg.gatewayAddrs = list; }
  async setRace(req: import('../src/types.js').UpdateRequest | null) { this.svc.cfg.afterPrecheck = req ? async () => { this.svc.cfg.afterPrecheck = undefined; await this.svc.submitUpdate(req); } : undefined; }
  async setPolicy(scid: string, version: number, view: PolicyView) { registry.get(this.ctx.id.toString())!.set(`${scid}/${version}`, view); }
  async rawGet(k: string) { return this.store.get(k); }
  async rawPut(k: string, v: unknown) { return this.store.put(k, v); }
  async rawList(p: string) { return this.store.list(p); }
  async rawJournalReplay(rows: never[]) { const { applyJournal } = await import('../src/press.js'); await this.store.transaction((tx) => applyJournal(tx, rows)); }
  async reseed(seeds: import('../src/config.js').Seeds) { const { applySeeds } = await import('../src/config.js'); applySeeds(this.svc.cfg, seeds); }
  async restoreFromFiles(files: [string, Uint8Array][], keyHex: string, latest: import('../../press-core/src/index.js').Checkpoint | null, from?: { press: string; certPublicKey: Uint8Array }, witnessedHead?: number | null) {
    const { MemoryOffsite, restoreFromOffsite } = await import('../src/backup.js');
    const off = new MemoryOffsite(); for (const [n, b] of files) off.files.set(n, b);
    const cfg = this.svc.cfg, press = from?.press ?? cfg.pressId;
    try {
      const r = await restoreFromOffsite(this.store, off, unhex(keyHex, 32), { net: cfg.net, press, certPublicKey: from?.certPublicKey ?? cfg.certKey.publicKey },
        { checkpoint: latest, head: typeof witnessedHead === 'number' ? holderHead(cfg.net, press, witnessedHead) : null, command: operatorCommand('restore', cfg.net, press, this.hooks.now()), operatorKey: TEST_OPERATOR.publicKey, holderKey: TEST_HOLDER.publicKey, now: this.hooks.now() });
      await this.svc.assess(); return r;
    } catch (e) { return { rows: 0, head: 0, treeSize: 0, closed: true, reason: String((e as Error).message), error: String((e as Error).message) }; }
  }
  async wipe() { await this.ctx.storage.deleteAll(); }
  async hasHook(name: string) { return name in this; }
}
/** The HTTP front door of the test worker: the named Durable Object (header `x-press`) behind `handleHttp`, the address from `x-test-client`. */
export default {
  async fetch(req: Request, env: { PRESS: DurableObjectNamespace }) {
    const stub = env.PRESS.get(env.PRESS.idFromName(req.headers.get('x-press') ?? 'default'));
    return handleHttp(stub as never, req, { clientAddr: (r) => r.headers.get('x-test-client') ?? undefined });
  },
};

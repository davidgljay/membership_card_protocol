/// <reference types="@cloudflare/workers-types" />
// SPDX-License-Identifier: Apache-2.0
// Cloudflare Durable Object adapter: one DO is the whole alpha press (n = 1, f = 0). The DO's single thread plus
// storage.transaction() give the atomic read-check-write the core relies on. No outbound call inside a transaction.
import { DurableObject } from 'cloudflare:workers';
import { PressService } from '../src/press.js';
import { handleHttp, type PressApi } from '../src/http.js';
import { assertNoPublicSeeds, configFromSeeds, genesisFromSeeds, type Seeds } from '../src/config.js';
import type { Storage, Tx } from '../src/storage.js';
import { wireProduction, type OutsideClock, type ProductionEnv, type Shipper } from '../src/production.js';
import type { Hooks, PolicyProvider } from '../src/types.js';

type DoTx = { get(k: string): Promise<unknown>; put(k: string, v: unknown): Promise<void>; delete(k: string): Promise<unknown>; list(o: { prefix: string }): Promise<Map<string, unknown>> };
const wrap = (t: DoTx): Tx => ({
  get: (k) => t.get(k) as Promise<never>,
  put: (k, v) => t.put(k, v),
  delete: async (k) => { await t.delete(k); },
  list: async (p) => [...(await t.list({ prefix: p })).entries()] as never,
});
export class DOStorage implements Storage {
  private base: Tx;
  constructor(private st: DurableObjectStorage) { this.base = wrap(st as unknown as DoTx); }
  get = <T>(k: string) => this.base.get<T>(k);
  put = (k: string, v: unknown) => this.base.put(k, v);
  delete = (k: string) => this.base.delete(k);
  list = <T>(p: string) => this.base.list<T>(p);
  /** Atomic: the closure runs against the DO's own storage; throwing rolls back. */
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T> { return this.st.transaction((t) => fn(wrap(t as unknown as DoTx))); }
}

export interface Env extends Seeds, ProductionEnv { PRESS: DurableObjectNamespace }

/** Production policy source: none injected, so the press reads each policy from the ancestor list of the proof part that names it
 *  (PCF 10.1, `src/policy.ts`). A policy it cannot read gives POLICY_UNKNOWN (fail closed). */
export const noInjectedPolicies: PolicyProvider = () => null;

export class PressDO extends DurableObject<Env> {
  protected hooks: Hooks = { now: () => Date.now(), outside: () => [] };
  protected store: DOStorage;
  protected svc: PressService;
  /** C8, C9: built from the environment (`OUTSIDE_TIME_URLS`, `BACKUP_*`, `HOLDER_*`); a part that is not fully configured keeps the press closed */
  protected shipper?: Shipper;
  protected clock?: OutsideClock;
  protected missing: string[] = [];
  private timerStarted = false;
  /** C8 (code review 3): true once one shipment and one holder acknowledgement have worked since this instance started */
  private startupOk = false;
  constructor(ctx: DurableObjectState, env: Env, policies: PolicyProvider = noInjectedPolicies, debug = false) {
    super(ctx, env);
    if (!debug) assertNoPublicSeeds(env);       // C7
    this.store = new DOStorage(ctx.storage);
    this.svc = new PressService(configFromSeeds(env, this.hooks, policies, debug), this.store);
    if (debug) return;
    // C8: production wiring. The cadence starts here, the built-in governance record comes from the environment, and nothing is served until all four are in place.
    const genesis = genesisFromSeeds(env); if (genesis) this.svc.cfg.genesis = genesis;
    const w = wireProduction(env, this.svc, { net: env.NET, press: env.PRESS_ID, certSecret: this.svc.cfg.certKey.secretKey }, ((u: string, i?: RequestInit) => fetch(u, i)) as never, () => Date.now());
    this.shipper = w.shipper; this.clock = w.clock; this.missing = w.missing;
    this.hooks.outside = () => this.clock?.times() ?? [];
    this.hooks.onTrustReducing = async () => { await this.shipper?.ship(Date.now()); };   // bounded: every outside call and the shipper have a time limit (R2)
    this.svc.cfg.outsideRequired = !!this.clock;   // C9: ship and hand the holder the head at once after a trust-reducing action
    ctx.blockConcurrencyWhile(() => this.startCadence());
    this.timerStarted = true;
    this.svc.cfg.requireControls = () => [
      ...(this.svc.cfg.genesis ? [] : ['genesis']), ...this.missing,
      ...(this.timerStarted ? [] : ['timer']), ...(this.startupOk || !this.shipper ? [] : ['startup_check']),
    ];
  }
  publicKeys() { return this.svc.publicKeys(); }
  submitUpdate(...a: Parameters<PressService['submitUpdate']>) { return this.svc.submitUpdate(...a); }
  revocationOrder(...a: Parameters<PressService['revocationOrder']>) { return this.svc.revocationOrder(...a); }
  freezeCancel(...a: Parameters<PressService['freezeCancel']>) { return this.svc.freezeCancel(...a); }
  getKeyNotices(...a: Parameters<PressService['getKeyNotices']>) { return this.svc.getKeyNotices(...a); }
  getIssuedIndex(...a: Parameters<PressService['getIssuedIndex']>) { return this.svc.getIssuedIndex(...a); }
  ackIssued(...a: Parameters<PressService['ackIssued']>) { return this.svc.ackIssued(...a); }
  recoveryHold(...a: Parameters<PressService['recoveryHold']>) { return this.svc.recoveryHold(...a); }
  deletionOrder(...a: Parameters<PressService['deletionOrder']>) { return this.svc.deletionOrder(...a); }
  envelopeDeletionOrder(...a: Parameters<PressService['envelopeDeletionOrder']>) { return this.svc.envelopeDeletionOrder(...a); }
  getStatus(...a: Parameters<PressService['getStatus']>) { return this.svc.getStatus(...a); }
  getBlob(...a: Parameters<PressService['getBlob']>) { return this.svc.getBlob(...a); }
  getDidLog(...a: Parameters<PressService['getDidLog']>) { return this.svc.getDidLog(...a); }
  getEntry(card: string, v: number) { return this.svc.getEntry(card, v); }
  getPublicLog(from?: number, limit?: number) { return this.svc.getPublicLog(from, limit); }
  getDeletionOrder(...a: Parameters<PressService['getDeletionOrder']>) { return this.svc.getDeletionOrder(...a); }
  getNotices(card: string) { return this.svc.getNotices(card); }
  getAlarms() { return this.svc.getAlarms(); }
  getHeader(...a: Parameters<PressService['getHeader']>) { return this.svc.getHeader(...a); }
  tick() { return this.svc.tick(); }
  getSealingKeys() { return this.svc.getSealingKeys(); }
  registerSubcard(...a: Parameters<PressService['registerSubcard']>) { return this.svc.registerSubcard(...a); }
  deregisterSubcard(...a: Parameters<PressService['deregisterSubcard']>) { return this.svc.deregisterSubcard(...a); }
  adoptAppList(...a: Parameters<PressService['adoptAppList']>) { return this.svc.adoptAppList(...a); }
  publishOffer(...a: Parameters<PressService['publishOffer']>) { return this.svc.publishOffer(...a); }
  updateOffer(...a: Parameters<PressService['updateOffer']>) { return this.svc.updateOffer(...a); }
  claimOffer(...a: Parameters<PressService['claimOffer']>) { return this.svc.claimOffer(...a); }
  getOffer(...a: Parameters<PressService['getOffer']>) { return this.svc.getOffer(...a); }
  getOfferHeader(...a: Parameters<PressService['getOfferHeader']>) { return this.svc.getOfferHeader(...a); }
  listOffers(issuerCard: string) { return this.svc.listOffers(issuerCard); }
  deleteOfferPackages(...a: Parameters<PressService['deleteOfferPackages']>) { return this.svc.deleteOfferPackages(...a); }
  getObjHead(obj: string) { return this.svc.getObjHead(obj); }
  getObjEntries(obj: string, from?: number) { return this.svc.getObjEntries(obj, from); }
  getCardEntries(card: string, from?: number) { return this.svc.getCardEntries(card, from); }
  getSubHead(obj: string) { return this.svc.getSubHead(obj); }
  getAppList() { return this.svc.getAppList(); }
  receiveReport(...a: Parameters<PressService['receiveReport']>) { return this.svc.receiveReport(...a); }
  adoptRecord(...a: Parameters<PressService['adoptRecord']>) { return this.svc.adoptRecord(...a); }
  getGovernance() { return this.svc.getGovernance(); }
  acceptWitness(...a: Parameters<PressService['acceptWitness']>) { return this.svc.acceptWitness(...a); }
  getCheckpoints() { return this.svc.getCheckpoints(); }
  exportJournal(from?: number, limit?: number) { return this.svc.exportJournal(from, limit); }
  beginTakeover(...a: Parameters<PressService['beginTakeover']>) { return this.svc.beginTakeover(...a); }
  recertify(...a: Parameters<PressService['recertify']>) { return this.svc.recertify(...a); }
  acceptRecertifiedList(...a: Parameters<PressService['acceptRecertifiedList']>) { return this.svc.acceptRecertifiedList(...a); }
  getRecertifiedLists() { return this.svc.getRecertifiedLists(); }
  backupState() { return this.svc.backupState(); }
  journalHeadNote() { return this.svc.journalHeadNote(); }
  raiseAlarm(kind: string, now: number) { return this.svc.raiseAlarm(kind, now); }
  backupRecord(...a: Parameters<PressService['backupRecord']>) { return this.svc.backupRecord(...a); }
  applyGap(...a: Parameters<PressService['applyGap']>) { return this.svc.applyGap(...a); }
  /** The cadence: every 60 seconds, whatever was logged (PR 3.2). */
  async alarm() {
    // R2: the clock refresh, the tick and the shipment do not wait for one another and none can stop the next alarm
    try { await Promise.allSettled([this.clock?.refresh(), this.svc.tick(), this.confirmOrShip()]); }
    finally { await this.ctx.storage.setAlarm(Date.now() + 60_000); }
  }
  private async confirmOrShip() { const ok = (await this.shipper?.ship(Date.now())) ?? false; if (ok) { this.startupOk = true; await this.svc.markStartupOk(); } }
  async startCadence() {
    // the first refresh and the startup check are bounded by the call limits; the timer is set whatever they do
    await Promise.allSettled([this.clock?.refresh(), this.confirmOrShip()]);
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(Date.now() + 60_000);
  }
}

// Worker front door: all traffic for the alpha press goes to ONE named DO, and `handleHttp` maps the routes of `src/routes.ts` to its RPC methods.
// Operator actions (tick, takeover, backup, gap, journal) are RPC-only and have no route. The address a request is counted against is
// the one Cloudflare reports; a deployment that sits behind the OHTTP gateway sees the gateway's address (PR 10.2 limits are then per gateway).
export const clientAddrOf = (req: Request) => req.headers.get('cf-connecting-ip') ?? undefined;
export default {
  async fetch(req: Request, env: Env) {
    const stub = env.PRESS.get(env.PRESS.idFromName('alpha-press')) as unknown as PressDO;
    return handleHttp(stub as unknown as PressApi, req, { clientAddr: clientAddrOf });
  },
};

import { env, exports } from 'cloudflare:workers';
import { runInDurableObject } from 'cloudflare:test';
import { it, expect } from 'vitest';
import { sigKeygen, b64u } from '../../press-core/src/index.js';
import { defineSuite } from './suite.js';
import { PressDO } from '../adapters/do.js';
import { defineGovSuite } from './gov-suite.js';
import { defineTakeoverSuite } from './takeover-suite.js';
import { defineBackupSuite } from './backup-suite.js';
import { defineIssuedSuite } from './issued-suite.js';
import { defineRecoverySuite } from './recovery-suite.js';
import { defineLimitsSuite } from './limits-suite.js';

import { defineSubcardSuite } from './subcard-suite.js';
import { defineOfferSuite } from './offer-suite.js';
import { defineSealingSuite } from './sealing-suite.js';
let n = 0;
defineSuite('Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('t-' + ++n + '-' + Math.random())) as never; // a fresh DO per test: empty storage
});

defineGovSuite('governance on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('g-' + ++n + '-' + Math.random())) as never;
});

defineRecoverySuite('recovery requests on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('r-' + ++n + '-' + Math.random())) as never;
});

defineIssuedSuite('issued-card index on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('i-' + ++n + '-' + Math.random())) as never;
});

defineBackupSuite('backup and restore on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('b-' + ++n + '-' + Math.random())) as never;
});

defineTakeoverSuite('standby takeover on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('t-' + ++n + '-' + Math.random())) as never;
});

defineLimitsSuite('limits and successor links on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('l-' + ++n + '-' + Math.random())) as never;
});

defineSubcardSuite('sub-cards on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('s-' + ++n + '-' + Math.random())) as never;
});

defineOfferSuite('open offers on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('o-' + ++n + '-' + Math.random())) as never;
});

import { definePolicySuite } from './policy-suite.js';
definePolicySuite('policy reader on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('p-' + ++n + '-' + Math.random())) as never;
});

defineSealingSuite('sealing keys on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('k-' + ++n + '-' + Math.random())) as never;
});

it('C7 (DO): constructing the production class from the repeated-byte test seeds the test configuration carries throws', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  const stub = ns.get(ns.idFromName('c7-' + Math.random()));
  await runInDurableObject(stub, async (_inst, state) => {
    expect(() => new PressDO(state, env as never)).toThrow(/PUBLIC_TEST_SEED/);
    expect(() => new PressDO(state, { ...(env as object), PRESS_STORAGE_KEY: '0d'.repeat(32), PRESS_CERT_SEED: '0123456789abcdef'.repeat(4) } as never)).toThrow(/PUBLIC_TEST_SEED:PRESS_ATTEST_SEED/);
  });
});

it('C8 (DO): a production press built with real keys but no governance, outside clock or backup answers PRESS_NOT_CONFIGURED, and has started its timer', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  const stub = ns.get(ns.idFromName('c8-' + Math.random()));
  const hex32 = (n: number) => Array.from({ length: 32 }, (_, i) => ((i * 7 + n) & 255).toString(16).padStart(2, '0')).join('');
  const real = { ...(env as object), PRESS_CERT_SEED: hex32(1), PRESS_ATTEST_SEED: hex32(2), PRESS_SEAL_SEED: hex32(3), PRESS_STORAGE_KEY: hex32(4) } as never;
  await runInDurableObject(stub, async (_inst, state) => {
    const p = new PressDO(state, real) as unknown as { getStatus(r: unknown): Promise<{ ok: boolean; code?: string }>; svc: { configGaps(): string[] } };
    expect(await p.getStatus({ cards: [] })).toMatchObject({ ok: false, code: 'PRESS_NOT_CONFIGURED' });
    expect(p.svc.configGaps().sort()).toEqual(['backup', 'genesis', 'holder_link', 'outside_clock']);   // the timer is running
    await new Promise((r) => setTimeout(r, 20));
    expect(await state.storage.getAlarm()).not.toBeNull();
  });
});

it('C8, C9 (DO): configured endpoints are wired from the environment, but the press stays closed until the backup and the holder have really answered', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  const stub = ns.get(ns.idFromName('c8b-' + Math.random()));
  const hex32 = (n: number) => Array.from({ length: 32 }, (_, i) => ((i * 7 + n) & 255).toString(16).padStart(2, '0')).join('');
  const wired = { ...(env as object), PRESS_CERT_SEED: hex32(1), PRESS_ATTEST_SEED: hex32(2), PRESS_SEAL_SEED: hex32(3), PRESS_STORAGE_KEY: hex32(4),
    OUTSIDE_TIME_URLS: 'https://invalid.example/now', BACKUP_URL: 'https://invalid.example/bk', BACKUP_TOKEN: 't', BACKUP_KEY_SEED: hex32(5), HOLDER_URL: 'https://invalid.example/h', HOLDER_PUBLIC_KEY: b64u(sigKeygen().publicKey) } as never;
  await runInDurableObject(stub, async (_inst, state) => {
    const p = new PressDO(state, wired) as unknown as { svc: { configGaps(): string[] } };
    expect(p.svc.configGaps().sort()).toEqual(['genesis', 'startup_check']);   // backup and holder link wired but they do not answer: closed until one shipment and one acknowledgement worked
  });
});

it('DO: really workerd, state is durable across stubs, test hooks are not on the production class (test 125, half)', async () => {
  expect(typeof (globalThis as unknown as { WebSocketPair: unknown }).WebSocketPair).toBe('function');
  for (const hook of ['setClock', 'setOutside', 'setPolicy', 'rawGet', 'rawPut', 'rawList', 'wipe', 'rawJournalReplay']) expect(Object.getOwnPropertyNames(PressDO.prototype)).not.toContain(hook);
  expect(Object.getOwnPropertyNames(PressDO.prototype)).toContain('submitUpdate');
});

import { defineHttpSuite } from './http-suite.js';
defineHttpSuite('HTTP layer on the Durable Object adapter (workerd, through the Worker)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  const name = 'h-' + ++n + '-' + Math.random();
  const stub = ns.get(ns.idFromName(name));
  const front = (exports as unknown as { default: { fetch(r: Request): Promise<Response> } }).default;
  return { send: (r: Request) => { const h = new Headers(r.headers); h.set('x-press', name); return front.fetch(new Request(r, { headers: h })); }, hooks: stub as never, base: 'http://press.test' };
});

import { defineReviewSuite } from './review-suite.js';
defineReviewSuite('code review findings on the Durable Object adapter (workerd)', async () => {
  const ns = (env as unknown as { PRESS: DurableObjectNamespace }).PRESS;
  return ns.get(ns.idFromName('v-' + ++n + '-' + Math.random())) as never;
});

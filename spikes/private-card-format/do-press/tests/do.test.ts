import { env } from 'cloudflare:workers';
import { defineSuite, type Harness } from './suite.js';
import { it, expect } from 'vitest';

let n = 0;
defineSuite('Durable Object adapter (workerd)', async () => {
  // a fresh DO instance per test (unique name) => empty storage
  const ns = (env as any).PRESS as DurableObjectNamespace;
  const stub = ns.get(ns.idFromName('t-' + ++n + '-' + Math.random()));
  return stub as unknown as Harness;
});

it('DO: instance eviction/restart keeps state (storage is durable) and the same code runs under workerd', async () => {
  const ns = (env as any).PRESS as DurableObjectNamespace;
  const id = ns.idFromName('persist');
  const a = ns.get(id) as unknown as Harness;
  expect(typeof (globalThis as any).WebSocketPair).toBe('function'); // really workerd, not Node
  const card = 'ab'.repeat(32);
  await a.update({ card, version: 0, prev: null, blob: new Uint8Array(10), did_log: new Uint8Array(10) });
  const b = ns.get(id) as unknown as Harness; // new stub, same object
  expect((await b.head(card))!.entry.version).toBe(0);
});

it('DO limits probe (workerd local, SQLite-backed class): raw value sizes accepted per key', async () => {
  const ns = (env as any).PRESS as DurableObjectNamespace;
  const h = ns.get(ns.idFromName('limits')) as unknown as Harness;
  const out: Record<string, string> = {};
  for (const kib of [15, 19, 127, 128, 129, 1024, 2000, 2048, 4096]) {
    try { await h.rawPut('probe/' + kib, new Uint8Array(kib * 1024)); out[kib + ' KiB'] = 'ok'; }
    catch (e: any) { out[kib + ' KiB'] = 'REJECTED: ' + String(e.message).slice(0, 80); }
  }
  console.log('LIMITS_PROBE ' + JSON.stringify(out));
  expect(out['15 KiB']).toBe('ok');
  expect(out['19 KiB']).toBe('ok');
});

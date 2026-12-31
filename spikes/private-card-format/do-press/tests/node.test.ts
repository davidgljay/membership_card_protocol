import { describe, it, expect } from 'vitest';
import { NodePress } from '../adapters/node.js';
import { defineSuite } from './suite.js';
import { PressCore } from '../core/press.js';
import { Signer } from '../core/crypto.js';
import { sha3hex } from '../core/crypto.js';
import type { Storage, Tx } from '../core/storage.js';

const SEED = '02'.repeat(32);
defineSuite('node adapter (better-sqlite3 + mutex)', async () => new NodePress(SEED));

/** Negative control: a KV-style store (no isolation: reads/writes interleave across awaits). */
describe('control: non-atomic KV-style storage', () => {
  it('lets two same-version updates both win, proving the suite can detect lost atomicity', async () => {
    const m = new Map<string, unknown>();
    const yieldTick = () => new Promise((r) => setTimeout(r, 1)); // network round trip
    const tx: Tx = {
      get: async (k) => { await yieldTick(); return m.get(k) as any; },
      put: async (k, v) => { await yieldTick(); m.set(k, v); },
      delete: async (k) => { m.delete(k); },
      list: async (p) => [...m.entries()].filter(([k]) => k.startsWith(p)).sort() as any,
    };
    const kv: Storage = { ...tx, transaction: (fn) => fn(tx), compareAndSet: async () => true };
    const core = new PressCore({ storage: kv, signer: new Signer(SEED), clock: () => 5 });
    const card = sha3hex('c');
    await core.update({ card, version: 0, prev: null, blob: new Uint8Array(3), did_log: new Uint8Array(3) });
    const h = (await core.head(card))!;
    const base = { card, version: 1, prev: h.cert.entry, did_log: new Uint8Array(3) };
    const rs = await Promise.all([core.update({ ...base, blob: new Uint8Array([1]) }), core.update({ ...base, blob: new Uint8Array([2]) })]);
    expect(rs.filter((r) => r.ok).length).toBe(2); // double-accept == fork. This is why KV is unsafe.
  });
});

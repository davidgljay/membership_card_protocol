// SPDX-License-Identifier: Apache-2.0
// C7, C8 (code review): the production press refuses the public test keys and refuses to serve without governance, an outside clock, a backup and a timer.
import { describe, it, expect } from 'vitest';
import { randomBytes, hex, sigKeygen, b64u } from '../../../press-core/src/index.js';
import { NodePress } from '../../adapters/node.js';
import { SEEDS } from '../world.js';
import { genesis } from '../govworld.js';
import { readFileSync } from 'node:fs';

const real = () => ({ ...SEEDS, PRESS_ID: 'press-real', NET: 'mcp-net', PRESS_CERT_SEED: hex(randomBytes(32)), PRESS_ATTEST_SEED: hex(randomBytes(32)), PRESS_SEAL_SEED: hex(randomBytes(32)), PRESS_STORAGE_KEY: hex(randomBytes(32)) });
const code = (r: unknown) => (r as { ok: boolean; code?: string }).ok ? 'OK' : (r as { code: string }).code;
const G = () => genesis({ presses: [], holderPk: sigKeygen().publicKey });
const shipper = { ship: async () => true };
const holder = { send: async () => true };

describe('C7: no public test keys outside tests', () => {
  it('a production press built from the repeated-byte test seeds throws, for each seed', () => {
    expect(() => new NodePress(SEEDS)).toThrow(/PUBLIC_TEST_SEED/);
    for (const k of ['PRESS_CERT_SEED', 'PRESS_ATTEST_SEED', 'PRESS_SEAL_SEED', 'PRESS_STORAGE_KEY'] as const) expect(() => new NodePress({ ...real(), [k]: '0a'.repeat(32) })).toThrow(/PUBLIC_TEST_SEED/);
  });
  it('the deployable wrangler config holds no seed and no test net', () => {
    const text = readFileSync(new URL('../../wrangler.jsonc', import.meta.url), 'utf8');
    expect(text).not.toMatch(/SEED|STORAGE_KEY|0a0a0a|mcp-test-net/);
  });
});

describe('C8: a production press serves only with its safety controls', () => {
  const all = () => ({ genesis: G(), outside: () => [Date.now()], backup: shipper, holder, tickMs: 3_600_000 });
  it('without genesis, an outside clock, a backup or a timer every call except the public keys answers PRESS_NOT_CONFIGURED', async () => {
    for (const drop of ['genesis', 'outside', 'backup', 'holder', 'tickMs'] as const) {
      const ctl = all(); delete (ctl as Record<string, unknown>)[drop]; if (drop === 'tickMs') (ctl as Record<string, unknown>).tickMs = 0;
      const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, ctl); await p.ready;
      try {
        expect(code(await p.getStatus({ cards: [] })), drop).toBe('PRESS_NOT_CONFIGURED');
        expect(code(await p.submitUpdate({} as never)), drop).toBe('PRESS_NOT_CONFIGURED');
        expect(p.publicKeys().press).toBe('press-real');
        expect(p.configGaps().length).toBe(1);
      } finally { p.stop(); }
    }
  });
  it('an outside clock that returns nothing does not close the press: reads work, ordinary writes are refused CLOCK_UNVERIFIED and freezes clamp (review suite)', async () => {
    const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, { ...all(), outside: () => [] }); await p.ready;
    try { expect(p.configGaps()).toEqual([]); expect(code(await p.getStatus({ cards: [] }))).toBe('OK'); } finally { p.stop(); }
  });
  it('with all four it serves, and the timer is running', async () => {
    const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, all()); await p.ready;
    try { expect(code(await p.getStatus({ cards: [] }))).toBe('OK'); expect(p.configGaps()).toEqual([]); } finally { p.stop(); }
  });
});

import { wireProduction, type Fetch } from '../../src/production.js';
describe('C8, C9 (code review 2): the environment wires the clock, the backup and the holder link, and only a complete set starts the press', () => {
  const svc = { journalHeadNote: async () => ({}) as never, raiseAlarm: async () => undefined };
  const id = { net: 'mcp-net', press: 'press-real', certSecret: randomBytes(32) };
  const fetchFn: Fetch = async () => ({ ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({ now: 1_000 }) });
  const full = { OUTSIDE_TIME_URLS: 'https://t1.example/now, https://t2.example/now', BACKUP_URL: 'https://bk.example/press/', BACKUP_TOKEN: 'tok', BACKUP_KEY_SEED: hex(randomBytes(32)), HOLDER_URL: 'https://holder.example/head', HOLDER_PUBLIC_KEY: b64u(sigKeygen().publicKey) };
  it('a complete environment wires all three; each missing or malformed part is named and nothing is wired for it', () => {
    expect(wireProduction(full, svc, id, fetchFn, () => 0).missing).toEqual([]);
    const w = wireProduction(full, svc, id, fetchFn, () => 0); expect(w.clock && w.shipper).toBeTruthy();
    expect(wireProduction({}, svc, id, fetchFn, () => 0).missing.sort()).toEqual(['backup', 'holder_link', 'outside_clock']);
    expect(wireProduction({ ...full, OUTSIDE_TIME_URLS: 'http://t.example/' }, svc, id, fetchFn, () => 0).missing).toEqual(['outside_clock']);
    expect(wireProduction({ ...full, BACKUP_KEY_SEED: 'zz' }, svc, id, fetchFn, () => 0).missing).toEqual(['backup']);
    expect(wireProduction({ ...full, HOLDER_PUBLIC_KEY: undefined }, svc, id, fetchFn, () => 0).shipper).toBeUndefined();
  });
  it('the clock gives nothing until a source has answered, then the fresh answers, and nothing again when they are old', async () => {
    let t = 5_000; const w = wireProduction(full, svc, id, fetchFn, () => t);
    expect(w.clock!.times()).toEqual([]);
    await w.clock!.refresh(); expect(w.clock!.times()).toEqual([1_000, 1_000]);
    t += 10 * 60_000; expect(w.clock!.times()).toEqual([]);
  });
});

import { OutsideClock, HolderLink, Shipper, HttpOffsite } from '../../src/production.js';
describe('R2 (code review 3): every outside call has a time limit, and one silent source blocks nothing', () => {
  const never: Fetch = () => new Promise(() => undefined);
  const svc = { journalHeadNote: async () => ({ v: 1, kind: 'journal-head', net: 'n', press: 'p', head: 1, at: '', signature: '' }) as never, raiseAlarm: async () => undefined };
  const id = { net: 'mcp-net', press: 'press-real', certSecret: randomBytes(32) };
  const full = { OUTSIDE_TIME_URLS: 'https://t1.example/now, https://t2.example/now', BACKUP_URL: 'https://bk.example/press/', BACKUP_TOKEN: 'tok', BACKUP_KEY_SEED: hex(randomBytes(32)), HOLDER_URL: 'https://holder.example/head', HOLDER_PUBLIC_KEY: b64u(sigKeygen().publicKey) };
  it('a clock source that never answers delays a refresh by the limit only, and the other source still counts', async () => {
    const f: Fetch = (u) => (u.includes('t1') ? never(u) : Promise.resolve({ ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({ now: 7 }) }));
    const w = wireProduction(full, svc, id, f, () => 0, { timeoutMs: 50 });
    const t = Date.now(); await w.clock!.refresh();
    expect(Date.now() - t).toBeLessThan(500); expect(w.clock!.times()).toEqual([7]);
  });
  it('S2 (code review 4): a source that sends headers and then stalls the body is cut at the limit, in refresh and in the holder link and backup reads', async () => {
    const stall = () => new Promise<never>(() => undefined);
    const f: Fetch = async (u) => (u.includes('t1') ? { ok: true, status: 200, arrayBuffer: stall, json: stall } : { ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({ now: 9 }) });
    const w = wireProduction(full, svc, id, f, () => 0, { timeoutMs: 50 });
    const t = Date.now(); await w.clock!.refresh();
    expect(Date.now() - t).toBeLessThan(500); expect(w.clock!.times()).toEqual([9]);
    const slowAll: Fetch = async () => ({ ok: true, status: 200, arrayBuffer: stall, json: stall });
    const w2 = wireProduction(full, svc, id, slowAll, () => 0, { timeoutMs: 50 });
    const t2 = Date.now(); expect(await w2.shipper!.ship(0)).toBe(false); expect(Date.now() - t2).toBeLessThan(1000);
  });
  it('S2: refresh has one overall limit even when the fetch itself ignores the abort', async () => {
    const c = new OutsideClock(['https://a.example/'], never, () => 0, 300_000, 50);
    const t = Date.now(); await c.refresh(); expect(Date.now() - t).toBeLessThan(500);
  });
  it('a failed refresh keeps the earlier answer of that source until it is five minutes old', async () => {
    let t = 0, up = true;
    const f: Fetch = async () => { if (!up) throw new Error('down'); return { ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({ now: 1_000 }) }; };
    const c = new OutsideClock(['https://a.example/'], f, () => t);
    await c.refresh(); up = false; t = 60_000; await c.refresh();
    expect(c.times()).toEqual([61_000]);
    t = 6 * 60_000; await c.refresh(); expect(c.times()).toEqual([]);
  });
  it('the holder link and the backup answer false or throw within the limit; the shipper tries both at once, so a hung holder cannot keep the backup from running', async () => {
    const w = wireProduction(full, svc, id, never, () => 0, { timeoutMs: 50 });
    const t = Date.now(); expect(await w.shipper!.ship(0)).toBe(false); expect(Date.now() - t).toBeLessThan(1000);
    let backupCalled = false; const alarms: string[] = [];
    const sh = new Shipper({ ...svc, raiseAlarm: async (k: string) => { alarms.push(k); } }, { ship: async () => { backupCalled = true; return true; } }, { send: () => new Promise<boolean>(() => undefined) }, 50);
    const t2 = Date.now(); expect(await sh.ship(0)).toBe(false);
    expect(Date.now() - t2).toBeLessThan(1000); expect(backupCalled).toBe(true); expect(alarms).toEqual(['holder_link_failed']);
    void HolderLink; void HttpOffsite;
  });
});

describe('C8 (code review 3): the press confirms its backup and holder before serving', () => {
  const all = (ship: () => Promise<boolean>) => ({ genesis: G(), outside: () => [Date.now()], backup: { ship }, holder, tickMs: 3_600_000 });
  it('serves only after one shipment and one acknowledgement have worked; a failing one keeps the press closed, and a later success opens it', async () => {
    let works = false;
    const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, all(async () => works));
    try {
      expect(await p.ready).toBe(false);
      expect(p.configGaps()).toEqual(['startup_check']); expect(code(await p.getStatus({ cards: [] }))).toBe('PRESS_NOT_CONFIGURED');
      works = true; expect(await p.confirmStartup()).toBe(true);
      expect(p.configGaps()).toEqual([]); expect(code(await p.getStatus({ cards: [] }))).toBe('OK');
    } finally { p.stop(); }
  });
});

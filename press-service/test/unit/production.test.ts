// SPDX-License-Identifier: Apache-2.0
// C7, C8 (code review): the production press refuses the public test keys and refuses to serve without governance, an outside clock, a backup and a timer.
import { describe, it, expect } from 'vitest';
import { randomBytes, hex, sigKeygen, b64u } from '../../../press-core/src/index.js';
import { NodePress } from '../../adapters/node.js';
import { SEEDS } from '../world.js';
import { genesis } from '../govworld.js';
import { TEST_OPERATOR, operatorCommand } from '../operator.js';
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

describe('C8, press state redesign: a production press does not start without its settings; the rest is the stored state', () => {
  const all = () => ({ genesis: G(), outside: () => [Date.now(), Date.now()], backup: shipper, holder, holderKey: sigKeygen().publicKey, tickMs: 3_600_000 });
  it('without genesis, the operator key, an outside clock, a backup, the holder link, the holder key or a timer the program stops at start, naming what is missing', () => {
    for (const drop of ['genesis', 'outside', 'backup', 'holder', 'holderKey', 'tickMs'] as const) {
      const ctl = all(); delete (ctl as Record<string, unknown>)[drop]; if (drop === 'tickMs') (ctl as Record<string, unknown>).tickMs = 0;
      const want = { genesis: 'genesis', outside: 'outside_clock', backup: 'backup', holder: 'holder_link', holderKey: 'holder_key', tickMs: 'timer' }[drop];
      expect(() => new NodePress(real(), ':memory:', undefined, undefined, undefined, false, ctl), drop).toThrow(new RegExp('MISSING_SETTINGS:.*' + want));
    }
    const { OPERATOR_PUBLIC_KEY: _o, ...noOperator } = real(); void _o;
    expect(() => new NodePress(noOperator, ':memory:', undefined, undefined, undefined, false, all())).toThrow(/MISSING_SETTINGS:.*operator_key/);
  });
  it('with everything it starts on an empty store, which is CLOSED: nothing is served and nothing is written, until the operator signs init; then the health test opens it', async () => {
    const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, all());
    try {
      expect(await p.ready).toBe(false);                                   // CLOSED is not OPEN
      expect(await p.pressState()).toBe('CLOSED');
      expect(code(await p.getStatus({ cards: [] }))).toBe('PRESS_CLOSED'); expect(code(await p.submitUpdate({} as never))).toBe('PRESS_CLOSED');
      expect(p.publicKeys().press).toBe('press-real');
      expect((await p['sqlite'].list('')).length).toBe(0);                  // nothing was written to the empty store
      const k = TEST_OPERATOR;
      const r = await p.init(operatorCommand('init', 'mcp-net', 'press-real', Date.now(), k.secretKey)); expect(r.ok).toBe(true);
      expect(await p.pressState()).toBe('DEGRADED');
      expect(await p.cycle()).toBe('OPEN');                                  // the sources agree and a shipment with the holder's acknowledgement worked
    } finally { p.stop(); }
  });
  it('the sources agree and a shipment with the holder worked: OPEN; the sources go silent: DEGRADED (stored, reads and protective operations still served); they answer again: OPEN', async () => {
    let t = [Date.now(), Date.now()];
    const noting = { ...all(), outside: () => t };
    const p = new NodePress(real(), ':memory:', undefined, undefined, undefined, false, noting);
    try {
      await p.init(operatorCommand('init', 'mcp-net', 'press-real', Date.now())); await p.noteShipment(Date.now());
      expect(await p.assess()).toBe('OPEN'); expect(code(await p.getStatus({ cards: [] }))).toBe('OK');
      t = []; expect(await p.assess()).toBe('DEGRADED'); expect(code(await p.getStatus({ cards: [] }))).toBe('OK');
      t = [Date.now() + 3_600_000, Date.now()]; expect(await p.assess()).toBe('DEGRADED');   // two sources that disagree: no median inside 5 minutes
      t = [Date.now(), Date.now()]; expect(await p.assess()).toBe('OPEN');
    } finally { p.stop(); }
  });
});

describe('round 6, G6: a production press that restarts with a stored OPEN takes no ordinary write before its first health test has run', () => {
  it('the stored OPEN is not trusted until the first cycle ends; a clock far ahead then leaves it DEGRADED', async () => {
    const { SqliteStorage } = await import('../../adapters/node.js');
    const store = new SqliteStorage(':memory:');
    await store.transaction(async (tx) => { await tx.put('meta/state', { state: 'OPEN', since: '2026-01-01T00:00:00Z' }); await tx.put('meta/jseq', 1); });
    const far = Date.now() + 20 * 86_400_000;
    let release!: () => void; const slow = new Promise<void>((r) => { release = r; });
    const ctl = { genesis: G(), outside: () => [Date.now(), Date.now()], refreshOutside: () => slow, backup: shipper, holder, holderKey: sigKeygen().publicKey, tickMs: 3_600_000 };
    const p = new NodePress(real(), ':memory:', { now: () => far, outside: () => [] }, undefined, store, false, ctl);
    try {
      expect(await p.pressState()).toBe('OPEN');                                   // stored
      expect(code(await p.publishOffer({} as never))).toBe('PRESS_DEGRADED');       // but not trusted yet: an ordinary write waits for the first health test
      expect(code(await p.getStatus({ cards: [] }))).toBe('OK');                    // reads and protective operations are served
      release(); expect(await p.ready).toBe(false);                                 // the first test ran: the clock is 20 days off the sources
      expect(await p.pressState()).toBe('DEGRADED');
      expect(code(await p.publishOffer({} as never))).toBe('PRESS_DEGRADED');
    } finally { p.stop(); }
  });
});

import { wireProduction, type Fetch } from '../../src/production.js';
describe('C8, C9 (code review 2): the environment wires the clock, the backup and the holder link, and only a complete set starts the press', () => {
  const svc = { journalHeadNote: async () => ({}) as never, raiseAlarm: async () => undefined };
  const id = { net: 'mcp-net', press: 'press-real', certSecret: randomBytes(32) };
  const dateOf = (ms: number) => ({ get: (n: string) => (n.toLowerCase() === 'date' ? new Date(ms).toUTCString() : null) });
  const fetchFn: Fetch = async () => ({ ok: true, status: 200, headers: dateOf(1_000_000), arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({}) });
  const full = { OUTSIDE_TIME_URLS: 'https://t1.example/now, https://t2.example/now, https://t3.example/now', BACKUP_URL: 'https://bk.example/press/', BACKUP_TOKEN: 'tok', BACKUP_KEY_SEED: hex(randomBytes(32)), HOLDER_URL: 'https://holder.example/head', HOLDER_PUBLIC_KEY: b64u(sigKeygen().publicKey) };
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
    await w.clock!.refresh(); expect(w.clock!.times()).toEqual([1_000_000, 1_000_000, 1_000_000]);
    t += 10 * 60_000; expect(w.clock!.times()).toEqual([]);
  });
});

import { OutsideClock, HolderLink, Shipper, HttpOffsite } from '../../src/production.js';
describe('R2 (code review 3): every outside call has a time limit, and one silent source blocks nothing', () => {
  const never: Fetch = () => new Promise(() => undefined);
  const dated = (ms: number) => ({ get: (n: string) => (n.toLowerCase() === 'date' ? new Date(ms).toUTCString() : null) });
  const answer = (ms: number) => ({ ok: true, status: 200, headers: dated(ms), arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({}) });
  const svc = { journalHeadNote: async () => ({ v: 1, kind: 'journal-head', net: 'n', press: 'p', head: 1, at: '', signature: '' }) as never, raiseAlarm: async () => undefined };
  const id = { net: 'mcp-net', press: 'press-real', certSecret: randomBytes(32) };
  const full = { OUTSIDE_TIME_URLS: 'https://t1.example/now, https://t2.example/now, https://t3.example/now', BACKUP_URL: 'https://bk.example/press/', BACKUP_TOKEN: 'tok', BACKUP_KEY_SEED: hex(randomBytes(32)), HOLDER_URL: 'https://holder.example/head', HOLDER_PUBLIC_KEY: b64u(sigKeygen().publicKey) };
  it('a clock source that never answers delays a refresh by the limit only, and the other source still counts', async () => {
    const f: Fetch = (u) => (u.includes('t1') ? never(u) : Promise.resolve(answer(7_000)));
    const w = wireProduction(full, svc, id, f, () => 0, { timeoutMs: 50 });
    const t = Date.now(); await w.clock!.refresh();
    expect(Date.now() - t).toBeLessThan(500); expect(w.clock!.times()).toEqual([7_000, 7_000]);
  });
  it('S2 (code review 4): a source that sends headers and then stalls the body is cut at the limit, in refresh and in the holder link and backup reads', async () => {
    const stall = () => new Promise<never>(() => undefined);
    const f: Fetch = async (u) => (u.includes('t1') ? { ok: true, status: 200, arrayBuffer: stall, json: stall } : answer(9_000));
    const w = wireProduction(full, svc, id, f, () => 0, { timeoutMs: 50 });
    const t = Date.now(); await w.clock!.refresh();
    expect(Date.now() - t).toBeLessThan(500); expect(w.clock!.times()).toEqual([9_000, 9_000]);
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
    const f: Fetch = async () => { if (!up) throw new Error('down'); return answer(1_000_000); };
    const c = new OutsideClock(['https://a.example/'], f, () => t);
    await c.refresh(); up = false; t = 60_000; await c.refresh();
    expect(c.times()).toEqual([1_060_000]);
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

describe('round 6, G8: `init` is refused while the off-site copy holds a manifest (or cannot be asked)', () => {
  it('a signed init by mistake over a lost store does not start a shorter history; with an empty copy it works', async () => {
    const { TestNodePress } = await import('../../adapters/node.js');
    const { NET: N, PRESS_ID: P, T0 } = await import('../world.js');
    const p = new TestNodePress(SEEDS); await p.setClock(T0);
    await p.setInitGuard(async () => true);
    expect(code(await p.init(operatorCommand('init', N, P, T0)))).toBe('BACKUP_NOT_EMPTY'); expect(await p.pressState()).toBe('CLOSED'); expect(await p.rawList('')).toEqual([]);
    await p.setInitGuard(async () => { throw new Error('OFFSITE_DOWN'); });
    expect(code(await p.init(operatorCommand('init', N, P, T0)))).toBe('BACKUP_NOT_EMPTY');
    expect(code(await p.init(operatorCommand('init', N, P, T0, sigKeygen().secretKey)))).toMatch(/^OPERATOR_/);   // the signature is checked first
    await p.setInitGuard(async () => false);
    expect(code(await p.init(operatorCommand('init', N, P, T0)))).toBe('OK');
  });
  it('the production wiring asks the off-site store: a manifest in it makes hasManifest true', async () => {
    const { Backup, MemoryOffsite, backupKeyFrom } = await import('../../src/backup.js');
    const off = new MemoryOffsite(); const b = new Backup({} as never, off, backupKeyFrom(randomBytes(32)), 'n', 'p', randomBytes(32));
    expect(await b.hasManifest()).toBe(false); await off.put('seg-0000000001-0000000001-g0-abcd', new Uint8Array(1)); expect(await b.hasManifest()).toBe(false);
    await off.put('manifest-0000000001', new Uint8Array(1)); expect(await b.hasManifest()).toBe(true);
  });
});

describe('round 6 (vacuous test): a shipment counts for the health test only with the holder\'s acknowledgement', () => {
  const base = { journalHeadNote: async () => ({}) as never, raiseAlarm: async () => undefined };
  it('the holder says no, or never answers: the backup alone is not noted; both: noted', async () => {
    const noted: number[] = []; const svc = { ...base, noteShipment: async (n: number) => { noted.push(n); } };
    expect(await new Shipper(svc, { ship: async () => true }, { send: async () => false }, 50).ship(1)).toBe(false);
    expect(await new Shipper(svc, { ship: async () => true }, { send: () => new Promise<boolean>(() => undefined) }, 50).ship(2)).toBe(false);
    expect(await new Shipper(svc, { ship: async () => false }, { send: async () => true }, 50).ship(3)).toBe(false);
    expect(noted).toEqual([]);
    expect(await new Shipper(svc, { ship: async () => true }, { send: async () => true }, 50).ship(4)).toBe(true);
    expect(noted).toEqual([4]);
  });
});

describe('press state redesign: the press time sources are the Date headers of three unrelated providers', () => {
  const svc = { journalHeadNote: async () => ({}) as never, raiseAlarm: async () => undefined };
  const id = { net: 'mcp-net', press: 'press-real', certSecret: randomBytes(32) };
  const base = { BACKUP_URL: 'https://bk.example/press/', BACKUP_TOKEN: 'tok', BACKUP_KEY_SEED: hex(randomBytes(32)), HOLDER_URL: 'https://holder.example/head', HOLDER_PUBLIC_KEY: b64u(sigKeygen().publicKey) };
  const f: Fetch = async () => ({ ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({}) });
  it('fewer than three providers, or three names of one host, is not a clock; the list is configurable', () => {
    const w = (urls: string) => wireProduction({ ...base, OUTSIDE_TIME_URLS: urls }, svc, id, f, () => 0).missing;
    expect(w('https://a.example, https://b.example')).toEqual(['outside_clock']);
    expect(w('https://a.example/1, https://a.example/2, https://a.example/3')).toEqual(['outside_clock']);
    expect(w('https://a.example, https://b.example, https://c.example')).toEqual([]);
    expect(w('https://a.example, https://b.example, https://c.example, https://d.example')).toEqual([]);
  });
  it('the request is a HEAD with no-store; an answer without a usable Date header adds nothing; the median of the answers decides', async () => {
    const seen: { method?: string; headers?: Record<string, string> }[] = [];
    const g: Fetch = async (u, init) => { seen.push({ method: init?.method, headers: init?.headers }); return { ok: true, status: 200, headers: { get: () => (u.includes('c.example') ? 'not a date' : new Date(2_000_000).toUTCString()) }, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({}) }; };
    const w = wireProduction({ ...base, OUTSIDE_TIME_URLS: 'https://a.example, https://b.example, https://c.example' }, svc, id, g, () => 0);
    await w.clock!.refresh();
    expect(w.clock!.times()).toEqual([2_000_000, 2_000_000]);
    expect(seen.every((x) => x.method === 'HEAD' && x.headers?.['cache-control'] === 'no-store')).toBe(true);
  });
});

// SPDX-License-Identifier: Apache-2.0
// The press state redesign, the parts that need a real store or the source text: the table covers every operation; the state is stored (a restart changes nothing,
// at every storage step); the outside sources only ever decide OPEN or DEGRADED.
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { PressService } from '../../src/press.js';
import { configFromSeeds } from '../../src/config.js';
import { OP_CLASS, SOURCE_TOLERANCE_MS, sourcesAgree, type OpName } from '../../src/state.js';
import { SqliteStorage, TestNodePress } from '../../adapters/node.js';
import { NET, PRESS_ID, SEEDS, T0, World } from '../world.js';
import { CrashStore } from '../crash-store.js';
import { TEST_OPERATOR, operatorCommand } from '../operator.js';

const MIN = 60_000, HOUR = 3_600_000;
const src = (f: string) => readFileSync(new URL('../../src/' + f, import.meta.url), 'utf8');

describe('the class table covers every operation the press has, and nothing else', () => {
  it('every exec and gate names an entry of OP_CLASS, and every entry is used', () => {
    const text = readdirSync(new URL('../../src/', import.meta.url)).filter((f) => f.endsWith('.ts') && f !== 'state.ts').map(src).join('\n');
    const used = new Set<string>([...text.matchAll(/\bexec\(\s*'([a-z_.]+)'/g)].map((m) => m[1]!));
    for (const g of text.matchAll(/\bc\.gate\(([^;]*?)\);/g)) for (const m of g[1]!.matchAll(/'([a-z_.]+)'/g)) used.add(m[1]!);
    for (const u of used) expect(Object.keys(OP_CLASS), u).toContain(u);
    for (const k of Object.keys(OP_CLASS) as OpName[]) expect([...used], k).toContain(k);
    for (const c of Object.values(OP_CLASS)) expect(['ordinary', 'protective', 'read']).toContain(c);
  });
  it('the protective class is the list the review gave, plus the cadence; nothing else is protective', () => {
    const protective = Object.entries(OP_CLASS).filter(([, c]) => c === 'protective').map(([k]) => k).sort();
    expect(protective).toEqual(['accept_recertified_list', 'accept_witness', 'adopt_app_list', 'adopt_record', 'apply_gap', 'begin_takeover', 'delete_offer_packages', 'deletion_order',
      'deregister_subcard', 'envelope_deletion_order', 'freeze_cancel', 'recertify', 'recovery_hold', 'revocation_order', 'tick', 'update.recovery', 'update.revocation']);
  });
});

describe('the outside sources: a median of three, 5 minutes, and no other power', () => {
  const now = 1_000_000_000_000;
  it('one false source of three never moves the median; two false ones decide; silence is no agreement', () => {
    for (const lie of [now + 1, now + HOUR, now - 5 * 24 * HOUR, 0, 4_102_444_800_000]) {
      expect(sourcesAgree(now, [now, now + 1000, lie], 2)).toBe(true);
      expect(sourcesAgree(now, [now, lie, lie], 2)).toBe(Math.abs(lie - now) <= SOURCE_TOLERANCE_MS);
    }
    expect(sourcesAgree(now, [], 1)).toBe(false); expect(sourcesAgree(now, [now], 2)).toBe(false); expect(sourcesAgree(now, [now], 1)).toBe(true);
    expect(sourcesAgree(now, [now - 3 * HOUR, now + 3 * HOUR], 1)).toBe(false);          // two that disagree are not their mean
    expect(sourcesAgree(now, [now + 5 * MIN], 1)).toBe(true); expect(sourcesAgree(now, [now + 5 * MIN + 1], 1)).toBe(false);
  });
});

/** a service over a store, with its own clock and outside list: what a restarted process is */
const service = (store: CrashStore | SqliteStorage, o: { now?: number; outside?: number[]; required?: boolean; ship?: boolean } = {}) => {
  const svc = new PressService(configFromSeeds(SEEDS, { now: () => o.now ?? T0, outside: () => o.outside ?? [] }, () => null, true), store);
  svc.cfg.operatorKey = TEST_OPERATOR.publicKey; svc.cfg.outsideRequired = !!o.required; svc.cfg.shipRequired = !!o.ship;
  return svc;
};
const stored = async (s: CrashStore) => (await s.inner.get<{ state: string }>('meta/state'))?.state ?? 'CLOSED';

describe('the state is stored: a restart changes nothing, at every storage step', () => {
  it('init: a crash at any step leaves CLOSED (never half open); the same command repeats; a restarted press reads exactly what was stored', async () => {
    const cmd = operatorCommand('init', NET, PRESS_ID, T0);
    const probe = new CrashStore(); expect((await service(probe).init(cmd)).ok).toBe(true); const total = probe.writes; expect(total).toBeGreaterThanOrEqual(2);
    for (let n = 1; n <= total; n++) {
      const s = new CrashStore(); s.crashAt = n;
      await expect(service(s).init(cmd)).rejects.toThrow('CRASH');
      expect(await stored(s), 'crash at write ' + n).toBe('CLOSED');
      const restarted = service(s); expect(await restarted.pressState()).toBe('CLOSED');
      s.crashAt = Infinity;
      expect((await service(s).init(operatorCommand('init', NET, PRESS_ID, T0))).ok === false || (await stored(s)) === 'DEGRADED').toBe(true);   // another command may not take over a half-made store
      expect((await restarted.init(cmd)).ok || (await stored(s)) === 'DEGRADED').toBe(true);
      expect(await stored(s)).toBe('DEGRADED');
    }
  });
  it('the health test: a crash at any step leaves the old state or the new one, never anything else; a restart reads it; the next test converges', async () => {
    const mk = async () => { const s = new CrashStore(); expect((await service(s).init(operatorCommand('init', NET, PRESS_ID, T0))).ok).toBe(true); expect(await service(s).assess()).toBe('OPEN'); s.writes = 0; return s; };
    const probe = await mk(); expect(await service(probe, { outside: [T0 + HOUR] }).assess()).toBe('DEGRADED'); const total = probe.writes; expect(total).toBeGreaterThanOrEqual(1);
    for (let n = 1; n <= total; n++) {
      const s = await mk(); s.crashAt = n;
      await expect(service(s, { outside: [T0 + HOUR] }).assess()).rejects.toThrow('CRASH');
      expect(['OPEN', 'DEGRADED']).toContain(await stored(s));
      expect(await service(s).pressState()).toBe(await stored(s));
      s.crashAt = Infinity;
      expect(await service(s, { outside: [T0 + HOUR] }).assess()).toBe('DEGRADED'); expect(await stored(s)).toBe('DEGRADED');
      expect(await service(s, { outside: [T0] }).assess()).toBe('OPEN');
    }
  });
  it('there is no startup check: a press that restarts with silent sources and no shipment is exactly as OPEN as it was, until the health test says otherwise', async () => {
    const s = new SqliteStorage(':memory:');
    const before = service(s); expect((await before.init(operatorCommand('init', NET, PRESS_ID, T0))).ok).toBe(true); expect(await before.assess()).toBe('OPEN');
    const restarted = service(s, { required: true, ship: true, outside: [] });   // a fresh process: nothing has been fetched, nothing shipped
    expect(await restarted.pressState()).toBe('OPEN');
    const r = await restarted.receiveReport({ report: {} }) as { code?: string };   // an ordinary write passes the gate (and is then refused for what it is)
    expect(r.code).not.toBe('PRESS_DEGRADED'); expect(r.code).not.toBe('PRESS_CLOSED');
    expect(await restarted.assess()).toBe('DEGRADED');                            // the cadence's first test moves it, and only that
    expect(await service(s, { required: true, ship: true, outside: [] }).pressState()).toBe('DEGRADED');   // and the next restart keeps that
  });
  it('a protective write that crashes at any step never touches the state; a restart reads the same one', async () => {
    const press = new TestNodePress(SEEDS); const w = await World.create(press as never); await w.init({ moderator: true });
    const a = w.member('A', 10), b = w.member('B', 11); expect((await w.submit(a)).ok).toBe(true); expect((await w.submit(b)).ok).toBe(true); await w.advance(1000);
    const inner = press['sqlite'] as SqliteStorage; const svc = press as unknown as { store: unknown };
    const real = svc.store; const stateOf = async () => JSON.stringify(await inner.get('meta/state'));
    const before = await stateOf();
    let crashed = 0, done = false;
    for (let n = 1; n < 400 && !done; n++) {
      const cs = new CrashStore(inner); cs.crashAt = n; svc.store = cs;
      try { const r = await press.revocationOrder(w.freezeOrder(a, w.issuer)); done = r.ok || (r as { code: string }).code === 'ORDER_REPLAY' || (r as { code: string }).code === 'CARD_FROZEN' || done; if (r.ok) done = true; }
      catch { crashed++; }
      svc.store = real;
      expect(await stateOf(), 'crash at write ' + n).toBe(before);
      expect(await press.pressState()).toBe('OPEN');
    }
    expect(crashed).toBeGreaterThan(3);
  });
});

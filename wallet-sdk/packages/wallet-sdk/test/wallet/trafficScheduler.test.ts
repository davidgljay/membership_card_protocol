import { describe, it, expect } from 'vitest';
import type { StorageProvider } from '@membership-card-protocol/app-sdk';
import { TrafficScheduler } from '../../src/wallet/trafficScheduler.js';

function memory(): StorageProvider {
  const m = new Map<string, Uint8Array>();
  return {
    get: async (k: string) => m.get(k),
    set: async (k: string, v: Uint8Array) => void m.set(k, v),
    delete: async (k: string) => void m.delete(k),
  } as unknown as StorageProvider;
}

const H = 3600_000;
const M = 60_000;

function make(clock: { t: number }, storage = memory(), random = () => 0) {
  return new TrafficScheduler({ storage, now: () => clock.t, random, minSlotGapMs: H, minCardGapMs: 10 * M, jitterMs: 2 * H });
}

describe('TrafficScheduler', () => {
  it('holds a per-card task at least the slot gap after slot activity', async () => {
    const c = { t: 1_000_000 };
    const s = make(c);
    await s.noteSlotActivity();
    const at = await s.schedule({ id: 'a', card: 'A', kind: 'register-uuids' });
    expect(at - c.t).toBeGreaterThanOrEqual(H);
  });

  it('spaces tasks of different cards at least the card gap apart', async () => {
    const c = { t: 0 };
    const s = make(c);
    const times = [await s.schedule({ id: 'a', card: 'A', kind: 'k' }), await s.schedule({ id: 'b', card: 'B', kind: 'k' }), await s.schedule({ id: 'c', card: 'C', kind: 'k' })];
    for (let i = 1; i < times.length; i++) expect(times[i]! - times[i - 1]!).toBeGreaterThanOrEqual(10 * M);
  });

  it('adds random jitter', async () => {
    const c = { t: 0 };
    const s = make(c, memory(), () => 0.5);
    expect(await s.schedule({ id: 'a', card: 'A', kind: 'k' })).toBe(H);
  });

  it('pushes a queued task back when slot activity lands close to it', async () => {
    const c = { t: 0 };
    const s = make(c);
    const before = await s.schedule({ id: 'a', card: 'A', kind: 'k' });
    expect(before).toBe(0);
    c.t = 5 * M;
    await s.noteSlotActivity();
    const [task] = await s.pending();
    expect(task!.notBefore - c.t).toBeGreaterThanOrEqual(H);
  });

  it('returns tasks only when due, one at a time, and survives a restart', async () => {
    const storage = memory();
    const c = { t: 0 };
    const s = make(c, storage);
    await s.schedule({ id: 'a', card: 'A', kind: 'k' });
    await s.schedule({ id: 'b', card: 'B', kind: 'k' });
    const s2 = make(c, storage);
    expect((await s2.takeDue()).map((x) => x.id)).toEqual(['a']);
    expect(await s2.takeDue()).toEqual([]);
    c.t = 10 * M;
    expect((await s2.takeDue()).map((x) => x.id)).toEqual(['b']);
  });

  it('keeps the time of a task scheduled twice', async () => {
    const c = { t: 0 };
    const s = make(c, memory(), () => 0.9);
    const a = await s.schedule({ id: 'a', card: 'A', kind: 'k' });
    expect(await s.schedule({ id: 'a', card: 'A', kind: 'k' })).toBe(a);
  });
});

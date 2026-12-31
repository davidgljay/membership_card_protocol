// SPDX-License-Identifier: Apache-2.0
// S5 (code review 4): a crash between loading the rows and the comparison with the holder must leave the store closed.
import { describe, it, expect } from 'vitest';
import { randomBytes, sigKeygen, unhex, type Checkpoint } from '../../../press-core/src/index.js';
import { SqliteStorage, TestNodePress } from '../../adapters/node.js';
import { NET, PRESS_ID, SEEDS, World } from '../world.js';
import { Backup, MemoryOffsite, backupKeyFrom, restoreFromOffsite } from '../../src/backup.js';
import type { Storage, Tx } from '../../src/storage.js';

describe('S5: restore is closed before the rows are loaded', () => {
  it('a crash right after the load transaction leaves meta/closed in the store; a restore that completes removes it', async () => {
    const press = new TestNodePress(SEEDS); const w = await World.create(press as never); await w.init({ moderator: true });
    const a = w.member('A', 10); const r = await w.submit(a); expect(r.ok).toBe(true); await w.advance(1000);
    const KEY = backupKeyFrom(randomBytes(32)), certSecret = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).secretKey;
    const off = new MemoryOffsite(); const backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
    await w.advance(61_000); await press.tick();
    const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
    expect(await backup.ship(w.now)).toBe(true);
    const head = (await press.journalHeadNote()).head;
    const id = { net: NET, press: PRESS_ID, certPublicKey: (await import('../../../press-core/src/index.js')).sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).publicKey };

    const inner = new SqliteStorage(':memory:'); let loaded = false;
    const crashing: Storage = {
      get: (k) => { if (loaded) throw new Error('CRASH'); return inner.get(k); }, put: (k, v) => { if (loaded) throw new Error('CRASH'); return inner.put(k, v); },
      delete: (k) => inner.delete(k), list: (p) => inner.list(p),
      transaction: async <T>(fn: (tx: Tx) => Promise<T>) => { const out = await inner.transaction(fn); loaded = true; return out; },
    };
    await expect(restoreFromOffsite(crashing, off, KEY, id, cp, head)).rejects.toThrow();
    expect(await inner.get('meta/closed')).toBeTruthy();

    const fine = new SqliteStorage(':memory:');
    const res = await restoreFromOffsite(fine, off, KEY, id, cp, head);
    expect(res.closed).toBe(false); expect(await fine.get('meta/closed')).toBeUndefined();
  });
});

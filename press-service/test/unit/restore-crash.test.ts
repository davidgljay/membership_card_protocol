// SPDX-License-Identifier: Apache-2.0
// S5 (code review 4), redone for the press state redesign: a restore writes a marker first and the state LAST, so a crash at ANY storage step leaves a store that reads
// as CLOSED, and the same command can repeat the attempt. Here every write is durable at once (the worst case: no rollback), and a crash is a throw at the Nth write.
import { describe, it, expect } from 'vitest';
import { randomBytes, sigKeygen, unhex, type Checkpoint } from '../../../press-core/src/index.js';
import { TestNodePress } from '../../adapters/node.js';
import { NET, PRESS_ID, SEEDS, World } from '../world.js';
import { Backup, MemoryOffsite, backupKeyFrom, restoreFromOffsite, type RestoreInput } from '../../src/backup.js';
import { CrashStore } from '../crash-store.js';
import { TEST_HOLDER, TEST_OPERATOR, holderHead, operatorCommand } from '../operator.js';

const certKeys = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32));
const id = { net: NET, press: PRESS_ID, certPublicKey: certKeys.publicKey };

async function world() {
  const press = new TestNodePress(SEEDS); const w = await World.create(press as never); await w.init({ moderator: true });
  const a = w.member('A', 10); expect((await w.submit(a)).ok).toBe(true); await w.advance(1000);
  const KEY = backupKeyFrom(randomBytes(32)), certSecret = certKeys.secretKey;
  const off = new MemoryOffsite(); const backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
  await w.advance(61_000); await press.tick();
  const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
  expect(await backup.ship(w.now)).toBe(true);
  const head = (await press.journalHeadNote()).head;
  const input = (over: Partial<RestoreInput> = {}): RestoreInput => ({ checkpoint: cp, head: holderHead(NET, PRESS_ID, head), command: operatorCommand('restore', NET, PRESS_ID, w.now), operatorKey: TEST_OPERATOR.publicKey, holderKey: TEST_HOLDER.publicKey, now: w.now, ...over });
  return { press, w, KEY, off, cp, head, input };
}

describe('S5, press state redesign: a crash at any storage step of a restore never leaves an open press, and the same command repeats the attempt', () => {
  it('for every step the store reads CLOSED until the last write; a repeat of the same command completes; another command is refused on the partly loaded store', async () => {
    const { w, KEY, off, input } = await world();
    const cmd = input();
    // how many writes a complete restore takes
    const probe = new CrashStore(); const done = await restoreFromOffsite(probe, off, KEY, id, cmd); expect(done.closed).toBe(false); const total = probe.writes; expect(total).toBeGreaterThan(5);
    expect(await probe.state()).toBe('DEGRADED');           // restore leaves DEGRADED; the health test opens it
    let crashes = 0;
    for (let n = 1; n <= total; n++) {
      const s = new CrashStore(); s.crashAt = n;
      await expect(restoreFromOffsite(s, off, KEY, id, cmd)).rejects.toThrow('CRASH'); crashes++;
      expect(await s.state(), 'crash at write ' + n).toBe('CLOSED');         // never DEGRADED or OPEN before the last write
      // another command (a different operator signature) cannot take over a partly loaded store
      s.crashAt = Infinity;
      if ((await s.inner.list('', 1)).length) {   // the crash left something behind: only this command's own attempt may continue it
        await expect(restoreFromOffsite(s, off, KEY, id, { ...cmd, command: operatorCommand('restore', NET, PRESS_ID, w.now) })).rejects.toThrow('STORE_NOT_EMPTY');
        expect(await s.state()).toBe('CLOSED');
      }
      // its own unfinished attempt can be repeated, and then the store holds the same rows as an uninterrupted restore
      const again = await restoreFromOffsite(s, off, KEY, id, cmd); expect(again.closed).toBe(false);
      expect(await s.state()).toBe('DEGRADED');
      expect((await s.inner.list('')).map(([k]) => k)).toEqual((await probe.inner.list('')).map(([k]) => k));
    }
    expect(crashes).toBe(total);
  });
  it('a store that already holds anything is refused, and a refused restore writes nothing', async () => {
    const { w, off, KEY, input } = await world();
    const used = new CrashStore(); await used.inner.put('c/x', 1);
    await expect(restoreFromOffsite(used, off, KEY, id, input())).rejects.toThrow('STORE_NOT_EMPTY');
    expect((await used.inner.list('')).map(([k]) => k)).toEqual(['c/x']);
    const empty = new CrashStore();
    for (const [label, bad] of [
      ['no command', { command: null }], ['a command signed by another key', { command: operatorCommand('restore', NET, PRESS_ID, w.now, sigKeygen().secretKey) }],
      ['an init command', { command: operatorCommand('init', NET, PRESS_ID, Date.now()) }], ['a command of another press', { command: operatorCommand('restore', NET, 'other', Date.now()) }],
      ['a stale command', { command: operatorCommand('restore', NET, PRESS_ID, 1_000) }],
      ['a head signed by another key', { head: holderHead(NET, PRESS_ID, 3, sigKeygen().secretKey) }], ['no head', { head: null }], ['a head of 0', { head: holderHead(NET, PRESS_ID, 0) }],
      ['no checkpoint', { checkpoint: null }],
    ] as const) {
      const r = await restoreFromOffsite(empty, off, KEY, id, { ...input(), ...(bad as object) } as RestoreInput);
      expect([label, r.closed], label).toEqual([label, true]);
      expect((await empty.inner.list('')).length, label).toBe(0);
    }
  });
});

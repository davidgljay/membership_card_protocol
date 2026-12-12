import { multiInstanceLockContractTests } from '@membership-card-protocol/app-sdk/testing';
import { InProcessMultiInstanceLock, NoopMultiInstanceLock } from '../../src/MultiInstanceLock.js';

const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 5));

describe('InProcessMultiInstanceLock contract', () => {
  for (const [name, run] of Object.entries(
    multiInstanceLockContractTests(async () => new InProcessMultiInstanceLock())
  )) {
    it(name, run);
  }
});

describe('InProcessMultiInstanceLock', () => {
  it('different names do not block each other', async () => {
    const lock = new InProcessMultiInstanceLock();
    const releaseA = await lock.acquire('a');
    const releaseB = await lock.acquire('b');
    releaseA();
    releaseB();
  });

  it('a second acquire of the same name stays blocked while the first is held', async () => {
    const lock = new InProcessMultiInstanceLock();
    const release1 = await lock.acquire('x');
    let got = false;
    const p = lock.acquire('x').then((r) => {
      got = true;
      return r;
    });
    await tick();
    expect(got).toBe(false);
    release1();
    (await p)();
    expect(got).toBe(true);
  });

  it('serves three waiters in FIFO order', async () => {
    const lock = new InProcessMultiInstanceLock();
    const order: number[] = [];
    const holder = await lock.acquire('q');
    const waiters = [1, 2, 3].map((n) =>
      lock.acquire('q').then((release) => {
        order.push(n);
        return release;
      })
    );
    await tick();
    expect(order).toEqual([]);
    holder();
    for (const w of waiters) {
      const release = await w;
      release();
    }
    expect(order).toEqual([1, 2, 3]);
  });

  it('calling release twice does not release a later holder early', async () => {
    const lock = new InProcessMultiInstanceLock();
    const release1 = await lock.acquire('dbl');
    const second = lock.acquire('dbl');
    release1();
    const release2 = await second;

    let thirdGot = false;
    const third = lock.acquire('dbl').then((r) => {
      thirdGot = true;
      return r;
    });

    release1(); // stale second call
    await tick();
    expect(thirdGot).toBe(false);

    release2();
    (await third)();
    expect(thirdGot).toBe(true);
  });

  it('double release after the queue emptied does not break a fresh acquire', async () => {
    const lock = new InProcessMultiInstanceLock();
    const r1 = await lock.acquire('z');
    r1();
    r1();
    const r2 = await lock.acquire('z');
    let got = false;
    const p = lock.acquire('z').then((r) => {
      got = true;
      return r;
    });
    await tick();
    expect(got).toBe(false);
    r2();
    (await p)();
  });

  it('after all releases a fresh acquire resolves immediately', async () => {
    const lock = new InProcessMultiInstanceLock();
    const r1 = await lock.acquire('fresh');
    const p2 = lock.acquire('fresh');
    r1();
    (await p2)();

    let resolved = false;
    const p3 = lock.acquire('fresh').then((r) => {
      resolved = true;
      return r;
    });
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    expect(resolved).toBe(true);
    (await p3)();
  });

  it('separate lock instances do not share state (in-process, per instance)', async () => {
    const a = new InProcessMultiInstanceLock();
    const b = new InProcessMultiInstanceLock();
    const ra = await a.acquire('n');
    const rb = await b.acquire('n');
    ra();
    rb();
  });
});

describe('NoopMultiInstanceLock', () => {
  it('never blocks: two concurrent acquires of the same name both resolve', async () => {
    const lock = new NoopMultiInstanceLock();
    const r1 = await lock.acquire('any');
    const r2 = await lock.acquire('any');
    expect(typeof r1).toBe('function');
    r1();
    r2();
  });
});

import { describe, it, expect, beforeEach } from 'vitest';
import { sha3hex } from '../core/crypto.js';
import { CHUNK } from '../core/press.js';
import type { PressApi, TestHooks, UpdateReq } from '../core/types.js';

export type Harness = PressApi & TestHooks;
const enc = (s: string, n = 0) => { const b = new Uint8Array(Math.max(n, s.length)); for (let i = 0; i < b.length; i++) b[i] = i < s.length ? s.charCodeAt(i) : (i * 31 + 7) & 255; return b; };
let ctr = 0;
const nextCard = () => sha3hex('card-' + ++ctr);
/** Build the request for the next version of a card from the current head. */
async function next(p: Harness, card: string, tag: string, size = 15_000): Promise<UpdateReq> {
  const h = await p.head(card);
  return { card, version: h ? h.entry.version + 1 : 0, prev: h ? h.cert.entry : null, blob: enc('blob-' + tag + '-', size), did_log: enc('didlog-' + tag + '-', 19_000) };
}
async function seed(p: Harness, card: string, n: number, size = 15_000) {
  for (let i = 0; i < n; i++) { const r = await p.update(await next(p, card, `${card.slice(0, 4)}${i}`, size)); expect(r.ok, JSON.stringify(r)).toBe(true); }
}

/** The same behavioural suite runs against every adapter. `make` returns a fresh, empty press. */
export function defineSuite(name: string, make: () => Promise<Harness>) {
  describe(name, () => {
    let p: Harness;
    beforeEach(async () => { p = await make(); await p.setClock(1_000_000); });

    it('(a) genesis + sequential updates are certified with press time', async () => {
      const c = nextCard();
      const r = await p.update(await next(p, c, 'g'));
      expect(r).toMatchObject({ ok: true });
      if (!r.ok) return;
      expect(r.cert.time).toBe(1_000_000);
      expect(r.cert.press).toBe(await p.pubkey());
      expect(r.entry.prev).toBeNull();
      await p.setClock(1_000_500);
      const r2 = await p.update(await next(p, c, 'u1'));
      expect(r2.ok && r2.entry.prev).toBe(r.cert.entry);
      expect(r2.ok && r2.cert.time).toBe(1_000_500);
    });

    it('(a) two concurrent updates to the same version: exactly one wins, other gets tie-lost', async () => {
      const c = nextCard();
      await seed(p, c, 1);
      const base = await next(p, c, 'x');
      const [r1, r2] = await Promise.all([
        p.update({ ...base, blob: enc('A', 15_000) }),
        p.update({ ...base, blob: enc('B', 15_000) }),
      ]);
      const oks = [r1, r2].filter((r) => r.ok), lost = [r1, r2].filter((r) => !r.ok);
      expect(oks).toHaveLength(1);
      expect(lost).toHaveLength(1);
      expect(lost[0]).toMatchObject({ ok: false, code: 'tie-lost' });
      expect((await p.head(c))!.entry.version).toBe(base.version);
      expect((await p.verify(c)).ok).toBe(true);
    });

    it('(a) 25 concurrent same-version updates: exactly one winner', async () => {
      const c = nextCard();
      await seed(p, c, 1);
      const base = await next(p, c, 'x');
      const rs = await Promise.all(Array.from({ length: 25 }, (_, i) => p.update({ ...base, blob: enc('W' + i, 2_000) })));
      expect(rs.filter((r) => r.ok)).toHaveLength(1);
      expect(rs.filter((r) => !r.ok && r.code === 'tie-lost')).toHaveLength(24);
      expect((await p.verify(c)).ok).toBe(true);
    });

    it('rejects version gaps, wrong prev and clock regressions', async () => {
      const c = nextCard();
      await seed(p, c, 2);
      const good = await next(p, c, 'z');
      expect(await p.update({ ...good, version: good.version + 1 })).toMatchObject({ ok: false, code: 'version-gap' });
      expect(await p.update({ ...good, prev: 'deadbeef' })).toMatchObject({ ok: false, code: 'bad-prev' });
      expect(await p.update({ ...good, version: 0, prev: null })).toMatchObject({ ok: false, code: 'tie-lost' });
      await p.setClock(999_000); // behind last certified time
      expect(await p.update(good)).toMatchObject({ ok: false, code: 'clock-regression' });
      await p.setClock(1_000_001);
      expect(await p.update(good)).toMatchObject({ ok: true });
    });

    it('(b) log is append-only and hash-chained; tampering is detected', async () => {
      const c = nextCard();
      await seed(p, c, 4);
      expect(await p.verify(c)).toEqual({ ok: true, errors: [] });
      const logs = await p.rawList('log/');
      expect(logs).toHaveLength(4);
      const key = (v: number) => `c/${c}/e/${String(v).padStart(10, '0')}`;

      // 1. rewrite an entry's blob hash
      const e1: any = await p.rawGet(key(1));
      await p.rawPut(key(1), { ...e1, entry: { ...e1.entry, blob: 'f'.repeat(64) } });
      let v = await p.verify(c);
      expect(v.ok).toBe(false);
      expect(v.errors.join()).toMatch(/v1: certificate does not cover entry/);
      await p.rawPut(key(1), e1);
      expect((await p.verify(c)).ok).toBe(true);

      // 2. forge a replacement entry AND re-point its prev: caught by signature
      const e2: any = await p.rawGet(key(2));
      await p.rawPut(key(2), { entry: { ...e2.entry, did_log: '0'.repeat(64) }, cert: e2.cert });
      expect((await p.verify(c)).errors.join()).toMatch(/v2/);
      await p.rawPut(key(2), e2);

      // 3. tamper with a global log record
      const [lk, lv]: any = logs[1];
      await p.rawPut(lk, { ...lv, time: lv.time + 1 });
      expect((await p.verify(c)).errors.join()).toMatch(/log 2: chain break/);
      await p.rawPut(lk, lv);

      // 4. tamper with stored blob
      const blobKey = `b/${e1.entry.blob}/00000`;
      const b: Uint8Array = (await p.rawGet(blobKey)) as Uint8Array;
      const bad = b.slice(); bad[3] ^= 1;
      await p.rawPut(blobKey, bad);
      expect((await p.verify(c)).errors.join()).toMatch(/v1: blob missing\/hash mismatch/);
      await p.rawPut(blobKey, b);
      expect((await p.verify(c)).ok).toBe(true);
    });

    it('(c) held revocation order beats an ordinary update arriving afterwards; one-shot; expires by press clock', async () => {
      const c = nextCard();
      await seed(p, c, 2);
      expect(await p.placeRevocationOrder({ card: c, id: 'ord1', ttlMs: 60_000 })).toMatchObject({ ok: true, expires: 1_060_000 });
      const upd = await next(p, c, 'holder-spam');
      expect(await p.update(upd)).toMatchObject({ ok: false, code: 'order-pending' });
      expect((await p.head(c))!.entry.version).toBe(1); // nothing got in
      const rev = { blob: enc('REVOKED', 15_000), did_log: enc('didlog-rev', 19_000) };
      const r = await p.executeRevocationOrder(c, rev);
      expect(r).toMatchObject({ ok: true });
      expect((await p.head(c))!.entry.version).toBe(2);
      expect(await p.rawGet(`c/${c}/order`)).toBeUndefined(); // one-shot: removed
      expect(await p.executeRevocationOrder(c, rev)).toMatchObject({ ok: false, code: 'no-order' });
      // the stale holder update (built on v1) now loses on version, not on the order
      expect(await p.update(upd)).toMatchObject({ ok: false, code: 'tie-lost' });
      expect((await p.verify(c)).ok).toBe(true);

      // expiry: order not executed, press clock passes expiry -> ordinary updates flow again, order is gone
      const c2 = nextCard();
      await seed(p, c2, 1);
      await p.placeRevocationOrder({ card: c2, id: 'ord2', ttlMs: 1_000 });
      await p.setClock(1_000_999);
      expect(await p.update(await next(p, c2, 'x'))).toMatchObject({ ok: false, code: 'order-pending' });
      await p.setClock(1_001_000);
      expect(await p.update(await next(p, c2, 'x'))).toMatchObject({ ok: true });
      expect(await p.rawGet(`c/${c2}/order`)).toBeUndefined();
    });

    it('(c) concurrent update vs revocation order: order placed first always blocks, and execute is atomic', async () => {
      const c = nextCard();
      await seed(p, c, 1);
      await p.placeRevocationOrder({ card: c, id: 'o', ttlMs: 60_000 });
      const base = await next(p, c, 'race');
      const [u, r] = await Promise.all([p.update(base), p.executeRevocationOrder(c, { blob: enc('REV', 5_000), did_log: enc('d', 100) })]);
      expect(u).toMatchObject({ ok: false, code: 'order-pending' });
      expect(r).toMatchObject({ ok: true });
      expect((await p.head(c))!.entry.version).toBe(1);
    });

    it('(d) latest version cannot be deleted; older version loses content but keeps proof part and hash', async () => {
      const c = nextCard();
      await seed(p, c, 3); // v0 v1 v2
      expect(await p.deletionOrder({ id: 'd1', card: c, versions: [2] })).toMatchObject({ ok: false, code: 'latest-not-deletable' });
      // atomic: a mixed order naming the latest deletes nothing
      expect(await p.deletionOrder({ id: 'd2', card: c, versions: [0, 2] })).toMatchObject({ ok: false, code: 'latest-not-deletable' });
      expect((await p.getBlob(c, 0)).ok).toBe(true);
      // deleting cannot be used to revoke: head still readable
      expect((await p.getBlob(c, 2)).ok).toBe(true);

      const before = await p.entry(c, 0);
      expect(await p.deletionOrder({ id: 'd3', card: c, versions: [0, 1] })).toMatchObject({ ok: true, deleted: [0, 1] });
      expect(await p.getBlob(c, 0)).toMatchObject({ ok: false, code: 'deleted' });
      expect(await p.rawList(`b/${before!.entry.blob}/`)).toHaveLength(0);
      expect(await p.entry(c, 0)).toEqual(before); // hash + certificate kept
      expect((await p.rawList(`d/${before!.entry.did_log}/`)).length).toBeGreaterThan(0); // proof part (DID log) kept
      expect((await p.verify(c)).ok).toBe(true);
      // once a clean newer version exists, the old latest becomes deletable
      await seed(p, c, 1);
      expect(await p.deletionOrder({ id: 'd4', card: c, versions: [2] })).toMatchObject({ ok: true });
      expect((await p.verify(c)).ok).toBe(true);
      expect(await p.deletionOrder({ id: 'd5', card: c, versions: [99] })).toMatchObject({ ok: false, code: 'no-such-version' });
    });

    it('(e) restore drill: export, wipe, import, replay deletion orders, verify chain', async () => {
      const c = nextCard(), c2 = nextCard();
      await seed(p, c, 4); await seed(p, c2, 2);
      const backup = await p.exportAll();                 // nightly backup: includes v0 content
      await p.deletionOrder({ id: 'd1', card: c, versions: [0, 1] }); // order arrives after the backup
      const journal = await p.exportDeletionJournal();    // small, shipped immediately off-site
      const headBefore = await p.head(c);
      const pub = await p.pubkey();
      expect(backup.length).toBeGreaterThan(20);

      await p.wipe();
      expect(await p.head(c)).toBeNull();
      expect(await p.importAll(backup)).toBe(backup.length);
      // the stale backup resurrected deleted content: replay must remove it again
      expect((await p.getBlob(c, 0)).ok).toBe(true);
      expect(await p.replayDeletions(journal)).toEqual({ applied: 1, skipped: 0 });
      expect(await p.getBlob(c, 0)).toMatchObject({ ok: false, code: 'deleted' });
      expect(await p.getBlob(c, 1)).toMatchObject({ ok: false, code: 'deleted' });
      expect((await p.getBlob(c, 3)).ok).toBe(true);
      expect(await p.head(c)).toEqual(headBefore);
      expect(await p.pubkey()).toBe(pub);
      expect(await p.verify(c)).toEqual({ ok: true, errors: [] });
      expect((await p.verify(c2)).ok).toBe(true);
      // press keeps working after restore
      expect(await p.update(await next(p, c, 'after-restore'))).toMatchObject({ ok: true });
      // replay is idempotent
      expect((await p.replayDeletions(journal)).applied).toBe(1);
    });

    it('(f) 15 KB card blobs and ~19 KB DID logs fit; larger values are chunked and round-trip', async () => {
      const c = nextCard();
      await seed(p, c, 1, 15_000);
      expect((await p.rawList('b/')).length).toBe(1);        // single key, no chunking needed
      expect((await p.rawList('d/')).length).toBe(1);
      const big = 3 * CHUNK + 123;                           // ~300 KB > 128 KiB
      const r = await p.update({ ...(await next(p, c, 'big', big)) });
      expect(r).toMatchObject({ ok: true });
      const got = await p.getBlob(c, 1);
      expect(got.ok && got.blob.length).toBe(big);
      expect(got.ok && sha3hex(got.blob)).toBe((await p.entry(c, 1))!.entry.blob);
      const chunks = await p.rawList(`b/${(await p.entry(c, 1))!.entry.blob}/`);
      expect(chunks).toHaveLength(4);
      for (const [, v] of chunks) expect((v as Uint8Array).length).toBeLessThanOrEqual(CHUNK);
      expect((await p.verify(c)).ok).toBe(true);
    });
  });
}

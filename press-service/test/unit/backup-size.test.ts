// SPDX-License-Identifier: Apache-2.0
// Round 7 (J1): the shipper at real row sizes. A journal row for a card version is 65 to 68 KB, a sub-card row 23 KB; merges are limited by bytes, never by rows alone.
import { describe, it, expect } from 'vitest';
import { randomBytes, sigKeygen, unhex } from '../../../press-core/src/index.js';
import { Backup, MemoryOffsite, backupKeyFrom, type Manifest } from '../../src/backup.js';
import { NET, PRESS_ID, SEEDS } from '../world.js';

const KEY = backupKeyFrom(randomBytes(32));
const certSecret = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).secretKey;
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const FILL = Buffer.from(randomBytes(3000)).toString('base64');

/** a journal whose rows are made on demand (so 20,000 of them are never all in memory) */
function journal(rowKb: number) {
  const body = FILL.repeat(Math.ceil((rowKb * 1024) / FILL.length)).slice(0, rowKb * 1024);
  const st = { head: 0, shipped: 0, manifest: null as unknown, mseq: 0 };
  const row = (seq: number) => ({ seq, time: 'x', ops: [{ k: `c/${seq.toString(16).padStart(64, '0')}/e/0000000001`, v: { body, n: seq } }] });
  const svc = {
    backupState: async () => ({ state: 'OPEN', head: st.head, shipped: st.shipped, manifest: st.manifest, mseq: st.mseq, dirty: [] as number[], failing: null, trust: null }),
    backupRecord: async (m: { shipped: number; manifest: unknown }) => { st.shipped = m.shipped; st.manifest = m.manifest; st.mseq = (m.manifest as Manifest).seq; },
    exportJournal: async (from = 1, limit = 1000) => { const rows = []; for (let s = Math.max(1, from); s <= st.head && rows.length < limit; s++) rows.push(row(s)); return { rows, head: st.head }; },
  };
  return { st, svc };
}
const biggest = (o: MemoryOffsite) => Math.max(...[...o.files.values()].map((b) => b.length));

describe('J1: the shipper at real row sizes', () => {
  it('20,000 rows of 3 KB (past the 12,800 where the merge began): every shipment works, no object is larger than a few MB, the manifest stays small, and the segments run without a gap', async () => {
    const { st, svc } = journal(3); const o = new MemoryOffsite(); const b = new Backup(svc as never, o, KEY, NET, PRESS_ID, certSecret);
    for (let i = 0; i < 205; i++) { st.head += 100; expect(await b.ship(1000 + i), 'shipment ' + i).toBe(true); }
    const m = st.manifest as Manifest;
    expect(st.shipped).toBe(20_500);
    expect(biggest(o)).toBeLessThan(8 * 1024 * 1024 * 1.4);   // about 4 MB of rows, plus the sealing's base64
    expect(m.segments.length).toBeLessThanOrEqual(64 + 2); expect(JSON.stringify(m).length).toBeLessThan(40_000);
    expect(m.segments[0]!.from).toBe(1); expect(m.segments.at(-1)!.to).toBe(20_500);
    for (let i = 1; i < m.segments.length; i++) expect(m.segments[i]!.from).toBe(m.segments[i - 1]!.to + 1);
  }, 240_000);
  it('rows of 65 KB (a card version): a segment is cut by bytes, so no object passes about 6 MB, however many rows there are', async () => {
    const { st, svc } = journal(65); const o = new MemoryOffsite(); const b = new Backup(svc as never, o, KEY, NET, PRESS_ID, certSecret, { compactAt: 6 });
    for (let i = 0; i < 12; i++) { st.head += 40; expect(await b.ship(1000 + i), 'shipment ' + i).toBe(true); }
    expect(biggest(o)).toBeLessThan(7 * 1024 * 1024);
    const m = st.manifest as Manifest; expect(m.segments.at(-1)!.to).toBe(480);
    for (let i = 1; i < m.segments.length; i++) expect(m.segments[i]!.from).toBe(m.segments[i - 1]!.to + 1);
  }, 240_000);
  it('a merge that fails does not stop the new rows: they are shipped without it', async () => {
    const { st, svc } = journal(1); const o = new MemoryOffsite(); const b = new Backup(svc as never, o, KEY, NET, PRESS_ID, certSecret, { seg: 10, compactAt: 4, maxSpan: 1000 });
    for (let i = 0; i < 6; i++) { st.head += 10; expect(await b.ship(1000 + i)).toBe(true); }
    const put = o.put.bind(o);
    o.put = async (n, bytes) => { const m = /^seg-(\d+)-(\d+)-g(\d+)/.exec(n); if (m && Number(m[2]) - Number(m[1]) + 1 > 10 && Number(m[3]) > 0) throw new Error('merge refused'); await put(n, bytes); };
    for (let i = 0; i < 4; i++) { st.head += 10; expect(await b.ship(2000 + i), 'shipment ' + i).toBe(true); expect(st.shipped).toBe(st.head); }
    expect((st.manifest as Manifest).segments.at(-1)!.to).toBe(100);
  });
  it('removals of old segments are one group with one limit: ten slow deletions do not add up to ten limits, and the shipment still counts', async () => {
    const { st, svc } = journal(1); const o = new MemoryOffsite(); const b = new Backup(svc as never, o, KEY, NET, PRESS_ID, certSecret, { seg: 10, compactAt: 4, maxSpan: 1000, limitMs: 300 });
    for (let i = 0; i < 4; i++) { st.head += 10; await b.ship(1000 + i); }
    o.remove = () => new Promise<void>((r) => setTimeout(r, 250));
    const t = Date.now(); st.head += 10; expect(await b.ship(5000)).toBe(true); st.head += 10; expect(await b.ship(5001)).toBe(true);
    expect(Date.now() - t).toBeLessThan(1500);
  });
});

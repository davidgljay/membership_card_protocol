// SPDX-License-Identifier: Apache-2.0
// Round 6 (security-review-code-6, findings G1 to G9). Runs on the Node and the Durable Object adapter.
import { describe, it, expect, beforeEach } from 'vitest';
import { b64u, randomBytes, sigKeygen, signObject, unb64u, unhex, type Checkpoint } from '../../press-core/src/index.js';
import { NET, PRESS_ID, SEEDS, World, sealingKeyOf, type Press } from './world.js';
import { Backup, CTX_MANIFEST, MemoryOffsite, backupKeyFrom, type Manifest } from '../src/backup.js';
import { iso } from '../src/util.js';

const HOUR = 3_600_000;
const KEY = backupKeyFrom(randomBytes(32));
const certSecret = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).secretKey;
const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const text = (b: Uint8Array) => new TextDecoder().decode(b);
const code = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : (r as { code: string }).code);
const real = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : String((r as { debug_real?: string }).debug_real ?? (r as { code: string }).code).split(':')[0]);

export function defineRound6Suite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });

    // ---- the backup: G2, G3, G8, G9 ---------------------------------------------------------------------------------------
    describe('the backup (G2, G3, G8, G9)', () => {
      let off: MemoryOffsite, backup: Backup;
      beforeEach(() => { off = new MemoryOffsite(); backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret); });
      const files = () => [...off.files.entries()] as [string, Uint8Array][];
      const checkpoint = async (): Promise<Checkpoint> => { await w.advance(61_000); await press.tick(); return (await press.getCheckpoints()).at(-1) as Checkpoint; };
      const restoreOn = async (cp: Checkpoint | null, head: number) => { const second = await make(); await second.setClock(w.now); return { second, res: await second.restoreFromFiles(files(), hexOf(KEY), cp, undefined, head) }; };
      const addCard = async (n: number) => { await ok(w.submit(w.member('M' + n, 100 + n))); await w.advance(1000); };

      it('G2: manifests that were saved but answered late (a timeout) do not use up the numbers: after 12 of them the next shipment works, also from a new shipper object', async () => {
        await addCard(0);
        let slow = true; const put = off.put.bind(off);
        off.put = async (n, b) => { await put(n, b); if (slow && n.startsWith('manifest-')) throw new Error('OFFSITE_TIMEOUT'); };
        for (let i = 0; i < 12; i++) { expect(await backup.ship(w.now), 'attempt ' + i).toBe(false); await w.advance(1000); }
        slow = false;
        expect(await backup.ship(w.now)).toBe(true);
        slow = true; await addCard(1); for (let i = 0; i < 3; i++) expect(await backup.ship(w.now)).toBe(false);
        slow = false; const fresh = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);          // a restart: no memory of the attempts
        expect(await fresh.ship(w.now)).toBe(true);
        const cp = await checkpoint(); expect(await fresh.ship(w.now)).toBe(true);
        const { res } = await restoreOn(cp, (await press.journalHeadNote()).head);
        expect(res.closed).toBe(false);
      });
      it('G2: a put that never answers is cut off by the limit, so one shipment cannot hold the line for good; the next one works', async () => {
        await addCard(0);
        const slowBackup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret, { limitMs: 40 });
        const put = off.put.bind(off); let hang = true;
        off.put = (n, b) => (hang && n.startsWith('manifest-') ? new Promise<void>(() => undefined) : put(n, b));
        const t = Date.now(); expect(await slowBackup.ship(w.now)).toBe(false); expect(Date.now() - t).toBeLessThan(2000);
        hang = false; expect(await slowBackup.ship(w.now)).toBe(true);
      });
      it('G3: the manifest does not grow with the number of shipments: 600 shipments of one new row each stay within a handful of segments, and nothing new means no new manifest', async () => {
        // a synthetic journal: the shipper needs only the three press methods it reads
        let head = 0, shipped = 0, manifest: unknown = null, mseq = 0; const rows: { seq: number; time: string; ops: unknown[] }[] = [];
        const svc = {
          backupState: async () => ({ state: 'OPEN', head, shipped, manifest, mseq, dirty: [] as number[], failing: null, trust: null }),
          backupRecord: async (m: { shipped: number; manifest: unknown }) => { shipped = m.shipped; manifest = m.manifest; mseq = (m.manifest as Manifest).seq; },
          exportJournal: async (from = 1, limit = 1000) => ({ rows: rows.filter((r) => r.seq >= from).slice(0, limit), head }),
        };
        const o = new MemoryOffsite(); const b = new Backup(svc as never, o, KEY, NET, PRESS_ID, certSecret, { seg: 20, compactAt: 8, maxSpan: 200 });
        for (let i = 0; i < 600; i++) { head++; rows.push({ seq: head, time: 'x', ops: [] }); expect(await b.ship(1000 + i)).toBe(true); }
        const m = manifest as Manifest;
        expect(m.segments.length).toBeLessThanOrEqual(8 + 1); expect(JSON.stringify(m).length).toBeLessThan(6000);
        expect(m.segments[0]!.from).toBe(1); expect(m.segments.at(-1)!.to).toBe(600);
        for (let i = 1; i < m.segments.length; i++) expect(m.segments[i]!.from).toBe(m.segments[i - 1]!.to + 1);
        const manifests = [...o.files.keys()].filter((k) => k.startsWith('manifest-')).length;
        expect(await b.ship(9999)).toBe(true); expect([...o.files.keys()].filter((k) => k.startsWith('manifest-')).length).toBe(manifests);   // nothing new: no manifest
      });
      it('G3: with the default limits, 4,000 shipments of 5 rows leave under 100 segments (the Durable Object value limit was reached at about 13,000 segments, one per shipment)', async () => {
        let head = 0, shipped = 0, manifest: unknown = null, mseq = 0; const rows: { seq: number; time: string; ops: unknown[] }[] = [];
        const svc = {
          backupState: async () => ({ state: 'OPEN', head, shipped, manifest, mseq, dirty: [] as number[], failing: null, trust: null }),
          backupRecord: async (m: { shipped: number; manifest: unknown }) => { shipped = m.shipped; manifest = m.manifest; mseq = (m.manifest as Manifest).seq; },
          exportJournal: async (from = 1, limit = 1000) => ({ rows: rows.slice(Math.max(0, from - 1), Math.max(0, from - 1) + limit), head }),
        };
        const o = new MemoryOffsite(); const b = new Backup(svc as never, o, KEY, NET, PRESS_ID, certSecret);
        for (let i = 0; i < 4_000; i++) { for (let k = 0; k < 5; k++) { head++; rows.push({ seq: head, time: 'x', ops: [] }); } await b.ship(1000 + i); }
        expect((manifest as Manifest).segments.length).toBeLessThan(100); expect(JSON.stringify(manifest).length).toBeLessThan(40_000);
      }, 300_000);
      it('G3: a compacted backup restores the same press (real rows, small segments)', async () => {
        const small = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret, { seg: 3, compactAt: 4, maxSpan: 12 });
        for (let i = 0; i < 14; i++) { await addCard(i); expect(await small.ship(w.now), 'shipment ' + i).toBe(true); }
        const man = JSON.parse(text(off.files.get([...off.files.keys()].filter((k) => k.startsWith('manifest-')).sort().at(-1)!)!)) as Manifest;
        expect(man.segments.length).toBeLessThanOrEqual(5);
        const cp = await checkpoint(); expect(await small.ship(w.now)).toBe(true);
        const { second, res } = await restoreOn(cp, (await press.journalHeadNote()).head);
        expect(res.closed).toBe(false); expect(res.head).toBe((await press.journalHeadNote()).head);
        expect((await second.getPublicLog()).length).toBe((await press.getPublicLog()).length);
      });
      it('G8: a stray file with a huge manifest number does not block a restore; a damaged newest manifest is refused, never replaced by guesswork', async () => {
        await addCard(0); expect(await backup.ship(w.now)).toBe(true); await addCard(1); expect(await backup.ship(w.now)).toBe(true);
        const cp = await checkpoint(); expect(await backup.ship(w.now)).toBe(true);
        await off.put('manifest-9999999999', new Uint8Array([1, 2, 3]));
        const { res } = await restoreOn(cp, (await press.journalHeadNote()).head);
        expect(res.error).toBeUndefined(); expect(res.closed).toBe(false);
        // the newest real manifest is damaged: no valid manifest is left to read (older segments were replaced), so nothing opens
        const names = [...off.files.keys()].filter((k) => /^manifest-\d{10}$/.test(k) && k !== 'manifest-9999999999').sort();
        off.files.set(names.at(-1)!, new Uint8Array([9]));
        const r2 = await restoreOn(cp, (await press.journalHeadNote()).head);
        expect(r2.res.error ?? r2.res.reason).toBeTruthy(); expect(await r2.second.rawList('')).toEqual([]);
      });
      it('G8: the shipper numbers the next manifest above every manifest the store lists, within a bound, so a stray file cannot make it count to 10 digits', async () => {
        await addCard(0); await off.put('manifest-0000000007', new Uint8Array([1])); await off.put('manifest-9999999999', new Uint8Array([1]));
        expect(await backup.ship(w.now)).toBe(true);
        expect([...off.files.keys()].filter((k) => /^manifest-\d{10}$/.test(k)).sort()).toContain('manifest-0000000008');
      });
      it('G9: a signed manifest that names a head the segments do not reach is refused: the press does not open on it, and the store stays empty', async () => {
        await addCard(0); await addCard(1); expect(await backup.ship(w.now)).toBe(true);
        const cp = await checkpoint(); expect(await backup.ship(w.now)).toBe(true);
        const names = [...off.files.keys()].filter((k) => /^manifest-\d{10}$/.test(k)).sort();
        const man = JSON.parse(text(off.files.get(names.at(-1)!)!)) as Manifest; const { signature: _s, ...body } = man; void _s;
        const lie = { ...body, seq: man.seq + 1, head: man.head + 1 };
        const signed = { ...lie, signature: b64u(signObject(CTX_MANIFEST, lie as never, certSecret)) };
        const { canonBytes } = await import('../../press-core/src/index.js');
        await off.put(`manifest-${String(man.seq + 1).padStart(10, '0')}`, canonBytes(signed as never));
        const { second, res } = await restoreOn(cp, man.head);                      // the holder knows the true head; the lie says one more
        // the lying manifest is skipped, the honest one before it is used
        expect(res.error).toBeUndefined(); expect(res.head).toBe(man.head);
        // when every manifest lies, nothing opens and nothing is written
        for (const n of names) off.files.delete(n);
        const r2 = await restoreOn(cp, man.head); expect(r2.res.error ?? r2.res.reason).toMatch(/MANIFEST_HEAD|NO_MANIFEST/);
        expect(await r2.second.rawList('')).toEqual([]);
        void second;
      });
    });

    describe('G7: a revocation with a new content key does not erase the expiry (same rule as R3)', () => {
      it('the holder revokes with a NEW key: without the earlier valid_until, or with a later one, it is refused and the date comes back; with it, it works', async () => {
        const m = w.member('A', 10); await ok(w.submit(m, { validUntil: w.now + HOUR })); const until = w.now + HOUR; await w.advance(1000);
        const noDate = (await w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32) })) as { detail?: string };
        expect(real(noDate)).toBe('VALID_UNTIL_REQUIRED'); expect(noDate.detail).toBe(iso(until));
        expect(real(await w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: until + HOUR }))).toBe('VALID_UNTIL_REQUIRED');
        expect(real(await w.submit(m, { updater: m.p, revoke: {}, newK: randomBytes(32), validUntil: until - 60_000 }))).toBe('OK');
      });
      it('the same key stays as R3 left it (the verifier reads the earlier version); a card that never had an expiry is not affected; the issuer may revoke with a new key and no date? it needs the date too', async () => {
        const a = w.member('A', 10), b = w.member('B', 11), c = w.member('C', 12);
        await ok(w.submit(a, { validUntil: w.now + HOUR })); await ok(w.submit(b)); await ok(w.submit(c, { validUntil: w.now + HOUR })); await w.advance(1000);
        expect(real(await w.submit(a, { updater: a.p, revoke: {} }))).toBe('OK');                                                  // same key: R3's verifier rule applies
        expect(real(await w.submit(b, { updater: b.p, revoke: {}, newK: randomBytes(32) }))).toBe('OK');                           // no expiry to erase
        expect(real(await w.submit(c, { updater: w.issuer.p, revoke: {}, newK: randomBytes(32) }))).toBe('VALID_UNTIL_REQUIRED');
      });
    });
  });
}
void code; void iso;

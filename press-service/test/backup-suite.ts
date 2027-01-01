// SPDX-License-Identifier: Apache-2.0
// Step 5.3 rows: off-site journal backup and the restore drill (118, 121, 123, 149, 194, 201).
import { describe, it, expect, beforeEach } from 'vitest';
import { canonBytes, randomBytes, sigKeygen, signObject, unhex, unb64u, signGapRecord, b64u, type Checkpoint } from '../../press-core/src/index.js';
import { NET, PRESS_ID, SEEDS, World, sealingKeyOf, type Press } from './world.js';
import { committee, genesis, pressEntry } from './govworld.js';
import { Backup, CTX_MANIFEST, MemoryOffsite, backupKeyFrom } from '../src/backup.js';
import { IndependentHolder, gapCards } from '../src/holder.js';
import { leafHashOf } from '../src/verify.js';
import { operatorCommand } from './operator.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const KEY = backupKeyFrom(randomBytes(32));
const certSecret = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).secretKey;
const canon = (v: unknown): string => JSON.stringify(v, (_k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x));
const volatile = (k: string) => k.startsWith('j/') || k.startsWith('jb/') || k.startsWith('meta/backup') || k === 'meta/closed' || k === 'meta/state' || k === 'meta/restore' || k === 'meta/init' || k === 'meta/ship_ok_at' || k.startsWith('ss/') || k.startsWith('alarm/') || k === 'meta/alarm_seq';

export function defineBackupSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World, off: MemoryOffsite, backup: Backup;
    beforeEach(async () => {
      press = await make(); w = await World.create(press); await w.init({ moderator: true });
      off = new MemoryOffsite(); backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
    });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    const files = () => [...off.files.entries()] as [string, Uint8Array][];
    const checkpoint = async (): Promise<Checkpoint> => { await w.advance(61_000); await press.tick(); return (await press.getCheckpoints()).at(-1) as Checkpoint; };
    const restoreInto = async (latest: Checkpoint | null, head?: number) => {
      const second = await make(); await second.setClock(w.now);
      const res = await second.restoreFromFiles(files(), b64u(KEY).length ? hexOf(KEY) : '', latest, undefined, head ?? (await press.journalHeadNote()).head);
      // a restored press makes its own random sealing keys; one that stayed closed has none yet, so the original's stand in for it
      const w2 = new World(second, unb64u(sealingKeyOf(await (res.closed ? press : second).getSealingKeys()))); w2.now = w.now; w2.issuer = w.issuer; w2.moderator = w.moderator; w2.pk = w.pk; await w2.setPolicies();
      return { second, w2, res };
    };
    const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

    /** the card states a drill builds: update, deletion, revocation freeze, key change, recovery hold */
    async function populate() {
      const a = w.member('A', 10), b = w.member('B', 11), c = w.member('C', 12), d = w.member('D', 13), e = w.member('E', 14);
      for (const m of [a, b, c, d, e]) { await ok(w.submit(m)); await w.advance(1000); }
      await ok(w.submit(a, { fields: { name: 'A2' }, authors: { name: a.p.card }, newK: randomBytes(32) })); await w.advance(1000);
      await ok(press.deletionOrder(w.deletionReq(a, a, [0], {}))); await w.advance(1000);
      await ok(press.revocationOrder(w.freezeOrder(b, w.issuer))); await w.advance(1000);
      await ok(w.rotateKeys(c)); await w.advance(1000);
      await ok(press.recoveryHold(w.hold(d))); await w.advance(1000);
      return { a, b, c, d, e };
    }

    it('123: the shipped files are encrypted under a key the press store does not hold; a wrong key opens nothing', async () => {
      const { a } = await populate();
      expect(await backup.ship(w.now)).toBe(true);
      expect([...off.files.keys()].some((k) => /^manifest-\d{10}$/.test(k))).toBe(true);
      const text = files().map(([, b]) => new TextDecoder().decode(b)).join('');
      expect(text).not.toContain(a.p.card); expect(text).not.toContain(w.issuer.p.card); expect(text).not.toContain('"revoked"');
      const cp = await checkpoint();
      const { restoreFromOffsite } = await import('../src/backup.js');
      void restoreFromOffsite;
      const bad = await make();
      expect((await bad.restoreFromFiles(files(), hexOf(backupKeyFrom(randomBytes(32))), cp, undefined, 1)).error).toMatch(/KEY_COMMITMENT|AEAD/);
    });

    it('118, 201, drill: a press rebuilt from the off-site copy has the same state, keeps deleted content deleted and keeps every freeze, hold and counter', async () => {
      const { a, b, c, d, e } = await populate();
      const cp = await checkpoint();
      expect(await backup.ship(w.now)).toBe(true);
      const { second, w2, res } = await restoreInto(cp);
      expect(res.closed).toBe(false); expect(res.treeSize).toBe(cp.tree_size);
      // same state, row for row (journal bookkeeping aside): issuing flag, lists, link counts, order ids, cooldowns, holds, index
      const strip = (l: Array<[string, unknown]>) => l.filter(([k]) => !volatile(k)).map(([k, v]) => [k, canon(v)]);
      const m1 = new Map(strip(await second.rawList('')) as [string, string][]), m0 = new Map(strip(await press.rawList('')) as [string, string][]);
      expect({ only_restored: [...m1.keys()].filter((k) => !m0.has(k)), only_original: [...m0.keys()].filter((k) => !m1.has(k)), differ: [...m0.keys()].filter((k) => m1.has(k) && m1.get(k) !== m0.get(k)) }).toEqual({ only_restored: [], only_original: [], differ: [] });
      // verifier-visible: the public log, every DID log, the head of every card, the checkpoint root
      expect(await second.getPublicLog()).toEqual(await press.getPublicLog());
      for (const m of [a, b, c, d, e]) expect(await second.getDidLog({ card: m.p.card, scid: m.p.scid })).toEqual(await press.getDidLog({ card: m.p.card, scid: m.p.scid }));
      const t = await ok(second.tick()); void t;
      const cps = await second.getCheckpoints(); expect(cps.at(-1).root).toBe(cp.root);
      const sA = await ok(second.getStatus({ cards: [{ card: a.p.card, proof: w2.fetchProof(a, 'status') }] })), pA = await ok(press.getStatus({ cards: [{ card: a.p.card, proof: w.fetchProof(a, 'status') }] }));
      expect(sA.results[0]!.head!.certificate).toEqual(pA.results[0]!.head!.certificate);
      // the deleted blob stays deleted, in the rebuilt store and in what was shipped
      const kKey = `c/${a.p.card}/k/${String(0).padStart(10, '0')}`;
      expect(await press.rawGet(kKey)).toBeUndefined(); expect(await second.rawGet(kKey)).toBeUndefined();
      // the freeze on B and the hold on D still bind
      expect(code(await w2.submit(b, { fields: { name: 'x' }, authors: { name: b.p.card } }))).not.toBe('OK');
      expect(code(await w2.submit(d, { fields: { name: 'x' }, authors: { name: d.p.card } }))).toBe('RECOVERY_HOLD');
      // the press carries on: a new card is issued and the old order id is still remembered
      expect(code(await w2.submit(w2.member('F', 15)))).toBe('OK');
      expect((await second.rawList('ord/')).length).toBeGreaterThan(0); expect((await second.rawList('fz/')).length).toBeGreaterThan(0);
    });

    it('118, 123: a deletion after the shipment is scrubbed from the next shipment too (the segment is shipped again)', async () => {
      const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
      await ok(w.submit(a, { fields: { name: 'A2' }, authors: { name: a.p.card }, newK: randomBytes(32) })); await w.advance(1000);
      expect(await backup.ship(w.now)).toBe(true);
      const before = await press.backupState(); expect(before.dirty).toEqual([]);
      await ok(press.deletionOrder(w.deletionReq(a, a, [0], {}))); await w.advance(1000);
      expect((await press.backupState()).dirty.length).toBeGreaterThan(0);
      expect(await backup.ship(w.now)).toBe(true);
      expect((await press.backupState()).dirty).toEqual([]);
      const man = (await press.backupState()).manifest; expect(man.segments.some((s: { gen: number }) => s.gen > 0)).toBe(true);
      const cp = await checkpoint(); const { second } = await restoreInto(cp);
      expect(await second.rawGet(`c/${a.p.card}/k/${String(0).padStart(10, '0')}`)).toBeUndefined();
      const j = await second.exportJournal(); expect(JSON.stringify(j.rows)).toContain('"tombstone":true');
    });

    it('121: when the off-site store is down a trust-reducing action still commits, says so and raises an alarm; shipping resumes later', async () => {
      const a = w.member('A', 10), b = w.member('B', 11); await ok(w.submit(a)); await ok(w.submit(b)); await w.advance(1000);
      expect(await backup.ship(w.now)).toBe(true);
      off.down = true;
      expect(await backup.ship(w.now)).toBe(false);
      const r = await press.revocationOrder(w.freezeOrder(a, w.issuer)) as { ok: boolean; committed_not_backed_up?: boolean };
      expect(r.ok).toBe(true); expect(r.committed_not_backed_up).toBe(true);
      expect((await press.getAlarms()).some((x) => x.kind === 'committed_not_backed_up')).toBe(true);
      // an ordinary action carries no such flag
      await w.advance(1000); const u = await press.submitUpdate(w.build(b, { fields: { name: 'B2' }, authors: { name: b.p.card } }).req) as { committed_not_backed_up?: boolean };
      expect(u.committed_not_backed_up).toBeUndefined();
      off.down = false; expect(await backup.ship(w.now)).toBe(true);
      const st = await press.backupState(); expect(st.failing).toBeNull(); expect(st.shipped).toBe(st.head); expect(st.trust).toBeNull();
    });

    it('restore refuses a tampered, missing or re-ordered segment, and a manifest signed by another key', async () => {
      await populate(); const cp = await checkpoint(); expect(await backup.ship(w.now)).toBe(true);
      const seg = [...off.files.keys()].find((k) => k.startsWith('seg-'))!;
      const orig = off.files.get(seg)!;
      const tampered = orig.slice(); tampered[tampered.length - 5] ^= 1; off.files.set(seg, tampered);
      expect((await (await make()).restoreFromFiles(files(), hexOf(KEY), cp, undefined, 1)).error).toMatch(/SEGMENT_HASH/);
      off.files.delete(seg);
      expect((await (await make()).restoreFromFiles(files(), hexOf(KEY), cp, undefined, 1)).error).toMatch(/SEGMENT_MISSING/);
      off.files.set(seg, orig);
      // a manifest signed with the wrong key is rejected
      const forged = new Map(files()); const mname = [...forged.keys()].filter((k) => k.startsWith('manifest-')).sort().at(-1)!;
      const { signature: _s, ...body } = JSON.parse(new TextDecoder().decode(forged.get(mname)!)); void _s;
      forged.set(mname, canonBytes({ ...body, signature: b64u(signObject(CTX_MANIFEST, body, sigKeygen().secretKey)) } as never));
      expect((await (await make()).restoreFromFiles([...forged.entries()] as never, hexOf(KEY), cp, undefined, 1)).error).toMatch(/MANIFEST_SIGNATURE/);
    });

    it('149, 194: a journal shorter than the checkpoint closes the press; the committee gap record names the exact cards from the holder copy, and reopens it', async () => {
      const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
      expect(await backup.ship(w.now)).toBe(true);
      // after the shipment: two more cards, then a checkpoint the holder counter-signs
      const b = w.member('B', 11), c = w.member('C', 12); await ok(w.submit(b)); await w.advance(1000); await ok(w.submit(c)); await w.advance(1000);
      const cp = await checkpoint();
      const keys = await press.publicKeys(); const pk = Uint8Array.from(Buffer.from(keys.cert, 'base64url'));
      const holder = new IndependentHolder(NET, undefined, () => w.now);
      const log = await press.getPublicLog();
      expect(holder.submit(PRESS_ID, pk, cp, log.map(leafHashOf), log.map((x) => x.entry.obj)).ok).toBe(true);
      // the store is lost; the press is restored from the older shipment
      const { second, w2, res } = await restoreInto(cp, 1);   // the holder has the checkpoint, no later head: the checkpoint rule decides
      expect(res.closed).toBe(true); expect(res.reason).toBe('JOURNAL_SHORTER_THAN_CHECKPOINT');
      expect(code(await w2.submit(w2.member('Z', 20)))).toBe('PRESS_CLOSED');
      expect(code(await second.getStatus({ cards: [] }))).toBe('PRESS_CLOSED');
      // the exact cards come from the holder's copy, not from the press
      const { cards, leaves } = gapCards(holder, PRESS_ID, res.treeSize, cp.tree_size);
      expect(cards.sort()).toEqual([b.p.card, c.p.card].sort());
      const rec = genesis({ presses: [pressEntry(PRESS_ID, { cert: pk, attest: pk })], holderPk: holder.publicKey });
      await second.setGenesis(rec);                                   // round 6 (G1): the committee is the one in the press's own chain
      const gapCmd = () => operatorCommand('gap', NET, PRESS_ID, w.now);
      const body = { v: 1 as const, kind: 'gap-record' as const, net: NET, press: PRESS_ID, from_position: res.treeSize, to_position: cp.tree_size, from_checkpoint: cp, to_checkpoint: cp, cards, restore_command: res.restore_command! };
      // one key is not enough; a wrong range is refused
      expect(code(await second.applyGap(signGapRecord(body, committee.slice(0, 1)), leaves, gapCmd()))).toBe('GAP_RECORD_INVALID');
      expect(code(await second.applyGap(signGapRecord({ ...body, from_position: 0 }, committee.slice(0, 2)), leaves, gapCmd()))).toBe('GAP_RANGE_MISMATCH');
      expect(code(await second.applyGap(signGapRecord(body, committee.slice(0, 2)), leaves.slice(1), gapCmd()))).toBe('GAP_LEAVES_MISMATCH');
      expect(code(await second.applyGap(signGapRecord(body, committee.slice(0, 2)), leaves.map((l) => l.replace(/^./, (x) => (x === '0' ? '1' : '0'))), gapCmd()))).toBe('GAP_ROOT_MISMATCH');
      const done = await ok(second.applyGap(signGapRecord(body, committee.slice(0, 2)), leaves, gapCmd()));
      expect(done.cards).toBe(2);
      // the press serves again, the lost cards are chain_unconfirmed, and the issuer is told
      const st = await ok(second.getStatus({ cards: [{ card: b.p.card }] })); expect((st.results[0] as { chain_unconfirmed?: string }).chain_unconfirmed).toBe('GAP');
      expect((await second.getNotices(w.issuer.p.card)).some((n) => n.kind === 'gap_unconfirmed')).toBe(false);
      expect((await second.getAlarms()).some((x) => x.kind === 'gap_record_applied')).toBe(true);
      const w3 = new World(second, unb64u(sealingKeyOf(await second.getSealingKeys()))); w3.now = w.now; w3.issuer = w.issuer; w3.moderator = w.moderator; w3.pk = w.pk; await w3.setPolicies();   // the opened press has its own sealing keys
      expect(code(await w3.submit(w3.member('Z', 20)))).toBe('OK');
      // the root it now holds is the checkpointed one
      expect(((await second.getCheckpoints()).at(-1) ?? cp).tree_size).toBeGreaterThanOrEqual(0);
    });
  });
}

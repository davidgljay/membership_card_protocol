// SPDX-License-Identifier: Apache-2.0
// Step 5.3 rows: standby takeover with RECERTIFICATION_PENDING (179, 180, 222, 224, 247 press side; 266 single-press analog).
import { describe, it, expect, beforeEach } from 'vitest';
import { randomBytes, sigKeygen, unhex, b64u, unb64u, signRecertifiedList, type Checkpoint, type GovRecord } from '../../press-core/src/index.js';
import { NET, PRESS_ID, SEEDS, T0, World, sealingKeyOf, type Press, type CardCtx } from './world.js';
import { committee, genesis, nextRecord, pressEntry, standbyEntry } from './govworld.js';
import { Backup, MemoryOffsite, backupKeyFrom } from '../src/backup.js';
import { IndependentHolder } from '../src/holder.js';
import { iso } from '../src/util.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const KEY = backupKeyFrom(randomBytes(32));
const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const SEEDS2 = { PRESS_ID: 'press-standby-1', NET, PRESS_CERT_SEED: '1a'.repeat(32), PRESS_ATTEST_SEED: '1b'.repeat(32), PRESS_SEAL_SEED: '1c'.repeat(32), PRESS_STORAGE_KEY: SEEDS.PRESS_STORAGE_KEY };
const certSecret = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).secretKey;
const DAY = 86_400_000;

export function defineTakeoverSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World, off: MemoryOffsite, G1: GovRecord, holder: IndependentHolder;
    const sb = sigKeygen(unhex(SEEDS2.PRESS_CERT_SEED, 32)), sa = sigKeygen(unhex(SEEDS2.PRESS_ATTEST_SEED, 32));
    beforeEach(async () => {
      press = await make(); w = await World.create(press); await w.init({ moderator: true });
      holder = new IndependentHolder(NET, undefined, () => w.now);
      const k = await press.publicKeys(); const A = { cert: unb64u(k.cert), attest: unb64u(k.attest) };
      G1 = genesis({ presses: [pressEntry(PRESS_ID, A)], standby: [standbyEntry(SEEDS2.PRESS_ID, { cert: sb.publicKey, attest: sa.publicKey })], holderPk: holder.publicKey, notBefore: T0 - 30 * DAY, days: 90 });
      await press.setGenesis(G1);
      off = new MemoryOffsite();
    });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    const swapRecord = (final: Checkpoint, o: { route: 'holder' | 'committee-3'; reason?: 'lost' | 'stolen' | 'planned'; signers?: number }) => {
      const A = { cert: unhex(G1.presses[0]!.public_key.length ? '' : '', 0) } as never; void A;
      return nextRecord(G1, {
        presses: [pressEntry(SEEDS2.PRESS_ID, { cert: sb.publicKey, attest: sa.publicKey })], standby_presses: [],
        retired_presses: [{ press_id: PRESS_ID, key: G1.presses[0]!.public_key, final_checkpoint: final }],
        swap: { remove: PRESS_ID, add: SEEDS2.PRESS_ID, reason: o.reason ?? 'stolen', route: o.route, final_checkpoint: final },
        not_before: iso(w.now), expires_at: iso(w.now + 90 * DAY),
      } as Partial<GovRecord>, committee.slice(0, o.signers ?? 3));
    };
    const cpNow = async (): Promise<Checkpoint> => { await w.advance(61_000); await press.tick(); return (await press.getCheckpoints()).at(-1) as Checkpoint; };
    /** a standby press: its own keys, the same genesis, restored from the old press's off-site journal */
    async function standby(final: Checkpoint | null) {
      const backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret); await backup.ship(w.now);
      const S = await make(); await S.reseed(SEEDS2); await S.setGenesis(G1); await S.setClock(w.now);
      const k = await press.publicKeys();
      const res = await S.restoreFromFiles([...off.files.entries()] as never, hexOf(KEY), final, { press: PRESS_ID, certPublicKey: unb64u(k.cert) }, (await press.journalHeadNote()).head);
      const wS = new World(S, unb64u(sealingKeyOf(await (res.closed ? press : S).getSealingKeys()))); wS.now = w.now; wS.issuer = w.issuer; wS.moderator = w.moderator; wS.pk = w.pk; await wS.setPolicies();
      return { S, wS, res };
    }
    const keyFor = (wS: World, c: CardCtx, v: number) => wS.sealFor(c.ks!.get(v)!, c.p.card, v, c.history!.get(v)!.proofBlob.header.nonce);

    it('222, 266: stolen key, committee-3 swap at the last counter-signed checkpoint: entries after it are chain_unconfirmed / RECERTIFICATION_PENDING, freezes stay, the owner recertifies, the thief entry stays unconfirmed', async () => {
      const a = w.member('A', 10), b0 = w.member('B', 11); await ok(w.submit(a)); await w.advance(1000); await ok(w.submit(b0)); await w.advance(1000);
      const F = await cpNow();
      // after the checkpoint: a legitimate new card, a new version of A, a freeze of B0, and an entry by the thief
      const b = w.member('Bob', 12), thief = w.member('Thief', 13);
      await ok(w.submit(b)); await w.advance(1000); await ok(w.submit(thief)); await w.advance(1000);
      await ok(w.submit(a, { fields: { name: 'A2' }, authors: { name: a.p.card }, newK: randomBytes(32) })); await w.advance(1000);
      await ok(press.revocationOrder(w.freezeOrder(b0, w.issuer))); await w.advance(1000);
      const R2 = swapRecord(F, { route: 'committee-3' });
      const { S, wS, res } = await standby(F);
      expect(res.closed).toBe(false);
      const t = await ok(S.beginTakeover({ record: R2, witness: [] }));
      expect(t.pending).toBe(3); expect(t.final_tree_size).toBe(F.tree_size);
      const status = async (c: CardCtx) => ((await ok(S.getStatus({ cards: [{ card: c.p.card, proof: wS.fetchProof(c, 'status', { press: SEEDS2.PRESS_ID }) }] }))).results[0] as { chain_unconfirmed?: string; pending: { pending?: boolean } });
      for (const c of [b, thief, a]) expect((await status(c)).chain_unconfirmed).toBe('RECERTIFICATION_PENDING');
      expect((await status(b0)).chain_unconfirmed).toBeUndefined();
      // the freeze found in the journal is still in force while entries wait
      expect(((await status(b0)).pending as { pending: boolean }).pending).toBe(true);
      // an ordinary update on a pending card waits; the press does not certify what it cannot confirm
      const pu = await wS.submit(b, { fields: { name: 'x' }, authors: { name: b.p.card } }); expect(String((pu as any).debug_real ?? code(pu)).split(':')[0]).toBe('RECERTIFICATION_PENDING');
      expect((await S.getAlarms()).some((x) => x.kind === 'takeover_started')).toBe(true);
      // the wallet sends the key again, sealed to the standby; a wrong key, and a version not pending, are refused
      expect(code(await S.recertify({ card: b.p.card, version: 0, sealed_key: wS.sealFor(randomBytes(32), b.p.card, 0, b.history!.get(0)!.proofBlob.header.nonce) }))).toBe('REFUSED');
      expect(code(await S.recertify({ card: b0.p.card, version: 0, sealed_key: keyFor(wS, b0, 0) }))).toBe('REFUSED');
      // round 6 (G6): a recertification while DEGRADED with a press clock 20 days ahead does not move the stored certificate time
      const lastBefore = await S.rawGet('meta/last_time');
      await S.setClock(w.now + 20 * DAY); await S.setOutside([w.now]); expect((await S.getState()).state).toBe('DEGRADED');
      const r = await ok(S.recertify({ card: b.p.card, version: 0, sealed_key: keyFor(wS, b, 0) }));
      expect(await S.rawGet('meta/last_time')).toBe(lastBefore);
      await S.setClock(w.now); await S.setOutside([]);
      expect(r.certificate.recertified).toBe(true); expect(r.certificate.original_leaf).toMatch(/^[0-9a-f]{64}$/); expect(r.certificate.gov_version).toBe(2);
      const original = (await press.getEntry(b.p.card, 0))!.certificate;
      expect(r.certificate.time).toBe(original.time);                                          // the original time is kept
      expect(r.certificate.commits[0]!.press).toBe(SEEDS2.PRESS_ID);
      expect((await status(b)).chain_unconfirmed).toBeUndefined();
      // A has two versions after F? only version 1 is pending; confirm it, then A works again
      await ok(S.recertify({ card: a.p.card, version: 1, sealed_key: keyFor(wS, a, 1) }));
      expect((await status(a)).chain_unconfirmed).toBeUndefined();
      // the thief's entry is never confirmed by an owner
      expect((await status(thief)).chain_unconfirmed).toBe('RECERTIFICATION_PENDING');
      // the committee's recertified-list for the batch
      const list = (n: number) => signRecertifiedList({ v: 1, kind: 'recertified-list', net: NET, swap_version: 2, batch: 1, entries: [r.certificate.entry_digest] }, committee.slice(0, n));
      expect(code(await S.acceptRecertifiedList(list(1)))).toBe('RECERTIFIED_LIST_INVALID');
      expect((await ok(S.acceptRecertifiedList(list(2)))).batch).toBe(1);
    });

    it('224, 247: with the holder unreachable three committee keys activate the standby; two cannot; the standby must be listed in the record', async () => {
      const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
      const F = await cpNow();
      const { S } = await standby(F);
      const two = swapRecord(F, { route: 'committee-3', signers: 2 });
      expect(code(await S.beginTakeover({ record: two, witness: [] }))).toBe('GOV_COMMITTEE3_NEEDS_ALL');
      // a swap that names another standby is not for this press
      const other = await make(); await other.reseed({ ...SEEDS2, PRESS_ID: 'someone-else' }); await other.setGenesis(G1); await other.setClock(w.now); await other.testInit();
      expect(code(await other.beginTakeover({ record: swapRecord(F, { route: 'committee-3' }), witness: [] }))).toBe('NOT_THE_STANDBY');
      expect((await ok(S.beginTakeover({ record: swapRecord(F, { route: 'committee-3' }), witness: [] }))).pending).toBe(0);
      expect(code(await S.beginTakeover({ record: swapRecord(F, { route: 'committee-3' }), witness: [] }))).toBe('TAKEOVER_DONE');
    });

    it('179, 180: a lost or stolen key by the holder route (2 of 3): the journal must reach the final checkpoint, which must match the restored log', async () => {
      const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
      const F = await cpNow();
      const { S } = await standby(F);
      const forged = { ...F, root: '11'.repeat(32) };
      expect(code(await S.beginTakeover({ record: swapRecord(forged, { route: 'holder', reason: 'lost', signers: 2 }), witness: [] }))).toBe('FINAL_CHECKPOINT_MISMATCH');
      const ok2 = await ok(S.beginTakeover({ record: swapRecord(F, { route: 'holder', reason: 'lost', signers: 2 }), witness: [] }));
      expect(ok2.final_tree_size).toBe(F.tree_size);
    });
  });
}

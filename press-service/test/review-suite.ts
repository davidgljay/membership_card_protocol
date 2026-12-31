// SPDX-License-Identifier: Apache-2.0
// Code review findings (security-review-code.md): one failing test per finding, written before the fix. Runs on the Node and the Durable Object adapter.
import { describe, it, expect, beforeEach } from 'vitest';
import { POLICY, World, type CardCtx, type Press } from './world.js';
import { Person, ROOT_POLICY } from './world.js';
import { signEnvelopeDeletion, signAgreement } from '../src/orders.js';
import { POLICY_FIELD, randomBytes, sigKeygen, unhex, type Checkpoint } from '../../press-core/src/index.js';
import { NET, PRESS_ID, SEEDS } from './world.js';
import { Backup, MemoryOffsite, backupKeyFrom } from '../src/backup.js';
import { IndependentHolder } from '../src/holder.js';
import { Shipper, HolderLink, CTX_HEAD_ACK } from '../src/production.js';
import { signObject, b64u } from '../../press-core/src/index.js';
import { genesis, nextRecord, pressEntry } from './govworld.js';
import { unb64u, recordHash } from '../../press-core/src/index.js';
import { iso } from '../src/util.js';
import { leafHashOf } from '../src/verify.js';

const real = (r: { ok: boolean }) => (r.ok ? 'OK' : ((r as unknown as { debug_real?: string }).debug_real ?? (r as unknown as { code: string }).code).split(':')[0]!);
const KEY = backupKeyFrom(randomBytes(32));
const certSecret = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).secretKey;
const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const HOUR = 3_600_000, DAY = 24 * HOUR;

export function defineReviewSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World, seq: number;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => { press = await make(); w = await World.create(press); seq = 100; await w.init({ moderator: true }); });
    /** a sub-issuer under the root issuer, and a member card issued by it (or by the root issuer) */
    const subIssuer = async () => {
      const sub = w.member('Sub', 60); await ok(w.submit(sub));
      const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
      await press.setPolicy(POLICY.scid, POLICY.version, { policy: { key_recipients: revokers, parties: { issuers: [ref(w.issuer), ref(sub)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 } }, deletion: { holder_may: true }, ...w.extra });
      return sub;
    };
    const memberOf = (iss: CardCtx, nm?: string) => { seq += 1; const p = Person.create('example.com', seq); return w.newCard(p, iss.p, POLICY, [w.issuer.p, w.moderator.p, ...(iss === w.issuer ? [] : [iss.p])].filter((x, i, a) => a.indexOf(x) === i), { name: nm ?? 'M' + seq }); };

    describe('C3: a revoked card signs nothing; the next card up corrects dates', () => {
      it('a revoked sub-issuer cannot edit, revoke, backdate or register; the root can correct, S cannot', async () => {
        const S = await subIssuer();
        const a = memberOf(S, 'A'), b = memberOf(S, 'B'); await ok(w.submit(a)); await ok(w.submit(b));
        await w.advance(1000); await ok(w.submit(S, { updater: w.issuer.p, revoke: {} }));
        await w.advance(HOUR);
        expect(real(await w.submit(a, { updater: S.p, fields: { name: 'edited' }, authors: { name: S.p.card } }))).toBe('UPDATER_REVOKED');
        expect(real(await w.submit(b, { updater: S.p, revoke: { at: w.now - 3 * HOUR } }))).toBe('UPDATER_REVOKED');
        expect(real(await w.submit(memberOf(S, 'New')))).toBe('ISSUER_REVOKED');
        // the correction: the root's recovery key is accepted (it is the next card up that is not revoked), the revoked S's own is not
        const rr = w.issuer.p.recovery.signing, ref0 = w.issuer.p.log[w.issuer.p.log.length - 1]!.versionId;
        const fix = (who: CardCtx, rec: { publicKey: Uint8Array; secretKey: Uint8Array }, ref: string) => w.submit(S, { updater: who.p, keepRevoked: true, revokedAt: w.now - 1000, recoverySigner: rec.publicKey, signSecret: rec.secretKey, updaterKeyRef: ref });
        expect(real(await fix(S, S.p.recovery.signing, S.p.log[S.p.log.length - 1]!.versionId))).not.toBe('OK');
        await w.advance(1000);
        expect(real(await fix(w.issuer, rr, ref0))).toBe('OK');
      });
      it('a revocation date before version 0 of the card is refused, and so is a correction to one', async () => {
        const a = memberOf(w.issuer, 'A'); await ok(w.submit(a));
        await w.advance(DAY);
        expect(real(await w.submit(a, { updater: w.issuer.p, revoke: { at: Date.parse('1999-01-01T00:00:00Z') } }))).toBe('BACKDATE_NOT_ALLOWED');
        expect(real(await w.submit(a, { updater: w.issuer.p, revoke: { at: w.now - DAY / 2 } }))).toBe('OK');   // within the life of the card: the date-setting party may backdate
        await w.advance(1000);
        const rr = w.issuer.p.recovery.signing;
        expect(real(await w.submit(a, { updater: w.issuer.p, keepRevoked: true, revokedAt: Date.parse('1999-01-01T00:00:00Z'), recoverySigner: rr.publicKey, signSecret: rr.secretKey, updaterKeyRef: w.issuer.p.log[w.issuer.p.log.length - 1]!.versionId }))).toBe('BACKDATE_NOT_ALLOWED');
      });
    });

    describe('C3 (code review 2): a revoked issuer cannot delete content or envelopes', () => {
      it('S deletes before her revocation; after it neither order kind nor her agreement is accepted; the holder still can', async () => {
        const S = await subIssuer();
        const a = memberOf(S, 'A'), b = memberOf(S, 'B'); await ok(w.submit(a)); await ok(w.submit(b));
        for (const m of [a, b]) { await w.advance(1000); await ok(w.submit(m, { newK: randomBytes(32), fields: { name: 'v1' }, authors: { name: m.p.card } })); }
        const env = (m: CardCtx, requester: CardCtx, agreeBy: CardCtx | null) => {
          const id = Array.from(randomBytes(16), (x) => x.toString(16).padStart(2, '0')).join('');
          return signEnvelopeDeletion({ v: 1, kind: 'envelope-deletion', net: NET, card: m.p.card, versions: [0], order_id: id, requester: requester.p.card, key_ref: requester.p.keyRef, expires_at: iso(w.now + HOUR),
            issuer_agreement: agreeBy ? { key_ref: agreeBy.p.keyRef, signature: signAgreement(id, agreeBy.p.sig.secretKey) } : null }, requester.p.sig.secretKey);
        };
        expect(real(await press.envelopeDeletionOrder({ order: env(b, S, null) }))).toBe('OK');           // control: in good standing she may
        expect(real(await press.deletionOrder(w.deletionReq(b, S, [0])))).toBe('OK');
        await w.advance(1000); await ok(w.submit(S, { updater: w.issuer.p, revoke: {} })); await w.advance(1000);
        expect(real(await press.deletionOrder(w.deletionReq(a, S, [0])))).toBe('REQUESTER_REVOKED');
        expect(real(await press.envelopeDeletionOrder({ order: env(a, S, null) }))).toBe('REQUESTER_REVOKED');
        expect(real(await press.envelopeDeletionOrder({ order: env(a, a, S) }))).toBe('ISSUER_AGREEMENT_REQUIRED');   // her agreement counts for nothing
        expect(real(await press.deletionOrder(w.deletionReq(a, a, [0])))).toBe('OK');                      // the holder's own order stands
      });
    });

    describe('Q2, Q3 (provisional owner-delegate decisions): valid_until', () => {
      it('R3 (code review 4): a holder may revoke her own card without repeating valid_until', async () => {
        const a = memberOf(w.issuer, 'A'); await ok(w.submit(a, { validUntil: w.now + 10 * DAY }));
        await w.advance(1000);
        await ok(w.submit(a, { updater: a.p, revoke: {} }));
      });
      it('Q2: a holder may shorten or keep her own valid_until but not extend or remove it; the issuer may extend', async () => {
        const a = memberOf(w.issuer, 'A'); await ok(w.submit(a, { validUntil: w.now + 10 * DAY }));
        await w.advance(1000);
        expect(real(await w.submit(a, { updater: a.p, validUntil: w.now + 20 * DAY, newK: randomBytes(32) }))).toBe('VALID_UNTIL_EXTENDED');
        expect(real(await w.submit(a, { updater: a.p, newK: randomBytes(32) }))).toBe('VALID_UNTIL_EXTENDED');                     // removing it is extending it
        const five = w.now + 5 * DAY;
        expect(real(await w.submit(a, { updater: a.p, validUntil: five, newK: randomBytes(32) }))).toBe('OK');                     // shortening
        await w.advance(1000);
        expect(real(await w.submit(a, { updater: a.p, validUntil: five, newK: randomBytes(32) }))).toBe('OK');                     // unchanged
        await w.advance(1000);
        expect(real(await w.submit(a, { updater: w.issuer.p, validUntil: w.now + 30 * DAY, newK: randomBytes(32) }))).toBe('OK');  // the issuer may extend
      });
      it('Q3: a card certified before its issuer\'s valid_until stays untouched, a new card after it is refused', async () => {
        const S = await subIssuer();
        const early = memberOf(S, 'Early'); await ok(w.submit(early));
        await w.advance(1000); await ok(w.submit(S, { updater: w.issuer.p, validUntil: w.now + HOUR }));
        const mid = memberOf(S, 'Mid'); await ok(w.submit(mid));
        await w.advance(2 * HOUR);
        expect(real(await w.submit(memberOf(S, 'Late')))).toBe('ISSUER_EXPIRED');
        expect(real(await w.submit(early, { updater: S.p, fields: { name: 'edited' }, authors: { name: S.p.card } }))).not.toBe('ISSUER_EXPIRED');   // existing cards are not blocked by it
      });
    });

    describe('C6: a policy with a pattern a backtracking engine could not finish is refused at the press', () => {
      it('a policy card whose field_definitions carry (a+)+ is refused; a plain pattern is accepted', async () => {
        const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
        const doc = (defs: unknown[]) => ({ v: 1, key_recipients: revokers, parties: { issuers: [ref(w.issuer)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 }, field_definitions: defs });
        const mk = (n: number, defs: unknown[]) => { const pp = Person.create('example.com', 70 + n), pc = w.newCard(pp, pp, ROOT_POLICY, [], {}); pc.fields = { [POLICY_FIELD]: doc(defs) } as never; pc.authors = {}; return pc; };
        expect(real(await w.submit(mk(1, [{ name: 'role', type: 'text', regex: '^(a+)+$' }])))).toBe('POLICY_PATTERN_UNSAFE');
        expect(real(await w.submit(mk(2, [{ name: 'role', type: 'text', regex: '^(student|audit)$' }])))).toBe('OK');
      });
      it('N1 (code review 3), provisional: a policy with revokers all_under_policy is refused at publication with its own code', async () => {
        const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
        const pp = Person.create('example.com', 95), pc = w.newCard(pp, pp, ROOT_POLICY, [], {}); pc.authors = {};
        pc.fields = { [POLICY_FIELD]: { v: 1, key_recipients: revokers, parties: { issuers: [ref(w.issuer)], revokers: 'all_under_policy', updaters: null, link_signers: [], new_cards_per_day: 200 } } } as never;
        expect(real(await w.submit(pc))).toBe('POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA');
      });
      it('N1 (code review 3), provisional: a card under a policy view that uses the rule is refused in evaluation', async () => {
        await press.setPolicy(POLICY.scid, POLICY.version, { policy: { key_recipients: [], parties: { issuers: [{ card: w.issuer.p.card, scid: w.issuer.p.scid }], revokers: 'all_under_policy', updaters: null, link_signers: [], new_cards_per_day: 200 } } });
        expect(real(await w.submit(w.member('Z', 99)))).toBe('POLICY_ALL_UNDER_POLICY_UNSUPPORTED_ALPHA');
      });
      it('R1 (code review 3): an update whose pattern repeats an empty group nested deep is refused fast', async () => {
        const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
        const doc = (defs: unknown[]) => ({ v: 1, key_recipients: revokers, parties: { issuers: [ref(w.issuer)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 }, field_definitions: defs });
        const pp = Person.create('example.com', 90), pc = w.newCard(pp, pp, ROOT_POLICY, [], {}); pc.authors = {};
        pc.fields = { [POLICY_FIELD]: doc([{ name: 'role', type: 'text', regex: '^a$' }]) } as never; await ok(w.submit(pc));
        const t = Date.now();
        expect(real(await w.submit(pc, { updater: pp, fields: { [POLICY_FIELD]: doc([{ name: 'role', type: 'text', regex: '((((){9999}){9999}){9999}){9999}' }]) } as never, authors: {} }))).toBe('POLICY_PATTERN_UNSAFE');
        expect(Date.now() - t).toBeLessThan(1000);
      });
    });

    describe('C9: a restore cannot silently lose a freeze', () => {
      it('a freeze made after the last backup is caught by the journal head the holder was given; a restore without a checkpoint is closed', async () => {
        const a = w.member('A', 10), b = w.member('B', 11); await ok(w.submit(a)); await ok(w.submit(b)); await w.advance(1000);
        const off = new MemoryOffsite(), backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        await w.advance(61_000); await press.tick();
        const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
        expect(await backup.ship(w.now)).toBe(true);
        await ok(press.revocationOrder(w.freezeOrder(a, w.issuer)));            // after the last backup, before the next checkpoint
        const holder = new IndependentHolder(NET, undefined, () => w.now);
        const note = await press.journalHeadNote();
        const pk = await press.publicKeys();
        expect(holder.recordJournalHead(PRESS_ID, Buffer.from(pk.cert, 'base64url'), note)).toBe(true);
        expect(holder.recordJournalHead(PRESS_ID, Buffer.from(pk.cert, 'base64url'), { ...note, head: note.head + 5 })).toBe(false);   // forged
        const files = () => [...off.files.entries()] as [string, Uint8Array][];
        const fresh = async () => { const p = await make(); await p.setClock(w.now); return p; };
        const lost = await (await fresh()).restoreFromFiles(files(), hexOf(KEY), cp, undefined, holder.journalHead(PRESS_ID));
        expect([lost.closed, lost.reason]).toEqual([true, 'JOURNAL_BEHIND_HOLDER']);
        // shipped again, the restore opens
        expect(await backup.ship(w.now)).toBe(true);
        const good = await (await fresh()).restoreFromFiles(files(), hexOf(KEY), cp, undefined, holder.journalHead(PRESS_ID));
        expect(good.closed).toBe(false);
        // no checkpoint: an old copy is never opened
        const none = await (await fresh()).restoreFromFiles(files(), hexOf(KEY), null, undefined, holder.journalHead(PRESS_ID));
        expect([none.closed, none.reason]).toEqual([true, 'CHECKPOINT_REQUIRED']);
      });
      it('B1 (code review 5): overlapping shipments lose no rows, and a manifest with a gap is never recorded', async () => {
        const a = w.member('A', 10), b = w.member('B', 11); await ok(w.submit(a)); await ok(w.submit(b)); await w.advance(1000);
        const off = new MemoryOffsite(); let release: () => void = () => {}, started: () => void = () => {};
        const gate = new Promise<void>((r) => { release = r; }), entered = new Promise<void>((r) => { started = r; });
        let first = true; const realPut = off.put.bind(off);
        off.put = async (n, bytes) => { if (n === 'manifest' && first) { first = false; started(); await gate; } return realPut(n, bytes); };
        const backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        await w.advance(61_000); await press.tick();
        const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
        const slow = backup.ship(w.now); await entered;                          // the regular shipment is stuck writing its manifest
        await ok(press.revocationOrder(w.freezeOrder(a, w.issuer)));
        const second = backup.ship(w.now);                                       // the freeze starts a second one
        await new Promise((r) => setTimeout(r, 100)); release(); expect(await slow).toBe(true); expect(await second).toBe(true);
        const holder = new IndependentHolder(NET, undefined, () => w.now);
        const pk = await press.publicKeys();
        expect(holder.recordJournalHead(PRESS_ID, Buffer.from(pk.cert, 'base64url'), await press.journalHeadNote())).toBe(true);
        const p2 = await make(); await p2.setClock(w.now);
        const r = await p2.restoreFromFiles([...off.files.entries()] as [string, Uint8Array][], hexOf(KEY), cp, undefined, holder.journalHead(PRESS_ID));
        expect([r.closed, r.reason]).toEqual([false, undefined]);
        // a manifest whose segments leave a gap below the shipped position is refused by the press
        const st = await press.backupState(); const m = st.manifest as { segments: { from: number; to: number }[] };
        const gapped = { ...m, segments: [{ ...m.segments[0]!, from: 3 }] };
        expect(await press.backupRecord({ shipped: st.head + 1, manifest: gapped, failing: null }).then(() => null, (e: Error) => String(e))).toMatch(/BACKUP_MANIFEST_GAP/);
      });
      it('C9 (code review 3): a refused restore leaves the store closed, whatever the refusal', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
        const off = new MemoryOffsite(), backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        await w.advance(61_000); await press.tick();
        const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
        expect(await backup.ship(w.now)).toBe(true);
        const files = () => [...off.files.entries()] as [string, Uint8Array][];
        const fresh = async () => { const p = await make(); await p.setClock(w.now); return p; };
        const status = async (p: Press) => (await p.getStatus({ cards: [] })) as unknown as { ok: boolean; code?: string };
        for (const [label, run] of [
          ['no checkpoint', (p: Press) => p.restoreFromFiles(files(), hexOf(KEY), null, undefined, 1)],
          ['no head', (p: Press) => p.restoreFromFiles(files(), hexOf(KEY), cp)],
          ['a head of 0 is no acknowledgement', (p: Press) => p.restoreFromFiles(files(), hexOf(KEY), cp, undefined, 0)],
          ['no manifest', (p: Press) => p.restoreFromFiles([], hexOf(KEY), cp, undefined, 1)],
          ['wrong key', (p: Press) => p.restoreFromFiles(files(), hexOf(backupKeyFrom(randomBytes(32))), cp, undefined, 1)],
        ] as const) {
          const p = await fresh(); const r = await run(p);
          expect(r.closed, label).toBe(true);
          expect((await status(p)).code, label).toBe('PRESS_CLOSED');
        }
      });
    });

    describe('R2 (code review 3): a silent outside clock blocks ordinary writes, never a freeze', () => {
      it('with the outside clock required and silent, a new card is refused with CLOCK_UNVERIFIED and a freeze still commits (clamped, with an alarm)', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
        await press.setOutsideRequired(true); await press.setOutside([]);
        expect(real(await w.submit(w.member('B', 11)))).toBe('CLOCK_UNVERIFIED');
        await ok(press.revocationOrder(w.freezeOrder(a, w.issuer)));
        const b = w.member('B2', 13); await press.setOutsideRequired(false); await ok(w.submit(b)); await press.setOutsideRequired(true); await w.advance(1000);
        await ok(w.submit(b, { updater: w.issuer.p, revoke: {} } as never));              // a revocation is trust-reducing: it clamps
        const alarms = (await press.getAlarms()) as unknown as { kind?: string }[];
        expect(alarms.some((x) => x.kind === 'clock_unverified_clamped')).toBe(true);
        await press.setOutside([w.now]);                                              // the clock answers again: ordinary writes work
        await ok(w.submit(w.member('C', 12)));
      });
    });

    describe('S1 (code review 4): a silent clock never blocks a revocation dated now, and never allows backdating beyond the rule', () => {
      it('after 6 quiet hours the issuer, the moderator and the holder can revoke dated now; the moderator cannot backdate; ordinary writes stay refused', async () => {
        const a = w.member('A', 10), b = w.member('B', 11), c3 = w.member('C', 12), d = w.member('D', 13);
        for (const x of [a, b, c3, d]) await ok(w.submit(x));
        await w.advance(1000);
        await press.setOutsideRequired(true); await press.setOutside([]);
        await w.advance(6 * HOUR);
        await ok(w.submit(a, { updater: w.issuer.p, revoke: {} }));
        await ok(w.submit(b, { updater: w.moderator.p, revoke: {} }));
        await ok(w.submit(c3, { revoke: {} }));
        expect(real(await w.submit(d, { updater: w.moderator.p, revoke: { at: w.now - 6 * HOUR } }))).toBe('BACKDATE_NOT_ALLOWED');
        expect(real(await w.submit(d, { updater: w.moderator.p, revoke: { at: w.now + 10 * 60_000 } }))).toBe('REVOCATION_DATE_IN_FUTURE');
        expect(real(await w.submit(w.member('E', 14)))).toBe('CLOCK_UNVERIFIED');
        expect(JSON.stringify(await press.getAlarms())).toContain('clock_unverified_clamped');
      });
    });

    describe('S4 (code review 4): a restart with the backup down holds ordinary writes and lets trust-reducing ones through', () => {
      it('after the startup check has passed once, a held press still takes a freeze and a revocation, refuses an ordinary write and a new card, and serves reads; one that never passed stays closed', async () => {
        const a = w.member('A', 10), b = w.member('B', 11), c3 = w.member('C', 12); for (const x of [a, b, c3]) await ok(w.submit(x));
        await w.advance(1000);
        await press.setStartupHold(true, true);
        expect(real(await w.submit(w.member('N', 14)))).toBe('PRESS_NOT_CONFIGURED');
        expect(real(await w.submit(a, { updater: w.issuer.p, fields: { name: 'edited' }, authors: { name: w.issuer.p.card } }))).toBe('PRESS_NOT_CONFIGURED');
        await ok(press.revocationOrder(w.freezeOrder(b, w.issuer)));
        await ok(w.submit(c3, { updater: w.issuer.p, revoke: {} }));
        expect((await press.getStatus({ cards: [{ card: a.p.card }] })).ok).toBe(true);
        await press.setStartupHold(true, false);
        expect(real(await press.revocationOrder(w.freezeOrder(a, w.issuer)))).toBe('PRESS_NOT_CONFIGURED');
        await press.setStartupHold(false, false);
      });
    });

    describe('C9 (code review 2): a restore does not open without the holder head, and the holder link sends it', () => {
      it('a freeze made while the off-site store is down reaches the holder through the shipper; a restore without the head is closed, with it the lost freeze is caught', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
        const off = new MemoryOffsite(), backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        await w.advance(61_000); await press.tick();
        const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
        const holder = new IndependentHolder(NET, undefined, () => w.now); const pk = Buffer.from((await press.publicKeys()).cert, 'base64url');
        const link = { send: async (n: never) => holder.recordJournalHead(PRESS_ID, pk, n) };
        const shipper = new Shipper(press as never, backup, link);
        expect(await shipper.ship(w.now)).toBe(true);
        off.down = true;
        await ok(press.revocationOrder(w.freezeOrder(a, w.issuer)));
        expect(await shipper.ship(w.now)).toBe(false);                                 // the copy is old, the holder knows the head
        off.down = false;
        const files = () => [...off.files.entries()] as [string, Uint8Array][];
        const fresh = async () => { const p = await make(); await p.setClock(w.now); return p; };
        const none = await (await fresh()).restoreFromFiles(files(), hexOf(KEY), cp);
        expect([none.closed, none.reason]).toEqual([true, 'HOLDER_HEAD_REQUIRED']);
        const lost = await (await fresh()).restoreFromFiles(files(), hexOf(KEY), cp, undefined, holder.journalHead(PRESS_ID));
        expect([lost.closed, lost.reason]).toEqual([true, 'JOURNAL_BEHIND_HOLDER']);
        const alarms = (await press.getAlarms()) as unknown as { kind?: string }[];
        expect(JSON.stringify(alarms)).toContain('backup_failed');
      });
      it('the holder link accepts only an acknowledgement signed by the holder for this head', async () => {
        const holder = new IndependentHolder(NET, undefined, () => w.now); const pk = Buffer.from((await press.publicKeys()).cert, 'base64url');
        const note = await press.journalHeadNote();
        const mk = (ackHead: number, key = holder.key.secretKey) => async () => ({ ok: true, status: 200, arrayBuffer: async () => new ArrayBuffer(0), json: async () => ({ head: ackHead, signature: b64u(signObject(CTX_HEAD_ACK, { net: NET, press: PRESS_ID, head: ackHead }, key)) }) });
        expect(await new HolderLink('https://h.example/', holder.publicKey, NET, mk(note.head) as never).send(note)).toBe(true);
        expect(await new HolderLink('https://h.example/', holder.publicKey, NET, mk(note.head, sigKeygen().secretKey) as never).send(note)).toBe(false);
        expect(await new HolderLink('https://h.example/', holder.publicKey, NET, mk(note.head + 1) as never).send(note)).toBe(false);
        expect(await new HolderLink('https://h.example/', holder.publicKey, NET, (async () => { throw new Error('down'); }) as never).send(note)).toBe(false);
        void pk;
      });
    });

    describe('M11: a restored log longer than the checkpoint must still agree with the checkpoint root', () => {
      it('a different history of the same prefix closes the press', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(61_000); await press.tick();
        const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
        const b = w.member('B', 11); await ok(w.submit(b)); await w.advance(1000);
        const off = new MemoryOffsite(), backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        expect(await backup.ship(w.now)).toBe(true);
        const files = () => [...off.files.entries()] as [string, Uint8Array][];
        const fresh = async () => { const p = await make(); await p.setClock(w.now); return p; };
        const good = await (await fresh()).restoreFromFiles(files(), hexOf(KEY), cp, undefined, (await press.journalHeadNote()).head);
        expect(good.treeSize).toBeGreaterThan(cp.tree_size); expect(good.closed).toBe(false);
        const bad = await (await fresh()).restoreFromFiles(files(), hexOf(KEY), { ...cp, root: cp.root.replace(/^./, (x) => (x === '0' ? '1' : '0')) }, undefined, (await press.journalHeadNote()).head);
        expect([bad.closed, bad.reason]).toEqual([true, 'ROOT_DIFFERS_FROM_CHECKPOINT']);
      });
    });

    describe('L4: no two cards share a key', () => {
      it('a second card made from the same keys is refused', async () => {
        const a = w.member('A', 77); await ok(w.submit(a)); await w.advance(1000);
        const b = w.member('B', 78, undefined, { share: a.p });      // a different card (own scid) with A's recovery key
        expect(real(await w.submit(b))).toBe('KEY_SHARED');
        expect(await ok(w.submit(w.member('C', 78)))).toBeTruthy();
      });
    });

    describe('C5: a network address is not kept in the store, the journal or the backup', () => {
      it('status calls with a known address leave no trace of it, add no journal rows, and are still limited', async () => {
        const ADDR = '203.0.113.77';
        await press.setLimits({ status_per_addr_per_hour: 3 });
        const before = (await press.exportJournal()).head;
        const codes: string[] = [];
        for (let i = 0; i < 5; i++) codes.push(((await press.getStatus({ cards: [], client: ADDR })) as { ok: boolean; code?: string }).code ?? 'OK');
        expect(codes).toEqual(['OK', 'OK', 'OK', 'RATE_LIMITED', 'RATE_LIMITED']);          // the limit still works
        expect((await press.exportJournal()).head).toBe(before);                              // nothing journaled, so nothing in the backup
        const dump = JSON.stringify([await press.rawList(''), (await press.exportJournal()).rows]);
        expect(dump).not.toContain(ADDR);
        // a second address is counted on its own
        expect(((await press.getStatus({ cards: [], client: '203.0.113.78' })) as { ok: boolean }).ok).toBe(true);
        // an hour later the counter is gone
        await w.advance(2 * HOUR); await press.tick();
        expect(JSON.stringify(await press.rawList('lim/addr/'))).toBe('[]');
      });
      it('the fetch-proof nonces are not journaled either, and replay is still refused', async () => {
        const m = w.member('A', 10); await ok(w.submit(m));
        const before = (await press.exportJournal()).head;
        const proof = w.fetchProof(m, 'blob');
        await ok(press.getBlob({ card: m.p.card, proof }));
        expect(((await press.getBlob({ card: m.p.card, proof })) as { ok: boolean; code?: string }).ok).toBe(false);
        expect((await press.exportJournal()).head).toBe(before);
      });
    });

    describe('M1 (provisional owner-delegate decision 1): a DID log is read with a proof or with the DID itself, never by card id alone', () => {
      it('the card id from the public log gives nothing; the DID or a fetch proof does', async () => {
        const m = w.member('A', 10); await ok(w.submit(m));
        const other = w.member('B', 11); await ok(w.submit(other));
        expect(await press.getDidLog({ card: m.p.card } as never)).toBeNull();                                     // a scan of /v1/log
        expect(await press.getDidLog({ card: m.p.card, scid: other.p.scid } as never)).toBeNull();                 // another DID
        expect(await press.getDidLog({ card: m.p.card, proof: w.fetchProof(other, 'status') } as never)).toBeNull(); // another card's proof
        expect((await press.getDidLog({ card: m.p.card, scid: m.p.scid } as never))!.length).toBe(1);
        expect((await press.getDidLog({ card: m.p.card, proof: w.fetchProof(m, 'status') } as never))!.length).toBe(1);
      });
    });

    describe('M3: a card used as an issuer can be revoked by its own recovery key, without backdating', () => {
      it('the daily key is refused, the recovery key is accepted, a backdated recovery revocation is not', async () => {
        const sub = await subIssuer(); const m = memberOf(sub, 'Member'); await ok(w.submit(m)); await w.advance(1000);
        expect(real(await w.submit(sub, { revoke: {} }))).toBe('SELF_REVOCATION_NOT_ALLOWED');                    // daily key of an issuing card
        expect(real(await w.recover(sub, { revoke: { at: w.now - 3 * HOUR } }))).toBe('BACKDATE_NOT_ALLOWED');     // recovery key may not backdate
        await w.advance(1000);
        expect(real(await w.recover(sub, { revoke: {} }))).toBe('OK');
      });
    });

    describe('M4: a governance record is witnessed late, and counts only from its active time', () => {
      it('a stranger posting a record first does not block the witnessed copy; the press names the new record only when it is active', async () => {
        const holder = new IndependentHolder(NET, undefined, () => w.now);
        const k = await press.publicKeys(); const pk = { cert: unb64u(k.cert), attest: unb64u(k.attest) };
        const g = genesis({ presses: [pressEntry(PRESS_ID, pk)], holderPk: holder.publicKey, days: 90 });
        await press.setGenesis(g);
        const k2 = { cert: sigKeygen(), attest: sigKeygen() };
        const r2 = nextRecord(g, { presses: [pressEntry(PRESS_ID, pk), pressEntry('press-two', { cert: k2.cert.publicKey, attest: k2.attest.publicKey })], f: 0, not_before: iso(w.now + 20 * DAY), expires_at: iso(w.now + 100 * DAY) });
        const m = w.member('A', 10); expect((await ok(w.submit(m))).certificate.gov_version).toBe(1);
        // a stranger posts the record first, with no witness; a forged witness (another key) is not kept either
        expect((await ok(press.adoptRecord({ record: r2, witness: [] }))).version).toBe(2);
        const bogus = new IndependentHolder(NET, undefined, () => w.now).witnessRecord(r2);
        expect(real(await press.adoptRecord({ record: r2, witness: [bogus] }))).toBe('GOV_VERSION_KNOWN');
        expect(((await ok(press.getGovernance())).chain[1] as { witness: unknown[] }).witness.length).toBe(0);
        // the witnessed copy is added to the one we have
        const good = holder.witnessRecord(r2);
        expect((await ok(press.adoptRecord({ record: r2, witness: [good] }))).version).toBe(2);
        expect(((await ok(press.getGovernance())).chain[1] as { witness: unknown[] }).witness.length).toBe(1);
        // the record adds a press: until its active time (not_before, 20 days away) certificates keep naming version 1
        await w.advance(1000);
        expect((await ok(w.submit(m, { fields: { name: 'B' }, authors: { name: m.p.card } }))).certificate.gov_version).toBe(1);
        expect((await ok(press.getGovernance())).adopted).toBe(1);
        await w.advance(21 * DAY); await press.setClock(w.now);
        const cp = ((await press.tick()) as { checkpoint: Checkpoint | null }).checkpoint;      // the holder keeps counter-signing
        if (cp) { const r = holder.submit(PRESS_ID, pk.cert, cp, (await press.getPublicLog()).map(leafHashOf)); if (r.ok) await ok(press.acceptWitness(r.witness)); }
        expect((await ok(w.submit(m, { fields: { name: 'C' }, authors: { name: m.p.card } }))).certificate.gov_version).toBe(2);
      });
    });

    describe('M8 and L3: the gateway has its own allowance; the header limit per address is enforced', () => {
      it('behind a gateway one caller cannot use up the limit of every other caller', async () => {
        const GW = '198.51.100.1';
        await press.setLimits({ status_per_addr_per_hour: 3, gateway_multiplier: 10 }); await press.setGateways([GW]);
        const call = async (client: string) => ((await press.getStatus({ cards: [], client })) as { ok: boolean; code?: string }).code ?? 'OK';
        const stranger: string[] = []; for (let i = 0; i < 5; i++) stranger.push(await call('203.0.113.9'));
        expect(stranger).toEqual(['OK', 'OK', 'OK', 'RATE_LIMITED', 'RATE_LIMITED']);             // an ordinary address is limited as before
        const gw: string[] = []; for (let i = 0; i < 31; i++) gw.push(await call(GW));
        expect(gw.slice(0, 30).every((x) => x === 'OK')).toBe(true);                                // the gateway has ten times the allowance
        expect(gw[30]).toBe('RATE_LIMITED');                                                        // and it is not unlimited
      });
      it('L3: refused header requests from one address are limited, not only counted', async () => {
        const m = w.member('A', 10); await ok(w.submit(m));
        await press.setLimits({ header_per_addr_per_hour: 3 });
        const stranger = w.member('S', 11);
        const codes: string[] = [];
        for (let i = 0; i < 5; i++) codes.push(((await press.getHeader({ card: m.p.card, challenge: w.challenge(stranger.p, m.p.card), client: '203.0.113.50' })) as { code?: string; ok: boolean }).code ?? 'OK');
        expect(codes.slice(0, 3)).toEqual(['REFUSED', 'REFUSED', 'REFUSED']);
        expect(codes.slice(3)).toEqual(['RATE_LIMITED', 'RATE_LIMITED']);
      });
    });

    describe('M9: sealing key 1 is random, not derived from a permanent seed', () => {
      it('two presses built from the same seeds publish different first sealing keys; the public keys no longer carry a seed-derived one', async () => {
        const a = (await ok(press.getSealingKeys())).set.keys[0]!.key;
        const other = await make();
        const b = (await ok(other.getSealingKeys())).set.keys[0]!.key;
        expect(a).not.toBe(b);
        expect(Object.keys(await press.publicKeys()).sort()).toEqual(['attest', 'cert', 'net', 'press']);
      });
    });
  });
}

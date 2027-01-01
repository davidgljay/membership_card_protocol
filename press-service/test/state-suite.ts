// SPDX-License-Identifier: Apache-2.0
// The press state redesign (security-review-code-5, section 5; fix log "Press state redesign"). One stored state, one class table, one time rule.
// The first test is GENERATED from the table (src/state.ts, OP_CLASS): every operation in every state. The property-style tests run every kind of outside source
// (silent, false, split, honest) against every signer and date, and check what may never happen: a source that blocks a revocation, or one that allows backdating.
// Runs on the Node and the Durable Object adapter.
import { describe, it, expect, beforeEach } from 'vitest';
import { randomBytes, sigKeygen, unb64u, type Checkpoint } from '../../press-core/src/index.js';
import { NET, PRESS_ID, SEEDS, T0, World, type CardCtx, type Press } from './world.js';
import { OP_CLASS, SHIP_FRESH_MS, type OpName, type PressState } from '../src/state.js';
import { Backup, MemoryOffsite, backupKeyFrom } from '../src/backup.js';
import { Shipper } from '../src/production.js';
import { iso } from '../src/util.js';
import { operatorCommand } from './operator.js';

const MIN = 60_000, HOUR = 3_600_000;
const code = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : (r as { code: string }).code);
const real = (r: unknown) => ((r as { ok: boolean }).ok ? 'OK' : String((r as { debug_real?: string }).debug_real ?? (r as { code: string }).code).split(':')[0]);
const KEY = backupKeyFrom(randomBytes(32));
const certSecret = sigKeygen(Uint8Array.from(Buffer.from(SEEDS.PRESS_CERT_SEED, 'hex'))).secretKey;
const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

/** the press method each operation of the table is reached by, with arguments that pass no check but the gate */
const METHOD_OF: Partial<Record<OpName, [string, unknown[]]>> = {
  revocation_order: ['revocationOrder', [{}]], freeze_cancel: ['freezeCancel', [{}]], recovery_hold: ['recoveryHold', [{}]],
  deletion_order: ['deletionOrder', [{ order: {} }]], envelope_deletion_order: ['envelopeDeletionOrder', [{ order: {} }]],
  deregister_subcard: ['deregisterSubcard', [{}]], delete_offer_packages: ['deleteOfferPackages', [{}]], adopt_app_list: ['adoptAppList', [{}]],
  adopt_record: ['adoptRecord', [{}]], accept_witness: ['acceptWitness', [{}]], begin_takeover: ['beginTakeover', [{}]], recertify: ['recertify', [{}]],
  accept_recertified_list: ['acceptRecertifiedList', [{}]], apply_gap: ['applyGap', [{}, [], {}]], tick: ['tick', []],
  publish_offer: ['publishOffer', [{}]], update_offer: ['updateOffer', [{}]], register_subcard: ['registerSubcard', [{}]], ack_issued: ['ackIssued', [{}]], receive_report: ['receiveReport', [{}]],
  get_status: ['getStatus', [{ cards: [] }]], get_blob: ['getBlob', [{}]], get_deletion_order: ['getDeletionOrder', [{}]], get_header: ['getHeader', [{}]],
  get_key_notices: ['getKeyNotices', [{}]], get_issued_index: ['getIssuedIndex', [{}]], get_sealing_keys: ['getSealingKeys', []], get_app_list: ['getAppList', []],
  get_sub_head: ['getSubHead', ['0'.repeat(64)]], get_governance: ['getGovernance', []], get_offer: ['getOffer', [{}]], get_offer_header: ['getOfferHeader', [{}]],
};
// `update`, `claim_offer` and `get_did_log` are classified by their content or answer with null: they have their own tests below
const BY_CONTENT = new Set<OpName>(['update', 'update.revocation', 'update.recovery', 'update.date_correction', 'claim_offer', 'get_did_log']);

export function defineStateSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    const call = async (p: Press, op: OpName) => {
      const [m, args] = METHOD_OF[op]!;
      try { return code(await (p as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>)[m]!(...args)); } catch { return 'THREW_PAST_THE_GATE'; }   // a thrown error is a request that got past the gate
    };
    const fresh = async (state: PressState) => {
      const p = await make(); await p.setClock(T0);
      if (state !== 'CLOSED') await ok(p.init(operatorCommand('init', NET, PRESS_ID, T0)));
      if (state === 'OPEN') expect(await p.assess()).toBe('OPEN');
      expect((await p.getState()).state).toBe(state);
      return p;
    };
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });

    // ---- one table: every state, every operation -------------------------------------------------------------------------
    describe('the class table, generated: every operation in every state', () => {
      const ops = (Object.keys(OP_CLASS) as OpName[]).filter((o) => !BY_CONTENT.has(o));
      it('the table has a way to reach every operation it lists, and no more', () => { for (const o of ops) expect(METHOD_OF[o], o).toBeTruthy(); });
      it('CLOSED: every operation answers PRESS_CLOSED and the empty store stays empty', async () => {
        const p = await fresh('CLOSED');
        for (const o of ops) expect(await call(p, o), o).toBe(o === 'apply_gap' ? 'OPERATOR_COMMAND_INVALID' : 'PRESS_CLOSED');
        expect(await p.rawList('')).toEqual([]);
      });
      it('DEGRADED: ordinary operations answer PRESS_DEGRADED; protective operations and reads pass the gate', async () => {
        const p = await fresh('DEGRADED');
        for (const o of ops) {
          const got = await call(p, o);
          if (OP_CLASS[o] === 'ordinary') expect(got, o).toBe('PRESS_DEGRADED');
          else { expect(got, o).not.toBe('PRESS_DEGRADED'); expect(got, o).not.toBe('PRESS_CLOSED'); }
        }
      });
      it('OPEN: nothing is refused by the gate', async () => {
        const p = await fresh('OPEN');
        for (const o of ops) { const got = await call(p, o); expect(got, o).not.toBe('PRESS_DEGRADED'); expect(got, o).not.toBe('PRESS_CLOSED'); }
      });
      it('an update is classified by what it carries: a new card and an edit wait for OPEN; a revocation and a recovery go through while DEGRADED', async () => {
        const a = w.member('A', 10), b = w.member('B', 11), c3 = w.member('C', 12); for (const x of [a, b, c3]) await ok(w.submit(x));
        await w.advance(1000);
        await press.setOutside([w.now + 10 * MIN]);               // one source far off: DEGRADED
        expect((await press.getState()).state).toBe('DEGRADED');
        expect(code(await w.submit(w.member('N', 14)))).toBe('PRESS_DEGRADED');
        expect(code(await w.submit(a, { updater: w.issuer.p, fields: { name: 'edited' }, authors: { name: w.issuer.p.card } }))).toBe('PRESS_DEGRADED');
        // an edit together with a routine key change is an ordinary write too (round 5, S4)
        expect(code(await w.rotateKeys(a))).toBe('PRESS_DEGRADED');
        await ok(press.revocationOrder(w.freezeOrder(b, w.issuer)));
        await ok(w.submit(c3, { updater: w.issuer.p, revoke: {} }));
        expect((await press.getStatus({ cards: [{ card: a.p.card }] })).ok).toBe(true);
        await ok(press.recoveryHold(w.hold(a)));                  // a recovery hold stops a thief for 10 minutes
      });
    });

    // ---- the empty store ----------------------------------------------------------------------------------------------------
    describe('an empty store is CLOSED; only the operator\'s signed init leaves it, once', () => {
      it('nothing a requester sends changes it, and it writes nothing', async () => {
        const p = await fresh('CLOSED');
        expect(await p.pressState()).toBe('CLOSED'); expect(await p.assess()).toBe('CLOSED');
        expect(await p.rawList('')).toEqual([]);
      });
      it('a command signed by another key, for another press, of another kind, or stale is refused; the right one works; a second init does not', async () => {
        const p = await make(); await p.setClock(T0);
        const bad: [string, unknown][] = [
          ['no command', null], ['another key', operatorCommand('init', NET, PRESS_ID, T0, sigKeygen().secretKey)], ['another press', operatorCommand('init', NET, 'other', T0)],
          ['another net', operatorCommand('init', 'other-net', PRESS_ID, T0)], ['a restore command', operatorCommand('restore', NET, PRESS_ID, T0)],
          ['a stale command', operatorCommand('init', NET, PRESS_ID, T0 - 10 * MIN)], ['a command from the future', operatorCommand('init', NET, PRESS_ID, T0 + 10 * MIN)],
        ];
        for (const [label, cmd] of bad) { expect(code(await p.init(cmd)), label).toMatch(/^OPERATOR_/); expect(await p.rawList(''), label).toEqual([]); expect(await p.pressState()).toBe('CLOSED'); }
        const first = await p.init(operatorCommand('init', NET, PRESS_ID, T0)); expect(first.ok).toBe(true);
        expect(await p.pressState()).toBe('DEGRADED');           // init does not open the press; the health test does
        expect(code(await p.init(operatorCommand('init', NET, PRESS_ID, T0)))).toBe('NOT_EMPTY');
        expect(await p.assess()).toBe('OPEN');
      });
      it('a press with data is not initialised again, and a wiped store is empty and CLOSED again', async () => {
        expect(code(await press.init(operatorCommand('init', NET, PRESS_ID, w.now)))).toBe('NOT_EMPTY');
        await press.wipe();
        expect(await press.pressState()).toBe('CLOSED');
        expect(code(await press.getStatus({ cards: [] }))).toBe('PRESS_CLOSED');
        expect(await press.rawList('')).toEqual([]);
      });
    });

    // ---- the health test ----------------------------------------------------------------------------------------------------
    describe('the health test: sources agree AND a shipment with the holder succeeded within the last few minutes', () => {
      it('OPEN needs both; either one missing is DEGRADED; the state is stored', async () => {
        await press.setShipOk(true); expect((await press.getState()).state).toBe('OPEN');
        await press.setOutside([w.now + 6 * MIN]); expect(await press.pressState()).toBe('DEGRADED');
        expect(((await press.rawGet('meta/state')) as { state: string }).state).toBe('DEGRADED');
        await press.setOutside([w.now]); expect(await press.pressState()).toBe('OPEN');
        await press.setShipOk(false); expect((await press.getState())).toMatchObject({ state: 'DEGRADED', reason: 'no_shipment' });
        await press.setShipOk(true); expect(await press.pressState()).toBe('OPEN');
      });
      it('a shipment older than the window no longer counts; a fresh one does', async () => {
        await press.setShipOk(true); expect(await press.pressState()).toBe('OPEN');
        await w.advance(SHIP_FRESH_MS - 1000); expect(await press.pressState()).toBe('OPEN');
        await w.advance(2000); expect(await press.pressState()).toBe('DEGRADED');
        expect(code(await w.submit(w.member('N', 14)))).toBe('PRESS_DEGRADED');
        await press.setShipOk(true); expect(await press.pressState()).toBe('OPEN');
        await ok(w.submit(w.member('N', 14)));
      });
      it('4 minutes of difference is inside the rule, 6 is not; the median of three outvotes one false source', async () => {
        await press.setOutside([w.now + 4 * MIN]); expect(await press.pressState()).toBe('OPEN');
        await press.setOutside([w.now + 6 * MIN]); expect(await press.pressState()).toBe('DEGRADED');
        await press.setOutside([w.now + 3 * HOUR, w.now, w.now + 1000]); expect(await press.pressState()).toBe('OPEN');
        await press.setOutside([w.now + 3 * HOUR, w.now - 3 * HOUR, w.now]); expect(await press.pressState()).toBe('OPEN');   // the median is the honest one
        await press.setOutside([w.now + 3 * HOUR, w.now + 3 * HOUR, w.now]); expect(await press.pressState()).toBe('DEGRADED');
      });
      it('a press that requires its sources treats silence as DEGRADED, not as a closed press', async () => {
        await press.setOutsideRequired(true); await press.setOutside([]);
        expect(await press.pressState()).toBe('DEGRADED');
        expect(code(await press.getStatus({ cards: [] }))).toBe('OK');
        await press.setOutside([w.now]); expect(await press.pressState()).toBe('OPEN');
      });
    });

    // ---- one time rule ------------------------------------------------------------------------------------------------------
    describe('one time rule: dates are checked against the press clock; outside sources only decide OPEN or DEGRADED', () => {
      it('while DEGRADED a revocation must be dated now, within 30 seconds, whoever signs it; nobody backdates; a refusal returns the press time', async () => {
        const ms = [w.member('A', 10), w.member('B', 11), w.member('C', 12), w.member('D', 13), w.member('E', 14), w.member('F', 15)]; for (const x of ms) await ok(w.submit(x));
        await w.advance(MIN);
        await press.setOutside([w.now + 10 * MIN]);
        const dated = async (m: CardCtx, who: Person_, at: number) => (await w.submit(m, { updater: who, revoke: { at } })) as { ok: boolean; code: string; press_time?: string; debug_real?: string };
        const back = await dated(ms[0]!, w.moderator.p, w.now - 6 * HOUR); expect(real(back)).toBe('BACKDATE_NOT_ALLOWED'); expect(back.press_time).toBe(iso(w.now));
        expect(real(await dated(ms[0]!, w.issuer.p, w.now - 2 * HOUR))).toBe('BACKDATE_NOT_ALLOWED');                // not even the issuer
        expect(real(await dated(ms[0]!, w.moderator.p, w.now - 31_000))).toBe('BACKDATE_NOT_ALLOWED');
        const fut = await dated(ms[0]!, w.moderator.p, w.now + 31_000); expect(real(fut)).toBe('REVOCATION_DATE_IN_FUTURE'); expect(fut.press_time).toBe(iso(w.now));
        // the wallet retries with the press time and succeeds
        await ok(w.submit(ms[0]!, { updater: w.moderator.p, revoke: { at: Date.parse(back.press_time!) } }));
        await ok(w.submit(ms[1]!, { updater: w.issuer.p, revoke: { at: w.now - 29_000 } }));
        await ok(w.submit(ms[2]!, { updater: w.moderator.p, revoke: { at: w.now + 29_000 } }));
        await ok(w.submit(ms[3]!, { revoke: {} }));                                                                    // the holder, dated now
      });
      it('while OPEN the existing rule stands: the date-setting party may backdate within the life of the card', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(6 * HOUR);
        expect(real(await w.submit(a, { updater: w.issuer.p, revoke: { at: w.now - 2 * HOUR } }))).toBe('OK');
      });
      it('a press clock that is really wrong delays a revocation by one retry; it does not block it', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
        await press.setOutside([w.now + 1 * HOUR]);                                                                    // the press clock is the odd one out, as far as the sources say
        const wrong = (await w.submit(a, { updater: w.issuer.p, revoke: { at: w.now + 1 * HOUR } })) as { press_time?: string };
        expect(real(wrong)).toBe('REVOCATION_DATE_IN_FUTURE');
        await ok(w.submit(a, { updater: w.issuer.p, revoke: { at: Date.parse(wrong.press_time!) } }));
      });
      it('round 6 (vacuous test): with a card 6 hours old, a date 2 hours back is refused while DEGRADED by the no-backdating rule itself, for the issuer, the moderator and the holder', async () => {
        const ms = [w.member('A', 10), w.member('B', 11), w.member('C', 12), w.member('D', 13)]; for (const x of ms) await ok(w.submit(x));
        await w.advance(6 * HOUR);                                              // the cards are 6 hours old: a date 2 hours back lies AFTER the card's first certificate
        await press.setOutside([w.now + 10 * MIN]); expect(await press.pressState()).toBe('DEGRADED');
        expect(real(await w.submit(ms[0]!, { updater: w.issuer.p, revoke: { at: w.now - 2 * HOUR } }))).toBe('BACKDATE_NOT_ALLOWED');
        expect(real(await w.submit(ms[1]!, { updater: w.moderator.p, revoke: { at: w.now - 2 * HOUR } }))).toBe('BACKDATE_NOT_ALLOWED');
        expect(real(await w.submit(ms[2]!, { revoke: { at: w.now - 2 * HOUR } }))).toBe('BACKDATE_NOT_ALLOWED');
        await press.setOutside([w.now]); expect(await press.pressState()).toBe('OPEN');
        expect(real(await w.submit(ms[3]!, { updater: w.issuer.p, revoke: { at: w.now - 2 * HOUR } }))).toBe('OK');   // while OPEN the same date is allowed
      });
      it('round 6 (G5): a press clock AHEAD of the wallet is refused with the press time on every date refusal, and one retry works (update, freeze, hold)', async () => {
        const ms = [w.member('A', 10), w.member('B', 11), w.member('C', 12), w.member('D', 13)]; for (const x of ms) await ok(w.submit(x));
        await w.advance(1000); const wallet = w.now;
        for (const ahead of [6 * MIN, HOUR]) {
          await press.setClock(wallet + ahead); await press.setOutside([wallet]);               // honest sources and wallet; the press clock is the odd one out
          expect((await press.getState()).state).toBe('DEGRADED');
          const c = ms[ahead === HOUR ? 0 : 1]!;
          const r1 = (await w.submit(c, { updater: w.issuer.p, revoke: {} })) as { press_time?: string };
          expect(real(r1), 'update ' + ahead).toBe('UPDATE_EXPIRED'); expect(r1.press_time, 'update ' + ahead).toBe(iso(wallet + ahead));
          if (ahead === HOUR) {
            const fr = (await press.revocationOrder(w.freezeOrder(ms[2]!, w.issuer))) as { press_time?: string };
            expect(real(fr)).toBe('ORDER_EXPIRED'); expect(fr.press_time).toBe(iso(wallet + ahead));
            const hr = (await press.recoveryHold(w.hold(ms[3]!))) as { press_time?: string };
            expect(real(hr)).toBe('ORDER_EXPIRED'); expect(hr.press_time).toBe(iso(wallet + ahead));
          }
          // the retry with the press time works
          const pt = Date.parse(r1.press_time!);
          await ok(w.submit(c, { updater: w.issuer.p, revoke: { at: pt }, time: pt }));
          if (ahead === HOUR) { await ok(press.revocationOrder(w.freezeOrder(ms[2]!, w.issuer, { at: pt }))); await ok(press.recoveryHold(w.hold(ms[3]!, { at: pt }))); }
        }
      });
      it('round 6 (G4): while DEGRADED the certificate time is the press time, never an older certified time; the stored time moves only while OPEN', async () => {
        const a = w.member('A', 10), b = w.member('B', 11); await ok(w.submit(a)); await ok(w.submit(b)); await w.advance(1000);
        const last = (await press.rawGet('meta/last_time')) as number;
        await press.setOutside([w.now + 10 * MIN]); await w.advance(2 * MIN);
        const r = await ok(w.submit(a, { updater: w.issuer.p, revoke: {} }));
        expect(Date.parse(r.certificate.time)).toBeGreaterThanOrEqual(w.now - 1000); expect((await press.rawGet('meta/last_time')) as number).toBe(last);
        await press.setOutside([]); await press.setOutside([w.now]);
        const r2 = await ok(w.submit(b, { updater: w.issuer.p, revoke: {} })); expect(Date.parse(r2.certificate.time)).toBeGreaterThanOrEqual(w.now - 1000);
        expect((await press.rawGet('meta/last_time')) as number).toBeGreaterThan(last);
      });
      it('a change of the date of a revocation waits for OPEN', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(HOUR);
        await ok(w.submit(a, { updater: w.issuer.p, revoke: {} })); await w.advance(1000);
        const rr = w.issuer.p.recovery.signing, ref = w.issuer.p.log[w.issuer.p.log.length - 1]!.versionId;
        const fix = (at: number) => w.submit(a, { updater: w.issuer.p, keepRevoked: true, revokedAt: at, recoverySigner: rr.publicKey, signSecret: rr.secretKey, updaterKeyRef: ref });
        await press.setOutside([w.now + 10 * MIN]);
        expect(code(await fix(w.now - 30 * MIN))).toBe('PRESS_DEGRADED');
        await press.setOutside([w.now]);
        expect(real(await fix(w.now - 30 * MIN))).toBe('OK');
      });
    });

    // ---- properties ---------------------------------------------------------------------------------------------------------
    describe('properties: no outside source, true or false, silent or loud, can block a revocation or allow backdating', () => {
      type Src = (now: number) => number[];
      const scenarios: [string, Src, { required?: boolean }][] = [
        ['honest', (n) => [n, n + 1000, n - 1000], {}], ['silent', () => [], { required: true }], ['one far ahead', (n) => [n + 10 * MIN], {}], ['one far behind', (n) => [n - 3 * HOUR], {}],
        ['two disagree', (n) => [n - 3 * HOUR, n + 3 * HOUR], {}], ['one false of three', (n) => [n, n, n + 5 * 24 * HOUR], {}], ['all false', (n) => [n + 2 * HOUR, n + 2 * HOUR + 1000, n + 2 * HOUR], {}],
        ['a source that says the year 2100', () => [4_102_444_800_000], {}], ['a source that says 1970', () => [0], {}],
      ];
      it('a revocation dated now is accepted for every source, every signer, in every state; a date more than 30 seconds off is refused whenever the press is not OPEN', async () => {
        const cards: CardCtx[] = []; for (let i = 0; i < scenarios.length * 5; i++) { const c = w.member('P' + i, 100 + i); await ok(w.submit(c)); cards.push(c); }
        await w.advance(1000);
        let k = 0;
        for (const [label, src, o] of scenarios) {
          await press.setOutsideRequired(!!o.required); await press.setOutside(src(w.now));
          const state = await press.pressState();
          const [c1, c2, c3, c4, c5] = [cards[k++]!, cards[k++]!, cards[k++]!, cards[k++]!, cards[k++]!];
          // dates that are not now: refused in every state but OPEN; never accepted while DEGRADED, whoever the source says is wrong
          if (state !== 'OPEN') {
            for (const at of [w.now - 31_000, w.now - 2 * HOUR, w.now - 20 * 24 * HOUR]) expect(real(await w.submit(c1, { updater: w.moderator.p, revoke: { at } })), `${label} moderator ${at - w.now}`).toBe('BACKDATE_NOT_ALLOWED');
            expect(real(await w.submit(c1, { updater: w.issuer.p, revoke: { at: w.now - 2 * HOUR } })), `${label} issuer`).toBe('BACKDATE_NOT_ALLOWED');
            expect(real(await w.submit(c1, { updater: w.moderator.p, revoke: { at: w.now + 31_000 } })), `${label} future`).toBe('REVOCATION_DATE_IN_FUTURE');
          }
          // dated now: always accepted, by the issuer, the moderator and the holder
          expect(real(await w.submit(c2, { updater: w.issuer.p, revoke: {} })), `${label} issuer`).toBe('OK');
          expect(real(await w.submit(c3, { updater: w.moderator.p, revoke: {} })), `${label} moderator`).toBe('OK');
          expect(real(await w.submit(c4, { revoke: {} })), `${label} holder`).toBe('OK');
          // a freeze is never blocked either
          expect(code(await press.revocationOrder(w.freezeOrder(c5, w.issuer))), `${label} freeze`).toBe('OK');
          // and the sources decided only the state
          expect(state, label).toBe(label === 'honest' || label === 'one false of three' ? 'OPEN' : 'DEGRADED');
        }
      });
      it('a false source cannot make the certificate time run ahead: the stored time does not move while DEGRADED, and the certificate is the press time', async () => {
        const a = w.member('A', 10), b = w.member('B', 11); await ok(w.submit(a)); await ok(w.submit(b)); await w.advance(1000);
        const last = (await press.rawGet('meta/last_time')) as number;
        await press.setOutside([w.now + 5 * 24 * HOUR]);
        const r = await ok(w.submit(a, { updater: w.issuer.p, revoke: {} }));
        expect(Date.parse(r.certificate.time)).toBeGreaterThanOrEqual(last); expect(Date.parse(r.certificate.time)).toBeLessThan(w.now + HOUR);
        expect((await press.rawGet('meta/last_time')) as number).toBe(last);
        await press.setOutside([w.now]);
        expect(await press.pressState()).toBe('OPEN');
        expect(Date.parse((await ok(w.submit(b, { updater: w.issuer.p, revoke: {} }))).certificate.time)).toBeLessThan(w.now + HOUR);
      });
    });

    // ---- the empty store never writes to the off-site copy ----------------------------------------------------------------
    describe('an empty store never writes to the off-site copy', () => {
      it('a CLOSED press hands nothing to the holder and writes nothing off-site, whatever calls the shipper', async () => {
        const p = await fresh('CLOSED'); const off = new MemoryOffsite(); let puts = 0, sent = 0;
        const put = off.put.bind(off); off.put = async (n, b) => { puts++; return put(n, b); };
        const backup = new Backup(p as never, off, KEY, NET, PRESS_ID, certSecret);
        expect(await backup.ship(T0)).toBe(false);
        const shipper = new Shipper(p as never, backup, { send: async () => { sent++; return true; } });
        expect(await shipper.ship(T0)).toBe(false);
        expect([puts, sent, off.files.size]).toEqual([0, 0, 0]);
        expect(await p.rawList('')).toEqual([]);                     // not even an alarm
      });
      it('a press whose store was lost does not overwrite what the copy holds: the next shipment writes nothing and the copy is byte for byte what it was', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
        const off = new MemoryOffsite(), backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        expect(await backup.ship(w.now)).toBe(true);
        const before = new Map([...off.files.entries()].map(([k, v]) => [k, hexOf(v)]));
        await press.wipe();                                          // the store is lost and the press restarts on an empty one
        expect(await backup.ship(w.now + MIN)).toBe(false);
        expect(new Map([...off.files.entries()].map(([k, v]) => [k, hexOf(v)]))).toEqual(before);
        expect(await press.rawList('')).toEqual([]);
      });
      it('the off-site copy is only added to: no name is ever replaced, and the newest manifest wins', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
        const off = new MemoryOffsite(), backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        expect(await backup.ship(w.now)).toBe(true);
        const first = new Map([...off.files.entries()].map(([k, v]) => [k, hexOf(v)]));
        await ok(w.submit(w.member('B', 11))); await w.advance(1000);
        expect(await backup.ship(w.now)).toBe(true);
        // nothing is overwritten: a file of the first shipment is either byte for byte the same or, for the partial last segment that the second shipment filled up (round 6, G3), replaced under a NEW name and removed
        for (const [k, v] of first) { if (k.startsWith('manifest-')) expect(hexOf(off.files.get(k)!), k).toBe(v); else if (off.files.has(k)) expect(hexOf(off.files.get(k)!), k).toBe(v); }
        expect([...off.files.keys()].filter((k) => k.startsWith('manifest-')).sort()).toEqual(['manifest-0000000001', 'manifest-0000000002']);
        await expect(off.put('manifest-0000000001', new Uint8Array(1))).rejects.toThrow('OFFSITE_EXISTS');
        await expect(off.remove!('manifest-0000000002')).rejects.toThrow('OFFSITE_APPEND_ONLY');
        // the copy a restore reads is the newest manifest
        await w.advance(61_000); await press.tick(); const cp = (await press.getCheckpoints()).at(-1) as Checkpoint;
        expect(await backup.ship(w.now)).toBe(true);
        const second = await make(); await second.setClock(w.now);
        const r = await second.restoreFromFiles([...off.files.entries()] as [string, Uint8Array][], hexOf(KEY), cp, undefined, (await press.journalHeadNote()).head);
        expect(r.closed).toBe(false); expect(r.head).toBe((await press.journalHeadNote()).head);
        expect((await second.getState()).state).toBe('OPEN');
        // restoring again onto a press that holds anything is refused
        const again = await second.restoreFromFiles([...off.files.entries()] as [string, Uint8Array][], hexOf(KEY), cp, undefined, (await press.journalHeadNote()).head) as { closed: boolean; error?: string };
        expect(again.error).toBe('STORE_NOT_EMPTY');
      });
      it('a shipment that fails leaves no replaced file, and a retry after a crash between segment and manifest takes the next number', async () => {
        const a = w.member('A', 10); await ok(w.submit(a)); await w.advance(1000);
        const off = new MemoryOffsite(), backup = new Backup(press as never, off, KEY, NET, PRESS_ID, certSecret);
        // a manifest of an earlier, unrecorded attempt is in the way
        await off.put('manifest-0000000001', new Uint8Array([1]));
        expect(await backup.ship(w.now)).toBe(true);
        expect([...off.files.keys()].filter((k) => k.startsWith('manifest-'))).toEqual(['manifest-0000000001', 'manifest-0000000002']);
        expect(off.files.get('manifest-0000000001')).toEqual(new Uint8Array([1]));
      });
    });

    void unb64u;
  });
}
type Person_ = import('./world.js').Person;

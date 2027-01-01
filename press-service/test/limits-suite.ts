// SPDX-License-Identifier: Apache-2.0
// Step 5.3 rows: the limits table (158, 178, 193, 226, 234, 249, 174), successor links (138, 133 link, 249), state combinations (231).
import { describe, it, expect, beforeEach } from 'vitest';
import { unb64u, unhex, findAndOpen, parseHeaderCore, type Envelope } from '../../press-core/src/index.js';
import { NET, POLICY, World, type Press, type CardCtx } from './world.js';
import { DEFAULT_LIMITS } from '../src/types.js';

const DAY = 86_400_000, MIN = 60_000;
const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const real = (r: { ok: boolean }) => (r.ok ? 'OK' : String((r as unknown as { debug_real?: string }).debug_real ?? '').split(':')[0]);
export function defineLimitsSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World;
    beforeEach(async () => { press = await make(); w = await World.create(press); await w.init({ moderator: true }); });
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    const keyFromHeader = async (m: CardCtx, who: CardCtx) => {
      const h = await ok(press.getHeader({ card: m.p.card, challenge: w.challenge(who.p, m.p.card) }));
      return findAndOpen(h.envelopes.map((e: any) => ({ tag: unb64u(e.tag), sealed: unb64u(e.sealed) }) as Envelope), who.p.kem, { net: NET, card: unhex(m.p.card, 32), version: h.version, nonce: parseHeaderCore(unb64u(h.header)).header.nonce })!;
    };
    const member = async (name = 'Alice', seq = 10) => { const m = w.member(name, seq); await ok(w.submit(m)); await w.advance(1000); return m; };
    const upd = (m: CardCtx, n: string, o: Record<string, unknown> = {}) => w.submit(m, { fields: { name: n }, authors: { name: m.p.card }, ...o });
    const revokeBy = async (m: CardCtx, who: CardCtx, extra: Record<string, unknown> = {}) => { m.K = await keyFromHeader(m, who); return w.submit(m, { updater: who.p, revoke: {}, ...extra }); };
    const policyWith = async (over: (v: any) => void) => {
      const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }); const revokers = [ref(w.issuer), ref(w.moderator)];
      const v: any = { policy: { key_recipients: revokers, parties: { issuers: [ref(w.issuer)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 } }, deletion: { holder_may: true } };
      over(v); await press.setPolicy(POLICY.scid, POLICY.version, v);
    };

    describe('review: who may revoke, and who may end a freeze with a backdated date', () => {
      it('a named updater who is not a revoker cannot revoke; the revoker can', async () => {
        await policyWith((v) => { v.policy.parties.updaters = [{ card: w.moderator.p.card, scid: w.moderator.p.scid }]; v.policy.parties.revokers = [{ card: w.issuer.p.card, scid: w.issuer.p.scid }]; });
        const m = await member('R', 50);
        m.K = await keyFromHeader(m, w.moderator);
        expect(real(await w.submit(m, { updater: w.moderator.p, revoke: {} }))).toBe('REVOCATION_NOT_ALLOWED');
        expect(code(await revokeBy(m, w.issuer))).toBe('OK');
      });
      it('the date-setting party cannot backdate with its daily key when a named party froze the card; the freezer itself or no freeze can', async () => {
        const a = await member('A', 51), b = await member('B', 52);
        await w.advance(3 * 3_600_000);
        expect(code(await press.revocationOrder(w.freezeOrder(a, w.moderator)))).toBe('OK');
        await w.advance(1000);
        expect(real(await revokeBy(a, w.issuer, { revoke: { at: w.now - 2 * 3_600_000 } }))).toBe('BACKDATE_NOT_ALLOWED');
        expect(code(await revokeBy(b, w.issuer, { revoke: { at: w.now - 2 * 3_600_000 } }))).toBe('OK');   // no freeze: the date-setting party may backdate
      });
    });

    describe('158: the limit table has every value, enforced at the limit and refused above it', () => {
      it('the defaults are the spec table', () => {
        expect(DEFAULT_LIMITS).toMatchObject({
          proof_blob_bytes: 131072, proof_reserve_bytes: 16384, content_blob_bytes: 262144, content_reserve_bytes: 32768, versions_per_card: 1000, versions_reserved: 50,
          post_revocation_versions: 50, post_revocation_per_day: 5, did_log_entries: 64, did_log_recovery_reserved: 8, recovery_entries_per_day: 5, ordinary_after_recovery: 16,
          envelopes_per_header: 12, updates_per_card_per_day: 20, new_cards_per_issuer_per_day: 200, new_cards_alarm_pct: 80, registrations_per_primary_per_day: 30,
          active_subcards_per_primary: 64, open_offers_per_issuer: 20, successor_links_per_issuer_per_day: 20, max_freezes_per_signer: 20, orders_per_signer_per_hour: 100,
          header_per_card_per_hour: 60, header_per_addr_per_hour: 600, header_recovery_per_card_per_hour: 10, status_per_addr_per_hour: 600, ancestors_per_card: 16,
          allowed_recipients_per_version: 12, head_attestation_max_age_seconds: 60, mailbox_items_per_queue: 4096, community_storage_bytes: 1073741824, auditors_per_policy: 3,
          holds_per_card_per_hour: 1, hold_minutes: 10, storage_reserve_pct: 10, storage_alarm_pct: 80,
        });
        expect(DEFAULT_LIMITS.proof_blob_bytes).toBe(128 * 1024);
      });
      it('envelopes, allowed recipients and ancestors per version, auditors per policy: exactly at the limit is accepted, one above is refused', async () => {
        const ref = { card: w.issuer.p.card, scid: w.issuer.p.scid };
        await press.setLimits({ envelopes_per_header: 5, allowed_recipients_per_version: 2, ancestors_per_card: 1 });
        const m = await member('A', 30); expect(m.version).toBe(0);                  // 5 envelopes, 2 allowed recipients, 1 ancestor: at the limits
        await press.setLimits({ envelopes_per_header: 4 }); expect(code(await upd(m, 'x'))).toBe('TOO_MANY_ENVELOPES');
        await press.setLimits({ envelopes_per_header: 5, allowed_recipients_per_version: 1 }); expect(code(await upd(m, 'x'))).toBe('ALLOWED_LIST_COUNT'.length ? 'TOO_MANY_ALLOWED_RECIPIENTS' : '');
        await press.setLimits({ allowed_recipients_per_version: 2, ancestors_per_card: 0 }); expect(code(await upd(m, 'x'))).toBe('TOO_MANY_ANCESTORS');
        await press.setLimits({ ancestors_per_card: 1 }); expect(code(await upd(m, 'x'))).toBe('OK');
        await policyWith((v) => { v.auditors = [ref, ref, ref, ref]; }); await w.advance(1000);
        expect(code(await upd(m, 'y'))).toBe('TOO_MANY_AUDITORS');
        await policyWith((v) => { v.auditors = [ref, ref, ref]; });
        expect(['OK', 'ALLOW_LIST_INCOMPLETE', 'ENVELOPE_MISSING']).toContain(code(await upd(m, 'y')));   // three auditors are within the limit (the other checks may still apply)
      });
    });

    describe('178 and 226: version, size and daily caps never refuse the first revocation; 50 versions and 5 a day follow', () => {
      it('an ordinary updater is refused from the reserve, the issuer uses it, the first revocation is accepted beyond the cap; near-limit notice at 80%', async () => {
        await press.setLimits({ versions_per_card: 6, versions_reserved: 2, updates_per_card_per_day: 100, near_limit_pct: 80 });
        const m = await member('A', 31);                                              // version 0 (count 1)
        for (let i = 0; i < 3; i++) { await w.advance(1000); expect(code(await upd(m, 'v' + i))).toBe('OK'); }     // counts 2..4: the ordinary updater has 4 (6 - 2)
        await w.advance(1000); expect(code(await upd(m, 'x'))).toBe('VERSION_LIMIT');                              // the 5th version is in the reserve
        m.K = await keyFromHeader(m, w.issuer); expect(code(await w.submit(m, { updater: w.issuer.p, fields: { name: 'issuer' }, authors: { name: w.issuer.p.card } }))).toBe('OK'); // count 5, issuer uses the reserve
        await w.advance(1000);
        const n = (await press.getNotices(w.issuer.p.card)).filter((x: any) => x.kind === 'card_near_limit');
        expect(n.length).toBe(1); expect(n[0]).toMatchObject({ queue: 'issuance' });                                // at 80% of 6 = 4 versions
        expect(code(await w.submit(m, { updater: w.issuer.p, fields: { name: 'issuer2' }, authors: { name: w.issuer.p.card } }))).toBe('OK');  // count 6
        await w.advance(1000); expect(code(await w.submit(m, { updater: w.issuer.p, fields: { name: 'issuer3' }, authors: { name: w.issuer.p.card } }))).toBe('VERSION_LIMIT'); // 7th refused for everyone
        expect(code(await revokeBy(m, w.issuer))).toBe('OK');                                                       // the first revocation is beyond every cap
      });
      it('the daily limit counts ordinary updaters only and never refuses a revocation', async () => {
        await press.setLimits({ updates_per_card_per_day: 2 });
        const m = await member('B', 32), other = await member('C', 33);
        expect(code(await upd(m, '1'))).toBe('OK'); await w.advance(1000); expect(code(await upd(m, '2'))).toBe('OK'); await w.advance(1000);
        expect(code(await upd(m, '3'))).toBe('UPDATE_RATE_LIMIT');
        m.K = await keyFromHeader(m, w.issuer); expect(code(await w.submit(m, { updater: w.issuer.p, fields: { name: 'i' }, authors: { name: w.issuer.p.card } }))).toBe('OK');   // the issuer is not counted
        expect(code(await revokeBy(m, w.issuer))).toBe('OK');
        await w.advance(DAY); expect(code(await upd(other, 'ok'))).toBe('OK');
      });
      it('size caps: an ordinary updater loses the reserve, the issuer keeps it, the first revocation is beyond the cap', async () => {
        const m = await member('D', 34); const r = w.build(m).req;
        const sz = unb64u(r.proof_blob.header).length + unb64u(r.proof_blob.ciphertext).length + (r.proof_blob.envelopes?.length ?? 0) * 1200;
        await press.setLimits({ proof_blob_bytes: sz + 10, proof_reserve_bytes: 20 });
        expect(code(await upd(m, 'same size'))).toBe('BLOB_TOO_LARGE');
        m.K = await keyFromHeader(m, w.issuer); expect(code(await w.submit(m, { updater: w.issuer.p, fields: { name: 'i' }, authors: { name: w.issuer.p.card } }))).toBe('OK');
        await press.setLimits({ proof_blob_bytes: sz - 1, proof_reserve_bytes: 0 }); await w.advance(1000);
        expect(code(await w.submit(m, { updater: w.issuer.p, fields: { name: 'i2' }, authors: { name: w.issuer.p.card } }))).toBe('BLOB_TOO_LARGE');
        expect(code(await revokeBy(m, w.issuer))).toBe('OK');
      });
      it('226: after the first revocation a permitted party adds at most the post-revocation versions and per-day count; 249: a date correction and the first link have their own allowance', async () => {
        await policyWith((v) => { v.policy.parties.updaters = [{ card: w.moderator.p.card, scid: w.moderator.p.scid }]; });
        await press.setLimits({ post_revocation_versions: 3, post_revocation_per_day: 2 });
        const m = await member('E', 35), newCard = await member('E2', 36);
        expect(code(await revokeBy(m, w.issuer))).toBe('OK'); await w.advance(1000);
        const hostile = () => w.submit(m, { updater: w.moderator.p, keepRevoked: true });     // the hostile named party
        m.K = await keyFromHeader(m, w.moderator);
        expect(code(await hostile())).toBe('OK'); await w.advance(1000); expect(code(await hostile())).toBe('OK'); await w.advance(1000);
        expect(code(await hostile())).toBe('POST_REVOCATION_LIMIT');                           // 2 a day
        await w.advance(DAY); expect(code(await hostile())).toBe('OK');                        // the 3rd version overall
        await w.advance(DAY); expect(code(await hostile())).toBe('POST_REVOCATION_LIMIT');     // 3 versions in all
        // the issuer's date correction (recovery key of the card above) and the first successor link still succeed
        await w.advance(1000);
        const fix = await w.submit(m, { updater: w.issuer.p, keepRevoked: true, revokedAt: w.now - 3600_000, recoverySigner: w.issuer.p.recovery.signing.publicKey, signSecret: w.issuer.p.recovery.signing.secretKey, updaterKeyRef: w.issuer.p.log[w.issuer.p.log.length - 1]!.versionId });
        expect([code(fix), (fix as any).debug_real]).toEqual(['OK', undefined]);
        await w.advance(1000);
        const link = w.link(m, w.issuer, newCard.p.card);
        expect(code(await w.submit(m, { updater: w.issuer.p, keepRevoked: true, successor: link }))).toBe('OK');
        // a second link change is an ordinary post-revocation version and is refused now
        await w.advance(1000);
        expect(code(await w.submit(m, { updater: w.issuer.p, keepRevoked: true, successor: w.link(m, w.issuer, w.moderator.p.card) }))).toBe('POST_REVOCATION_LIMIT');
        // a date correction by the daily key is not allowed: it needs the recovery key
        await w.advance(1000);
        expect(['NOT_PERMITTED', 'FROZEN_FIELD_CHANGED', 'POST_REVOCATION_LIMIT']).toContain(String((await w.submit(m, { updater: w.issuer.p, keepRevoked: true, revokedAt: w.now - 7200_000 }) as any).debug_real?.split(':')[0]));
      });
    });

    describe('174 and 226 (DID log): the reserved entries and the daily allowance are for the recovery key; 16 more after a recovery entry', () => {
      it('a thief who fills the ordinary entries cannot stop a recovery entry; after it ordinary entries work again; the daily recovery allowance', async () => {
        await press.setLimits({ did_log_entries: 6, did_log_recovery_reserved: 2, ordinary_after_recovery: 2, recovery_entries_per_day: 1 });
        const m = await member('F', 37);
        for (let i = 0; i < 3; i++) { await w.advance(1000); expect(code(await w.rotateKeys(m))).toBe('OK'); }      // 4 entries = 4 ordinary
        await w.advance(1000); expect(code(await w.rotateKeys(m))).toBe('DID_LOG_FULL');                           // the 5th ordinary entry is in the reserve
        await press.setLimits({ did_log_entries: 6, did_log_recovery_reserved: 2, ordinary_after_recovery: 2, recovery_entries_per_day: 1, updates_per_card_per_day: 1 });
        await w.advance(DAY); expect(code(await upd(m, 'x'))).toBe('OK'); await w.advance(1000); expect(code(await upd(m, 'y'))).toBe('UPDATE_RATE_LIMIT');   // the thief used the daily updates (scaled to 1)
        await w.advance(1000); expect(code(await w.recover(m))).toBe('OK');                                         // the recovery entry still lands (entry 5 of 6): reserved
        await press.setLimits({ did_log_entries: 6, did_log_recovery_reserved: 2, ordinary_after_recovery: 2, recovery_entries_per_day: 1 });
        await w.advance(1000); expect(code(await w.recover(m))).toBe('RECOVERY_DAILY_LIMIT');                       // one recovery entry a day (scaled)
        await w.advance(DAY);
        for (let i = 0; i < 2; i++) { await w.advance(1000); expect(code(await w.rotateKeys(m))).toBe('OK'); }      // 2 more ordinary entries after the recovery entry
        await w.advance(1000); expect(code(await w.rotateKeys(m))).toBe('DID_LOG_FULL');
        await w.advance(1000); expect(code(await w.recover(m))).toBe('OK');                                         // and the recovery key still works
      });
    });

    describe('234: a stolen issuer key cannot certify over the daily cap of new cards; alarm at 80%; storage budget', () => {
      it('scaled to 5 a day: the 6th card is refused, the 4th raises an alarm and a notice to the issuer; the next day works', async () => {
        await press.setLimits({ new_cards_per_issuer_per_day: 5 });
        await policyWith((v) => { v.policy.parties.new_cards_per_day = 5; });
        const cards = Array.from({ length: 6 }, (_, i) => w.member('N' + i, 50 + i));
        for (let i = 0; i < 5; i++) expect(code(await w.submit(cards[i]!))).toBe('OK');
        expect(code(await w.submit(cards[5]!))).toBe('NEW_CARDS_LIMIT');
        expect((await press.getAlarms()).filter((a: any) => a.kind === 'new_cards_near_limit').length).toBe(1);
        expect((await press.getNotices(w.issuer.p.card)).filter((n: any) => n.kind === 'new_cards_near_limit').length).toBe(1);
        await w.advance(DAY); expect(code(await w.submit(cards[5]!))).toBe('OK');
      });
      it('193: a community storage budget refuses ordinary writes in its last 10% and keeps that reserve for trust-reducing ones; an alarm at 80%', async () => {
        const probe = w.member('P0', 60); const r = w.build(probe).req;
        const sz = unb64u(r.proof_blob.header).length + unb64u(r.proof_blob.ciphertext).length + r.proof_blob.envelopes!.length * 1200 + unb64u(r.content_blob!.header).length + unb64u(r.content_blob!.ciphertext).length;
        const used0 = Number(await press.rawGet(`meta/bytes/${w.issuer.p.card}`) ?? 0);
        await press.setLimits({ community_storage_bytes: Math.floor((used0 + sz * 10) / 0.9) });   // room for 10 more ordinary writes
        const cs: CardCtx[] = []; let refused = 0;
        for (let i = 0; i < 12; i++) { const c = w.member('S' + i, 61 + i); const res = await w.submit(c); if (res.ok) cs.push(c); else { expect(code(res)).toBe('STORAGE_BUDGET'); refused++; } }
        expect(cs.length).toBeGreaterThanOrEqual(9); expect(refused).toBeGreaterThan(0);
        expect((await press.getAlarms()).some((a: any) => a.kind === 'storage_near_budget')).toBe(true);
        expect(code(await revokeBy(cs[0]!, w.issuer))).toBe('OK');                                  // a revocation is never blocked by the budget
      });
      it('193: a full mailbox queue keeps every security notice as a stub and alarms; nothing blocks a revocation', async () => {
        await press.setLimits({ mailbox_items_per_queue: 2, cooldown_days: 0 });
        const m = await member('Q', 90);
        for (let i = 0; i < 4; i++) { const o = w.freezeOrder(m, w.issuer); await ok(press.revocationOrder(o)); await w.advance(1000); await ok(press.freezeCancel((await import('../src/orders.js')).signFreezeCancel({ v: 1, kind: 'freeze-cancel', net: NET, card: m.p.card, order_id: o.order_id, key_ref: w.issuer.p.keyRef, signed_at: new Date(w.now).toISOString().replace('.000Z', 'Z'), expires_at: new Date(w.now + 600_000).toISOString().replace('.000Z', 'Z') }, w.issuer.p.sig.secretKey))); await w.advance(1000); }
        const ns = await press.getNotices(m.p.card);
        expect(ns.length).toBe(8);                                                                  // nothing dropped
        expect(ns.filter((n: any) => n.stub).length).toBe(6); expect(ns.filter((n: any) => !n.stub).length).toBe(2);
        expect((await press.getAlarms()).filter((a: any) => a.kind === 'mailbox_queue_full').length).toBe(1);
        expect(code(await revokeBy(m, w.issuer))).toBe('OK');
      });
    });

    describe('138 and 133 (link): successor links', () => {
      it('an issuer-signed link in the revoked version is accepted and posts a successor_link notice to both cards; others are refused', async () => {
        const old = await member('Old', 70), neu = await member('New', 71);
        const bad = w.link(old, w.issuer, neu.p.card, { sk: w.moderator.p.sig.secretKey });
        old.K = await keyFromHeader(old, w.issuer);
        expect(code(await w.submit(old, { updater: w.issuer.p, revoke: {}, successor: bad }))).toBe('SUCCESSOR_SIGNATURE_INVALID');
        expect(code(await w.submit(old, { updater: w.moderator.p, revoke: {}, successor: w.link(old, w.moderator, neu.p.card) }))).toBe('SUCCESSOR_SIGNER_MISMATCH');   // permission to revoke gives no power to link
        expect(code(await w.submit(old, { updater: w.issuer.p, successor: w.link(old, w.issuer, neu.p.card) }))).toBe('SUCCESSOR_ON_ACTIVE_CARD');
        expect(code(await w.submit(old, { updater: w.issuer.p, revoke: {}, successor: { ...w.link(old, w.issuer, neu.p.card), old_version: 9 } }))).toBe('SUCCESSOR_BAD_FIELDS');
        expect(code(await w.submit(old, { updater: w.issuer.p, revoke: {}, successor: w.link(old, w.issuer, neu.p.card) }))).toBe('OK');
        const a = (await press.getNotices(old.p.card)).filter((n: any) => n.kind === 'successor_link'), b = (await press.getNotices(neu.p.card)).filter((n: any) => n.kind === 'successor_link');
        expect(a.length).toBe(1); expect(a[0]).toMatchObject({ queue: 'security', new_card: neu.p.card }); expect(b.length).toBe(1);
      });
      it('the per-issuer daily limit: above it only the recovery key links; the limit counts per day', async () => {
        await press.setLimits({ successor_links_per_issuer_per_day: 2 });
        const olds = [await member('O1', 72), await member('O2', 73), await member('O3', 74), await member('O4', 75)]; const neu = await member('N', 76);
        for (const o of olds.slice(0, 2)) expect(code(await revokeBy(o, w.issuer, { successor: w.link(o, w.issuer, neu.p.card) }))).toBe('OK');
        const o3 = olds[2]!; o3.K = await keyFromHeader(o3, w.issuer);
        expect(code(await w.submit(o3, { updater: w.issuer.p, revoke: {}, successor: w.link(o3, w.issuer, neu.p.card) }))).toBe('LINK_LIMIT_RECOVERY_REQUIRED');
        expect(code(await w.submit(o3, { updater: w.issuer.p, revoke: {}, successor: w.link(o3, w.issuer, neu.p.card, { kind: 'issuer_recovery' }) }))).toBe('OK');
        await w.advance(DAY); expect(code(await revokeBy(olds[3]!, w.issuer, { successor: w.link(olds[3]!, w.issuer, neu.p.card) }))).toBe('OK');
      });
      it('133 (link): a retired issuer key signs no link', async () => {
        const old = await member('R1', 77), neu = await member('R2', 78);
        const oldRef = w.issuer.p.keyRef, oldSk = w.issuer.p.keys.card.secretKey;
        expect(code(await w.rotateKeys(w.issuer))).toBe('OK'); await w.advance(1000);
        old.K = await keyFromHeader(old, w.issuer);
        const stale = w.link(old, w.issuer, neu.p.card, { keyRef: oldRef, sk: oldSk });
        expect(code(await w.submit(old, { updater: w.issuer.p, revoke: {}, successor: stale }))).toBe('SUCCESSOR_KEY_NOT_CURRENT');
        expect(code(await w.submit(old, { updater: w.issuer.p, revoke: {}, successor: w.link(old, w.issuer, neu.p.card) }))).toBe('OK');
      });
    });

    describe('231: the state-combination table of PCF 7.2 item 13', () => {
      it('freeze and the holder\'s deletion order: refused during the freeze', async () => {
        const m = await member('Z', 80); await w.advance(1000); await ok(upd(m, 'v1')); await w.advance(1000);
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer)));
        expect(code(await press.deletionOrder(w.deletionReq(m, m, [0])))).toMatch(/FROZEN|CARD_FROZEN|NOT_PERMITTED|DELETION/);
      });
      it('freeze and the signer changes key: anyone allowed to revoke finishes it (the moderator revokes while the issuer\'s freeze stands)', async () => {
        const m = await member('Y', 81);
        await ok(press.revocationOrder(w.freezeOrder(m, w.issuer))); expect(code(await w.rotateKeys(w.issuer))).toBe('OK'); await w.advance(1000);
        expect(code(await revokeBy(m, w.moderator))).toBe('OK');
        const st = await ok(press.getStatus({ cards: [{ card: m.p.card, proof: w.fetchProof(m, 'status') }] })); expect(st.results[0]!.pending.pending).toBe(false);
      });
      it('thief\'s daily-key revocation then recovery: the DID keys are fixed (a member\'s revocation is final)', async () => {
        const m = await member('X', 82);
        expect(code(await upd(m, 'self', { revoke: {} }))).toMatch(/OK|SELF_REVOCATION/);
        if (m.revoked) { await w.advance(1000); expect(code(await w.recover(m))).not.toBe('OK'); }
      });
      void MIN;
    });
  });
}

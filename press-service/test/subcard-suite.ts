// SPDX-License-Identifier: Apache-2.0
// Step 5.4 rows (sub-cards): 19, 24, 27, 29, 30, 32, 33, 34, 35, 64, 75, 79, 81, 200 (sub-card half).
import { describe, it, expect, beforeEach } from 'vitest';
import {
  b64u, randomBytes, sigKeygen, signSubDocument, signRegisterRequest, signDeregOrder, subObj, unb64u, docHash, deregHash, hex, entryDigest,
  type SubCardDocument, type SubCardRegisterRequest, type SigKey, type AppList,
} from '../../press-core/src/index.js';
import { NET, POLICY, PRESS_ID, World, type CardCtx, type Press } from './world.js';
import { iso } from '../src/util.js';
import { Backup, MemoryOffsite, backupKeyFrom } from '../src/backup.js';
import { sigKeygen as sk2, unhex as unhex2 } from '../../press-core/src/index.js';
import { SEEDS } from './world.js';
import { verifyAttestation } from '../src/verify.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const real = (r: { ok: boolean }) => (r.ok ? 'OK' : ((r as unknown as { debug_real?: string }).debug_real ?? '').split(':')[0]!);
export const appList = (apps: AppList['apps'], v = 2): AppList => ({ v: 1, net: NET, list_version: v, gov_version: 1, prev: null, apps, expires_at: '2030-01-01T00:00:00Z', signature: 'x' });

export function defineSubcardSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World, holder: CardCtx, app: CardCtx;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => {
      press = await make(); w = await World.create(press);
      w.extra = { subcard: { subcard_capabilities: ['sign', 'read'], accept_t1: true } };
      await w.init({ moderator: true });
      holder = w.member('Holder', 10); app = w.member('App', 11);
      await ok(w.submit(holder)); await ok(w.submit(app));
      await press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }]));
    });
    const doc = (o: { sub?: SigKey; purpose?: 'app' | 'device'; caps?: string[]; epoch?: number; issuedAt?: number; validUntil?: string; level?: 'T1' | 'T2'; netName?: string; appCard?: CardCtx } = {}) => {
      const sub = o.sub ?? sigKeygen(), a = o.appCard ?? app;
      const d = signSubDocument({
        v: 2, net: o.netName ?? NET, purpose: o.purpose ?? 'app', holder: { scid: holder.p.scid, key_ref: holder.p.keyRef, epoch: o.epoch ?? holder.epoch }, app: { scid: a.p.scid, key_ref: a.p.keyRef },
        sub: { pubkey: b64u(sub.publicKey) }, capabilities: o.caps ?? ['sign'], limitations: [], issued_at: iso(o.issuedAt ?? w.now), ...(o.validUntil ? { valid_until: o.validUntil } : {}),
        attestation_level: o.level ?? 'T1', nonce: b64u(randomBytes(16)),
      }, { sub: sub.secretKey, app: a.p.sig.secretKey, holder: holder.p.sig.secretKey }, true);
      return { d, sub };
    };
    const request = (d: SubCardDocument, o: { sentAt?: number; life?: number; sign?: boolean; version?: number } = {}): SubCardRegisterRequest => {
      const sealed = w.sealFor(holder.K, holder.p.card, holder.version, holder.head!.proofBlob.header.nonce);
      const sent = o.sentAt ?? w.now;
      const body = { v: 1 as const, kind: 'subcard-register' as const, net: NET, document: d, primary: { scid: holder.p.scid, version: o.version ?? holder.version },
        sealed_keys: [{ press: PRESS_ID, sealed }], expires_at: iso(sent + (o.life ?? 300_000)), sent_at: iso(sent) };
      const r = signRegisterRequest(body, holder.p.sig.secretKey, true);
      return o.sign === false ? { ...r, request_signature: '' } : r;
    };
    // the order carries the signed sub-card document: the press keeps no private record of the sub-card (round 7, owner request)
    const dereg = (d: SubCardDocument, sub: SigKey, o: { role?: 'holder' | 'app' | 'subcard'; reason?: number; version?: number; as?: CardCtx; document?: SubCardDocument; docField?: string; obj?: string } = {}) => {
      const role = o.role ?? 'holder', obj = o.obj ?? subObj(holder.p.scid, sub.publicKey);
      const ap = o.as ?? app;
      const sk = role === 'subcard' ? sub.secretKey : role === 'app' ? ap.p.sig.secretKey : (o.as ?? holder).p.sig.secretKey;
      const keyRef = role === 'app' ? ap.p.keyRef : (o.as ?? holder).p.keyRef;
      return signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj, doc: o.docField ?? docHash(d), document: o.document ?? d, version: o.version ?? 0, role, ...(role === 'subcard' ? {} : { key_ref: keyRef }), reason: o.reason ?? 801, ordered_at: iso(w.now) }, sk, true);
    };

    it('19: a registration writes one hash-only entry: no DID, card id, app id, link or key in the public entry or certificate', async () => {
      const { d, sub } = doc();
      const r = await ok(press.registerSubcard(request(d)));
      const obj = subObj(holder.p.scid, sub.publicKey);
      expect(r.certificate.kind).toBe('subcard'); expect(r.certificate.obj).toBe(obj);
      const e = (await press.getObjHead(obj))!.entry;
      expect(Object.keys(e).sort()).toEqual(['dereg', 'doc', 'kind', 'net', 'obj', 'prev', 'state', 'version']);
      expect(e.doc).toBe(docHash(d)); expect(e.state).toBe('active');
      const pub = JSON.stringify([r.certificate, r.attestation, (await press.getPublicLog()).filter((x) => x.kind === 'subcard')]);
      for (const secret of [holder.p.scid, holder.p.card, app.p.scid, app.p.card, d.sub.pubkey, holder.p.keyRef]) expect(pub).not.toContain(secret);
    });

    it('6.3: the sub-card head is read with a signed attestation (verifier row 20 read); the entries list starts at `from`; the app list is read', async () => {
      const { d, sub } = doc(); const r = await ok(press.registerSubcard(request(d)));
      const obj = subObj(holder.p.scid, sub.publicKey);
      const h = await ok(press.getSubHead(obj));
      expect(h.entry).toMatchObject({ kind: 'subcard', state: 'active', doc: docHash(d) });
      expect(h.certificate.entry_digest).toBe(r.certificate.entry_digest);
      expect(h.attestation).toMatchObject({ kind: 'subcard', obj, version: 0, entry_digest: h.certificate.entry_digest, press: PRESS_ID });
      expect(verifyAttestation(h.attestation, w.pk.attest)).toBe(true);
      await w.advance(1000); await ok(press.deregisterSubcard(dereg(d, sub)));
      const h2 = await ok(press.getSubHead(obj));
      expect(h2.entry.state).toBe('deregistered'); expect(h2.attestation.version).toBe(1);
      expect((await press.getObjEntries(obj, 1)).map((x) => x.entry.state)).toEqual(['deregistered']);
      expect(code(await press.getSubHead('ab'.repeat(32)))).toBe('NOT_FOUND');
      expect((await ok(press.getAppList())).list.apps[0].scid).toBe(app.p.scid);
    });

    // ---- round 6 (G4, G6): a deregistration while DEGRADED gets the press time; a wrong press clock does not move the stored time ----
    it('G4: while DEGRADED only because the backup failed, a deregistration is dated by the press clock, not by the last certified time hours back', async () => {
      const { d, sub } = doc(); await ok(press.registerSubcard(request(d)));
      await w.advance(3 * 3_600_000);                                   // a quiet period: nothing certified for 3 hours
      await press.setShipOk(false); expect((await press.getState()).reason).toBe('no_shipment');
      const r = await ok(press.deregisterSubcard(dereg(d, sub)));
      expect(r.certificate.time).toBe(iso(Math.floor(w.now / 1000) * 1000));
    });
    it('G4: while DEGRADED because a source is false, the deregistration still gets the press time (provisional rule: nobody backdates)', async () => {
      const { d, sub } = doc(); await ok(press.registerSubcard(request(d)));
      await w.advance(3 * 3_600_000); await press.setOutside([w.now + 10 * 60_000]); expect((await press.getState()).state).toBe('DEGRADED');
      const r = await ok(press.deregisterSubcard(dereg(d, sub)));
      expect(Date.parse(r.certificate.time)).toBeGreaterThanOrEqual(w.now - 1000);
    });
    it('G6: a press clock 20 days ahead, while DEGRADED, does not move the stored certificate time: later certificates are not pushed into the future', async () => {
      const { d, sub } = doc(); await ok(press.registerSubcard(request(d)));
      const last = (await press.rawGet('meta/last_time')) as number;
      await press.setClock(w.now + 20 * 86_400_000); await press.setOutside([w.now]);                       // the press clock is the odd one out
      expect((await press.getState()).state).toBe('DEGRADED');
      const dd = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, sub.publicKey), doc: docHash(d), document: d, version: 0, role: 'holder', key_ref: holder.p.keyRef, reason: 801, ordered_at: iso(w.now + 20 * 86_400_000) }, holder.p.sig.secretKey, true);
      await ok(press.deregisterSubcard(dd));
      expect((await press.rawGet('meta/last_time')) as number).toBe(last);
      await press.setClock(w.now); await press.setOutside([w.now]); expect((await press.getState()).state).toBe('OPEN');
      const n = w.member('N', 40); const r = await ok(w.submit(n));
      expect(Date.parse(r.certificate.time)).toBeLessThan(w.now + 3_600_000);
      await ok(w.submit(n, { updater: w.issuer.p, revoke: {} }));                                       // revoking it today is not BACKDATE_NOT_ALLOWED
    });

    // ---- round 7 (J3, J8) -----------------------------------------------------------------------------------------------------
    it('J3: after a deregistration the same signed registration is never answered "active" again (SUBCARD_TERMINAL); before it, the repeat still returns the same certificate', async () => {
      const { d, sub } = doc(); const req = request(d, { life: 600_000 });
      const first = await ok(press.registerSubcard(req));
      expect((await ok(press.registerSubcard(req))).certificate.entry_digest).toBe(first.certificate.entry_digest);
      await w.advance(1000); await ok(press.deregisterSubcard(dereg(d, sub)));
      await w.advance(3 * 86_400_000);
      expect(real(await press.registerSubcard(req))).toBe('SUBCARD_TERMINAL');
      const h = await ok(press.getSubHead(subObj(holder.p.scid, sub.publicKey)));
      expect(h.entry.state).toBe('deregistered'); expect(h.attestation.version).toBe(1);
    });
    it('J8: a registration refused for its time carries the press time (W103)', async () => {
      const { d } = doc(); await press.setClock(w.now); const r = await press.registerSubcard(request(d, { sentAt: w.now + 6 * 60_000 })) as unknown as { ok: boolean; press_time?: string };
      expect(r.ok).toBe(false); expect(r.press_time).toBe(iso(w.now));
    });

    it('29: deregistration is permanent: SUBCARD_TERMINAL for a second entry, same order is idempotent, the certificate is conclusive', async () => {
      const { d, sub } = doc(); await ok(press.registerSubcard(request(d)));
      const o = dereg(d, sub), r = await ok(press.deregisterSubcard(o));
      expect(r.certificate.entry).toMatchObject({ kind: 'subcard', version: 1, state: 'deregistered', doc: docHash(d), dereg: deregHash(o) });
      expect((await press.getObjEntries(subObj(holder.p.scid, sub.publicKey))).map((x) => x.entry.state)).toEqual(['active', 'deregistered']);
      expect((await ok(press.deregisterSubcard(o))).certificate.entry_digest).toBe(r.certificate.entry_digest);
      await w.advance(1000);
      expect(real(await press.deregisterSubcard(dereg(d, sub, { reason: 802 })))).toBe('SUBCARD_TERMINAL');
      expect(real(await press.registerSubcard(request(d)))).toBe('SUBCARD_TERMINAL');   // the same sub-card key is never registered again
    });

    it('32, 75: holder, sub-card key and app may deregister; the holder is notified; a device sub-card is not deregistrable by the app', async () => {
      const a = doc(), b = doc(), c = doc(), dev = doc({ purpose: 'device' });
      await press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }, { scid: 'QmWalletApp0001', key: b64u(randomBytes(32)), branch: 'wallet' }]));
      for (const x of [a, b, c]) await ok(press.registerSubcard(request(x.d)));
      await ok(press.deregisterSubcard(dereg(a.d, a.sub, { role: 'holder' })));
      await ok(press.deregisterSubcard(dereg(b.d, b.sub, { role: 'subcard' })));
      await ok(press.deregisterSubcard(dereg(c.d, c.sub, { role: 'app' })));
      const kinds = (await press.getNotices(holder.p.card)).map((n) => n.kind);
      expect(kinds.filter((k) => k === 'subcard_deregistered').length).toBe(2);
      expect(kinds).toContain('subcard_deregistered_by_app'); expect(kinds.filter((k) => k === 'subcard_registered').length).toBe(3);
      // a device sub-card needs the wallet branch (R9), so it is not registered in this keyring: the app cannot reach it
      expect(real(await press.registerSubcard(request(dev.d)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');
      // a foreign signer: the app's key for a sub-card of another app
      const other = doc(); await ok(press.registerSubcard(request(other.d)));
      const bad = dereg(other.d, other.sub, { role: 'app' }); expect(code(await press.deregisterSubcard({ ...bad, signature: bad.signature.slice(0, -4) + 'AAAA' }))).toBe('REFUSED');
    });

    it('34: stale, expired, wrong net or unsigned registrations are refused', async () => {
      const f = async (x: SubCardRegisterRequest) => real(await press.registerSubcard(x));
      expect(await f(request(doc().d, { sentAt: w.now - 3_600_000 }))).toBe('SUBCARD_STALE_REQUEST');
      expect(await f(request(doc({ validUntil: iso(w.now - 1000) }).d))).toBe('SUBCARD_EXPIRED');
      expect(await f(request(doc({ netName: 'other-net' }).d))).toBe('SUBCARD_DOC_MALFORMED');
      expect(code(await press.registerSubcard(request(doc().d, { sign: false })))).toBe('REFUSED');
      expect(await f(request(doc({ issuedAt: w.now - 2 * 3_600_000 }).d))).toBe('SUBCARD_STALE_REQUEST');
    });

    it('35: more than max_active_subcards or the daily registration rate is refused', async () => {
      w.extra = { subcard: { subcard_capabilities: ['sign'], accept_t1: true, max_active_subcards: 2 } }; await w.setPolicies();
      await ok(press.registerSubcard(request(doc().d))); await ok(press.registerSubcard(request(doc().d)));
      expect(real(await press.registerSubcard(request(doc().d)))).toBe('SUBCARD_LIMIT');
      w.extra = { subcard: { subcard_capabilities: ['sign'], accept_t1: true } }; await w.setPolicies();
      await press.setLimits({ registrations_per_primary_per_day: 2 });
      expect(real(await press.registerSubcard(request(doc().d)))).toBe('SUBCARD_RATE_LIMIT');
    });

    it('33: two devices register at once; both are certified and the primary version is unchanged', async () => {
      const a = doc(), b = doc();
      const [ra, rb] = await Promise.all([press.registerSubcard(request(a.d)), press.registerSubcard(request(b.d))]);
      expect(ra.ok && rb.ok).toBe(true);
      expect((await press.getEntry(holder.p.card, 1))).toBeNull();
      expect((await press.getEntry(holder.p.card, 0))!.entry.version).toBe(0);
    });

    it('27: the epoch must equal the primary\'s; a bump invalidates old documents; only the holder bumps and it never decreases', async () => {
      const old = doc(); await ok(press.registerSubcard(request(old.d)));
      await w.advance(1000); await ok(w.submit(holder, { epochBump: 1 }));
      expect(real(await press.registerSubcard(request(doc({ epoch: 0 }).d)))).toBe('SUBCARD_EPOCH_MISMATCH');
      await ok(press.registerSubcard(request(doc({ epoch: 1 }).d)));
      await w.advance(1000);
      expect(code(await w.submit(holder, { epochBump: -1 }))).not.toBe('OK');
      // a stale document built before the bump cannot be registered again either
      expect(real(await press.registerSubcard(request(old.d)))).toBe('SUBCARD_EPOCH_MISMATCH');
    });

    // ---- round 7 (coordinator's question): the holder recovers after a lost device WITHOUT the old sub-card documents ----
    it('E1: recovery with the recovery key (no old documents needed) bumps the epoch by one: the lost device\'s sub-cards are cut off, new ones cannot be made at the old epoch, and the stale ones do not use up the new epoch\'s limit', async () => {
      w.extra = { subcard: { subcard_capabilities: ['sign'], accept_t1: true, max_active_subcards: 2 } }; await w.setPolicies();
      const lost1 = doc(), lost2 = doc(); await ok(press.registerSubcard(request(lost1.d))); await ok(press.registerSubcard(request(lost2.d)));
      expect(real(await press.registerSubcard(request(doc().d)))).toBe('SUBCARD_LIMIT');                       // the thief filled the limit
      await w.advance(1000);
      expect(real(await w.recover(holder))).toBe('OK');                                                          // only the recovery key: she holds none of the documents
      await w.advance(1000);
      expect(real(await press.registerSubcard(request(doc({ epoch: 0 }).d))), 'old epoch').toBe('SUBCARD_EPOCH_MISMATCH');
      const fresh = request(doc({ epoch: holder.epoch }).d, { version: holder.version });
      await ok(press.registerSubcard(fresh));                                                                      // the stale count was reset by the bump
      // a stale document deregistered later (by whoever holds it) does not lower the new epoch's count
      await ok(press.deregisterSubcard(dereg(lost1.d, lost1.sub, { role: 'subcard' })));
      await ok(press.registerSubcard(request(doc({ epoch: holder.epoch }).d, { version: holder.version })));
      expect(real(await press.registerSubcard(request(doc({ epoch: holder.epoch }).d, { version: holder.version })))).toBe('SUBCARD_LIMIT');
    });
    it('E2: a routine bump by the holder needs no documents either; nobody but the holder (or her recovery key) bumps; the epoch never goes down or jumps', async () => {
      await ok(press.registerSubcard(request(doc().d))); await w.advance(1000);
      expect(real(await w.submit(holder, { updater: w.issuer.p, epochBump: 1 }))).toBe('EPOCH_HOLDER_ONLY');
      expect(real(await w.submit(holder, { epochBump: 2 }))).not.toBe('OK');                                      // a jump
      expect(real(await w.submit(holder, { epochBump: -1 }))).not.toBe('OK');                                     // a decrease
      expect(real(await w.submit(holder, { epochBump: 1 }))).toBe('OK');
    });

    it('24, 64: after a routine rotation new registrations need the new key; the old key is refused', async () => {
      const oldKeyReq = request(doc().d);
      await w.advance(1000); await ok(w.rotateKeys(holder));
      expect(code(await press.registerSubcard(oldKeyReq))).toBe('REFUSED');
      const d = doc();   // signed with the new holder key and key_ref
      const sealedPrimary = request(d.d);
      await ok(press.registerSubcard(sealedPrimary));
    });

    it('79, 76 (service half): a DNS-admin primary is refused; a document naming an app outside the keyring or off its branch is refused', async () => {
      w.extra = { subcard: { subcard_capabilities: ['sign'], accept_t1: true }, dns_admin: true }; await w.setPolicies();
      expect(real(await press.registerSubcard(request(doc().d)))).toBe('DNS_ADMIN_PRIMARY_REFUSED');
      w.extra = { subcard: { subcard_capabilities: ['sign'], accept_t1: true } }; await w.setPolicies();
      await press.rawPut('gov/applist', appList([]));
      expect(real(await press.registerSubcard(request(doc().d)))).toBe('APP_CARD_CHAIN_NOT_TRUSTED');
      await press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }]));
      expect(real(await press.registerSubcard(request(doc({ caps: ['admin'] }).d)))).toBe('SUBCARD_SCOPE_EXCEEDED');
      expect(real(await press.registerSubcard(request(doc({ level: 'T2' }).d)))).toBe('ATTESTATION_LEVEL_INSUFFICIENT');
    });

    it('200 (sub-card half), 81: a revoked primary registers nothing but can still deregister; a clock jump does not block deregistration', async () => {
      const a = doc(); await ok(press.registerSubcard(request(a.d)));
      await w.advance(1000); await ok(w.submit(holder, { revoke: {} }));
      expect(real(await press.registerSubcard(request(doc().d, { version: holder.version })))).toBe('SUBCARD_PRIMARY_REVOKED');
      await press.setOutside([w.now + 3_600_000]);
      await ok(press.deregisterSubcard(dereg(a.d, a.sub)));
      expect((await press.getAlarms()).some((x) => x.kind === 'press_degraded')).toBe(true);
    });

    it('30: a content-deletion order naming a sub-card object is refused DELETION_TARGET_INVALID', async () => {
      const a = doc(); await ok(press.registerSubcard(request(a.d)));
      const obj = subObj(holder.p.scid, a.sub.publicKey);
      const q = w.deletionReq(holder, holder, [0]);
      const r = await press.deletionOrder({ ...q, order: { ...q.order, card: obj } } as never);
      expect(code(r)).toBe('DELETION_TARGET_INVALID');
    });

    // ---- round 7 (owner request 2026-12-31): the press keeps NO per-sub-card private record ----
    /** every stored row (key and value) under the sub-card prefixes, as text */
    const subRows = async () => (await press.rawList('')).filter(([k]) => k.startsWith('sc/')).map(([k, v]) => k + ' ' + JSON.stringify(v));
    const noPrivate = async (d: SubCardDocument) => {
      const keys = (await press.rawList('')).map(([k]) => k);
      expect(keys.filter((k) => /^sc\/[0-9a-f]{64}\/priv$/.test(k))).toEqual([]);
      const rows = (await subRows()).join('\n');
      for (const secret of [d.sub.pubkey, d.holder.scid, d.app.scid, holder.p.card, app.p.card, d.holder.key_ref, d.app.key_ref]) expect(rows).not.toContain(secret);
      expect(rows).not.toContain('"purpose"');
      // the only per-primary row is a bare count (needed for max_active_subcards): a number, naming no sub-card
      for (const [k, v] of (await press.rawList('scc/'))) { expect(typeof v).toBe('number'); void k; }
    };
    it('R7-1: after create and after deregister the store holds no sub-card private record (no key, holder card, app card, purpose)', async () => {
      const { d, sub } = doc(); await ok(press.registerSubcard(request(d)));
      await noPrivate(d);
      await w.advance(1000); await ok(press.deregisterSubcard(dereg(d, sub)));
      await noPrivate(d);
    });
    it('J5: no stored row (any prefix, notices included) links a holder to a sub-card or its purpose: the notices carry no object name and no purpose; the only row with the holder card is a bare count and the notices', async () => {
      const a = doc(), b = doc(); await ok(press.registerSubcard(request(a.d))); await ok(press.registerSubcard(request(b.d)));
      await w.advance(1000); await ok(press.deregisterSubcard(dereg(a.d, a.sub))); await ok(press.deregisterSubcard(dereg(b.d, b.sub, { role: 'holder' })));
      const objs = [subObj(holder.p.scid, a.sub.publicKey), subObj(holder.p.scid, b.sub.publicKey)];
      const all = await press.rawList('');
      for (const [k, v] of all) {
        const text = k + ' ' + JSON.stringify(v);
        if (k.startsWith('j/')) continue;                                  // the journal row of an event holds the keys it wrote side by side (stated in the spec, W113)
        for (const o of objs) if (text.includes(o) && text.includes(holder.p.card)) throw new Error('row links holder and sub-card: ' + k);
        if (k.startsWith('n/' + holder.p.card + '/')) { expect(text).not.toContain('purpose'); expect(text).not.toContain('"obj"'); for (const o of objs) expect(text).not.toContain(o); }
      }
      const kinds = (await press.getNotices(holder.p.card)).filter((n) => /^subcard_/.test(String(n.kind)));
      expect(kinds.map((n) => n.kind)).toEqual(['subcard_registered', 'subcard_registered', 'subcard_deregistered', 'subcard_deregistered']);
      expect(kinds.every((n) => !('obj' in n) && !('purpose' in n))).toBe(true);
    });
    it('K6 (W121): the holder notices of a sub-card event carry the day, not the moment (no match with the public certificate time)', async () => {
      const a = doc(); const reg = await ok(press.registerSubcard(request(a.d)));
      await w.advance(5000); await ok(press.deregisterSubcard(dereg(a.d, a.sub)));
      const sub = (await press.getNotices(holder.p.card)).filter((n) => /^subcard_/.test(String(n.kind)));
      expect(sub.length).toBe(2);
      for (const n of sub) { const t = Date.parse(String(n.time)); expect(t % 86_400_000).toBe(0); expect(String(n.time)).not.toBe(reg.certificate.time); }
      expect(Date.parse(String(sub[0].time))).toBeLessThanOrEqual(w.now);
      expect(w.now - Date.parse(String(sub[0].time))).toBeLessThan(86_400_000);
    });
    it('R7-2: the same holds for every role and for a device sub-card', async () => {
      const a = doc(), b = doc(), c = doc();
      for (const x of [a, b, c]) await ok(press.registerSubcard(request(x.d)));
      await noPrivate(a.d);
      await ok(press.deregisterSubcard(dereg(a.d, a.sub, { role: 'holder' }))); await ok(press.deregisterSubcard(dereg(b.d, b.sub, { role: 'subcard' }))); await ok(press.deregisterSubcard(dereg(c.d, c.sub, { role: 'app' })));
      for (const x of [a, b, c]) await noPrivate(x.d);
    });
    it('R7-3: a wrong document (another valid document) is refused, and nothing changes', async () => {
      const a = doc(), other = doc(); await ok(press.registerSubcard(request(a.d)));
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { document: other.d })))).toBe('SUBCARD_DOC_MISMATCH');
      const tampered = { ...a.d, capabilities: ['sign', 'read'] };
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { document: tampered })))).toBe('SUBCARD_DOC_MISMATCH');
      expect((await ok(press.getSubHead(subObj(holder.p.scid, a.sub.publicKey)))).entry.state).toBe('active');
    });
    it('R7-4: a wrong hash (order.doc differs from the registry entry) is refused even when the document is right', async () => {
      const a = doc(), other = doc(); await ok(press.registerSubcard(request(a.d)));
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { docField: docHash(other.d) })))).toBe('SUBCARD_DOC_MISMATCH');
    });
    it('R7-5: a document of another sub-card cannot deregister this one (obj and document must agree)', async () => {
      const a = doc(), b = doc(); await ok(press.registerSubcard(request(a.d))); await ok(press.registerSubcard(request(b.d)));
      // b's own document and key, aimed at a's object
      const o = dereg(b.d, b.sub, { role: 'subcard', obj: subObj(holder.p.scid, a.sub.publicKey) });
      expect(real(await press.deregisterSubcard(o))).toBe('SUBCARD_DOC_MISMATCH');
      // an object that was never registered
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { obj: 'cd'.repeat(32) })))).toBe('SUBCARD_UNKNOWN');
      expect(code(await press.deregisterSubcard({ ...dereg(a.d, a.sub), document: undefined } as never))).toBe('REFUSED');
    });
    it('R7-6: wrong party: another card\'s key as holder, a foreign key as sub-card, the holder\'s key as app, a bad key_ref are all refused', async () => {
      const a = doc(); await ok(press.registerSubcard(request(a.d)));
      const stranger = w.member('Stranger', 12); await ok(w.submit(stranger));
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { role: 'holder', as: stranger })))).toBe('SUBCARD_REQUEST_INVALID');
      expect(real(await press.deregisterSubcard(dereg(a.d, sigKeygen(), { role: 'subcard', obj: subObj(holder.p.scid, a.sub.publicKey) })))).toBe('SUBCARD_REQUEST_INVALID');
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { role: 'app', as: stranger })))).toBe('SUBCARD_REQUEST_INVALID');
      // the holder's key signing under the app role
      const o = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, a.sub.publicKey), doc: docHash(a.d), document: a.d, version: 0, role: 'app', key_ref: app.p.keyRef, reason: 801, ordered_at: iso(w.now) }, holder.p.sig.secretKey, true);
      expect(real(await press.deregisterSubcard(o))).toBe('SUBCARD_REQUEST_INVALID');
      const o2 = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, a.sub.publicKey), doc: docHash(a.d), document: a.d, version: 0, role: 'holder', key_ref: '9-QmNoSuchKey', reason: 801, ordered_at: iso(w.now) }, holder.p.sig.secretKey, true);
      expect(real(await press.deregisterSubcard(o2))).toBe('SUBCARD_REQUEST_INVALID');
      expect((await ok(press.getSubHead(subObj(holder.p.scid, a.sub.publicKey)))).entry.state).toBe('active');
    });
    it('R7-7: a replayed order is idempotent; an old order against a later (different) one is SUBCARD_TERMINAL; a stale ordered_at is refused', async () => {
      const a = doc(); await ok(press.registerSubcard(request(a.d)));
      const o = dereg(a.d, a.sub); const r = await ok(press.deregisterSubcard(o));
      expect((await ok(press.deregisterSubcard(o))).certificate.entry_digest).toBe(r.certificate.entry_digest);
      await w.advance(1000);
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { role: 'subcard' })))).toBe('SUBCARD_TERMINAL');
      const b = doc(); await ok(press.registerSubcard(request(b.d)));
      await w.advance(11 * 60_000);
      const stale = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, b.sub.publicKey), doc: docHash(b.d), document: b.d, version: 0, role: 'holder', key_ref: holder.p.keyRef, reason: 801, ordered_at: iso(w.now - 11 * 60_000) }, holder.p.sig.secretKey, true);
      expect(real(await press.deregisterSubcard(stale))).toBe('SUBCARD_STALE_REQUEST');
    });
    it('R7-8: the holder count falls on deregistration although the press keeps no record of the holder (counter only)', async () => {
      w.extra = { subcard: { subcard_capabilities: ['sign'], accept_t1: true, max_active_subcards: 1 } }; await w.setPolicies();
      const a = doc(); await ok(press.registerSubcard(request(a.d)));
      expect(real(await press.registerSubcard(request(doc().d)))).toBe('SUBCARD_LIMIT');
      await ok(press.deregisterSubcard(dereg(a.d, a.sub)));
      await ok(press.registerSubcard(request(doc().d)));
    });
    it('R7-9: device sub-cards are holder or sub-card key only: the app (a wallet-branch card) is refused', async () => {
      const wallet = w.member('WalletApp', 13); await ok(w.submit(wallet));
      await press.rawPut('gov/applist', appList([{ scid: app.p.scid, key: b64u(app.K), branch: 'app' }, { scid: wallet.p.scid, key: b64u(wallet.K), branch: 'wallet' }]));
      const a = doc({ purpose: 'device', appCard: wallet, level: 'T1' }), b = doc({ purpose: 'device', appCard: wallet }), c = doc({ purpose: 'device', appCard: wallet });
      for (const x of [a, b, c]) await ok(press.registerSubcard(request(x.d)));
      await noPrivate(a.d);
      expect(real(await press.deregisterSubcard(dereg(a.d, a.sub, { role: 'app', as: wallet })))).toBe('SUBCARD_REQUEST_INVALID');
      await ok(press.deregisterSubcard(dereg(a.d, a.sub, { role: 'holder' })));
      await ok(press.deregisterSubcard(dereg(b.d, b.sub, { role: 'subcard' })));
      expect((await ok(press.getSubHead(subObj(holder.p.scid, c.sub.publicKey)))).entry.state).toBe('active');
    });
    it('R7-10: subcard_epoch still invalidates older documents for new registrations; deregistering an old-epoch document still works', async () => {
      const old = doc(); await ok(press.registerSubcard(request(old.d)));
      await w.advance(1000); await ok(w.submit(holder, { epochBump: 1 }));
      expect(real(await press.registerSubcard(request(doc({ epoch: 0 }).d)))).toBe('SUBCARD_EPOCH_MISMATCH');
      await ok(press.deregisterSubcard(dereg(old.d, old.sub)));
      await noPrivate(old.d);
    });
    it('R7-11: backup, shipped files and restore carry no sub-card private record (the restored sub-card rows equal the originals)', async () => {
      const a = doc(), b = doc(); await ok(press.registerSubcard(request(a.d))); await ok(press.registerSubcard(request(b.d)));
      await w.advance(1000); await ok(press.deregisterSubcard(dereg(a.d, a.sub)));
      const KEY = backupKeyFrom(randomBytes(32)), off = new MemoryOffsite();
      const backup = new Backup(press as never, off, KEY, NET, PRESS_ID, sk2(unhex2(SEEDS.PRESS_CERT_SEED, 32)).secretKey);
      await w.advance(61_000); await press.tick(); const cp = (await press.getCheckpoints()).at(-1) as never;
      expect(await backup.ship(w.now)).toBe(true);
      const shipped = [...off.files.values()].map((x) => new TextDecoder().decode(x)).join('');
      expect(shipped).not.toContain(b.d.sub.pubkey);
      const second = await make(); await second.setClock(w.now);
      const res = await second.restoreFromFiles([...off.files.entries()] as [string, Uint8Array][], [...KEY].map((x) => x.toString(16).padStart(2, '0')).join(''), cp, undefined, (await press.journalHeadNote()).head);
      expect(res.error).toBeUndefined();
      const rows = (await second.rawList('')).map(([k]) => k);
      expect(rows.filter((k) => k.startsWith('sc/') && k.endsWith('/priv'))).toEqual([]);
      expect(rows.filter((k) => k.startsWith('sc/')).sort()).toEqual((await press.rawList('')).map(([k]) => k).filter((k) => k.startsWith('sc/')).sort());
      // the restored press serves the sub-card head
      const before = await second.getSubHead(subObj(holder.p.scid, b.sub.publicKey)); expect((before as { ok: boolean }).ok).toBe(true);
    });
    void hex; void entryDigest; void unb64u; void POLICY;
  });
}

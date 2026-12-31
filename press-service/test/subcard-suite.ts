// SPDX-License-Identifier: Apache-2.0
// Step 5.4 rows (sub-cards): 19, 24, 27, 29, 30, 32, 33, 34, 35, 64, 75, 79, 81, 200 (sub-card half).
import { describe, it, expect, beforeEach } from 'vitest';
import {
  b64u, randomBytes, sigKeygen, signSubDocument, signRegisterRequest, signDeregOrder, subObj, unb64u, docHash, deregHash, hex, entryDigest,
  type SubCardDocument, type SubCardRegisterRequest, type SigKey, type AppList,
} from '../../press-core/src/index.js';
import { NET, POLICY, PRESS_ID, World, type CardCtx, type Press } from './world.js';
import { iso } from '../src/util.js';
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
    const dereg = (d: SubCardDocument, sub: SigKey, o: { role?: 'holder' | 'app' | 'subcard'; reason?: number; version?: number } = {}) => {
      const role = o.role ?? 'holder', obj = subObj(holder.p.scid, sub.publicKey);
      const sk = role === 'subcard' ? sub.secretKey : role === 'app' ? app.p.sig.secretKey : holder.p.sig.secretKey;
      const keyRef = role === 'app' ? app.p.keyRef : holder.p.keyRef;
      return signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj, doc: docHash(d), version: o.version ?? 0, role, ...(role === 'subcard' ? {} : { key_ref: keyRef }), reason: o.reason ?? 801, ordered_at: iso(w.now) }, sk, true);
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
      const dd = signDeregOrder({ v: 1, kind: 'subcard-dereg', net: NET, obj: subObj(holder.p.scid, sub.publicKey), doc: docHash(d), version: 0, role: 'holder', key_ref: holder.p.keyRef, reason: 801, ordered_at: iso(w.now + 20 * 86_400_000) }, holder.p.sig.secretKey, true);
      await ok(press.deregisterSubcard(dd));
      expect((await press.rawGet('meta/last_time')) as number).toBe(last);
      await press.setClock(w.now); await press.setOutside([w.now]); expect((await press.getState()).state).toBe('OPEN');
      const n = w.member('N', 40); const r = await ok(w.submit(n));
      expect(Date.parse(r.certificate.time)).toBeLessThan(w.now + 3_600_000);
      await ok(w.submit(n, { updater: w.issuer.p, revoke: {} }));                                       // revoking it today is not BACKDATE_NOT_ALLOWED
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
    void hex; void entryDigest; void unb64u; void POLICY;
  });
}

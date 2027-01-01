// SPDX-License-Identifier: Apache-2.0
// Step 5.4 rows (open offers): 41, 42, 44, 46, 47, 48, 49, 50, 51, 52, 53, 55, 56, 57, 58, 59, 65, 66, 68, 69, 71, 72, 126, 157, 256.
import { describe, it, expect, beforeEach } from 'vitest';
import {
  b64u, POLICY_FIELD, buildOfferEntry, buildOfferPackage, claimDigest, detailsHash, fetchToken, hex, offerId, offerObj, openEnvelope, parseOfferHeader, randomBytes, sealEnvelope, signClaim,
  signOfferCore, signOfferUpdate, unb64u, unhex, verifyReceipt, OFFER_ZERO_PREV, entryDigest, type OfferCore, type OfferDetails,
} from '../../press-core/src/index.js';
import { signOfferDelete, signOfferPublish, type OfferPublishRequest } from '../src/offers.js';
import { NET, POLICY, PRESS_ID, ROOT_POLICY, Person, World, sealingKeyOf, type CardCtx, type Press } from './world.js';
import { encEnv, iso } from '../src/util.js';
import { Backup, MemoryOffsite, backupKeyFrom } from '../src/backup.js';
import { IndependentHolder, gapCards } from '../src/holder.js';
import { leafHashOf } from '../src/verify.js';
import { operatorCommand } from './operator.js';
import { committee, genesis, pressEntry } from './govworld.js';
import { PRESS_ID as PID, SEEDS } from './world.js';
import { signGapRecord, sigKeygen } from '../../press-core/src/index.js';

const code = (r: { ok: boolean }) => (r.ok ? 'OK' : (r as unknown as { code: string }).code);
const real = (r: { ok: boolean }) => (r.ok ? 'OK' : ((r as unknown as { debug_real?: string }).debug_real ?? (r as unknown as { code: string }).code).split(':')[0]!);
const HOUR = 3_600_000;
interface Off { iss: CardCtx; anc: unknown[]; core: OfferCore; obj: string; k: Uint8Array; id: string; epoch: number; version: number; head: string }

export function defineOfferSuite(name: string, make: () => Promise<Press>) {
  describe(name, () => {
    let press: Press, w: World, seq: number;
    const ok = async <T extends { ok: boolean }>(p: Promise<T>) => { const r = await p; if (!r.ok) throw new Error('expected ok, got ' + JSON.stringify(r)); return r as Extract<T, { ok: true }>; };
    beforeEach(async () => {
      press = await make(); w = await World.create(press); seq = 100;
      w.extra = { offers: { allow_open_offers: true } };
      await w.init({ moderator: true });
    });
    const pkgWire = (p: { headerBytes: Uint8Array; ciphertext: Uint8Array; envelopes: { tag: Uint8Array; sealed: Uint8Array }[] }) => ({ header: b64u(p.headerBytes), ciphertext: b64u(p.ciphertext), envelopes: p.envelopes.map(encEnv) });
    /** Build the signed core, the package and the publish request of an offer; `version`/`epoch`/`prev` serve rotations. */
    const make1 = (o: { issuer?: CardCtx; max?: number | null; expiresIn?: number | null; rate?: number; core?: OfferCore; k?: Uint8Array; version?: number; epoch?: number; prev?: string; policy?: { scid: string; version: number }; policyChain?: unknown[] } = {}) => {
      const iss = o.issuer ?? w.issuer, details: OfferDetails = { details_salt: b64u(randomBytes(16)), proposed_fields: { name: 'Member' } };
      const core = o.core ?? signOfferCore({
        v: 2, net: NET, offer_type: 'open', issuer: { scid: iss.p.scid, key_ref: iss.p.keyRef }, policy: o.policy ?? POLICY, max_acceptances: o.max === undefined ? 5 : o.max,
        expires_at: o.expiresIn === undefined ? iso(w.now + 30 * 24 * HOUR) : o.expiresIn === null ? null : iso(w.now + o.expiresIn), ...(o.rate ? { claim_rate_per_minute: o.rate } : {}),
        details_hash: detailsHash(details), offer_nonce: b64u(randomBytes(16)),
      }, iss.p.sig.secretKey, true);
      const id = offerId(core), obj = offerObj(id), k = o.k ?? randomBytes(32), version = o.version ?? 0;
      const bundle = { issuer_chain: [{ scid: iss.p.scid, version: 0, blob: hex(iss.head!.proofBlob.hash), key: b64u(iss.K) }], policy_chain: (o.policyChain ?? []) as never };
      const pkg = buildOfferPackage({ k, net: NET, offerObj: obj, version, core, details, bundle, issuerKemPublicKey: iss.p.kem.publicKey });
      const nonce = parseOfferHeader(pkg.headerBytes).nonce;
      const sealed = sealEnvelope(k, w.sealingPk, { net: NET, card: unhex(obj, 32), version, nonce }, 'random');
      const entry = buildOfferEntry(NET, obj, version, o.epoch ?? 0, hex(pkg.hash), o.prev ?? OFFER_ZERO_PREV);
      const req: OfferPublishRequest = signOfferPublish({ v: 1, kind: 'offer-publish', net: NET, entry, package: pkgWire(pkg), sealed_key: { tag: b64u(sealed.tag), sealed: b64u(sealed.sealed) },
        issuer: { scid: iss.p.scid, key_ref: iss.p.keyRef }, expires_at: iso(w.now + 300_000) }, iss.p.sig.secretKey);
      const anc = [...(iss === w.issuer ? [] : [{ card: w.issuer.p.card, scid: w.issuer.p.scid, version: 0, blob: hex(w.issuer.head!.proofBlob.hash), key: b64u(w.issuer.K) }]), ...bundle.issuer_chain.map((a) => ({ ...a, card: iss.p.card }))];
      return { req, off: { iss, anc, core, obj, k, id, epoch: o.epoch ?? 0, version, head: '' } as Off, pkg, nonce, sealed };
    };
    const publish = async (o: Parameters<typeof make1>[0] = {}) => { const m = make1(o); const r = await ok(press.publishOffer(m.req)); m.off.head = hex(entryDigest(r.certificate.entry as never)); return m.off; };
    const newMember = (name?: string, off?: Off) => {
      seq += 1; let m = w.member(name ?? 'M' + seq, seq);
      if (off && off.iss !== w.issuer) { m = w.newCard(m.p, off.iss.p, POLICY, [w.issuer.p, w.moderator.p], { name: name ?? 'M' + seq }); }
      if (off) m.offerCore = off.core; return m;
    };
    /** a second issuer under the same policy, issued by the root issuer, so the root issuer can freeze and revoke it */
    const subIssuer = async () => {
      const sub = w.member('Sub', 60); await ok(w.submit(sub));
      const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
      await press.setPolicy(POLICY.scid, POLICY.version, { policy: { key_recipients: revokers, parties: { issuers: [ref(w.issuer), ref(sub)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 } }, deletion: { holder_may: true }, ...w.extra });
      return sub;
    };
    describe('round 0.10: the real policy reader serves offers (publish, claim, policy-holder revoke)', () => {
      it('publish reads the policy from the bundle chain, the claim from the claimed card\'s ancestors; no injected policy', async () => {
        const pp = Person.create('example.com', 70), pc = w.newCard(pp, pp, ROOT_POLICY, [], {});
        const ref = (c: CardCtx) => ({ card: c.p.card, scid: c.p.scid }), revokers = [ref(w.issuer), ref(w.moderator)];
        pc.fields = { [POLICY_FIELD]: { v: 1, key_recipients: revokers, parties: { issuers: [ref(w.issuer)], revokers, updaters: null, link_signers: [ref(w.issuer)], new_cards_per_day: 200 }, allow_open_offers: true } } as never; pc.authors = {};
        await ok(w.submit(pc));
        const policy = { scid: pp.scid, version: 0 };
        const entry = { card: pp.card, scid: pp.scid, version: 0, blob: hex(pc.head!.proofBlob.hash), key: b64u(pc.K) };
        const m1 = make1({ policy, policyChain: [{ scid: entry.scid, version: 0, blob: entry.blob, key: entry.key }] });
        await ok(press.publishOffer(m1.req));
        const off = { ...m1.off, anc: [...m1.off.anc, entry] } as Off;
        const m = newMember('Claimer', off); m.policy = policy;
        const cr = claimReq(m, off);
        const r = await press.claimOffer(cr.claim as never);
        expect(code(r)).toBe('OK');
        // without the policy entry the policy cannot be read: the publish fails closed
        const m2 = make1({ policy, policyChain: [] });
        expect(real(await press.publishOffer(m2.req))).toBe('POLICY_UNKNOWN');
      });
    });
    const claimReq = (m: CardCtx, off: Off, o: { token?: Uint8Array; epoch?: number; life?: number; sk?: Uint8Array } = {}) => {
      m.offerCore ??= off.core; if (!m.head) m.ancestors = off.anc as never;
      const { req, built, K } = w.build(m);
      const body = { v: 1 as const, kind: 'offer-claim' as const, net: NET, expires_at: iso(w.now + (o.life ?? 300_000)), offer: { obj: off.obj, epoch: o.epoch ?? off.epoch, fetch_token: fetchToken(o.token ?? off.k, off.obj, PRESS_ID) }, card: req };
      return { claim: signClaim(body, o.sk ?? m.p.sig.secretKey, true), built, K };
    };
    const claim = async (m: CardCtx, off: Off, o: Parameters<typeof claimReq>[2] = {}) => {
      const { claim, built, K } = claimReq(m, off, o); const r = await press.claimOffer(claim);
      if (r.ok) { m.version = 0; m.digest = hex(built.entryDigestBytes); m.head = built; m.K = K; (m.history ??= new Map()).set(0, built); (m.ks ??= new Map()).set(0, K); }
      return r;
    };
    const priv = async (off: Off) => (await press.rawGet(`of/${off.obj}/priv`)) as { claims: number; bucket: { tokens: number }; frozen: string | null };
    const cardCount = async () => (await press.getPublicLog()).filter((x) => x.kind === 'card').length;

    it('41, 55: the public offer entry shows no issuer, policy, card id or counter, and is byte-identical after counted claims; no per-claim log entry', async () => {
      const off = await publish({ max: 3 });
      const before = JSON.stringify(await press.getObjHead(off.obj));
      for (let i = 0; i < 3; i++) await ok(claim(newMember(), off));
      expect(JSON.stringify(await press.getObjHead(off.obj))).toBe(before);
      const log = await press.getPublicLog();
      expect(log.filter((x) => x.kind === 'offer').length).toBe(1);
      const pub = JSON.stringify(log.filter((x) => x.kind === 'offer'));
      for (const s of [w.issuer.p.scid, w.issuer.p.card, POLICY.scid]) expect(pub).not.toContain(s);
      expect(Object.keys((await press.getObjHead(off.obj))!.entry).sort()).toEqual(['blob', 'epoch', 'kind', 'net', 'obj', 'prev', 'state', 'version']);
      expect((await priv(off)).claims).toBe(3);
    });

    it('42, 68: a wrong or unknown token fetches nothing and moves no counter or bucket; junk without a token does not use the bucket', async () => {
      const off = await publish({ max: 3 });
      const tok = fetchToken(off.k, off.obj, PRESS_ID);
      expect((await ok(press.getOffer({ obj: off.obj, token: tok }))).entry.obj).toBe(off.obj);
      expect(code(await press.getOffer({ obj: off.obj, token: fetchToken(randomBytes(32), off.obj, PRESS_ID) }))).toBe('OFFER_LINK_STALE');
      expect(code(await press.getOffer({ obj: off.obj, token: fetchToken(off.k, off.obj, 'another-press') }))).toBe('OFFER_LINK_STALE');
      expect(code(await press.getOffer({ obj: '11'.repeat(32), token: tok }))).toBe('OFFER_LINK_STALE');
      const bucket0 = (await priv(off)).bucket.tokens;
      for (let i = 0; i < 50; i++) expect(code(await claim(newMember(), off, { token: randomBytes(32) }))).toBe('OFFER_LINK_STALE');
      expect(await priv(off)).toMatchObject({ claims: 0, bucket: { tokens: bucket0 } });
      await ok(claim(newMember(), off));
      expect((await priv(off)).bucket.tokens).toBeCloseTo(bucket0 - 1, 0);
    });

    it('44: rotation: the old link is OFFER_LINK_STALE, the old epoch OFFER_EPOCH_STALE, the counter carries over', async () => {
      const off = await publish({ max: 3 });
      await ok(claim(newMember(), off));
      const k2 = randomBytes(32);
      const m = make1({ core: off.core, k: k2, version: 1, epoch: 1, prev: off.head });
      const iss = w.issuer;
      const order = signOfferUpdate({ v: 1, kind: 'offer-update', net: NET, obj: off.obj, action: 'rotate', version: 1, prev: off.head, epoch: 1, blob: m.req.entry.blob, role: 'issuer', key_ref: iss.p.keyRef, ordered_at: iso(w.now) }, iss.p.sig.secretKey, true);
      await ok(press.updateOffer({ order, signer: iss.p.card, package: m.req.package, sealed_key: m.req.sealed_key }));
      expect(code(await claim(newMember(), off))).toBe('OFFER_LINK_STALE');
      const next: Off = { ...off, k: k2, epoch: 1 };
      expect(code(await claim(newMember(), next, { epoch: 0 }))).toBe('OFFER_EPOCH_STALE');
      await ok(claim(newMember(), next));
      expect((await priv(off)).claims).toBe(2);
      expect((await press.getObjHead(off.obj))!.entry).toMatchObject({ version: 1, epoch: 1, state: 'open' });
    });

    it('47, 48, 57: exactly N places under concurrent claims, including two claimants for the last place; wall time is recorded', async () => {
      const one = await publish({ max: 1 });
      const [a, b] = await Promise.all([claim(newMember(), one), claim(newMember(), one)]);
      expect([a, b].filter((r) => r.ok).length).toBe(1);
      expect([a, b].map(code).sort()).toEqual(['OFFER_FULL', 'OK']);
      expect((await priv(one)).claims).toBe(1);
      const off = await publish({ max: 7 });
      const reqs = Array.from({ length: 25 }, () => claimReq(newMember(), off).claim);
      const t0 = Date.now();
      const rs = await Promise.all(reqs.map((r) => press.claimOffer(r)));
      const ms = Date.now() - t0;
      expect(rs.filter((r) => r.ok).length).toBe(7);
      expect(rs.filter((r) => !r.ok).every((r) => code(r) === 'OFFER_FULL')).toBe(true);
      expect(new Set(rs.filter((r) => r.ok).map((r) => (r as any).receipt.claim_no)).size).toBe(7);
      expect((await priv(off)).claims).toBe(7);
      expect(ms).toBeLessThan(10_000);
      console.log(`[measure] row 48: 25 concurrent claims, N=7: ${ms} ms`);
    }, 60_000);

    it('49: an uncounted offer under 100 concurrent claims writes 100 cards and no offer entry', async () => {
      const off = await publish({ max: null, expiresIn: 30 * 24 * HOUR });
      const cards0 = await cardCount();
      const reqs = Array.from({ length: 100 }, () => claimReq(newMember(), off).claim);
      const t0 = Date.now();
      const rs = await Promise.all(reqs.map((r) => press.claimOffer(r)));
      const ms = Date.now() - t0;
      expect(rs.filter((r) => r.ok).length).toBe(100);
      expect(await cardCount()).toBe(cards0 + 100);
      expect((await press.getObjEntries(off.obj)).length).toBe(1);
      expect(ms).toBeLessThan(30_000);
      console.log(`[measure] row 49: 100 concurrent uncounted claims: ${ms} ms`);
    }, 120_000);

    it('46: 1,000 garbage claims leave the counters and the registry unchanged and write no card', async () => {
      const off = await publish({ max: 5 });
      const cards0 = await cardCount(), b0 = (await priv(off)).bucket.tokens;
      const good = claimReq(newMember(), off).claim;
      for (let i = 0; i < 1000; i++) {
        const bad = { ...good, claim_signature: b64u(randomBytes(64)) };
        expect(code(await press.claimOffer(i % 2 ? bad : { ...bad, offer: { ...bad.offer, fetch_token: hex(randomBytes(32)) } }))).toMatch(/OFFER_LINK_STALE|CLAIM_SIGNATURE_INVALID/);
      }
      expect(await cardCount()).toBe(cards0);
      expect(await priv(off)).toMatchObject({ claims: 0, bucket: { tokens: b0 } });
      await ok(claim(newMember(), off));
    }, 120_000);

    it('50: a claim after expires_at is refused; the card is judged by its version 0 certificate time', async () => {
      const off = await publish({ max: 5, expiresIn: HOUR });
      const m = newMember(); await ok(claim(m, off));
      await w.advance(2 * HOUR);
      expect(code(await claim(newMember(), off))).toBe('OFFER_EXPIRED');
      expect((await press.getEntry(m.p.card, 0))!.entry.version).toBe(0);
    });

    it('51, 66: after revocation claims get OFFER_REVOKED; earlier cards stay; a revoked offer\'s packages may be deleted, a live one not', async () => {
      const off = await publish({ max: 5 });
      const m = newMember(); await ok(claim(m, off));
      const iss = w.issuer, del = (versions: number[]) => signOfferDelete({ v: 1, kind: 'offer-package-delete', net: NET, obj: off.obj, versions, issuer: iss.p.card, key_ref: iss.p.keyRef, ordered_at: iso(w.now) }, iss.p.sig.secretKey);
      expect(real(await press.deleteOfferPackages(del([0])))).toBe('OFFER_PACKAGE_LIVE');
      const order = signOfferUpdate({ v: 1, kind: 'offer-update', net: NET, obj: off.obj, action: 'revoke', version: 1, prev: off.head, epoch: 0, blob: (await press.getObjHead(off.obj))!.entry.blob, role: 'issuer', key_ref: iss.p.keyRef, ordered_at: iso(w.now) }, iss.p.sig.secretKey, true);
      await ok(press.updateOffer({ order, signer: iss.p.card }));
      expect(code(await claim(newMember(), off))).toBe('OFFER_REVOKED');
      expect((await press.getEntry(m.p.card, 0))).not.toBeNull();
      expect(real(await press.updateOffer({ order: { ...order, version: 2, prev: hex(entryDigest((await press.getObjHead(off.obj))!.entry)) }, signer: iss.p.card }))).toMatch(/REFUSED|OFFER_REQUEST_INVALID|OFFER_REVOKED/);
      await ok(press.deleteOfferPackages(del([0])));
      expect(code(await press.getOffer({ obj: off.obj, token: fetchToken(off.k, off.obj, PRESS_ID) }))).toBe('OFFER_REVOKED');
    });

    it('52: allow_open_offers false stops new claims; earlier cards remain', async () => {
      const off = await publish({ max: 5 });
      const m = newMember(); await ok(claim(m, off));
      w.extra = { offers: { allow_open_offers: false } }; await w.setPolicies();
      expect(real(await claim(newMember(), off))).toBe('OFFERS_NOT_ALLOWED');
      expect(await press.getEntry(m.p.card, 0)).not.toBeNull();
    });

    it('M6 (code review): a signed claim that fails a later check still uses a token; after the burst of 200 the next one is limited', async () => {
      const off = await publish({ max: 5, rate: 1 });
      let last = '';
      for (let i = 0; i < 201; i++) {
        const m = newMember(undefined, off); m.policy = { scid: 'QmSomeOtherPolicy', version: 9 };      // fails after the token is taken
        last = real(await claim(m, off));
        if (i < 200) { expect(last).not.toBe('OK'); expect(last).not.toBe('OFFER_RATE_LIMIT'); }
      }
      expect(last).toBe('OFFER_RATE_LIMIT');
    }, 300_000);

    it('M5 (code review): the row that links an offer to a new member is deleted after the retry window, and so is its journal copy', async () => {
      const off = await publish({ max: 5 });
      const m = newMember(undefined, off); await ok(claim(m, off));
      expect((await press.rawList('claim/')).length).toBe(1);
      const inJournal = async () => JSON.stringify((await press.exportJournal()).rows).includes(`"k":"claim/${off.obj}/`) && JSON.stringify((await press.exportJournal()).rows).match(new RegExp(`"k":"claim/${off.obj}/[0-9a-f]+","v"`)) !== null;
      expect(await inJournal()).toBe(true);
      await w.advance(2 * HOUR); await press.tick();
      expect((await press.rawList('claim/')).length).toBe(0);
      expect(await inJournal()).toBe(false);                                   // replaced by a tombstone in the journal rows too
    });

    it('53: an offer over the policy limits is refused at publish; publish rate limits answer with retry-after', async () => {
      expect(real(await press.publishOffer(make1({ max: 5000 }).req))).toBe('OFFER_LIMIT_EXCEEDED');
      expect(real(await press.publishOffer(make1({ max: null, expiresIn: null }).req))).toBe('OFFER_LIMIT_EXCEEDED');
      expect(real(await press.publishOffer(make1({ max: 5, expiresIn: 200 * 24 * HOUR }).req))).toBe('OFFER_LIMIT_EXCEEDED');
      w.extra = { offers: { allow_open_offers: true, open_offer_limits: { max_active_offers_per_issuer: 100 } } }; await w.setPolicies();
      await press.setLimits({ open_offers_per_issuer: 100 });
      for (let i = 0; i < 30; i++) await ok(press.publishOffer(make1({ max: 2 }).req));
      const r = await press.publishOffer(make1({ max: 2 }).req) as any;
      expect(r.code).toBe('OFFER_RATE_LIMIT'); expect(String(r.detail ?? r.debug_real)).toMatch(/retry_after=\d+/);
    }, 120_000);

    it('56, 59: the issuer recovers k from the header alone; a non-recipient cannot; the press stores neither k nor the claimant\'s K', async () => {
      const off = await publish({ max: 2 });
      const iss = w.issuer;
      const got = await ok(press.getOfferHeader({ obj: off.obj, challenge: w.challenge(iss.p, off.obj) }));
      const nonce = parseOfferHeader(unb64u(got.header)).nonce;
      const k = openEnvelope({ tag: unb64u(got.envelopes[0].tag), sealed: unb64u(got.envelopes[0].sealed) }, iss.p.kem, { net: NET, card: unhex(off.obj, 32), version: 0, nonce });
      expect(hex(k!)).toBe(hex(off.k));
      const other = newMember();
      expect(code(await press.getOfferHeader({ obj: off.obj, challenge: w.challenge(other.p, off.obj) }))).toBe('REFUSED');
      const m = newMember(); await ok(claim(m, off));
      const all = JSON.stringify(await press.rawList(''));
      for (const secret of [hex(off.k), b64u(off.k), hex(m.K), b64u(m.K)]) expect(all).not.toContain(secret);
    });

    it('58, 256: a revoked or frozen issuer stops claims and publishing; earlier cards stay valid', async () => {
      const sub = await subIssuer();
      const off = await publish({ issuer: sub, max: 5 });
      const m = newMember(undefined, off); await ok(claim(m, off));
      await ok(press.revocationOrder(w.freezeOrder(sub, w.issuer)));
      expect(real(await claim(newMember(undefined, off), off))).toBe('REVOCATION_PENDING');
      expect(real(await press.publishOffer(make1({ issuer: sub, max: 2 }).req))).toBe('REVOCATION_PENDING');
      await w.advance(1000); await ok(w.submit(sub, { updater: w.issuer.p, revoke: {} }));
      expect(real(await claim(newMember(undefined, off), off))).toBe('CARD_REVOKED');
      expect(real(await press.publishOffer(make1({ issuer: sub, max: 2 }).req))).toBe('CARD_REVOKED');
      expect(real(await press.publishOffer(make1({ max: 2 }).req))).toBe('OK');   // an offer by the root issuer is not affected
      expect(await press.getEntry(m.p.card, 0)).not.toBeNull();
    });

    it('65: deleting the content of an open-offer card leaves its proof part, with the offer core', async () => {
      const off = await publish({ max: 5 });
      const m = newMember(); await ok(claim(m, off));
      await w.advance(1000); await ok(w.submit(m, { fields: { name: 'B' } }));
      await ok(press.deletionOrder(w.deletionReq(m, m, [0])));
      expect(await press.rawGet(`c/${m.p.card}/p/${'0'.repeat(10)}`)).not.toBeNull();
      expect(await press.rawGet(`c/${m.p.card}/k/${'0'.repeat(10)}`)).toBeFalsy();
    });

    it('69, 126: a lost reply and retry returns the same certificate, one card, one place; receipts number the claims', async () => {
      const off = await publish({ max: 5 });
      const m = newMember(); const { claim: c1, built } = claimReq(m, off);
      const a = await ok(press.claimOffer(c1)), b = await ok(press.claimOffer(c1));
      expect(b.certificate.entry_digest).toBe(a.certificate.entry_digest); expect(b.receipt).toEqual(a.receipt);
      expect((await priv(off)).claims).toBe(1);
      expect(hex(built.entryDigestBytes)).toBe(a.certificate.entry_digest);
      const keys = await press.publicKeys();
      const second = await ok(claim(newMember(), off));
      expect([a.receipt.claim_no, second.receipt.claim_no]).toEqual([1, 2]);
      expect(verifyReceipt(a.receipt, unb64u(keys.cert))).toBe(true);
      expect(verifyReceipt({ ...a.receipt, claim_no: 9 }, unb64u(keys.cert))).toBe(false);
    });

    it('72: the same new card submitted to two offers certifies one version 0', async () => {
      const A = await publish({ max: 5 }), B = await publish({ max: 5 });
      const m = newMember(undefined, A);
      const { claim: c1 } = claimReq(m, A);
      await ok(press.claimOffer(c1));
      const toB = { ...c1, offer: { obj: B.obj, epoch: 0, fetch_token: fetchToken(B.k, B.obj, PRESS_ID) } };
      const resigned = signClaim({ v: 1, kind: 'offer-claim', net: NET, expires_at: toB.expires_at, offer: toB.offer, card: toB.card }, m.p.sig.secretKey, true);
      expect(real(await press.claimOffer(resigned))).toBe('OFFER_CARD_MISMATCH');
      const again = signClaim({ v: 1, kind: 'offer-claim', net: NET, expires_at: iso(w.now + 200_000), offer: c1.offer, card: c1.card }, m.p.sig.secretKey, true);
      expect(real(await press.claimOffer(again))).toBe('SCID_IN_USE');
      expect((await priv(A)).claims).toBe(1); expect((await priv(B)).claims).toBe(0);
    });

    it('71: the issuer changes between the stateless check and the transaction: the transaction refuses, nothing is written', async () => {
      const sub = await subIssuer();
      const off = await publish({ issuer: sub, max: 5 });
      const m = newMember(undefined, off); const { claim: c1 } = claimReq(m, off);
      await w.advance(1000);
      const { req } = w.build(sub, { updater: w.issuer.p, revoke: {} });
      await press.setRace(req);
      expect(real(await press.claimOffer(c1))).toBe('CARD_REVOKED');
      expect(await press.getEntry(m.p.card, 0)).toBeNull();
      expect((await priv(off)).claims).toBe(0);
    });

    it('126, 157: a routine issuer rotation keeps open offers; a compromised rotation freezes them until the issuer confirms', async () => {
      const off = await publish({ max: 5 });
      await w.advance(1000); await ok(w.rotateKeys(w.issuer));
      await ok(claim(newMember(), off));
      await w.advance(1000);
      await ok(w.recover(w.issuer));
      expect(real(await claim(newMember(), off))).toBe('OFFER_FROZEN');
      const iss = w.issuer, head = (await press.getObjHead(off.obj))!;
      const order = signOfferUpdate({ v: 1, kind: 'offer-update', net: NET, obj: off.obj, action: 'confirm', version: 1, prev: hex(entryDigest(head.entry)), epoch: 0, blob: head.entry.blob, role: 'issuer', key_ref: iss.p.keyRef, ordered_at: iso(w.now) }, iss.p.sig.secretKey, true);
      await ok(press.updateOffer({ order, signer: iss.p.card }));
      await ok(claim(newMember(), off));
      expect((await priv(off)).claims).toBe(2);
    });

    it('C3 (code review 2): a revoked issuer cannot confirm a frozen offer back to life', async () => {
      const sub = await subIssuer();
      const off = await publish({ issuer: sub, max: 5 });
      await w.advance(1000); await ok(w.recover(sub));
      expect(real(await claim(newMember(undefined, off), off))).toBe('OFFER_FROZEN');
      await w.advance(1000); await ok(w.submit(sub, { updater: w.issuer.p, revoke: {} })); await w.advance(1000);
      const head = (await press.getObjHead(off.obj))!;
      const order = signOfferUpdate({ v: 1, kind: 'offer-update', net: NET, obj: off.obj, action: 'confirm', version: 1, prev: hex(entryDigest(head.entry)), epoch: 0, blob: head.entry.blob, role: 'issuer', key_ref: sub.p.keyRef, ordered_at: iso(w.now) }, sub.p.sig.secretKey, true);
      expect(real(await press.updateOffer({ order, signer: sub.p.card }))).toBe('REQUESTER_REVOKED');
    });

    it('70: restoring an old backup of a counted offer freezes it (OFFER_FROZEN) until the issuer confirms; the counter was shipped with the journal', async () => {
      const KEY = backupKeyFrom(randomBytes(32)), certSecret = sigKeygen(unhex(SEEDS.PRESS_CERT_SEED, 32)).secretKey;
      const hexOf = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
      const offsite = new MemoryOffsite(), backup = new Backup(press as never, offsite, KEY, NET, PID, certSecret);
      const off = await publish({ max: 3 });
      await ok(claim(newMember(), off)); await w.advance(1000);
      expect(await backup.ship(w.now)).toBe(true);
      await ok(claim(newMember(), off)); await w.advance(1000); await ok(claim(newMember(), off)); await w.advance(1000);   // 3 of 3 at the press, 1 of 3 in the backup
      await w.advance(61_000); await press.tick(); const cp = (await press.getCheckpoints()).at(-1) as any;
      const keys = await press.publicKeys(), pk = Uint8Array.from(Buffer.from(keys.cert, 'base64url'));
      const holder = new IndependentHolder(NET, undefined, () => w.now), log = await press.getPublicLog();
      expect(holder.submit(PID, pk, cp, log.map(leafHashOf), log.map((x) => x.entry.obj)).ok).toBe(true);
      const second = await make(); await second.setClock(w.now);
      const w2 = new World(second, unb64u(sealingKeyOf(await press.getSealingKeys()))); w2.now = w.now; w2.issuer = w.issuer; w2.moderator = w.moderator; w2.pk = w.pk; w2.extra = w.extra; await w2.setPolicies();
      const res = await second.restoreFromFiles([...offsite.files.entries()] as [string, Uint8Array][], hexOf(KEY), cp, undefined, (await press.journalHeadNote()).head);
      expect(res.closed).toBe(true);
      expect((await second.rawGet(`of/${off.obj}/priv`) as { claims: number }).claims).toBe(1);   // the counter is in the journal
      const { cards, leaves } = gapCards(holder, PID, res.treeSize, cp.tree_size);
      const rec = genesis({ presses: [pressEntry(PID, { cert: pk, attest: pk })], holderPk: holder.publicKey });
      const body = { v: 1 as const, kind: 'gap-record' as const, net: NET, press: PID, from_position: res.treeSize, to_position: cp.tree_size, from_checkpoint: cp, to_checkpoint: cp, cards, restore_command: res.restore_command!, lost_private: { from_row: res.head + 1, to_row: (await press.journalHeadNote()).head, freezes: [], none_lost: true as const } };
      await second.setGenesis(rec);
      await ok(second.applyGap(signGapRecord(body, committee.slice(0, 2)), leaves, operatorCommand('gap', NET, PID, w.now)));
      w.sealingPk = new World(second, unb64u(sealingKeyOf(await second.getSealingKeys()))).sealingPk;     // M9: the restored press has its own random sealing key; later claims are sealed to it
      const { claim: c1 } = claimReq(newMember(), off);
      expect(real(await second.claimOffer(c1))).toBe('OFFER_FROZEN');
      const iss = w.issuer, head = (await second.getObjHead(off.obj))!;
      const order = signOfferUpdate({ v: 1, kind: 'offer-update', net: NET, obj: off.obj, action: 'confirm', version: 1, prev: hex(entryDigest(head.entry)), epoch: 0, blob: head.entry.blob, role: 'issuer', key_ref: iss.p.keyRef, ordered_at: iso(w.now) }, iss.p.sig.secretKey, true);
      await ok(second.updateOffer({ order, signer: iss.p.card }));
      expect(real(await second.claimOffer(c1))).toBe('OK');
    }, 60_000);
  });
}

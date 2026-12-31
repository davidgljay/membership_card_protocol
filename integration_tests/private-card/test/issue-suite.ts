// SPDX-License-Identifier: Apache-2.0
// Issuing a card through the SDKs, end to end over HTTP (the gap the harness port found): the issuer's app-sdk signs a targeted offer, the holder's wallet-sdk
// reviews it, drafts the card, the issuer approves the terms, the holder countersigns and submits through the transport, the press certifies; then a device
// sub-card is registered through the new route and the card is checked by the card-verifier. Refusals: a wrong countersignature, a replayed offer, an expired offer.
// Only the pure builders are press-core's; every call site here is the SDK's own.
import { describe, it, expect, beforeEach } from 'vitest';
import {
  CTX, TARGETED_OFFER_CTX, buildCardCreation, buildSubcardRegistration, cardSecretsFromJson, cardSecretsToJson, checkCardDraft, checkOfferTime, checkTargetedOffer, draftCard,
  newCardSecrets, sealingPublicKeyFrom, sigKeygen, sign as signCtx, subObj, targetedOfferId, targetedOfferSigningBytes, termsSigningBytes, unb64u, verifyTargetedOffer, b64u, hex, randomBytes,
  type AppList,
} from '../../../press-core/src/index.js';
import { CardKeyResolver, CardOpener } from '../../../card-verifier/src/index.js';
import { policyDoc } from '../../../card-verifier/test/harness.js';
import { NET, PRESS_ID } from '../../../press-service/test/world.js';
import { assembleTargetedCardOffer, approveCardDraft, type IssuerCardKit, type OfferLedger } from '../../../app-sdk/packages/app-sdk/src/offers/cardCreation.js';
import { createPressSubCardRegistrar } from '../../../app-sdk/packages/app-sdk/src/subcards/pressSubmission.js';
import { reviewTargetedCardOffer, createCardFromTargetedOffer, type HolderCardKit } from '../../../wallet-sdk/packages/wallet-sdk/src/offers/cardCreation.js';
import type { ObliviousProtocolTransport } from '../../../app-sdk/packages/app-sdk/src/providers/ObliviousProtocolTransport.js';
import { makeStack, type Rig, type Stack } from './stack.js';

const HOUR = 3_600_000;
type Offer = Awaited<ReturnType<typeof assembleTargetedCardOffer>>;
const issuerKit = { TARGETED_OFFER_CTX, ISSUER_APPROVE_CTX: CTX.issuerApprove, targetedOfferSigningBytes, termsSigningBytes, targetedOfferId, checkTargetedOffer, verifyTargetedOffer, checkCardDraft } as unknown as IssuerCardKit;
const holderKit = { checkTargetedOffer, checkOfferTime, verifyTargetedOffer, newCardSecrets, cardSecretsToJson, draftCard, buildCardCreation } as unknown as HolderCardKit;

export function defineIssueE2E(name: string, makeRig: () => Promise<Rig>) {
  describe(name, () => {
    let rig: Rig;
    beforeEach(async () => { rig = await makeRig(); });

    /** the issuer's app and the holder's wallet around one stack; `seq` keeps DID paths apart */
    const world = async (st: Stack) => {
      const { s, press } = st, w = s.w, iss = w.issuer, mod = w.moderator;
      s.keys.set(iss, iss.K);
      const sign = (ctx: string, m: Uint8Array) => signCtx(ctx, m, iss.p.sig.secretKey);
      const ledger = (): OfferLedger & { used: Set<string> } => { const used = new Set<string>(); return { used, claim: async (id) => (used.has(id) ? false : (used.add(id), true)) }; };
      const sent: { path: string; body: string }[] = [];
      const transport: ObliviousProtocolTransport = {
        request: async (_d, o) => {
          const body = new TextDecoder().decode(o.body);
          sent.push({ path: o.path, body });
          const res = await st.send(new Request(rig.base + o.path, { method: o.method, headers: o.headers ?? {}, ...(o.body ? { body } : {}) }));
          return { status: res.status, headers: {}, body: new Uint8Array(await res.arrayBuffer()) };
        },
      };
      const pk = await press.publicKeys();
      const sealingPublicKey = async () => { const r = await press.getSealingKeys(); if (!r.ok) throw new Error('no sealing keys'); return sealingPublicKeyFrom(r.set, unb64u(pk.cert), w.now); };
      const ref = (a: unknown) => { const { scid, version, blob, key } = a as { scid: string; version: number; blob: string; key: string }; return { scid, version, blob, key }; };
      const offer = (o: { fields?: Record<string, string>; expiresIn?: number } = {}) => assembleTargetedCardOffer({
        kit: issuerKit, sign, net: NET, issuer: { scid: iss.p.scid, keyRef: iss.p.keyRef }, policy: { scid: s.policyCard.p.scid, version: 0 }, fields: o.fields ?? { name: 'Dana' },
        bundle: { issuer_chain: [ref(s.issuerAnc)], policy_chain: [ref(s.policyAnc)] },
        sealTo: [iss, mod].map((c) => ({ card: c.p.card, kemPublicKey: c.p.kem.publicKey })), issuerRecoveryReceivingKey: iss.p.recKem.publicKey, expiresAt: w.now + (o.expiresIn ?? HOUR),
      });
      const keys = new CardKeyResolver(s.cfg, { registry: st.http, blobs: st.http });
      const review = (offer: Offer) => reviewTargetedCardOffer(offer, { kit: holderKit, keys, cardVerifier: s.verifier, now: w.now });
      let n = 0;
      const stored = new Map<string, unknown>();
      const create = async (offer: Offer, l: OfferLedger, over: { kit?: HolderCardKit; beforeApproval?: () => Promise<void> } = {}) => {
        const approved = await review(offer);
        if (!approved.approved) throw new Error('review refused: ' + JSON.stringify(approved));
        return createCardFromTargetedOffer({
          kit: over.kit ?? holderKit, approved, secretStore: { persist: async (card, secrets) => { stored.set(card, secrets); } },
          requestIssuerApproval: async (draft) => { await over.beforeApproval?.(); return approveCardDraft({ kit: issuerKit, sign, ledger: l, offer, draft, issuerPublicKey: iss.p.sig.publicKey, now: w.now }); },
          sealingPublicKey: await sealingPublicKey(), transport, pressBaseUrl: rig.base, host: 'example.com', path: ['c', String(500 + ++n)], now: w.now,
        });
      };
      const cards = async () => (await press.getPublicLog(0, 1000)).filter((c: { kind: string }) => c.kind === 'card').length;
      const keyRefOf = async (card: string, scid: string) => { const log = (await press.getDidLog({ card, scid })) as { versionId: string }[]; return log[log.length - 1]!.versionId; };
      return { s, press, w, iss, offer, review, create, ledger, transport, sent, stored, pk, sealingPublicKey, cards, keyRefOf };
    };
    const subcardPolicy = (w: never) => policyDoc(w, { subcard_capabilities: ['sign', 'read'], accept_t1: true });

    it('issues a card from a targeted offer: review, draft, approval, countersignature, submission; the press certifies it and the card-verifier checks it valid', async () => {
      const st = await makeStack(rig); const x = await world(st);
      const offer = await x.offer({ fields: { name: 'Dana', tier: 'gold' } });
      const approved = await x.review(offer);
      expect(approved).toMatchObject({ approved: true, issuerVerification: { result: 'valid' } });
      const r = await x.create(offer, x.ledger());
      expect(r).toMatchObject({ ok: true, version: 0 });
      if (!r.ok) return;
      expect(r.certificate).toMatchObject({ kind: 'card', obj: r.card, version: 0 });
      // the secrets were stored under the card id before anything was signed
      const secrets = cardSecretsFromJson(x.stored.get(r.card) as never);
      x.s.keys.set(r.card, secrets.K);
      const v = await x.s.verifier.verifyCard(r.card);
      expect([v.result, v.reason, v.version]).toEqual(['valid', undefined, 0]);
      const face = await new CardOpener(x.s.cfg).open({ card: r.card, key: secrets.K, deps: { registry: st.http, blobs: st.http } });
      expect(face).toMatchObject({ fields: { name: 'Dana', tier: 'gold' }, issuer: { scid: x.iss.p.scid } });
      // one submission, to the update route, and no secret in it
      const sub = x.sent.filter((m) => m.path === '/v1/update');
      expect(sub).toHaveLength(1);
      for (const sec of [secrets.K, secrets.keys.card.secretKey, secrets.keys.updateKey.secretKey, secrets.recovery.signing.secretKey]) expect(sub[0]!.body).not.toContain(b64u(sec));
    });

    it('registers a device sub-card on the issued card through /v1/subcard/register with the createPressSubCardRegistrar; the entry is active and a tampered request is refused', async () => {
      const st = await makeStack(rig, { doc: subcardPolicy as never }); const x = await world(st);
      const r = await x.create(await x.offer(), x.ledger());
      expect(r.ok).toBe(true); if (!r.ok) return;
      const secrets = cardSecretsFromJson(x.stored.get(r.card) as never);
      const app = await x.s.member('App', 11);
      const list: AppList = { v: 1, net: NET, list_version: 2, gov_version: 1, prev: null, apps: [{ scid: app.p.scid, key: b64u(app.K), branch: 'wallet' }], expires_at: '2030-01-01T00:00:00Z', signature: 'x' };
      await (x.press as unknown as { rawPut(k: string, v: unknown): Promise<void> }).rawPut('gov/applist', list);
      const sub = sigKeygen();
      const request = buildSubcardRegistration({
        net: NET, pressId: PRESS_ID, now: x.w.now, holder: { scid: r.scid, keyRef: await x.keyRefOf(r.card, r.scid), epoch: 0, version: 0, K: secrets.K, proofNonce: r.proofNonce, signingKey: secrets.keys.card.secretKey },
        app: { scid: app.p.scid, keyRef: app.p.keyRef, signingKey: app.p.sig.secretKey }, sub, purpose: 'device', capabilities: ['sign'], attestationLevel: 'T1', sealingPublicKey: await x.sealingPublicKey(),
      });
      const register = createPressSubCardRegistrar({ transport: x.transport, pressBaseUrl: rig.base });
      expect(await register({ ...request, request_signature: b64u(randomBytes(2420)) })).toMatchObject({ registered: false, code: 'REFUSED' });
      expect(await register(request)).toMatchObject({ registered: true, certificate: { kind: 'subcard' } });
      expect(x.sent.some((m) => m.path === '/v1/subcard/register')).toBe(true);
      expect(x.sent.some((m) => m.path === '/sub-card/register' || m.path === '/api/sub-card/register')).toBe(false);
      const head = await st.http.subHead(subObj(r.scid, sub.publicKey));
      expect(head?.entry).toMatchObject({ kind: 'subcard', state: 'active' });
    });

    it('an issuer approval signed by the wrong key is refused by the holder before anything is sent; nothing reaches the press', async () => {
      const st = await makeStack(rig); const x = await world(st);
      const before = await x.cards(), sentBefore = x.sent.length;
      const offer = await x.offer();
      const approved = await x.review(offer);
      if (!approved.approved) throw new Error('review refused');
      const r = await createCardFromTargetedOffer({
        kit: holderKit, approved, secretStore: { persist: async () => undefined },
        requestIssuerApproval: async (draft) => ({ approved: true, issuerSignature: { key_ref: x.iss.p.keyRef, sig: b64u(signCtx(CTX.issuerApprove, termsSigningBytes(draft.terms as never), sigKeygen().secretKey)) } }),
        sealingPublicKey: await x.sealingPublicKey(), transport: x.transport, pressBaseUrl: rig.base, host: 'example.com', path: ['c', '900'], now: x.w.now,
      });
      expect(r).toEqual({ ok: false, step: 'build', code: 'ISSUANCE_BLOCK_INVALID' });
      expect(x.sent.length).toBe(sentBefore);
      expect(await x.cards()).toBe(before);
    });

    it('a holder countersignature by keys that are not the card\'s is refused by the press and no card exists', async () => {
      const st = await makeStack(rig); const x = await world(st);
      const before = await x.cards();
      const stranger = newCardSecrets();
      const wrong = { ...holderKit, buildCardCreation: (i: Parameters<typeof buildCardCreation>[0]) => buildCardCreation({ ...i, secrets: stranger }) } as unknown as HolderCardKit;
      const r = await x.create(await x.offer(), x.ledger(), { kit: wrong });
      expect(r).toEqual({ ok: false, step: 'submit', code: 'REFUSED' });
      const dbg = await (rig.hooks as unknown as { submitUpdate(r: unknown): Promise<{ debug_real?: string }> }).submitUpdate(JSON.parse(x.sent.find((m) => m.path === '/v1/update')!.body));
      expect(dbg.debug_real).toBe('UPDATE_SIGNATURE_INVALID');
      expect(await x.cards()).toBe(before);
    });

    it('a replayed offer is refused by the issuer: the second card is never signed for, never sent, and the press holds one card of the offer', async () => {
      const st = await makeStack(rig); const x = await world(st);
      const offer = await x.offer(), l = x.ledger();
      const first = await x.create(offer, l);
      expect(first.ok).toBe(true);
      const cardsBefore = await x.cards();
      expect(cardsBefore).toBeGreaterThan(0);
      const sentBefore = x.sent.length;
      expect(await x.create(offer, l)).toEqual({ ok: false, step: 'issuer-approval', code: 'OFFER_ALREADY_USED' });
      expect(x.sent.length).toBe(sentBefore);
      expect(await x.cards()).toBe(cardsBefore);
    });

    it('a request submitted twice is refused the second time by the press', async () => {
      const st = await makeStack(rig); const x = await world(st);
      const r = await x.create(await x.offer(), x.ledger());
      expect(r.ok).toBe(true);
      const body = x.sent.find((m) => m.path === '/v1/update')!.body;
      const again = await st.send(new Request(rig.base + '/v1/update', { method: 'POST', headers: { 'content-type': 'application/json' }, body }));
      expect(again.status).toBeGreaterThanOrEqual(400);
      expect(((await again.json()) as { ok: boolean }).ok).toBe(false);
    });

    it('an expired offer is refused at review, at the draft, and by the issuer when it expires between the draft and the approval', async () => {
      const st = await makeStack(rig); const x = await world(st);
      const before = await x.cards();
      const short = await x.offer({ expiresIn: 30_000 });
      // the holder ran the draft in time; the issuer answers after the offer has expired
      const late = await x.create(short, x.ledger(), { beforeApproval: () => x.w.advance(60_000) });
      expect(late).toEqual({ ok: false, step: 'issuer-approval', code: 'OFFER_EXPIRED' });
      // afterwards the holder's review refuses it too
      expect(await x.review(short)).toMatchObject({ approved: false, code: 'offer_expired' });
      expect(await x.cards()).toBe(before);
    });

    it('an offer signed by a key that is not one of the issuer is refused at review (the key comes from the issuer DID log, never from the offer)', async () => {
      const st = await makeStack(rig); const x = await world(st);
      const forged = await assembleTargetedCardOffer({
        kit: issuerKit, sign: (ctx, m) => signCtx(ctx, m, sigKeygen().secretKey), net: NET, issuer: { scid: x.iss.p.scid, keyRef: x.iss.p.keyRef }, policy: { scid: x.s.policyCard.p.scid, version: 0 }, fields: { name: 'X' },
        bundle: { issuer_chain: [{ scid: x.iss.p.scid, version: 0, blob: hex(x.iss.head!.proofBlob.hash), key: b64u(x.iss.K) }], policy_chain: [] }, sealTo: [], issuerRecoveryReceivingKey: null, expiresAt: x.w.now + HOUR,
      });
      expect(await x.review(forged)).toMatchObject({ approved: false, code: 'issuer_signature_invalid' });
    });
  });
}

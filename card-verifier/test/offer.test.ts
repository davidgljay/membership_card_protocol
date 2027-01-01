// SPDX-License-Identifier: Apache-2.0
// Matrix row 43: a link holder verifies the offer from the package, the link's secret and the bundle alone. Also the claimed card checks valid (offer-form issuance block).
import { describe, it, expect } from 'vitest';
import { b64u, buildOfferClaim, draftOfferCard, fetchToken, hex, newCardSecrets, offerObj, sigKeygen, signClaim, unb64u } from '../../press-core/src/index.js';
import { scene, policyDoc, publishOpenOffer, claimOpenOffer, type Scene } from './harness.js';
import { openOfferClaimRecipients, verifyOfferPackage } from '../src/index.js';
import { PRESS_ID } from '../../press-service/test/world.js';

const ready = async () => {
  const s = await scene({ doc: (w) => policyDoc(w, { allow_open_offers: true }) });
  const off = await publishOpenOffer(s);
  const v = s.verifier;
  const input = (o: Partial<Parameters<typeof verifyOfferPackage>[1]> = {}) => ({ k: off.k, pkg: off.wire, obj: off.obj, offerId: off.id, ...o });
  return { s, off, v, input };
};
const t = (s: Scene) => s.w.now;

describe('43: a link holder verifies the offer from the package, k and the bundle alone', () => {
  it('a good offer verifies: the issuer chain to the root with only the bundle key, the issuer signature, the open registry head', async () => {
    const { v, input, off } = await ready();
    const r = await verifyOfferPackage(v, input());
    expect(r.ok).toBe(true);
    if (r.ok) { expect(r.core.max_acceptances).toBe(5); expect(r.details.proposed_fields).toEqual({ name: 'Member' }); expect(r.issuer.result).toBe('valid'); expect(r.id).toBe(off.id); }
  });
  it('refuses a wrong k, a wrong id in the link, another offer object, and a package that is not the registered one', async () => {
    const { v, input, off, s } = await ready();
    expect((await verifyOfferPackage(v, input({ k: new Uint8Array(32).fill(3) }))).ok).toBe(false);
    expect(await verifyOfferPackage(v, input({ offerId: '11'.repeat(32) }))).toMatchObject({ ok: false, code: 'OFFER_ID_MISMATCH' });
    expect((await verifyOfferPackage(v, input({ obj: offerObj('22'.repeat(32)) }))).ok).toBe(false);
    const other = await publishOpenOffer(s);
    expect(await verifyOfferPackage(v, { k: off.k, pkg: other.wire, obj: off.obj })).toMatchObject({ ok: false });
  });
  it('refuses a core signed by another key (the press already refuses it at publish), a head that does not match its certificate, and an expired offer', async () => {
    const s = await scene({ doc: (w) => policyDoc(w, { allow_open_offers: true }) });
    await expect(publishOpenOffer(s, { signWith: sigKeygen().secretKey })).rejects.toThrow();         // the press refuses it at publish
    const off = await publishOpenOffer(s);
    s.registry.mutateSubHead = (h) => ({ ...h, entry: { ...h.entry, state: 'revoked' } as never });
    expect((await verifyOfferPackage(s.verifier, { k: off.k, pkg: off.wire, obj: off.obj })).ok).toBe(false);   // a changed head no longer matches its certificate
    s.registry.mutateSubHead = undefined;
    await s.w.advance(31 * 86_400_000);
    expect(await verifyOfferPackage(s.verifier, { k: off.k, pkg: off.wire, obj: off.obj })).toMatchObject({ ok: false, code: 'OFFER_EXPIRED' });
  });
  it('the card claimed from the offer checks valid, through the offer entries of the registry', async () => {
    const { s, off } = await ready();
    const { card, result } = await claimOpenOffer(s, off, 'Claimer', 71);
    expect(result.ok).toBe(true);
    const r = await s.verifier.verifyCard(card.p.card);
    expect([r.result, r.reason]).toEqual(['valid', undefined]);
  });
});

describe('a wallet builds the claim from the verified offer alone (claim recipients, then press-core\'s buildOfferClaim)', () => {
  it('the recipients are the issuer, the policy\'s key recipients and the issuer\'s recovery receiving key, read with the bundle\'s keys', async () => {
    const { s, off, v, input } = await ready();
    const verdict = await verifyOfferPackage(v, input());
    if (!verdict.ok) throw new Error(verdict.code);
    const r = await openOfferClaimRecipients(v, verdict);
    if (!r.ok) throw new Error(r.code);
    const w = s.w;
    expect(r.sealTo.map((x) => x.card).sort()).toEqual([w.issuer.p.card, w.moderator.p.card].sort());
    expect(r.sealTo.find((x) => x.card === w.issuer.p.card)!.kem_public_key).toBe(b64u(w.issuer.p.kem.publicKey));
    expect(r.sealTo.find((x) => x.card === w.moderator.p.card)!.kem_public_key).toBe(b64u(w.moderator.p.kem.publicKey));
    expect(r.issuerRecoveryReceivingKey).toBe(b64u(w.issuer.p.recKem.publicKey));
    void off;
  });
  it('a claim built from the verdict is accepted by the press, the card checks valid, and a second claim of the same offer is a second card', async () => {
    const { s, off, v, input } = await ready();
    const verdict = await verifyOfferPackage(v, input());
    if (!verdict.ok) throw new Error(verdict.code);
    const rec = await openOfferClaimRecipients(v, verdict);
    if (!rec.ok) throw new Error(rec.code);
    const claimOnce = async () => {
      const secrets = newCardSecrets();
      const draft = draftOfferCard({ secrets, host: 'example.com', path: ['c', 'a1b2c3'], now: s.w.now });
      const built = buildOfferClaim({
        offer: { core: verdict.core, details: verdict.details, bundle: verdict.bundle }, obj: off.obj, fetchToken: fetchToken(off.k, off.obj, PRESS_ID), epoch: 0, secrets, draft,
        sealTo: rec.sealTo, issuerRecoveryReceivingKey: rec.issuerRecoveryReceivingKey, sealingPublicKey: s.w.sealingPk, now: s.w.now,
      });
      const res = await s.press.claimOffer(built.request as never);
      return { built, res, secrets };
    };
    const a = await claimOnce();
    expect(a.res.ok).toBe(true);
    expect((a.res as { receipt?: { claim_no: number } }).receipt?.claim_no).toBe(1);
    s.keys.set(a.built.card, a.secrets.K);
    const r = await s.verifier.verifyCard(a.built.card);
    expect([r.result, r.reason]).toEqual(['valid', undefined]);
    const b = await claimOnce();
    expect(b.res.ok).toBe(true);
    expect(b.built.card).not.toBe(a.built.card);
    // the same signed claim again is the same answer and uses no second place
    const again = await s.press.claimOffer(a.built.request as never);
    expect(again.ok).toBe(true);
    expect((again as { receipt?: { claim_no: number } }).receipt?.claim_no).toBe(1);
  });
  it('a claim of an offer whose recipients were left out is refused by the press (the builder does not invent recipients)', async () => {
    const { s, off, v, input } = await ready();
    const verdict = await verifyOfferPackage(v, input());
    if (!verdict.ok) throw new Error(verdict.code);
    const secrets = newCardSecrets();
    const draft = draftOfferCard({ secrets, host: 'example.com', path: ['c', 'a1b2c3'], now: s.w.now });
    const built = buildOfferClaim({
      offer: { core: verdict.core, details: verdict.details, bundle: verdict.bundle }, obj: off.obj, fetchToken: fetchToken(off.k, off.obj, PRESS_ID), epoch: 0, secrets, draft,
      sealTo: [], issuerRecoveryReceivingKey: null, sealingPublicKey: s.w.sealingPk, now: s.w.now,
    });
    const res = await s.press.claimOffer(built.request as never);
    expect(res.ok).toBe(false);
  });
});
void b64u; void hex; void t; void sigKeygen; void signClaim; void offerObj; void unb64u;

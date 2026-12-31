// SPDX-License-Identifier: Apache-2.0
// Matrix row 43: a link holder verifies the offer from the package, the link's secret and the bundle alone. Also the claimed card checks valid (offer-form issuance block).
import { describe, it, expect } from 'vitest';
import { b64u, hex, offerObj, sigKeygen, unb64u } from '../../press-core/src/index.js';
import { scene, policyDoc, publishOpenOffer, claimOpenOffer, type Scene } from './harness.js';
import { verifyOfferPackage } from '../src/index.js';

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
void b64u; void hex; void t;

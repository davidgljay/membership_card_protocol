import { describe, it, expect, vi } from 'vitest';
import { canonicalize, keccak256 } from '@membership-card-protocol/app-sdk';
import { openOfferSlots } from '../../src/offers/openOfferSlots.js';

const offer = { offer_type: 'open', max_acceptances: 5, issuer_signature: 'sig', proposed_fields: { tier: 'early' } };

describe('openOfferSlots', () => {
  it('reads the count under the offer id the press uses and reports slots left', async () => {
    const getOpenOfferUseCount = vi.fn(async () => 3);
    const slots = await openOfferSlots(offer, { getOpenOfferUseCount });
    expect(getOpenOfferUseCount).toHaveBeenCalledWith(keccak256(canonicalize(offer)));
    expect(slots).toMatchObject({ used: 3, max: 5, left: 2, full: false });
  });
  it('is full at capacity, and never reports negative slots', async () => {
    expect(await openOfferSlots(offer, { getOpenOfferUseCount: async () => 5 })).toMatchObject({ left: 0, full: true });
    expect(await openOfferSlots(offer, { getOpenOfferUseCount: async () => 7 })).toMatchObject({ left: 0, full: true });
  });
  it('an unconstrained offer has no limit', async () => {
    const slots = await openOfferSlots({ ...offer, max_acceptances: null }, { getOpenOfferUseCount: async () => 40 });
    expect(slots).toMatchObject({ used: 40, max: null, left: null, full: false });
  });
  it('throws when the provider cannot read counts', async () => {
    await expect(openOfferSlots(offer, {})).rejects.toThrow(/getOpenOfferUseCount/);
  });
});

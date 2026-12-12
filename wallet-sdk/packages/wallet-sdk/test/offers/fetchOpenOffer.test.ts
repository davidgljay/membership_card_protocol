import { describe, it, expect, vi } from 'vitest';
import { canonicalize, keccak256, type ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { fetchOpenOffer, parseOfferLink } from '../../src/offers/fetchOpenOffer.js';

const offer = { offer_type: 'open', policy_id: 'QmP', issuer_signature: 'sig', max_acceptances: 3 };
const offerId = keccak256(canonicalize(offer));

function transport(status: number, body: unknown) {
  return {
    request: vi.fn(async () => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) })),
  } as unknown as ObliviousProtocolTransport;
}

describe('parseOfferLink', () => {
  it('reads o, p, w and wallet_hint from the fragment', () => {
    const link = parseOfferLink(`https://login.membershipcard.io/offer#o=0x${offerId}&p=https://press.example/x&w=https://wallet.example&wallet_hint=abc`);
    expect(link).toEqual({ offerId, pressOrigin: 'https://press.example', walletServiceOrigin: 'https://wallet.example', walletHint: 'abc' });
  });
  it('a missing offer id or a non-https press is a broken link', () => {
    expect(parseOfferLink('https://r/offer#p=https://press.example')).toBeNull();
    expect(parseOfferLink(`https://r/offer#o=${offerId}&p=http://press.example`)).toBeNull();
    expect(parseOfferLink(`https://r/offer#o=${offerId}`)).toBeNull();
  });
});

describe('fetchOpenOffer', () => {
  it('GETs the offer from its press through the transport and returns it', async () => {
    const t = transport(200, offer);
    expect(await fetchOpenOffer(t, { offerId, pressOrigin: 'https://press.example' })).toEqual(offer);
    expect(t.request).toHaveBeenCalledWith({ kind: 'press', baseUrl: 'https://press.example' }, { method: 'GET', path: `/api/open-offer/0x${offerId}` });
  });
  it('returns null on 404', async () => {
    expect(await fetchOpenOffer(transport(404, { error: 'NOT_FOUND' }), { offerId, pressOrigin: 'https://press.example' })).toBeNull();
  });
  it('refuses a document that does not hash to the offer id (a swapped offer)', async () => {
    await expect(
      fetchOpenOffer(transport(200, { ...offer, max_acceptances: 99 }), { offerId, pressOrigin: 'https://press.example' })
    ).rejects.toThrow(/does not match/);
  });
});

import { describe, it, expect, vi } from 'vitest';
import type { ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { submitOpenOfferClaim } from '../../src/offers/openOfferClaim.js';

// Changed with the design: the claim is press-core's `ClaimRequest` (the version 0 card inside it), posted to `POST /v1/offer/claim`; the answer is the
// card's certificate, the head attestation and the press's signed receipt, or a code. It is a value, never a thrown message (as `submitCardCreation`).
const CLAIM = { v: 1, kind: 'offer-claim', net: 'n', expires_at: 't', offer: { obj: 'ab'.repeat(32), epoch: 0, fetch_token: 'cd'.repeat(32) }, card: { entry: {} }, claim_signature: 's' };
const CERT = { time: '2026-12-31T12:00:00Z', recertified: false };
const ATT = { as_of: '2026-12-31T12:00:00Z' };
const RECEIPT = { net: 'n', offer_id: 'ee'.repeat(32), card_obj: 'ff'.repeat(32), claim_no: 3, signature: 'sig' };
const t = (status: number, body: unknown) => ({ request: vi.fn(async () => ({ status, headers: {}, body: new TextEncoder().encode(typeof body === 'string' ? body : JSON.stringify(body)) })) }) as unknown as ObliviousProtocolTransport & { request: ReturnType<typeof vi.fn> };

describe('submitOpenOfferClaim', () => {
  it('POSTs the claim to /v1/offer/claim on the offer\'s press through the transport and returns the certificate, the attestation and the receipt', async () => {
    const tr = t(200, { ok: true, certificate: CERT, attestation: ATT, receipt: RECEIPT });
    const r = await submitOpenOfferClaim(tr, { baseUrl: 'https://press.example' }, CLAIM as never);
    expect(r).toEqual({ ok: true, certificate: CERT, attestation: ATT, receipt: RECEIPT });
    const [dest, req] = tr.request.mock.calls[0] as [unknown, { method: string; path: string; headers: Record<string, string>; body: Uint8Array }];
    expect(dest).toEqual({ kind: 'press', baseUrl: 'https://press.example' });
    expect([req.method, req.path, req.headers['content-type']]).toEqual(['POST', '/v1/offer/claim', 'application/json']);
    expect(JSON.parse(new TextDecoder().decode(req.body))).toEqual(CLAIM);
  });
  it('carries `revalidated` when the press says the issuer changed while the claim was checked', async () => {
    const r = await submitOpenOfferClaim(t(200, { ok: true, certificate: CERT, attestation: ATT, receipt: RECEIPT, revalidated: true }), { baseUrl: 'https://p' }, CLAIM as never);
    expect(r).toMatchObject({ ok: true, revalidated: true });
  });
  it('a refusal is the press\'s code and the status, not a throw (OFFER_FULL, OFFER_EXPIRED, OFFER_EPOCH_STALE, SCID_IN_USE, ...)', async () => {
    expect(await submitOpenOfferClaim(t(422, { ok: false, code: 'OFFER_FULL' }), { baseUrl: 'https://p' }, CLAIM as never)).toEqual({ ok: false, code: 'OFFER_FULL', status: 422 });
    expect(await submitOpenOfferClaim(t(429, { ok: false, code: 'RATE_LIMITED' }), { baseUrl: 'https://p' }, CLAIM as never)).toEqual({ ok: false, code: 'RATE_LIMITED', status: 429 });
  });
  it('an unreachable press, an unreadable answer and a 200 without a certificate are codes too', async () => {
    const down = { request: async () => { throw new Error('relay'); } } as unknown as ObliviousProtocolTransport;
    expect(await submitOpenOfferClaim(down, { baseUrl: 'https://p' }, CLAIM as never)).toEqual({ ok: false, code: 'PRESS_UNREACHABLE', status: 0 });
    expect(await submitOpenOfferClaim(t(502, '<html>'), { baseUrl: 'https://p' }, CLAIM as never)).toEqual({ ok: false, code: 'PRESS_ERROR', status: 502 });
    expect(await submitOpenOfferClaim(t(200, { ok: true }), { baseUrl: 'https://p' }, CLAIM as never)).toEqual({ ok: false, code: 'PRESS_ERROR', status: 200 });
  });
});

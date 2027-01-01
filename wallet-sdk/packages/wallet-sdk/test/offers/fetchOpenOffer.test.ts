import { describe, it, expect, vi } from 'vitest';
import { bytesToBase64Url, type ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { fetchToken, formatOfferLink } from '../../../../../press-core/src/index.js';
import { fetchOpenOffer, offerFetchToken, parseOfferLink, pressForOfferLink, OpenOfferFetchError } from '../../src/offers/fetchOpenOffer.js';

// Changed with the design (open offers in the private card format): the link carries the offer object `o`, the offer key `k` and the press `p` (design
// 2.3), the press is asked with a fetch token, and the answer is the encrypted package, not a signed document; checking it is card-verifier's.
const K = new Uint8Array(32).map((_, i) => i + 1);
const OBJ = 'ab'.repeat(32);
const PRESS_ID = 'press-1';
const PRESS_URL = 'https://press.example';
const link = (over: Partial<Parameters<typeof formatOfferLink>[0]> = {}) => formatOfferLink({ router: 'https://login.membershipcard.io', o: OBJ, k: K, p: PRESS_URL, ...over });

function transport(status: number, body: unknown) {
  return { request: vi.fn(async () => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) })) } as unknown as ObliviousProtocolTransport & { request: ReturnType<typeof vi.fn> };
}
const good = {
  ok: true, frozen: false,
  entry: { kind: 'offer', net: 'n', obj: OBJ, version: 0, state: 'open', epoch: 2, blob: 'cd'.repeat(32), prev: '00'.repeat(32) },
  certificate: { time: '2026-12-31T12:00:00Z', recertified: false },
  package: { header: 'aGVhZGVy', ciphertext: 'Y3Q', envelopes: [{ tag: 't', sealed: 's' }] },
};

describe('parseOfferLink', () => {
  it('reads o, k, p, w and h from the fragment, as press-core writes them', () => {
    const l = parseOfferLink(link({ w: 'https://wallet.example', h: 'hint' }));
    expect(l).toMatchObject({ offerObj: OBJ, pressOrigin: PRESS_URL, walletServiceOrigin: 'https://wallet.example', walletHint: 'hint' });
    expect(Array.from(l!.k)).toEqual(Array.from(K));
  });
  it('reads the bare fragment too, and a press with a path is reduced to its origin', () => {
    const l = parseOfferLink(`o=${OBJ}&k=${bytesToBase64Url(K)}&p=https://press.example/x`);
    expect(l).toMatchObject({ offerObj: OBJ, pressOrigin: PRESS_URL });
  });
  it('a missing object id, a missing or short key, or a non-https press is a broken link', () => {
    expect(parseOfferLink(`https://r/offer#k=${bytesToBase64Url(K)}&p=${PRESS_URL}`)).toBeNull();
    expect(parseOfferLink(`https://r/offer#o=${OBJ}&p=${PRESS_URL}`)).toBeNull();
    expect(parseOfferLink(`https://r/offer#o=${OBJ}&k=${bytesToBase64Url(K.slice(0, 16))}&p=${PRESS_URL}`)).toBeNull();
    expect(parseOfferLink(`https://r/offer#o=${OBJ}&k=${bytesToBase64Url(K)}&p=http://press.example`)).toBeNull();
    expect(parseOfferLink(`https://r/offer#o=${OBJ}&k=${bytesToBase64Url(K)}`)).toBeNull();
    expect(parseOfferLink(`https://r/offer#o=nothex&k=${bytesToBase64Url(K)}&p=${PRESS_URL}`)).toBeNull();
  });
  it('the old 0x-prefixed object id is not read: a link is the design 2.3 form only', () => {
    expect(parseOfferLink(`https://r/offer#o=0x${OBJ}&k=${bytesToBase64Url(K)}&p=${PRESS_URL}`)).toBeNull();
  });
});

describe('pressForOfferLink', () => {
  const presses = [{ press_id: 'other', url: 'https://other.example' }, { press_id: PRESS_ID, url: 'https://press.example/' }];
  it('names the governance press whose address is the link\'s press (by origin)', () => {
    expect(pressForOfferLink(parseOfferLink(link())!, presses)).toEqual({ press_id: PRESS_ID, url: 'https://press.example/' });
  });
  it('a press that is not in the list is null: the wallet does not connect to it', () => {
    expect(pressForOfferLink(parseOfferLink(link({ p: 'https://evil.example' }))!, presses)).toBeNull();
    expect(pressForOfferLink(parseOfferLink(link())!, [])).toBeNull();
  });
});

describe('offerFetchToken', () => {
  it('is press-core\'s fetch token: H("mcp/offer/v1/fetch", k, offer object, press id)', () => {
    expect(offerFetchToken(K, OBJ, PRESS_ID)).toBe(fetchToken(K, OBJ, PRESS_ID));
    expect(offerFetchToken(K, OBJ, 'press-2')).not.toBe(offerFetchToken(K, OBJ, PRESS_ID));
  });
});

describe('fetchOpenOffer', () => {
  it('POSTs the fetch token to the offer\'s press through the transport and returns the package, the entry\'s epoch and the freeze flag', async () => {
    const t = transport(200, good);
    const l = parseOfferLink(link())!;
    const r = await fetchOpenOffer(t, l, { pressId: PRESS_ID });
    expect(r).toMatchObject({ link: l, pressId: PRESS_ID, epoch: 2, frozen: false, package: good.package });
    expect(t.request).toHaveBeenCalledTimes(1);
    const [dest, req] = t.request.mock.calls[0] as [unknown, { method: string; path: string; body: Uint8Array }];
    expect(dest).toEqual({ kind: 'press', baseUrl: PRESS_URL });
    expect(req.method).toBe('POST');
    expect(req.path).toBe(`/v1/offer/${OBJ}/fetch`);
    const body = JSON.parse(new TextDecoder().decode(req.body));
    expect(body).toEqual({ token: fetchToken(K, OBJ, PRESS_ID) });
    expect(JSON.stringify(body)).not.toContain(bytesToBase64Url(K));   // k itself never leaves the device
  });
  it('an offer the press does not know, or a link whose key is stale, is null (the press answers both the same way)', async () => {
    expect(await fetchOpenOffer(transport(422, { ok: false, code: 'OFFER_LINK_STALE' }), parseOfferLink(link())!, { pressId: PRESS_ID })).toBeNull();
  });
  it('a revoked offer and every other refusal is an OpenOfferFetchError with the press\'s code', async () => {
    const err = await fetchOpenOffer(transport(422, { ok: false, code: 'OFFER_REVOKED' }), parseOfferLink(link())!, { pressId: PRESS_ID }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(OpenOfferFetchError);
    expect((err as OpenOfferFetchError).code).toBe('OFFER_REVOKED');
    const err2 = await fetchOpenOffer(transport(500, 'oops'), parseOfferLink(link())!, { pressId: PRESS_ID }).catch((e: unknown) => e);
    expect((err2 as OpenOfferFetchError).code).toBe('PRESS_ERROR');
  });
  it('an answer that is not an offer package is refused', async () => {
    const err = await fetchOpenOffer(transport(200, { ok: true, entry: good.entry }), parseOfferLink(link())!, { pressId: PRESS_ID }).catch((e: unknown) => e);
    expect((err as OpenOfferFetchError).code).toBe('PRESS_BAD_RESPONSE');
  });
});

import { canonicalize, keccak256, type ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

/**
 * The parts of a hosted claim link (`open_offer_creation.md` step 8, D18):
 * `https://<router>/offer#o=<offer_id>&p=<press origin>&w=<wallet service origin>&wallet_hint=<app card>`.
 */
export interface OfferLink {
  /** Offer id, unprefixed lowercase hex. */
  offerId: string;
  /** The press that hosts the offer (an https origin). */
  pressOrigin: string;
  /** Optional wallet service a new wallet is set up with. */
  walletServiceOrigin?: string;
  /** Optional sender's wallet app card. */
  walletHint?: string;
}

function httpsOrigin(value: string | null): string | undefined {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.origin : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Parses a hosted claim link, or the bare fragment (`o=…&p=…`). Returns null
 * for a broken link: no offer id, or a press that is not an https origin.
 */
export function parseOfferLink(link: string): OfferLink | null {
  const hash = link.includes('#') ? link.slice(link.indexOf('#') + 1) : link;
  const params = new URLSearchParams(hash);
  const o = (params.get('o') ?? '').toLowerCase().replace(/^0x/, '');
  const pressOrigin = httpsOrigin(params.get('p'));
  if (!/^[0-9a-f]{64}$/.test(o) || !pressOrigin) return null;
  const walletServiceOrigin = httpsOrigin(params.get('w'));
  const walletHint = params.get('wallet_hint') ?? undefined;
  return {
    offerId: o,
    pressOrigin,
    ...(walletServiceOrigin ? { walletServiceOrigin } : {}),
    ...(walletHint ? { walletHint } : {}),
  };
}

/**
 * Fetches a hosted open offer from its press (`GET /open-offer/:offer_id`,
 * `press.md` §5.2), through the oblivious transport so the press doesn't see
 * the device's address. Returns null if the press has no such offer.
 *
 * The press is only a host: this checks that the document it returns hashes
 * to the requested offer id, so a press can withhold an offer but can't swap
 * one. The caller still reviews the offer's signature and chain
 * (`reviewOpenOffer`) before showing it as genuine.
 */
export async function fetchOpenOffer(
  transport: ObliviousProtocolTransport,
  link: OfferLink
): Promise<Record<string, unknown> | null> {
  const response = await transport.request(
    { kind: 'press', baseUrl: link.pressOrigin },
    { method: 'GET', path: `/api/open-offer/0x${link.offerId}` }
  );
  if (response.status === 404) return null;
  if (response.status < 200 || response.status >= 300) {
    throw new Error(`fetchOpenOffer: GET /open-offer returned status ${response.status}`);
  }
  const offer = JSON.parse(new TextDecoder().decode(response.body)) as Record<string, unknown>;
  if (keccak256(canonicalize(offer)) !== link.offerId) {
    throw new Error('fetchOpenOffer: the press returned a document that does not match the offer id');
  }
  return offer;
}

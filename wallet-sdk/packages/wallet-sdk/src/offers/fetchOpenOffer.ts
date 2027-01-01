import { base64UrlToBytes, labelledHash, type ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

/**
 * The parts of a claim link of the private card format (design 2.3; `open_offer_creation.md` step 8):
 * `https://<router>/offer#o=<offer object, hex>&k=<offer key, base64url>&p=<press origin>&w=<wallet service origin>&h=<wallet hint>`.
 * Every part is in the fragment, so the router host never sees it. `k` is the capability: it opens the offer package.
 */
export interface OfferLink {
  /** The offer's registry object id (`o`): 64 lowercase hex digits. Not the offer id; `offerObj(offerId(core))`. */
  offerObj: string;
  /** The offer key `k` (32 bytes). Keep it in memory only; it is never sent to a press. */
  k: Uint8Array;
  /** The press that hosts the offer (an https origin). Checked against the governance press list before the wallet connects. */
  pressOrigin: string;
  /** Optional wallet service a new wallet is set up with. */
  walletServiceOrigin?: string;
  /** Optional sender's wallet app card (`h`). */
  walletHint?: string;
}

/** A press of the governance record, as much of it as an offer needs: its id (the fetch token is made for it) and its address. */
export interface GovernancePress { press_id: string; url: string }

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
 * Parses a claim link, or the bare fragment (`o=…&k=…&p=…`). Returns null for a broken link: no object id (64 lowercase hex digits), no 32-byte key, or a
 * press that is not an https origin.
 */
export function parseOfferLink(link: string): OfferLink | null {
  const hash = link.includes('#') ? link.slice(link.indexOf('#') + 1) : link;
  const params = new URLSearchParams(hash);
  const o = params.get('o') ?? '';
  const kText = params.get('k');
  const pressOrigin = httpsOrigin(params.get('p'));
  if (!/^[0-9a-f]{64}$/.test(o) || !kText || !pressOrigin) return null;
  let k: Uint8Array;
  try {
    k = base64UrlToBytes(kText);
  } catch {
    return null;
  }
  if (k.length !== 32) return null;
  const walletServiceOrigin = httpsOrigin(params.get('w'));
  const walletHint = params.get('h') ?? undefined;
  return {
    offerObj: o,
    k,
    pressOrigin,
    ...(walletServiceOrigin ? { walletServiceOrigin } : {}),
    ...(walletHint ? { walletHint } : {}),
  };
}

/**
 * The governance press a link names: the listed press whose address has the link's origin. Null when the press is not listed; the wallet does not connect
 * to it (design 2.3, L3). The fetch token and the claim are made for this press's id.
 */
export function pressForOfferLink(link: OfferLink, presses: GovernancePress[]): GovernancePress | null {
  return presses.find((p) => httpsOrigin(p.url) === link.pressOrigin) ?? null;
}

/** `H("mcp/offer/v1/fetch", k, offer object, press id)` (design 2.2): what the press checks against its stored `fetch-check`. Lowercase hex. */
export function offerFetchToken(k: Uint8Array, offerObj: string, pressId: string): string {
  return bytesToHex(labelledHash('mcp/offer/v1/fetch', k, hexToBytes(offerObj), new TextEncoder().encode(pressId)));
}

/** The encrypted offer package as the press serves it (`press-service` `OfferPackageWire`). */
export interface OfferPackageWire { header: string; ciphertext: string; envelopes: { tag: string; sealed: string }[] }

/** What `POST /v1/offer/:obj/fetch` gave, with what the wallet asked it with. Review it with `reviewOpenOffer` before anything is shown. */
export interface FetchedOpenOffer {
  link: OfferLink;
  /** The governance press id the fetch token was made for. */
  pressId: string;
  package: OfferPackageWire;
  /** The epoch of the offer's registry entry; a claim names it. */
  epoch: number;
  /** True while the press holds the offer frozen (an issuer key rotation or a restore awaits the issuer's confirmation): a claim is refused until then. */
  frozen: boolean;
}

/** A refusal or failure of the fetch, with the press's code (`OFFER_REVOKED`, `RATE_LIMITED`, `PRESS_ERROR`, `PRESS_BAD_RESPONSE`, `PRESS_UNREACHABLE`). */
export class OpenOfferFetchError extends Error {
  constructor(readonly code: string, readonly status: number) {
    super(`fetchOpenOffer: the press answered ${code} (status ${status})`);
    this.name = 'OpenOfferFetchError';
  }
}

/**
 * Fetches a hosted open offer from its press (`POST /v1/offer/:obj/fetch` with the fetch token, `press_registry.md`; the route is shared by server and
 * client), through the oblivious transport so the press does not see the device's address. Returns null when the press does not know the offer or the
 * token does not match (`OFFER_LINK_STALE`: the press answers both the same way).
 *
 * The press is only a host, and this checks nothing about the offer: the package is opened and verified by card-verifier's `verifyOfferPackage` through
 * `reviewOpenOffer`, which also checks that the registry carries this very package. Throws {@link OpenOfferFetchError}.
 */
export async function fetchOpenOffer(
  transport: ObliviousProtocolTransport,
  link: OfferLink,
  press: { pressId: string }
): Promise<FetchedOpenOffer | null> {
  let response;
  try {
    response = await transport.request(
      { kind: 'press', baseUrl: link.pressOrigin },
      {
        method: 'POST',
        path: `/v1/offer/${link.offerObj}/fetch`,
        headers: { 'content-type': 'application/json' },
        body: new TextEncoder().encode(JSON.stringify({ token: offerFetchToken(link.k, link.offerObj, press.pressId) })),
      }
    );
  } catch {
    throw new OpenOfferFetchError('PRESS_UNREACHABLE', 0);
  }
  type Answer = { ok?: unknown; code?: unknown; frozen?: unknown; entry?: { epoch?: unknown }; package?: unknown };
  const parse = (): Answer | null => {
    try {
      return JSON.parse(new TextDecoder().decode(response.body)) as Answer;
    } catch {
      return null;
    }
  };
  const body = parse();
  if (response.status >= 200 && response.status < 300 && body?.ok === true) {
    const pkg = body.package as OfferPackageWire | undefined;
    if (!pkg || typeof pkg.header !== 'string' || typeof pkg.ciphertext !== 'string' || !Array.isArray(pkg.envelopes) || typeof body.entry?.epoch !== 'number') {
      throw new OpenOfferFetchError('PRESS_BAD_RESPONSE', response.status);
    }
    return { link, pressId: press.pressId, package: pkg, epoch: body.entry.epoch, frozen: body.frozen === true };
  }
  const code = typeof body?.code === 'string' ? body.code : 'PRESS_ERROR';
  if (code === 'OFFER_LINK_STALE') return null;
  throw new OpenOfferFetchError(code, response.status);
}

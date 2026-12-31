// SPDX-License-Identifier: Apache-2.0
// The press HTTP routes (press_registry.md 0.10 section 7 and 8.1, private_card_format.md 6.3). One table: the server (`http.ts`) and the
// test client bind to it, so a route is spelled once. Everything is JSON. A fetch proof is never in a URL (PCF 6.3): proofs travel in a
// header (status) or a body (blob).
//
// Not routes (operator actions, over the Durable Object RPC or in process only): tick, takeover, backup and gap records, journal export,
// alarms, every test hook. Notices of a card (`getNotices`) are not a route either: they show freezes, links and offers (C4); a signed-challenge route
// with sealed notices may follow.

export type RouteSpec = {
  /** the PressService method */
  name: string;
  verb: 'GET' | 'POST';
  /** `:name` segments are path parameters */
  path: string;
  /** the method takes these as positional arguments (read from the path, the query or the body); otherwise one request object */
  args?: string[];
  /** query parameters that are integers */
  ints?: string[];
  /** a null result is a 404 (`NOT_FOUND`) */
  nullIs404?: boolean;
};

export const ROUTES: RouteSpec[] = [
  // public reads
  { name: 'publicKeys', verb: 'GET', path: '/v1/press' },
  { name: 'getSealingKeys', verb: 'GET', path: '/v1/press/sealing-keys' },
  { name: 'getStatus', verb: 'GET', path: '/v1/card/:card/status' },
  { name: 'getEntry', verb: 'GET', path: '/v1/card/:card/entry/:version', args: ['card', 'version'], nullIs404: true },
  
  { name: 'getObjEntries', verb: 'GET', path: '/v1/obj/:obj/entries', args: ['obj', 'from'], ints: ['from'] },
  { name: 'getSubHead', verb: 'GET', path: '/v1/obj/:obj/head', args: ['obj'] },
  { name: 'getAppList', verb: 'GET', path: '/v1/app-list' },
  { name: 'getPublicLog', verb: 'GET', path: '/v1/log', args: ['from', 'limit'], ints: ['from', 'limit'] },
  { name: 'getGovernance', verb: 'GET', path: '/v1/governance' },
  { name: 'getCheckpoints', verb: 'GET', path: '/v1/checkpoints' },
  { name: 'getRecertifiedLists', verb: 'GET', path: '/v1/recertified-lists' },
  { name: 'listOffers', verb: 'GET', path: '/v1/issuer/:issuerCard/offers', args: ['issuerCard'] },
  // reads that carry a proof or a signed challenge in the body
  { name: 'getBlob', verb: 'POST', path: '/v1/card/:card/blob' },
  // M1: the DID log, against the DID (`scid`) or a fetch proof in the body; never by card id alone
  { name: 'getDidLog', verb: 'POST', path: '/v1/card/:card/did', nullIs404: true },
  { name: 'getDeletionOrder', verb: 'POST', path: '/v1/card/:card/deletion-order' },
  { name: 'getHeader', verb: 'POST', path: '/v1/card/:card/header' },
  { name: 'getKeyNotices', verb: 'POST', path: '/v1/card/:card/key-notices' },
  { name: 'getIssuedIndex', verb: 'POST', path: '/v1/card/:card/issued-index' },
  { name: 'getOffer', verb: 'POST', path: '/v1/offer/:obj/fetch' },
  { name: 'getOfferHeader', verb: 'POST', path: '/v1/offer/:obj/header' },
  // writes: every one is checked by the press against signatures in the request
  { name: 'submitUpdate', verb: 'POST', path: '/v1/update' },
  { name: 'revocationOrder', verb: 'POST', path: '/v1/revocation' },
  { name: 'freezeCancel', verb: 'POST', path: '/v1/freeze/cancel' },
  { name: 'recoveryHold', verb: 'POST', path: '/v1/recovery/hold' },
  { name: 'deletionOrder', verb: 'POST', path: '/v1/deletion' },
  { name: 'envelopeDeletionOrder', verb: 'POST', path: '/v1/envelope-deletion' },
  { name: 'ackIssued', verb: 'POST', path: '/v1/issued-ack' },
  { name: 'registerSubcard', verb: 'POST', path: '/v1/subcard/register' },
  { name: 'deregisterSubcard', verb: 'POST', path: '/v1/subcard/deregister' },
  { name: 'publishOffer', verb: 'POST', path: '/v1/offer/publish' },
  { name: 'updateOffer', verb: 'POST', path: '/v1/offer/update' },
  { name: 'claimOffer', verb: 'POST', path: '/v1/offer/claim' },
  { name: 'deleteOfferPackages', verb: 'POST', path: '/v1/offer/delete-packages' },
  { name: 'recertify', verb: 'POST', path: '/v1/recertify' },
  // a verifier's non-compliance report (PCF 10.1): kept for the Press Registry Body; carries no content key and no decrypted card
  { name: 'receiveReport', verb: 'POST', path: '/v1/reports/non-compliance' },
  // governance: records and lists are committee- or holder-signed and checked by the press
  { name: 'adoptRecord', verb: 'POST', path: '/v1/governance/record' },
  { name: 'acceptWitness', verb: 'POST', path: '/v1/governance/witness' },
  { name: 'adoptAppList', verb: 'POST', path: '/v1/app-list' },
  { name: 'acceptRecertifiedList', verb: 'POST', path: '/v1/recertified-lists' },
];

export const routeByName = new Map(ROUTES.map((r) => [r.name, r]));

const segs = (p: string) => p.split('/').filter(Boolean);
/** Match a request path against the table. */
export function matchRoute(verb: string, path: string): { route: RouteSpec; params: Record<string, string> } | null {
  const ps = segs(path);
  for (const r of ROUTES) {
    if (r.verb !== verb) continue;
    const rs = segs(r.path);
    if (rs.length !== ps.length) continue;
    const params: Record<string, string> = {};
    let ok = true;
    for (let i = 0; i < rs.length && ok; i++) {
      if (rs[i]!.startsWith(':')) { try { params[rs[i]!.slice(1)] = decodeURIComponent(ps[i]!); } catch { ok = false; } } else if (rs[i] !== ps[i]) ok = false;
    }
    if (ok) return { route: r, params };
  }
  return null;
}
/** The path of a route with its parameters filled in. */
export const fillPath = (r: RouteSpec, p: Record<string, unknown>) => r.path.replace(/:([A-Za-z]+)/g, (_m, k: string) => encodeURIComponent(String(p[k])));

import { cardIdFromScid } from '@membership-card-protocol/app-sdk';
import type { CardCheck, CardResultName, OfferBundle } from '@membership-card-protocol/app-sdk';
import type { OfferChainVerificationOptions } from '../../src/offers/offerVerification.js';

/** The issuer in the offer tests is named by a DID identifier; its card id is the labelled hash of it (never a hash of a key). */
export const ISSUER_SCID = 'QmIssuerScid';
export const ISSUER_CARD = cardIdFromScid(ISSUER_SCID);
export const WRONG_ISSUER_CARD = cardIdFromScid('QmSomeoneElseScid');
export const PRESS_CARD = 'dd'.repeat(32);

const ref = (scid: string) => ({ scid, version: 0, blob: 'aa'.repeat(32), key: 'A'.repeat(43) });
export const bundleFor = (scid: string = ISSUER_SCID): OfferBundle => ({ issuer_chain: [ref(scid)], policy_chain: [] });

/**
 * Review options built on fakes of the interfaces: a card verifier that answers with a chosen result, and a key resolver that knows
 * the issuer's signing key. `throws` makes the verifier throw (a read failure).
 */
export function reviewOptions(
  issuerKey: Uint8Array,
  o: { result?: CardResultName; reason?: string; throws?: boolean; presses?: string[] } = {}
): OfferChainVerificationOptions {
  return {
    cardVerifier: {
      verifyCard: async (card: string): Promise<CardCheck> => {
        if (o.throws) throw new Error('key commitment mismatch');
        return { result: o.result ?? 'valid', ...(o.reason ? { reason: o.reason } : {}), card, as_of: '2026-12-31T00:00:00Z', notes: [] };
      },
    },
    keys: { signingKey: async (card: string) => (card === ISSUER_CARD ? issuerKey : null) },
    ...(o.presses ? { governancePresses: o.presses } : {}),
  };
}

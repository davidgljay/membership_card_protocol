import { canonicalize, cardIdFromScid, mlDsa44Verify } from '@membership-card-protocol/app-sdk';
import { base64UrlToBytes, bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import type {
  CardCheck,
  CardKeyResolver,
  CardVerifierPort,
  SignedTargetedOffer,
  SignedOpenCardOffer,
} from '@membership-card-protocol/app-sdk';

/**
 * Pre-display offer verification — the gate every acceptance path shares
 * (`card_offering_and_acceptance.md` step 12, `open_offer_acceptance_new_
 * wallet.md`/`open_offer_acceptance_existing_wallet.md` §Phase 1 step 2).
 * A hard rejection here must prevent the offer from ever reaching a
 * displayable state — every exported function returns a discriminated
 * `{ approved: false, ... }` result rather than throwing or returning a
 * partially-populated offer object, so a caller cannot accidentally render
 * an unverified offer by skipping error handling.
 *
 * Fully owned by this package — per `plans/sdk-split-strategic-plan.md`'s
 * capability table ("Offer review + countersign + acceptance (recipient
 * side)" → Wallet SDK) and `wallet_sdk.md §7.1`.
 *
 * Step 6.2 (private card format): the issuer is named by its card id, the
 * hash of its DID identifier. A public key is never the identity and nothing
 * here hashes one. The issuer's signing key is resolved from its DID log
 * through a `CardKeyResolver` (supplied by the card-verifier, reading through
 * `BlobReader`), and the issuer's chain is checked by a `CardVerifierPort`.
 * For a targeted offer the signed `bundle` (`AncestorRef` chains) replaces
 * `ancestry_pubkeys`: the first issuer-chain entry must be the issuer card
 * itself (`cardIdFromScid(bundle.issuer_chain[0].scid) === issuer_card`).
 * Who may press a card comes from the governance record's press list, passed
 * by the caller (`governancePresses`); there is no per-policy on-chain press
 * authorization and no advisory `approved_presses` list any more.
 *
 * Results are codes and structured values only; this module adds no wording
 * for a screen. The `reason` strings are developer diagnostics.
 */

export type OfferRejectionCode =
  | 'issuer_binding_mismatch'
  | 'issuer_signature_invalid'
  | 'issuer_chain_not_trusted'
  | 'issuer_card_not_currently_valid'
  | 'press_not_authorized'
  | 'verification_error';

export interface OfferRejection {
  approved: false;
  code: OfferRejectionCode;
  reason: string;
}

export interface OfferChainVerificationOptions {
  /** Checks the issuer card's chain, revocation and policy (the card-verifier's `verifyCard`). */
  cardVerifier: CardVerifierPort;
  /** Resolves the issuer's signing key from its DID log. */
  keys: CardKeyResolver;
  /**
   * Card ids of the presses in the governance record. When given, the offer's
   * `press_card` must be one of them; omit to skip (alpha: one press, read
   * from the record by the caller).
   */
  governancePresses?: string[];
}

export interface ApprovedTargetedOffer {
  approved: true;
  offer: SignedTargetedOffer;
  issuerVerification: CardCheck;
}

export interface ApprovedOpenOffer {
  approved: true;
  offer: SignedOpenCardOffer;
  issuerVerification: CardCheck;
}

export type TargetedOfferReviewResult = ApprovedTargetedOffer | OfferRejection;
export type OpenOfferReviewResult = ApprovedOpenOffer | OfferRejection;

function rejection(code: OfferRejectionCode, reason: string): OfferRejection {
  return { approved: false, code, reason };
}

async function verifyIssuerChainAndPress(
  issuerCard: string,
  pressCard: string,
  options: OfferChainVerificationOptions
): Promise<{ issuerVerification: CardCheck } | OfferRejection> {
  let issuerVerification: CardCheck;
  try {
    issuerVerification = await options.cardVerifier.verifyCard(issuerCard);
  } catch (err) {
    return rejection(
      'verification_error',
      `issuer card verification failed: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  // The verifier's result is the decision: only `valid` passes. `revoked` and `invalid` are the issuer card's own state;
  // every other result (unreadable, unavailable, not_latest, chain_unconfirmed, ...) means the issuer's chain cannot be relied on now.
  if (issuerVerification.result === 'revoked') {
    return rejection('issuer_card_not_currently_valid', `issuer card result: ${issuerVerification.result}`);
  }
  if (issuerVerification.result !== 'valid') {
    return rejection('issuer_chain_not_trusted', `issuer card result: ${issuerVerification.result}${issuerVerification.reason ? ` (${issuerVerification.reason})` : ''}`);
  }

  if (options.governancePresses && !options.governancePresses.includes(pressCard)) {
    return rejection('press_not_authorized', 'named press is not in the governance record press list.');
  }

  return { issuerVerification };
}

async function verifyIssuerSignature(
  offer: { issuer_signature: string } & Record<string, unknown>,
  issuerCard: string,
  keys: CardKeyResolver,
  embeddedPubkey?: string,
  issuerScid?: string
): Promise<OfferRejection | null> {
  let issuerKey: Uint8Array | null;
  try {
    // M1: a DID log is read with the DID itself, never by card id alone (the app-sdk resolver takes it as a third argument)
    issuerKey = await (keys.signingKey as (c: string, r?: string, a?: { scid: string }) => Promise<Uint8Array | null>).call(keys, issuerCard, undefined, issuerScid ? { scid: issuerScid } : undefined);
  } catch (err) {
    return rejection('verification_error', `issuer key lookup failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!issuerKey) return rejection('issuer_binding_mismatch', 'the issuer card has no resolvable signing key.');
  if (embeddedPubkey !== undefined && bytesToBase64Url(issuerKey) !== embeddedPubkey) {
    return rejection('issuer_binding_mismatch', "the offer's embedded issuer_pubkey is not the key in the issuer's DID log.");
  }
  const { issuer_signature, ...withoutSignature } = offer;
  if (!mlDsa44Verify(issuerKey, canonicalize(withoutSignature), base64UrlToBytes(issuer_signature))) {
    return rejection('issuer_signature_invalid', "issuer_signature does not verify against the issuer's signing key.");
  }
  return null;
}

/**
 * `card_offering_and_acceptance.md` step 12: the bundle's first issuer-chain
 * entry must name the issuer card, `issuer_signature` must verify under the
 * issuer's DID-log key, and the issuer chain and press are checked via
 * {@link verifyIssuerChainAndPress}.
 */
export async function reviewTargetedOffer(
  offer: SignedTargetedOffer,
  options: OfferChainVerificationOptions
): Promise<TargetedOfferReviewResult> {
  const first = offer.bundle?.issuer_chain?.[0];
  if (!first) {
    return rejection('issuer_binding_mismatch', 'the bundle has no issuer chain; the issuer cannot be named from this offer.');
  }
  let named: string;
  try {
    named = cardIdFromScid(first.scid);
  } catch {
    return rejection('issuer_binding_mismatch', 'the bundle names the issuer with an invalid DID identifier.');
  }
  if (named !== offer.issuer_card.toLowerCase().replace(/^0x/, '')) {
    return rejection('issuer_binding_mismatch', 'the card id of bundle.issuer_chain[0] does not match issuer_card.');
  }

  const sig = await verifyIssuerSignature(offer, named, options.keys, undefined, first.scid);
  if (sig) return sig;

  const chainResult = await verifyIssuerChainAndPress(named, offer.press_card, options);
  if ('approved' in chainResult) return chainResult;

  return { approved: true, offer, issuerVerification: chainResult.issuerVerification };
}

/**
 * `open_offer_acceptance_new_wallet.md`/`open_offer_acceptance_existing_
 * wallet.md §Phase 1` step 2: `issuer_signature` must verify under the
 * issuer's DID-log key, and the issuer chain and press are checked. The
 * offer's embedded `issuer_pubkey` is only a hint: it must equal the key the
 * DID log gives, never be trusted on its own.
 */
export async function reviewOpenOffer(
  offer: SignedOpenCardOffer,
  options: OfferChainVerificationOptions
): Promise<OpenOfferReviewResult> {
  const issuerCard = offer.issuer_card.toLowerCase().replace(/^0x/, '');
  const sig = await verifyIssuerSignature(offer as unknown as { issuer_signature: string } & Record<string, unknown>, issuerCard, options.keys, offer.issuer_pubkey);
  if (sig) return sig;

  const chainResult = await verifyIssuerChainAndPress(issuerCard, offer.press_card, options);
  if ('approved' in chainResult) return chainResult;

  return { approved: true, offer, issuerVerification: chainResult.issuerVerification };
}

import { canonicalize, cardIdFromScid, mlDsa44Verify } from '@membership-card-protocol/app-sdk';
import { base64UrlToBytes, bytesToBase64Url } from '@membership-card-protocol/app-sdk';
import type {
  CardCheck,
  CardKeyResolver,
  CardVerifierPort,
  SignedTargetedOffer,
  OfferBundle,
} from '@membership-card-protocol/app-sdk';
import type { FetchedOpenOffer, GovernancePress, OfferLink } from './fetchOpenOffer.js';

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
  | 'verification_error'
  // open offers in the private card format (`reviewOpenOffer`)
  | 'offer_expired'
  | 'offer_revoked'
  | 'offer_unreadable'
  | 'offer_malformed'
  | 'offer_frozen'
  | 'claim_recipients_unavailable';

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


export type TargetedOfferReviewResult = ApprovedTargetedOffer | OfferRejection;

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

// ---- open offers (private card format, design 2.7 steps 2 to 4) -----------------------------------------------------------------------------------------

/** The core of an open offer as card-verifier's `verifyOfferPackage` opens it (press-core `OfferCore`), as much as this package reads. */
export interface OpenOfferCore {
  v: 2; net: string; offer_type: 'open'; issuer: { scid: string; key_ref: string }; policy: { scid: string; version: number };
  max_acceptances: number | null; expires_at: string | null; claim_rate_per_minute?: number; details_hash: string; offer_nonce: string; issuer_signature: string;
}
/** The offer's details (press-core `OfferDetails`): everything a screen shows. */
export interface OpenOfferDetails {
  details_salt: string; proposed_fields: Record<string, string>; display_message?: string; redirect_url?: string; terms?: string;
}
/** What card-verifier's `verifyOfferPackage` answers (structurally), so that this package needs no dependency on it. */
export type OpenOfferVerdict =
  | { ok: true; core: OpenOfferCore; details: OpenOfferDetails; bundle: OfferBundle; issuer: CardCheck; obj: string; id: string }
  | { ok: false; code: string; issuer?: CardCheck };
/** Who a claimed card is sealed to (card-verifier `openOfferClaimRecipients`). */
export type OpenOfferClaimRecipients =
  | { ok: true; sealTo: { card: string; kem_public_key: string }[]; issuerRecoveryReceivingKey: string | null }
  | { ok: false; code: string };
/**
 * The card-verifier, as the offer review uses it. Supplied by the host: `verifyOfferPackage: (input) => verifyOfferPackage(verifier, input)` and
 * `claimRecipients: (verdict) => openOfferClaimRecipients(verifier, verdict)` (both in the card-verifier, reading through the press).
 */
export interface OpenOfferVerifierPort {
  verifyOfferPackage(input: { k: Uint8Array; pkg: FetchedOpenOffer['package']; obj: string; offerId?: string }): Promise<OpenOfferVerdict>;
  claimRecipients(verdict: Extract<OpenOfferVerdict, { ok: true }>): Promise<OpenOfferClaimRecipients>;
}

export interface OpenOfferReviewOptions {
  verifier: OpenOfferVerifierPort;
  /**
   * The presses of the governance record. When given, the offer's press must be one of them, by id and by address: the wallet does not accept an offer
   * hosted by a press the record does not list (design 2.3, L3). Omit to skip (alpha: one press, read from the record by the caller).
   */
  governancePresses?: GovernancePress[];
}

export interface ApprovedOpenOffer {
  approved: true;
  link: OfferLink;
  /** The governance press id the offer was fetched from; a claim is made for it. */
  pressId: string;
  /** The epoch of the offer's registry entry; the claim names it. */
  epoch: number;
  /** The offer's registry object id (the link's `o`). */
  obj: string;
  /** `offer_id`, hex. */
  id: string;
  core: OpenOfferCore;
  details: OpenOfferDetails;
  bundle: OfferBundle;
  /** The verifier's verdict on the issuer card (`valid`). */
  issuerVerification: CardCheck;
  /** Who the claimed card is sealed to. */
  recipients: Extract<OpenOfferClaimRecipients, { ok: true }>;
}
export type OpenOfferReviewResult = ApprovedOpenOffer | OfferRejection;

const VERDICT_CODES: Record<string, OfferRejectionCode> = {
  OFFER_SIGNATURE_INVALID: 'issuer_signature_invalid',
  ISSUER_REVOKED: 'issuer_card_not_currently_valid',
  BUNDLE_ISSUER_MISSING: 'issuer_binding_mismatch',
  BUNDLE_POLICY_MISSING: 'issuer_binding_mismatch',
  OFFER_EXPIRED: 'offer_expired',
  OFFER_REVOKED: 'offer_revoked',
  OFFER_MALFORMED: 'offer_malformed',
  OFFER_DETAILS_MISMATCH: 'offer_malformed',
  OFFER_NET: 'offer_malformed',
  KEY_COMMITMENT_MISMATCH: 'offer_unreadable',
  AEAD_FAILED: 'offer_unreadable',
  ENVELOPES_HASH_MISMATCH: 'offer_unreadable',
  BAD_HEADER: 'offer_unreadable',
  OFFER_UNREADABLE: 'offer_unreadable',
  OFFER_ID_MISMATCH: 'offer_unreadable',
  OFFER_PACKAGE_STALE: 'offer_unreadable',
  OFFER_NOT_REGISTERED: 'offer_unreadable',
};
function codeOfVerdict(code: string): OfferRejectionCode {
  if (VERDICT_CODES[code]) return VERDICT_CODES[code]!;
  if (code.startsWith('ISSUER_')) return 'issuer_chain_not_trusted';
  return 'verification_error';
}

/**
 * `open_offer_acceptance_new_wallet.md`/`open_offer_acceptance_existing_wallet.md` Phase 1 (design 2.7 steps 3 and 4): the press must be in the governance
 * list; then the package is opened with the link's key and verified by the card-verifier (it opens, the id and details match, the bundle names the issuer
 * and the policy, the issuer card verifies to a root with only the bundle's key, the issuer's signature on the core verifies under the key its DID log
 * gives, the registry head is open and carries this package); then the claim's recipients are read. Nothing is returned for display unless all of that
 * holds. Results are codes; the verifier's own code is kept in `reason`.
 */
export async function reviewOpenOffer(
  offer: FetchedOpenOffer,
  options: OpenOfferReviewOptions
): Promise<OpenOfferReviewResult> {
  const { link } = offer;
  if (options.governancePresses && !options.governancePresses.some((p) => p.press_id === offer.pressId && pressOriginOf(p.url) === link.pressOrigin)) {
    return rejection('press_not_authorized', 'the offer\'s press is not in the governance record press list.');
  }
  if (offer.frozen) {
    return rejection('offer_frozen', 'the press holds the offer frozen until the issuer confirms it; a claim would be refused.');
  }
  let verdict: OpenOfferVerdict;
  try {
    verdict = await options.verifier.verifyOfferPackage({ k: link.k, pkg: offer.package, obj: link.offerObj });
  } catch (err) {
    return rejection('verification_error', `offer verification failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!verdict.ok) return rejection(codeOfVerdict(verdict.code), `verifier: ${verdict.code}`);
  let recipients: OpenOfferClaimRecipients;
  try {
    recipients = await options.verifier.claimRecipients(verdict);
  } catch (err) {
    return rejection('claim_recipients_unavailable', `claim recipients failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!recipients.ok) return rejection('claim_recipients_unavailable', `verifier: ${recipients.code}`);
  return {
    approved: true, link, pressId: offer.pressId, epoch: offer.epoch, obj: verdict.obj, id: verdict.id, core: verdict.core, details: verdict.details, bundle: verdict.bundle,
    issuerVerification: verdict.issuer, recipients,
  };
}

function pressOriginOf(url: string): string | undefined {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' ? u.origin : undefined;
  } catch {
    return undefined;
  }
}

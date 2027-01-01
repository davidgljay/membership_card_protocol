import { canonicalize } from '../crypto/canonicalize.js';
import { bytesToBase64Url } from '../util/base64url.js';
import type { SecureKeyProvider } from '../providers/SecureKeyProvider.js';
import type { OfferBundle } from '../press/interfaces.js';

/**
 * Targeted card offer assembly and signing — issuer side
 * (`card_offering_and_acceptance.md §Phase 3`, `protocol-objects.md §1
 * CardDocument`).
 *
 * Produces the offer-phase `CardDocument`: every protocol-required field
 * except `recipient_pubkey`, `holder_signature`, `press_signature`, and
 * `protocol_version` (all added later, by the recipient and press — see
 * `protocol-objects.md §1`'s "Signing sequence"), plus whatever
 * policy-defined field values the caller supplies, signed with
 * `issuer_signature`.
 *
 * Judgment call (step 6.2): the offer carries an `AncestorRef` `bundle`
 * (`{ issuer_chain, policy_chain }`, each entry `{ scid, version, blob, key }`)
 * in place of `ancestry_pubkeys`. A public key only verifies signatures; the
 * bundle names each ancestor by DID identifier and carries the content key a
 * reader needs to open it. It is supplied by the caller, not resolved here:
 * chain resolution is the verifier's job, and the wallet already holds these
 * references from when its own card was issued. `issuerCard` is the card id,
 * the hash of the issuer's DID identifier (`bundle.issuer_chain[0].scid`).
 *
 * Judgment call: "the offerer's own card key" (`card_offering_and_
 * acceptance.md` step 8) is not necessarily the device sub-card
 * specifically — it's whichever card the offerer is acting as (`issuer_
 * card`). This accepts a `SecureKeyProvider` + `keyId` pair rather than
 * hardcoding a device-sub-card assumption, matching the SDK's established
 * "routine signing never touches the primary key" pattern (`deviceSubCard.
 * ts`).
 */
export interface PastKeyInput {
  pubkey: Uint8Array;
  validFrom: string;
  rotatedAt: string;
}

export interface AssembleTargetedOfferOptions {
  secureKeyProvider: SecureKeyProvider;
  /** `SecureKeyProvider` key id for the issuer's own card key (`issuer_card`'s signing key). */
  issuerSigningKeyId: string;
  /** CID of the governing policy card. */
  policyId: string;
  /** Mutable pointer of the offerer's own card. */
  issuerCard: string;
  /** Mutable pointer of the press that will validate and register the card. */
  pressCard: string;
  /** Ancestor references: the issuer chain (the issuer first, toward the trusted root) and the policy chain. Empty chains when the issuer is itself a trusted root. */
  bundle: OfferBundle;
  /** Policy-defined field values for this offer. Must not use a protocol-reserved field name. */
  fieldValues: Record<string, unknown>;
  /** Present only when this card is the product of a primary-key rotation (`protocol-objects.md §1`'s `past_keys`), oldest-first. */
  pastKeys?: PastKeyInput[];
  /** Defaults to now. */
  issuedAt?: string;
}

export interface SignedTargetedOffer {
  policy_id: string;
  issuer_card: string;
  press_card: string;
  issued_at: string;
  bundle: OfferBundle;
  past_keys?: Array<{ pubkey: string; valid_from: string; rotated_at: string }>;
  issuer_signature: string;
  [fieldName: string]: unknown;
}

const RESERVED_FIELD_NAMES = new Set([
  'policy_id',
  'issuer_card',
  'press_card',
  'issued_at',
  'bundle',
  'past_keys',
  'issuer_signature',
  'recipient_pubkey',
  'holder_signature',
  'press_signature',
  'protocol_version',
  'supersedes',
  'supersession_note',
]);

/**
 * `card_offering_and_acceptance.md §Phase 3` Steps 6–8: assemble, canonically
 * serialize, and sign the offer with the offerer's own card key.
 */
export async function assembleAndSignTargetedOffer(
  options: AssembleTargetedOfferOptions
): Promise<SignedTargetedOffer> {
  for (const key of Object.keys(options.fieldValues)) {
    if (RESERVED_FIELD_NAMES.has(key)) {
      throw new Error(`assembleAndSignTargetedOffer: fieldValues must not use protocol-reserved field name "${key}".`);
    }
  }

  const unsignedOffer: Record<string, unknown> = {
    ...options.fieldValues,
    policy_id: options.policyId,
    issuer_card: options.issuerCard,
    press_card: options.pressCard,
    issued_at: options.issuedAt ?? new Date().toISOString(),
    bundle: options.bundle,
    ...(options.pastKeys
      ? {
          past_keys: options.pastKeys.map((entry) => ({
            pubkey: bytesToBase64Url(entry.pubkey),
            valid_from: entry.validFrom,
            rotated_at: entry.rotatedAt,
          })),
        }
      : {}),
  };

  const signature = await options.secureKeyProvider.sign(options.issuerSigningKeyId, canonicalize(unsignedOffer));

  return {
    ...unsignedOffer,
    issuer_signature: bytesToBase64Url(signature),
  } as SignedTargetedOffer;
}

/**
 * Offer fields for the legacy press (press/, the registry contract and IPFS).
 *
 * app-sdk's `assembleAndSignTargetedOffer` takes an `AncestorRef` `bundle` since step 6.2 and no longer
 * has an `ancestryPubkeys` option. The legacy press still verifies the issuer signature against
 * `ancestry_pubkeys[0]` (`press/src/functions/issuance.ts` `verifyIssuerSignature`), so a suite that
 * still runs against that press carries the key as a signed policy-style field next to an empty
 * bundle (the fixture issuer is a trusted root: nothing above it is asserted). The signature covers
 * both. The new press-service does not read this field; suites that run against it use `mintPrivateCard`.
 */
import { bytesToBase64Url } from '@membership-card-protocol/app-sdk';

export const EMPTY_BUNDLE = { issuer_chain: [], policy_chain: [] } as const;

export function legacyOffer(
  ancestryPubkeys: Uint8Array[],
  fieldValues: Record<string, unknown> = {},
): { bundle: { issuer_chain: never[]; policy_chain: never[] }; fieldValues: Record<string, unknown> } {
  return {
    bundle: { issuer_chain: [], policy_chain: [] },
    fieldValues: { ...fieldValues, ancestry_pubkeys: ancestryPubkeys.map((k) => bytesToBase64Url(k)) },
  };
}

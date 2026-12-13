/**
 * A permissive test policy document (`specs/object_specs/press.md`
 * `PolicyDocument` shape) for minting fixture cards against the live
 * stack's press.
 *
 * Deliberately has no `requester_predicate`/`recipient_predicate` — press's
 * `validateIssuanceRequest` only evaluates predicates when the request
 * carries a `recipient_card_address` (targeted issuance to an *existing*
 * card; see `press/src/functions/issuance.ts`). Fixture cards are minted to
 * a brand-new holder with no prior card, so no predicate ever runs for
 * them regardless of what's configured here — omitting them keeps this
 * fixture honest about what it actually exercises, rather than declaring
 * constraints that are silently never checked.
 */

import { keccak256, bytesToBase64Url, base64UrlToBytes } from '@membership-card-protocol/app-sdk';
import { deriveKeypair } from './keys.js';

/** Default key label for fixture policy cards. */
export const DEFAULT_POLICY_KEY_LABEL = 'integration-fixture-policy';

/**
 * Mirrors press's own `PolicyDocument` (`press/src/types.ts`) — press is a
 * private app, not a published package, so this shape is duplicated rather
 * than imported. Keep in sync if that shape changes.
 */
export interface PolicyDocument {
  policy_id: string;
  field_definitions: Record<string, { type: string; required?: boolean }>;
  approved_presses: string[];
  allow_open_offers?: boolean;
  /** base64url ML-DSA-44 public key (1312 bytes) of the policy card; its keccak256 is the policy's on-chain address. */
  recipient_pubkey?: string;
  [key: string]: unknown;
}

/**
 * @param pressCardCid The press's own `PRESS_CARD_CID` (must appear in
 *   `approved_presses` for `POST /issue` to accept an offer against this
 *   policy — see `press/src/functions/issuance.ts`'s step 4).
 */
export function buildPermissiveTestPolicy(
  pressCardCid: string,
  keyLabel: string = DEFAULT_POLICY_KEY_LABEL
): PolicyDocument {
  return {
    recipient_pubkey: policyPubkeyFor(keyLabel),
    policy_id: 'integration-fixture-policy',
    field_definitions: {
      display_name: { type: 'string', required: false },
    },
    approved_presses: [pressCardCid],
    allow_open_offers: true,
  };
}

/** base64url ML-DSA-44 public key of the deterministic policy-card keypair for `label`. */
export function policyPubkeyFor(label: string): string {
  return bytesToBase64Url(deriveKeypair(`policy:${label}`).publicKey);
}

/** Returns a copy of `doc` stamped with the deterministic policy-card key for `label`. */
export function withPolicyKey<T extends Record<string, unknown>>(
  doc: T,
  label: string
): T & { recipient_pubkey: string } {
  return { ...doc, recipient_pubkey: policyPubkeyFor(label) };
}

/**
 * The policy's on-chain address: keccak256 of the decoded `recipient_pubkey`
 * (mirrors press's `policyAddressOf`). Lowercase 0x hex, 32 bytes. Throws if
 * the doc has no 1312-byte key.
 */
export function policyAddressOf(policyDoc: { recipient_pubkey?: unknown }): `0x${string}` {
  const pk = policyDoc.recipient_pubkey;
  if (typeof pk !== 'string' || pk.length === 0) {
    throw new Error('policyAddressOf: policy doc has no recipient_pubkey');
  }
  const bytes = base64UrlToBytes(pk);
  if (bytes.length !== 1312) {
    throw new Error(`policyAddressOf: recipient_pubkey must be 1312 bytes (ML-DSA-44), got ${bytes.length}`);
  }
  return `0x${keccak256(bytes)}`;
}

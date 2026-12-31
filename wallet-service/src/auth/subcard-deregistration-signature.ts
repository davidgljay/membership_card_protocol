/**
 * Signed-envelope verification for DELETE
 * /cards/{wallet_id}/subcards/{subcard_hash}
 * (notification_relay.md v0.11 §Multi-Device Support "Deregistration").
 *
 * Sibling of ../auth/subcard-uuid-signature.ts's
 * verifyUuidRegistrationEnvelope, reusing that module's resolveSubcardPubkey
 * for the identical document -> registry entry -> public key
 * resolution (sub-card design 1.2; no chain, no IPFS). The only structural
 * difference from the registration envelope is the payload shape: no
 * `uuids` field, since deregistration doesn't carry a UUID list — it just
 * proves the caller controls the sub-card's private key and wants this
 * wallet-service instance to drop its local UUID-pool bookkeeping for it.
 *
 * Like resolveSubcardPubkey, this does NOT gate on the registry entry's state
 * and never will by design — wallet-service-local deregistration is
 * independent of the registry's permanent `deregistered` state in both directions. See
 * resolveSubcardPubkey's doc comment in subcard-uuid-signature.ts for the
 * full rationale; the same reasoning applies here without modification.
 */

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalize } from '../canonicalize.js';
import type { WalletServiceConfig } from '../config.js';
import { resolveSubcardPubkey, type SubCardDocument, type SubcardRegistry } from './subcard-uuid-signature.js';

export interface SubcardDeregistrationPayload {
  card_hash: string;
  /** Route id of the sub-card (see subcard-uuid-signature.ts). */
  subcard_hash: string;
  /** The registered sub-card document; its hash must be the registry entry's `doc`. */
  subcard_document: SubCardDocument;
  timestamp: string; // ISO 8601
  nonce: string; // base64url
}

export interface SubcardDeregistrationEnvelope {
  payload: SubcardDeregistrationPayload;
  signature: string; // base64url ML-DSA-44 signature over canonicalize(payload)
}

export type VerifySubcardDeregistrationEnvelopeResult = { ok: true } | { ok: false; code: string; reason: string };

/**
 * Full verification per notification_relay.md v0.11 §Multi-Device Support
 * "Deregistration": resolves the sub-card's registered public key from its
 * document and the registry entry (the route id of that key must equal
 * subcard_hash), and verifies the ML-DSA-44 signature over canonicalize(payload).
 *
 * Does NOT check timestamp/nonce replay or path/payload param matching —
 * those are the route handler's job (server/routes/.../index.delete.ts via
 * ../routes/subcard-deregistration.ts), same division of responsibility
 * as verifyUuidRegistrationEnvelope.
 */
export async function verifySubcardDeregistrationEnvelope(
  config: WalletServiceConfig,
  envelope: SubcardDeregistrationEnvelope,
  registry?: SubcardRegistry
): Promise<VerifySubcardDeregistrationEnvelopeResult> {
  const { payload, signature } = envelope;

  const resolved = await resolveSubcardPubkey(config, payload.subcard_hash, payload.subcard_document, registry);
  if (!resolved.ok) {
    return { ok: false, code: resolved.code, reason: `could not resolve sub-card public key: ${resolved.reason}` };
  }

  let publicKey: Uint8Array;
  let signatureBytes: Uint8Array;
  try {
    publicKey = new Uint8Array(Buffer.from(resolved.pubkeyB64, 'base64url'));
    signatureBytes = new Uint8Array(Buffer.from(signature, 'base64url'));
  } catch {
    return { ok: false, code: 'SIGNATURE_MALFORMED', reason: 'malformed public key or signature encoding' };
  }

  const message = canonicalize(payload);
  let valid: boolean;
  try {
    valid = ml_dsa44.verify(signatureBytes, message, publicKey);
  } catch {
    valid = false;
  }
  if (!valid) {
    return { ok: false, code: 'SIGNATURE_INVALID', reason: 'invalid signature' };
  }

  return { ok: true };
}

/**
 * CardBindingAnnouncement construction, verification, and conflict
 * resolution (implementation-plan.md §Step 4.1, message_routing.md
 * §Wallet Service Registry).
 */

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalize } from '../canonicalize.js';
import { cardIdFromScid } from '../press/ids.js';
import type { CardKeyResolver } from '../press/interfaces.js';
import { verifyPeerWalletSignature } from '../auth/peer-wallet-signature.js';
import { verifyPrimaryCardSignature } from '../auth/primary-card-signature.js';
import type { BindingType, RoutingTableRow } from '../../server/db/routing.js';

export interface CardBindingAnnouncementPayload {
  type: BindingType;
  card_hash: string;
  /** DID identifier of the card; required for card_migration (M1: the DID log is read against the DID, never by card id alone). Signed with the payload. */
  scid?: string;
  wallet_service_id: string;
  endpoint: string;
  timestamp: string; // ISO 8601
  nonce: string; // base64url, 32 random bytes
}

export interface SignatureEntry {
  public_key: string; // base64url
  role: 'wallet_service' | 'cardholder';
  signature: string; // base64url
}

export interface AnnouncementEnvelope {
  payload: CardBindingAnnouncementPayload;
  signatures: SignatureEntry[];
}

const NONCE_BYTES = 32;

/** Builds and self-signs a 'card_registration' announcement for a card this instance now holds. */
export function buildRegistrationAnnouncement(
  cardHash: string,
  walletServiceId: string,
  endpoint: string,
  walletServicePrivateKey: Uint8Array
): AnnouncementEnvelope {
  const payload: CardBindingAnnouncementPayload = {
    type: 'card_registration',
    card_hash: cardHash,
    wallet_service_id: walletServiceId,
    endpoint,
    timestamp: new Date().toISOString(),
    nonce: Buffer.from(crypto.getRandomValues(new Uint8Array(NONCE_BYTES))).toString('base64url'),
  };
  const signature = ml_dsa44.sign(canonicalize(payload), walletServicePrivateKey);
  const publicKey = ml_dsa44.getPublicKey(walletServicePrivateKey);
  return {
    payload,
    signatures: [
      {
        public_key: Buffer.from(publicKey).toString('base64url'),
        role: 'wallet_service',
        signature: Buffer.from(signature).toString('base64url'),
      },
    ],
  };
}

export type VerifyEnvelopeResult = { ok: true } | { ok: false; code?: string; reason: string };

/**
 * Verifies all signatures on an announcement envelope per
 * message_routing.md §Binding Announcements: a 'card_registration' needs
 * only a valid 'wallet_service' signature; a 'card_migration' needs both
 * 'wallet_service' and 'cardholder' signatures.
 *
 * Step 6.2: the cardholder's key is not bound to `card_hash` by hashing it (a
 * card id is the hash of a DID identifier, not of a key). The signing key is
 * resolved from the card's DID log through `keys` (a `CardKeyResolver`
 * supplied by the card-verifier) and must be the key that signed. Without a
 * resolver a migration cannot be checked, so it is refused with
 * `PRESS_NOT_CONFIGURED`, never accepted.
 */
export async function verifyAnnouncementEnvelope(
  envelope: AnnouncementEnvelope,
  keys?: CardKeyResolver
): Promise<VerifyEnvelopeResult> {
  const { payload, signatures } = envelope;

  const walletServiceSig = signatures.find((s) => s.role === 'wallet_service');
  if (!walletServiceSig) {
    return { ok: false, reason: 'missing wallet_service signature' };
  }
  const message = canonicalize(payload);
  const walletServiceValid = verifyPeerWalletSignature(
    message,
    walletServiceSig.signature,
    walletServiceSig.public_key,
    payload.wallet_service_id
  );
  if (!walletServiceValid) {
    return { ok: false, reason: 'invalid wallet_service signature' };
  }

  if (payload.type === 'card_migration') {
    const cardholderSig = signatures.find((s) => s.role === 'cardholder');
    if (!cardholderSig) {
      return { ok: false, reason: 'card_migration requires a cardholder signature' };
    }
    // The cardholder signer must be the key the card's DID log gives for card_hash.
    if (!keys) {
      return { ok: false, code: 'PRESS_NOT_CONFIGURED', reason: 'no card key resolver is wired; a migration cannot be checked' };
    }
    const cardId = payload.card_hash.toLowerCase().replace(/^0x/, '');
    let scidOk = false;
    try { scidOk = typeof payload.scid === 'string' && cardIdFromScid(payload.scid) === cardId; } catch { /* malformed scid */ }
    if (!scidOk) {
      return { ok: false, code: 'CARDHOLDER_KEY_MISMATCH', reason: 'card_migration requires the scid that hashes to card_hash' };
    }
    let resolvedKey: Uint8Array | null;
    try {
      resolvedKey = await keys.signingKey(cardId, undefined, { scid: payload.scid! });
    } catch {
      return { ok: false, code: 'REGISTRY_UNAVAILABLE', reason: 'card key lookup failed' };
    }
    if (!resolvedKey || Buffer.from(resolvedKey).toString('base64url') !== cardholderSig.public_key) {
      return { ok: false, code: 'CARDHOLDER_KEY_MISMATCH', reason: 'cardholder public key is not the signing key of card_hash' };
    }
    const cardholderValid = verifyPrimaryCardSignature(message, cardholderSig.signature, cardholderSig.public_key);
    if (!cardholderValid) {
      return { ok: false, reason: 'invalid cardholder signature' };
    }
  }

  return { ok: true };
}

/**
 * implementation-plan.md §Step 4.1, message_routing.md §Binding Conflict
 * Resolution: returns true if `incoming` should replace `existing` in the
 * routing table.
 */
export function shouldAcceptAnnouncement(
  existing: RoutingTableRow | null,
  incoming: CardBindingAnnouncementPayload
): boolean {
  if (!existing) return true;
  if (existing.type === 'card_migration' && incoming.type === 'card_registration') {
    return false; // migration always supersedes registration, regardless of timestamp
  }
  if (existing.type === 'card_registration' && incoming.type === 'card_migration') {
    return true; // migration always supersedes registration, regardless of timestamp
  }
  // same type on both sides — prefer the later timestamp
  return new Date(incoming.timestamp).getTime() > existing.announced_at.getTime();
}

/** The routing-table row of an accepted announcement (what `POST /bindings/announce` stores). */
export function envelopeToRow(e: AnnouncementEnvelope): RoutingTableRow {
  return {
    card_hash: e.payload.card_hash, ...(e.payload.scid !== undefined ? { scid: e.payload.scid } : {}), wallet_service_id: e.payload.wallet_service_id, endpoint: e.payload.endpoint,
    type: e.payload.type, announced_at: new Date(e.payload.timestamp), nonce: e.payload.nonce, signatures: e.signatures,
  };
}
/** The signed envelope a row stands for (what `GET /bindings` serves). Every signed member must come back, or the peer's check of the signatures fails (N2). */
export function rowToEnvelope(row: RoutingTableRow): AnnouncementEnvelope {
  return {
    payload: {
      type: row.type, card_hash: row.card_hash, ...(row.scid ? { scid: row.scid } : {}), wallet_service_id: row.wallet_service_id, endpoint: row.endpoint,
      timestamp: row.announced_at.toISOString(), nonce: row.nonce,
    },
    signatures: row.signatures,
  };
}

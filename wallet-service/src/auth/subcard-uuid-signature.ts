/**
 * Signed-envelope verification for the two sub-card lifecycle endpoints
 * that require proof of sub-card key control:
 *   - POST   /cards/{wallet_id}/subcards/{subcard_hash}/uuids   (registration)
 *   - DELETE /cards/{wallet_id}/subcards/{subcard_hash}         (deregistration)
 * (notification_relay.md v0.11 §Process 1 steps 6-8, §Multi-Device Support
 * "Deregistration"; sub-card design 1.2 and A2).
 *
 * Step 6.2 (private card format): the registry is hash-only. The service does
 * not read a chain and does not fetch a sub-card document from IPFS. The
 * request carries the sub-card document; the service checks it against the
 * registry entry read through `RegistryReader.subHead`:
 *
 *   document --subcardObj(holder scid, sub pubkey)--> registry object id
 *   registry --subHead--> entry.doc          (hash of the document)
 *   subcardDocHash(document) == entry.doc    (the document is the registered one)
 *   routeIdFromPubkey(sub.pubkey) == subcard_hash (the route id of the key)
 *
 * The registry entry is attested by the press; the document is untrusted input
 * until its hash matches. `subcard_hash` is the route id (labelled hash of the
 * sub-card public key); it replaces `keccak256(subcard_pubkey)`, and a key
 * hash is never a card id. The three signatures inside the document were
 * checked by the press at registration and are not re-checked here: this
 * service only needs the registered key, then verifies the envelope signature
 * with it.
 *
 * resolveSubcardPubkey is shared by both registration and deregistration
 * verification (verifyUuidRegistrationEnvelope below and
 * verifySubcardDeregistrationEnvelope in
 * ../auth/subcard-deregistration-signature.ts).
 */

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { canonicalize } from '../canonicalize.js';
import type { WalletServiceConfig } from '../config.js';
import { routeIdFromPubkey, subcardDocHash, subcardObj } from '../press/ids.js';
import { getPressReaders, PRESS_NOT_CONFIGURED } from '../press/readers.js';
import type { RegistryReader } from '../press/interfaces.js';

/** The part of `RegistryReader` the sub-card endpoints use. */
export type SubcardRegistry = Pick<RegistryReader, 'subHead'>;

/**
 * Fields this service needs from a SubCardDocument (design 1.10). The whole
 * document is carried in the request and hashed, so it is kept as received;
 * only these members are read.
 */
export interface SubCardDocument {
  holder: { scid: string; key_ref?: string; epoch?: number };
  sub: { pubkey: string; kem_pubkey?: string };
  [key: string]: unknown;
}

export interface UuidRegistrationPayload {
  card_hash: string;
  /** Route id of the sub-card: `routeIdFromPubkey(subcard_document.sub.pubkey)`. */
  subcard_hash: string;
  /** The registered sub-card document; its hash must be the registry entry's `doc`. */
  subcard_document: SubCardDocument;
  uuids: string[];
  timestamp: string; // ISO 8601
  nonce: string; // base64url
}

export interface UuidRegistrationEnvelope {
  payload: UuidRegistrationPayload;
  signature: string; // base64url ML-DSA-44 signature over canonicalize(payload)
}

export type ResolveSubcardPubkeyResult =
  | { ok: true; pubkeyB64: string; state: 'active' | 'deregistered' }
  | { ok: false; code: string; reason: string };

/**
 * Resolves the registered public key of a sub-card from its document and the
 * registry entry. Failures are codes (`PRESS_NOT_CONFIGURED`,
 * `SUBCARD_DOC_MALFORMED`, `SUBCARD_ROUTE_MISMATCH`, `SUBCARD_NOT_REGISTERED`,
 * `SUBCARD_DOC_MISMATCH`, `REGISTRY_UNAVAILABLE`); `reason` is a developer
 * diagnostic, not wording for a person.
 *
 * Deliberately does NOT gate on the entry's `state`. A `deregistered` entry is
 * the permanent registry state set by one of the three deregistration orders;
 * wallet-service-local UUID-pool bookkeeping is separate (DELETE route, app
 * uninstall, device cleanup) and a device that re-registers UUIDs after a
 * reinstall must not be mistaken for a revoked one. The state is returned so a
 * caller that wants to treat a deregistered sub-card differently can do so
 * explicitly; nothing downstream does today.
 */
export async function resolveSubcardPubkey(
  config: WalletServiceConfig,
  subcardHash: string,
  document: unknown,
  registry?: SubcardRegistry
): Promise<ResolveSubcardPubkeyResult> {
  const reg: SubcardRegistry | undefined = registry ?? getPressReaders(config)?.registry;
  if (!reg) return { ok: false, code: PRESS_NOT_CONFIGURED, reason: 'no press readers are wired' };

  const doc = document as Partial<SubCardDocument> | null | undefined;
  const holderScid = doc?.holder?.scid;
  const pubkeyB64 = doc?.sub?.pubkey;
  if (typeof holderScid !== 'string' || typeof pubkeyB64 !== 'string') {
    return { ok: false, code: 'SUBCARD_DOC_MALFORMED', reason: 'subcard_document lacks holder.scid or sub.pubkey' };
  }
  let pubkey: Uint8Array;
  try {
    pubkey = new Uint8Array(Buffer.from(pubkeyB64, 'base64url'));
  } catch {
    return { ok: false, code: 'SUBCARD_DOC_MALFORMED', reason: 'sub.pubkey is not valid base64url' };
  }
  const claimed = subcardHash.toLowerCase().replace(/^0x/, '');
  if (routeIdFromPubkey(pubkey) !== claimed) {
    return { ok: false, code: 'SUBCARD_ROUTE_MISMATCH', reason: 'the route id of sub.pubkey does not match subcard_hash' };
  }

  let obj: string;
  try {
    obj = subcardObj(holderScid, pubkey);
  } catch {
    return { ok: false, code: 'SUBCARD_DOC_MALFORMED', reason: 'holder.scid is not a DID identifier' };
  }
  let head;
  try {
    head = await reg.subHead(obj);
  } catch (err) {
    return { ok: false, code: 'REGISTRY_UNAVAILABLE', reason: `registry read failed: ${String(err)}` };
  }
  if (!head) return { ok: false, code: 'SUBCARD_NOT_REGISTERED', reason: 'no registry entry for this sub-card' };
  if (subcardDocHash(document) !== head.entry.doc) {
    return { ok: false, code: 'SUBCARD_DOC_MISMATCH', reason: 'the document is not the one the registry entry names' };
  }
  return { ok: true, pubkeyB64, state: head.entry.state };
}

export type VerifyUuidEnvelopeResult = { ok: true } | { ok: false; code: string; reason: string };

/**
 * Full verification per notification_relay.md v0.11 §Process 1 step 7:
 * resolves the sub-card's registered public key from its document and the
 * registry entry (the route id of that key must equal subcard_hash), and
 * verifies the ML-DSA-44 signature over canonicalize(payload).
 *
 * Does NOT check timestamp/nonce replay or path/payload param matching —
 * those are the route handler's job (server/routes/.../uuids.post.ts),
 * same division of responsibility as verifyAnnouncementEnvelope vs. its
 * callers.
 */
export async function verifyUuidRegistrationEnvelope(
  config: WalletServiceConfig,
  envelope: UuidRegistrationEnvelope,
  registry?: SubcardRegistry
): Promise<VerifyUuidEnvelopeResult> {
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

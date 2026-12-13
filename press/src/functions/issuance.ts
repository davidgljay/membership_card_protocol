/**
 * Card issuance functions (press.md §5.1).
 *
 * validateIssuanceRequest → evaluatePredicates → assembleCardDocument →
 * signCardDocument → publishCard → registerCardOnChain → issueScip
 */

import type { CardVerifier } from '@membership-card-protocol/verifier';
import type { PressConfig } from '../config.js';
import type { KvStore } from '../kv.js';
import { kvKeys, type OfferRecord } from '../kv.js';
import type { IpfsPinningProvider } from '../ipfs/provider.js';
import type { RegistryClient } from '../chain/registry.js';
import type { GasManager } from '../chain/gas.js';
import { canonicalize, canonicalizeExcluding } from '../serialization.js';
import {
  mlDsa44Sign,
  aes256gcmEncrypt,
  deriveContentKey,
  keccak256,
  toBase64url,
  fromBase64url,
  mlDsa44PublicKeyFromPrivate,
} from './crypto.js';
import { mlDsa44Verify } from '@membership-card-protocol/verifier';
import { evaluatePredicates } from './predicates.js';
import type {
  PolicyDocument,
  IssuerOffer,
  IssuanceRequest,
  FinalizeRequest,
  ScipObject,
  PastKey,
} from '../types.js';
import type { Hex } from 'viem';

// ---------------------------------------------------------------------------
// Policy card resolution
// ---------------------------------------------------------------------------

export async function fetchPolicyCard(
  ipfs: IpfsPinningProvider,
  policyCid: string
): Promise<PolicyDocument> {
  const bytes = await ipfs.fetchFromIPFS(policyCid);
  return JSON.parse(new TextDecoder().decode(bytes)) as PolicyDocument;
}

/**
 * A policy's registry address (G7 / F13). A policy is a card
 * (protocol-objects.md §2), so its address is `keccak256(recipient_pubkey)`,
 * the same derivation as every other card. Editing a policy publishes a new
 * CID under the same key, so the address, and every press authorization and
 * card registered under it, survives the edit. A policy snapshot without a
 * `recipient_pubkey` is not a policy card and is rejected with P-01.
 */
export function policyAddressOf(policy: PolicyDocument): Hex {
  const pk = policy['recipient_pubkey'];
  if (typeof pk !== 'string' || pk.length === 0) {
    throw Object.assign(
      new Error('P-01: Policy card has no recipient_pubkey, so it has no registry address'),
      { pressCode: 'P-01' }
    );
  }
  let bytes: Uint8Array;
  try {
    bytes = fromBase64url(pk);
  } catch {
    bytes = new Uint8Array();
  }
  if (bytes.length !== 1312) {
    throw Object.assign(
      new Error('P-01: Policy card recipient_pubkey is not a 1312-byte ML-DSA-44 public key'),
      { pressCode: 'P-01' }
    );
  }
  return ('0x' + Buffer.from(keccak256(bytes)).toString('hex')) as Hex;
}

// ---------------------------------------------------------------------------
// validateIssuanceRequest (press.md §5.1)
// ---------------------------------------------------------------------------

export async function validateIssuanceRequest(
  request: IssuanceRequest,
  config: PressConfig,
  kv: KvStore,
  verifier: CardVerifier,
  ipfs: IpfsPinningProvider
): Promise<{ policy: PolicyDocument; policyAddress: string }> {
  // 1. Required fields.
  if (!request.policy_cid || !request.requester_card_address || !request.offer) {
    throw Object.assign(
      new Error('P-01: Missing required fields: policy_cid, requester_card_address, offer'),
      { pressCode: 'P-01' }
    );
  }

  // 2. Resolve policy card.
  const policy = await fetchPolicyCard(ipfs, request.policy_cid);

  // 3. Policy expiry.
  if (policy.valid_until && new Date(policy.valid_until) <= new Date()) {
    throw Object.assign(
      new Error(`P-21: Policy ${request.policy_cid} has expired (valid_until: ${policy.valid_until})`),
      { pressCode: 'P-21' }
    );
  }

  // 4. Press must be in approved_presses.
  if (!policy.approved_presses.includes(config.PRESS_CARD_CID)) {
    throw Object.assign(
      new Error(`P-01: This press (${config.PRESS_CARD_CID}) is not in the policy's approved_presses`),
      { pressCode: 'P-01' }
    );
  }

  // 5. Evaluate predicates (requester and recipient chains).
  const recipientAddress = request.recipient_card_address ?? '';
  if (recipientAddress) {
    await evaluatePredicates(
      verifier,
      policy,
      request.requester_card_address,
      recipientAddress,
      config.STALENESS_WINDOW_SECONDS
    );
  }

  // The policy's on-chain address (G7): keccak256 of the policy card's key.
  const policyAddress = policyAddressOf(policy);

  // 6. Rate limit check, keyed by policy address (press.md §5.1 step 6) so a
  // policy edit (new CID) does not reset the window.
  await import('./predicates.js').then((m) =>
    m.checkRateLimits(kv, 'register_card', request.requester_card_address, 'holder', policyAddress)
  );

  // 7. Card login fields (press.md §5.1 step 7). A policy card issued with
  // preferred_services must have a valid list (P-29); domain_binding is never
  // present at genesis — it is added later by code 520 (P-28).
  const offerFields = request.offer as unknown as Record<string, unknown>;
  if (offerFields['preferred_services'] !== undefined) {
    const { preferredServicesProblem } = await import('./login.js');
    const problem = preferredServicesProblem(offerFields['preferred_services']);
    if (problem) throw Object.assign(new Error(`P-29: ${problem}`), { pressCode: 'P-29' });
  }
  if (offerFields['domain_binding'] !== undefined) {
    throw Object.assign(new Error('P-28: domain_binding cannot be set at issuance; post it with code 520'), { pressCode: 'P-28' });
  }

  return { policy, policyAddress };
}

// ---------------------------------------------------------------------------
// assembleCardDocument (press.md §5.1)
// ---------------------------------------------------------------------------

export function assembleCardDocument(
  config: PressConfig,
  offer: IssuerOffer,
  recipientPubkey: string,
  holderSignature: string,
  ancestryPubkeys: string[],
  protocolVersion: string,
  pastKeys?: PastKey[]
): Record<string, unknown> {
  const doc: Record<string, unknown> = {
    // Copy all offer fields (policy_id, issuer_card, issued_at, policy field values, issuer_signature).
    ...offer,
    // Add press fields.
    press_card: config.PRESS_CARD_CID,
    protocol_version: protocolVersion,
    recipient_pubkey: recipientPubkey,
    holder_signature: holderSignature,
    ancestry_pubkeys: ancestryPubkeys,
    // D24 (protocol-objects.md §1): the press's ML-DSA-44 key, covered by
    // press_signature; verifiers check its keccak256 against
    // PressAuthorizations' mldsa44_key_hash.
    press_pubkey: toBase64url(mlDsa44PublicKeyFromPrivate(config.PRESS_MLDSA44_PRIVATE_KEY)),
  };

  if (pastKeys && pastKeys.length > 0) {
    doc['past_keys'] = pastKeys;
  }

  return doc;
}

// ---------------------------------------------------------------------------
// assembleOpenOfferCardDocument (press.md §5.1 "Open-offer claims", D24)
// ---------------------------------------------------------------------------

/**
 * Builds the CardDocument for an open-offer claim (protocol-objects.md §1.0b).
 * The card carries the verbatim signed offer and the claim signature rather
 * than an issuer_signature/holder_signature of its own, so a verifier can check
 * both against what was actually signed. Policy field values come from
 * `proposed_fields`, as top-level fields.
 */
export function assembleOpenOfferCardDocument(
  config: PressConfig,
  offer: Record<string, unknown>,
  recipientPubkey: string,
  claimSignature: string,
  protocolVersion: string,
  issuedAt: string = new Date().toISOString()
): Record<string, unknown> {
  const proposed = (offer['proposed_fields'] as Record<string, unknown> | undefined) ?? {};
  return {
    ...proposed,
    policy_id: offer['policy_id'],
    issuer_card: offer['issuer_card'],
    press_card: config.PRESS_CARD_CID,
    issued_at: issuedAt,
    ancestry_pubkeys: [offer['issuer_pubkey']],
    recipient_pubkey: recipientPubkey,
    protocol_version: protocolVersion,
    press_pubkey: toBase64url(mlDsa44PublicKeyFromPrivate(config.PRESS_MLDSA44_PRIVATE_KEY)),
    open_offer: offer,
    claim_signature: claimSignature,
  };
}

// ---------------------------------------------------------------------------
// signCardDocument (press.md §5.1)
// ---------------------------------------------------------------------------

export function signCardDocument(
  config: PressConfig,
  cardDocument: Record<string, unknown>
): Record<string, unknown> {
  // 1. Canonicalize excluding press_signature.
  const toSign = canonicalizeExcluding(cardDocument, ['press_signature']);
  // 2. Sign with press ML-DSA-44 private key.
  const signature = mlDsa44Sign(config.PRESS_MLDSA44_PRIVATE_KEY, toSign);

  // 3. Add press_signature. `protocol-objects.md §1`: a bare base64url
  // string, like issuer_signature/holder_signature — press's public key is
  // not embedded here; verifiers resolve it out-of-band (e.g. VerifierConfig
  // trusted press keys), the same way membership_card_verifier already
  // expects (`press_signature: string` in its own types.ts).
  return {
    ...cardDocument,
    press_signature: toBase64url(signature),
  };
}

// ---------------------------------------------------------------------------
// publishCard (press.md §5.1)
// ---------------------------------------------------------------------------

export async function publishCard(
  signedCardDocument: Record<string, unknown>,
  ipfs: IpfsPinningProvider
): Promise<string> {
  const recipientPubkeyB64 = signedCardDocument['recipient_pubkey'] as string;
  const recipientPubkey = fromBase64url(recipientPubkeyB64);

  // 1. Derive content key.
  const contentKey = deriveContentKey(recipientPubkey);

  // 2. Encrypt canonical JSON with AES-256-GCM.
  const plaintext = canonicalize(signedCardDocument);
  const ciphertext = await aes256gcmEncrypt(contentKey, plaintext);

  // 3. Upload to IPFS and validate CID.
  return ipfs.pinToIPFS(ciphertext);
}

// ---------------------------------------------------------------------------
// issueScip (press.md §5.1)
// ---------------------------------------------------------------------------

export async function issueScip(
  config: PressConfig,
  cardCid: string,
  policyLogEntryIndex: number,
  policyLogRootCid: string,
  issuedAt: string,
  recipientWalletServiceUrl?: string,
  adminWalletServiceUrl?: string
): Promise<ScipObject> {
  const pubKey = mlDsa44PublicKeyFromPrivate(config.PRESS_MLDSA44_PRIVATE_KEY);

  const scipBase: Record<string, unknown> = {
    card_cid: cardCid,
    policy_log_entry_index: policyLogEntryIndex,
    policy_log_root_at_inclusion: policyLogRootCid,
    issued_at: issuedAt,
  };

  // Sign excluding press_signature.
  const toSign = canonicalize(scipBase);
  const sig = mlDsa44Sign(config.PRESS_MLDSA44_PRIVATE_KEY, toSign);

  const scip: ScipObject = {
    ...scipBase as { card_cid: string; policy_log_entry_index: number; policy_log_root_at_inclusion: string; issued_at: string },
    press_signature: {
      public_key: toBase64url(pubKey),
      signature: toBase64url(sig),
    },
  };

  // Deliver to recipient wallet service.
  if (recipientWalletServiceUrl) {
    await deliverScip(scip, recipientWalletServiceUrl);
  }
  // Courtesy copy to admin.
  if (adminWalletServiceUrl) {
    await deliverScip(scip, adminWalletServiceUrl).catch((err) => {
      console.warn(`[press] Admin SCIP delivery failed: ${String(err)}`);
    });
  }

  return scip;
}

async function deliverScip(scip: ScipObject, url: string): Promise<void> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(scip),
  });
  if (!res.ok) {
    throw new Error(`SCIP delivery failed to ${url}: HTTP ${res.status}`);
  }
}

// ---------------------------------------------------------------------------
// Issuer signature verification
// ---------------------------------------------------------------------------

/**
 * Verify the issuer's ML-DSA-44 signature on the offer blob.
 * The signed bytes are the canonical RFC 8785 JSON of all offer fields
 * excluding issuer_signature.
 *
 * `issuer_signature` is a bare base64url string (`protocol-objects.md §1`)
 * — the issuer's public key is not embedded in it. `ancestry_pubkeys[0]` is
 * the new card's immediate parent, i.e. the issuer's own public key (the
 * same convention `membership_card_verifier`'s stage2/stage3 chain-walk
 * already uses); binding-checked against `issuer_card` before trusting it,
 * matching `wallet-sdk`'s client-side `reviewTargetedOffer`. An offer from
 * an issuer with no ancestry hint (a root-level issuer with no parent) has
 * no way to be verified here — same documented limitation `wallet-sdk`
 * already has, not solved by this fix.
 */
export function verifyIssuerSignature(offer: IssuerOffer): boolean {
  const issuerPubkeyB64 = offer.ancestry_pubkeys?.[0];
  if (!issuerPubkeyB64) return false;
  const pubKey = fromBase64url(issuerPubkeyB64);
  // Unprefixed, matching the convention `keccak256()` itself documents and
  // that wallet-sdk's `offerVerification.ts` uses for this exact same
  // comparison — `issuer_card` must be an unprefixed lowercase hex address
  // for a real wallet-sdk client's offer to ever pass both sides.
  const derivedAddress = Buffer.from(keccak256(pubKey)).toString('hex');
  if (derivedAddress.toLowerCase() !== offer.issuer_card.toLowerCase()) return false;

  const { issuer_signature: sig, ...rest } = offer;
  const toVerify = canonicalizeExcluding(rest as Record<string, unknown>, ['issuer_signature']);
  const signature = fromBase64url(sig);
  return mlDsa44Verify(pubKey, toVerify, signature);
}

/**
 * Verify holder countersignature over canonical JSON of the offer + recipient_pubkey,
 * excluding holder_signature and press_signature.
 *
 * `holder_signature` is a bare base64url string, verified against
 * `cardDocument.recipient_pubkey` (already present and trusted at this
 * point — it's the field this same signature adds) rather than an
 * embedded key.
 */
export function verifyHolderSignature(
  cardDocument: Record<string, unknown>,
  holderSig: string
): boolean {
  const recipientPubkeyB64 = cardDocument['recipient_pubkey'];
  if (typeof recipientPubkeyB64 !== 'string') return false;
  const toVerify = canonicalizeExcluding(cardDocument, ['holder_signature', 'press_signature']);
  const pubKey = fromBase64url(recipientPubkeyB64);
  const signature = fromBase64url(holderSig);
  return mlDsa44Verify(pubKey, toVerify, signature);
}

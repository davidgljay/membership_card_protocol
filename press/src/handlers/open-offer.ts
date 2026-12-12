/**
 * Open offer claim handler (press.md §5.2).
 * POST /open-offer/claim
 */

import type { PressContext } from '../context.js';
import { canonicalize, canonicalizeExcluding } from '../serialization.js';
import { keccak256, toBase64url, fromBase64url } from '../functions/crypto.js';
import { mlDsa44Verify } from '@membership-card-protocol/verifier';
import {
  assembleOpenOfferCardDocument,
  signCardDocument,
  publishCard,
  issueScip,
  fetchPolicyCard,
} from '../functions/issuance.js';
import { checkRateLimits, evaluatePredicates, recordWrite } from '../functions/predicates.js';
import { appendIssuanceRecord } from '../functions/log.js';
import type { OpenOfferClaimSubmission, OpenOfferClaimResponse } from '../types.js';
import type { Hex } from 'viem';

const UINT64_MAX = 18446744073709551615n;

// ---------------------------------------------------------------------------
// Hosting (press.md §5.2 publishOpenOffer / getOpenOffer, D18)
// ---------------------------------------------------------------------------

const offerKey = (offerId: string) => `press:open_offer:${offerId}`;

/** `open_offer_creation.md` step 6: keccak256 of the canonical signed offer, 0x-prefixed hex. */
export function openOfferId(offer: Record<string, unknown>): string {
  return '0x' + Buffer.from(keccak256(canonicalize(offer))).toString('hex');
}

interface StoredOpenOffer {
  offer: Record<string, unknown>;
  offer_cid: string;
}

/** POST /open-offer: check and store a signed OpenCardOffer naming this press. */
export async function handlePublishOpenOffer(
  ctx: PressContext,
  body: { offer?: Record<string, unknown> } | Record<string, unknown>
): Promise<{ offer_id: string; offer_cid: string }> {
  // Accept either `{ offer }` or the bare offer document.
  const offer = ((body as { offer?: unknown }).offer ?? body) as OpenOfferClaimSubmission['claim_payload']['offer'];

  // 1. Structure.
  for (const field of ['offer_type', 'policy_id', 'press_card', 'issuer_card', 'issuer_pubkey', 'issuer_signature'] as const) {
    if (typeof (offer as Record<string, unknown>)[field] !== 'string') {
      throw Object.assign(new Error(`P-05: open offer is missing ${field}`), { pressCode: 'P-05' });
    }
  }

  // 2. Names this press.
  if (offer.press_card !== ctx.config.PRESS_CARD_CID) {
    throw Object.assign(new Error('P-30: offer.press_card names a different press'), { pressCode: 'P-30' });
  }

  // 3. Policy allows open offers.
  const policy = await fetchPolicyCard(ctx.ipfs, offer.policy_id);
  if (!policy.allow_open_offers) {
    throw Object.assign(new Error('P-31: Policy does not allow open offers'), { pressCode: 'P-31' });
  }

  // 4. Issuer binding and signature.
  const issuerPubkeyBytes = fromBase64url(offer.issuer_pubkey);
  const derivedAddress = Buffer.from(keccak256(issuerPubkeyBytes)).toString('hex');
  if (derivedAddress.toLowerCase() !== offer.issuer_card.toLowerCase().replace(/^0x/, '')) {
    throw Object.assign(new Error('P-05: issuer_pubkey binding check failed'), { pressCode: 'P-05' });
  }
  const { issuer_signature: sig, ...offerWithoutSig } = offer;
  const toVerify = canonicalizeExcluding(offerWithoutSig as Record<string, unknown>, ['issuer_signature']);
  if (!mlDsa44Verify(issuerPubkeyBytes, toVerify, fromBase64url(sig))) {
    throw Object.assign(new Error('P-05: Invalid issuer_signature'), { pressCode: 'P-05' });
  }

  // 5. Not expired.
  if (offer.expires_at && Date.now() >= new Date(offer.expires_at).getTime()) {
    throw Object.assign(new Error('P-07: Open offer has expired'), { pressCode: 'P-07' });
  }

  // 6. The issuer may issue under the policy (as at claim time).
  await evaluatePredicates(ctx.verifier, policy, offer.issuer_card, offer.issuer_card, ctx.config.STALENESS_WINDOW_SECONDS);

  // 8. Idempotent: the same document returns the stored result.
  const offerId = openOfferId(offer as Record<string, unknown>);
  const existing = await ctx.kv.getItem<StoredOpenOffer>(offerKey(offerId));
  if (existing) return { offer_id: offerId, offer_cid: existing.offer_cid };

  // 7. Rate limit per issuer card.
  await checkRateLimits(ctx.kv, 'publish_open_offer', offer.issuer_card, 'issuer', offer.policy_id);

  // 9–10. Pin and store the exact document. (KvStore has no TTL; the
  // expires_at + 30 days drop is left to a sweep.)
  const offerCid = await ctx.ipfs.pinToIPFS(canonicalize(offer as Record<string, unknown>));
  await ctx.kv.setItem<StoredOpenOffer>(offerKey(offerId), { offer: offer as Record<string, unknown>, offer_cid: offerCid });
  await recordWrite(ctx.kv, 'publish_open_offer', offer.issuer_card, 'issuer', offer.policy_id, policy);

  return { offer_id: offerId, offer_cid: offerCid };
}

/** GET /open-offer/:offer_id: the stored document exactly as submitted, or P-404. */
export async function handleGetOpenOffer(ctx: PressContext, offerId: string): Promise<Record<string, unknown>> {
  const id = offerId.startsWith('0x') ? offerId.toLowerCase() : `0x${offerId.toLowerCase()}`;
  const stored = await ctx.kv.getItem<StoredOpenOffer>(offerKey(id));
  if (!stored) throw Object.assign(new Error('Open offer not found'), { pressCode: 'NOT_FOUND', httpStatus: 404 });
  return stored.offer;
}

export async function handleOpenOfferClaim(
  ctx: PressContext,
  body: OpenOfferClaimSubmission
): Promise<OpenOfferClaimResponse> {
  const { claim_payload, recipient_signature } = body;
  const { offer, recipient_pubkey } = claim_payload;

  // 1. Confirm press_card matches this press.
  if (offer.press_card !== ctx.config.PRESS_CARD_CID) {
    throw Object.assign(
      new Error(`P-01: offer.press_card does not match this press`),
      { pressCode: 'P-01' }
    );
  }

  // 2. Resolve policy.
  const policy = await fetchPolicyCard(ctx.ipfs, offer.policy_id);
  if (!policy.allow_open_offers) {
    throw Object.assign(
      new Error('P-31: Policy does not allow open offers'),
      { pressCode: 'P-31' }
    );
  }

  // 3. Verify issuer binding: keccak256(issuer_pubkey) == issuer_card address.
  // `protocol-objects.md §7`: issuer_pubkey is a separate, explicit field
  // (not embedded in issuer_signature) — an untrusted hint until this check
  // passes.
  const issuerPubkeyBytes = fromBase64url(offer.issuer_pubkey);
  // Unprefixed — see functions/issuance.ts's verifyIssuerSignature for the
  // full explanation of why this must match wallet-sdk's convention.
  const derivedAddress = Buffer.from(keccak256(issuerPubkeyBytes)).toString('hex');
  if (derivedAddress.toLowerCase() !== offer.issuer_card.toLowerCase()) {
    throw Object.assign(
      new Error('P-05: issuer_pubkey binding check failed'),
      { pressCode: 'P-05' }
    );
  }

  // 4. Verify issuer signature (bare base64url) over canonical offer excluding issuer_signature.
  const { issuer_signature: sig, ...offerWithoutSig } = offer;
  const toVerifyIssuer = canonicalizeExcluding(offerWithoutSig as Record<string, unknown>, ['issuer_signature']);
  const issuerSigValid = mlDsa44Verify(issuerPubkeyBytes, toVerifyIssuer, fromBase64url(sig));
  if (!issuerSigValid) {
    throw Object.assign(new Error('P-05: Invalid issuer_signature'), { pressCode: 'P-05' });
  }

  // 5. Verify recipient signature (bare base64url) over canonical claim_payload,
  // against the recipient_pubkey already present in claim_payload.
  const claimBytes = canonicalize(claim_payload as Record<string, unknown>);
  const recipientPubkeyBytes = fromBase64url(recipient_pubkey);
  const recipientSigValid = mlDsa44Verify(
    recipientPubkeyBytes,
    claimBytes,
    fromBase64url(recipient_signature)
  );
  if (!recipientSigValid) {
    throw Object.assign(new Error('P-06: Invalid recipient_signature'), { pressCode: 'P-06' });
  }

  // 6. Evaluate predicates (issuer as requester, recipient is new holder).
  await evaluatePredicates(
    ctx.verifier,
    policy,
    offer.issuer_card,
    offer.issuer_card, // recipient chain = issuer chain for open offers with new recipients
    ctx.config.STALENESS_WINDOW_SECONDS
  );

  // 7. Pre-flight on-chain use-count check.
  const offerId = ('0x' + Buffer.from(keccak256(canonicalize(offer as Record<string, unknown>))).toString('hex')) as Hex;
  const useCount = await ctx.registry.getOpenOfferUseCount(offerId);
  const maxAcceptances = offer.max_acceptances != null ? BigInt(offer.max_acceptances) : UINT64_MAX;
  const expiresAt = offer.expires_at ? BigInt(Math.floor(new Date(offer.expires_at).getTime() / 1000)) : 0n;

  if (expiresAt > 0n && BigInt(Math.floor(Date.now() / 1000)) >= expiresAt) {
    throw Object.assign(new Error('P-07: Open offer has expired'), { pressCode: 'P-07' });
  }
  if (maxAcceptances !== UINT64_MAX && useCount >= maxAcceptances) {
    throw Object.assign(new Error('P-08: Open offer is at capacity'), { pressCode: 'P-08' });
  }

  // 8. Assemble, sign, publish card. `ancestry_pubkeys` is `[issuer_pubkey]`:
  // the offer carries no deeper ancestry, and verifiers walk on from the
  // issuer card's own array.
  const protocolVersion = await ctx.registry.getProtocolVersion();
  // D24 (protocol-objects.md §1.0b): the card carries the signed offer and the
  // claim signature, so verifiers can check both.
  const assembled = assembleOpenOfferCardDocument(
    ctx.config,
    offer as Record<string, unknown>,
    recipient_pubkey,
    recipient_signature,
    protocolVersion
  );
  const signed = signCardDocument(ctx.config, assembled);
  const cardCid = await publishCard(signed, ctx.ipfs);

  // 9. Register on-chain via ClaimOpenOffer.
  const recipientPubBytes = fromBase64url(recipient_pubkey);
  const cardAddress = ('0x' + Buffer.from(keccak256(recipientPubBytes)).toString('hex')) as Hex;
  const policyAddress = ('0x' + Buffer.from(keccak256(new TextEncoder().encode(offer.policy_id))).toString('hex')) as Hex;

  await ctx.gas.checkGasBalance('ClaimOpenOffer');
  await ctx.registry.claimOpenOffer({
    offerId,
    maxAcceptances,
    expiresAt,
    cardAddress,
    initialLogCid: new TextEncoder().encode(cardCid),
    policyAddress,
  });

  // 10. Append issuance record.
  await appendIssuanceRecord(
    ctx.config, ctx.ipfs,
    offer.policy_id, cardCid, recipient_pubkey, '', 'open'
  );

  // 11. Issue SCIP.
  const adminUrl = policy['admin_wallet_service_url'] as string | undefined;
  const scip = await issueScip(
    ctx.config, cardCid, 0, cardCid, offer.issued_at, undefined, adminUrl
  );

  await recordWrite(ctx.kv, 'register_card', offer.issuer_card, 'holder', offer.policy_id, policy);

  return { card_cid: cardCid, scip };
}

import { bytesToBase64Url } from '../util/base64url.js';
import type { OfferBundle } from '../press/interfaces.js';

/**
 * Card creation from a targeted offer, issuer side (private card format 4.8 `direct` form; design 2.13; review-4 finding 19).
 *
 * The issuer signs the version 0 terms, and the terms hold a commitment to the card's content, which depends on the DID identifier the holder's keys
 * make. So the exchange has four steps and this module owns the issuer's two:
 *   1. {@link assembleTargetedCardOffer}  a signed proposal (fields, policy, who the card is sealed to, expiry).
 *   2. (holder, wallet-sdk)               fresh keys and a draft of the card.
 *   3. {@link approveCardDraft}           the draft is checked against the offer, the offer is used up in the ledger, the terms are signed.
 *   4. (holder, wallet-sdk)               countersigns and submits `POST /v1/update` (`submitCardCreation`).
 *
 * The pure builders and checks are press-core's (`card-create.ts`). They are passed in as a {@link CardCreationKit}, the way the card-verifier's reader
 * is passed to the wallet: this package has no dependency on press-core and implements no format. Nothing here decides how anything looks or reads:
 * results are values and codes. No Node API.
 */

export interface TargetedCardOffer {
  v: 1; kind: 'targeted-offer'; net: string; issuer: { scid: string; key_ref: string }; policy: { scid: string; version: number };
  proposed_fields: Record<string, string>; bundle: OfferBundle; seal_to: { card: string; kem_public_key: string }[];
  issuer_recovery_receiving_key: string | null; expires_at: string; offer_nonce: string; issuer_signature: string;
}
export interface CardTerms { net: string; scid: string; policy: { scid: string; version: number }; issuer: { scid: string }; subcard_epoch: number; content_commit: string }
export interface CardDraftWire { v: 1; kind: 'card-draft'; offer_id: string; scid: string; card: string; did_log: unknown; terms: CardTerms; salt: string; holder_key_ref: string }

/** Signs `message` under the signature context `context` (FIPS 204 context string) with the card key of the signer. The key may sit in custody. */
export type ContextSigner = (context: string, message: Uint8Array) => Uint8Array | Promise<Uint8Array>;

/** The issuer-side part of press-core's `card-create.ts`, passed by the host. `checkCardDraft` throws an error with a string `code` (press-core `FormatError`). */
export interface IssuerCardKit {
  TARGETED_OFFER_CTX: string;
  /** the context the issuer's approval of the terms is signed under (press-core `CTX.issuerApprove`) */
  ISSUER_APPROVE_CTX: string;
  targetedOfferSigningBytes(unsigned: Omit<TargetedCardOffer, 'issuer_signature'>): Uint8Array;
  termsSigningBytes(terms: CardTerms): Uint8Array;
  targetedOfferId(offer: TargetedCardOffer): string;
  checkTargetedOffer(offer: TargetedCardOffer): void;
  verifyTargetedOffer(offer: TargetedCardOffer, issuerPublicKey: Uint8Array): boolean;
  checkCardDraft(offer: TargetedCardOffer, draft: CardDraftWire, now: number): void;
}

export interface AssembleTargetedCardOfferOptions {
  kit: IssuerCardKit; sign: ContextSigner;
  net: string; issuer: { scid: string; keyRef: string }; policy: { scid: string; version: number };
  /** the fields the card will hold; the holder adds none */
  fields: Record<string, string>;
  /** the ancestors the card names: the issuer chain first, then the policy chain */
  bundle: OfferBundle;
  /** the key recipients the card is sealed to (the issuer among them), each with its X-Wing public key */
  sealTo: { card: string; kemPublicKey: Uint8Array }[];
  issuerRecoveryReceivingKey: Uint8Array | null;
  /** ms since the epoch */
  expiresAt: number;
  /** 16 random bytes; defaults to the platform random source */
  nonce?: Uint8Array;
}
const isoSec = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');

/** Step 1. */
export async function assembleTargetedCardOffer(o: AssembleTargetedCardOfferOptions): Promise<TargetedCardOffer> {
  const nonce = o.nonce ?? globalThis.crypto.getRandomValues(new Uint8Array(16));
  const unsigned: Omit<TargetedCardOffer, 'issuer_signature'> = {
    v: 1, kind: 'targeted-offer', net: o.net, issuer: { scid: o.issuer.scid, key_ref: o.issuer.keyRef }, policy: o.policy, proposed_fields: o.fields, bundle: o.bundle,
    seal_to: o.sealTo.map((s) => ({ card: s.card, kem_public_key: bytesToBase64Url(s.kemPublicKey) })),
    issuer_recovery_receiving_key: o.issuerRecoveryReceivingKey ? bytesToBase64Url(o.issuerRecoveryReceivingKey) : null,
    expires_at: isoSec(o.expiresAt), offer_nonce: bytesToBase64Url(nonce),
  };
  const offer = { ...unsigned, issuer_signature: '' } as TargetedCardOffer;
  o.kit.checkTargetedOffer({ ...offer, issuer_signature: bytesToBase64Url(new Uint8Array(2420)) });
  const sig = await o.sign(o.kit.TARGETED_OFFER_CTX, o.kit.targetedOfferSigningBytes(unsigned));
  return { ...unsigned, issuer_signature: bytesToBase64Url(sig) };
}

/**
 * Remembers which offers have produced a card, so one offer gives one card. `claim` is atomic: it returns true for the first caller of an offer id and
 * false for every later one. The press cannot do this (a `direct` card carries no offer id); the issuer must.
 */
export interface OfferLedger {
  claim(offerId: string): Promise<boolean>;
  /** gives the offer back when nothing was signed after the claim (a signing failure) */
  release?(offerId: string): Promise<void>;
}

export type CardDraftApproval =
  | { approved: true; offerId: string; issuerSignature: { key_ref: string; sig: string } }
  | { approved: false; code: string };

export interface ApproveCardDraftOptions {
  kit: IssuerCardKit; sign: ContextSigner; ledger: OfferLedger;
  offer: TargetedCardOffer; draft: CardDraftWire;
  /** the issuer's own card key: the offer must be this issuer's own, signed by it */
  issuerPublicKey: Uint8Array;
  /** ms since the epoch */
  now: number;
}

/**
 * Step 3. Refuses, with a code and without signing: `OFFER_MALFORMED`, `OFFER_SIGNATURE_INVALID` (not this issuer's offer), `OFFER_EXPIRED`,
 * `DRAFT_OFFER_MISMATCH`, `DRAFT_DID_INVALID`, `DRAFT_TERMS_MISMATCH` (the draft is not what the offer proposes) and `OFFER_ALREADY_USED` (the ledger has
 * given this offer to an earlier draft). On approval the offer is spent: a second draft of it is refused even if the first card never reached the press.
 */
export async function approveCardDraft(o: ApproveCardDraftOptions): Promise<CardDraftApproval> {
  try { o.kit.checkTargetedOffer(o.offer); } catch (e) { return { approved: false, code: codeOf(e, 'OFFER_MALFORMED') }; }
  if (!o.kit.verifyTargetedOffer(o.offer, o.issuerPublicKey)) return { approved: false, code: 'OFFER_SIGNATURE_INVALID' };
  try { o.kit.checkCardDraft(o.offer, o.draft, o.now); } catch (e) { return { approved: false, code: codeOf(e, 'DRAFT_TERMS_MISMATCH') }; }
  const offerId = o.kit.targetedOfferId(o.offer);
  if (!(await o.ledger.claim(offerId))) return { approved: false, code: 'OFFER_ALREADY_USED' };
  try {
    const sig = await o.sign(o.kit.ISSUER_APPROVE_CTX, o.kit.termsSigningBytes(o.draft.terms));
    return { approved: true, offerId, issuerSignature: { key_ref: o.offer.issuer.key_ref, sig: bytesToBase64Url(sig) } };
  } catch (e) {
    await o.ledger.release?.(offerId);
    throw e;
  }
}
const codeOf = (e: unknown, fallback: string): string => (e && typeof e === 'object' && typeof (e as { code?: unknown }).code === 'string' ? (e as { code: string }).code : fallback);

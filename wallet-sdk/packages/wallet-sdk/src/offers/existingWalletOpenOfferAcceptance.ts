import type { Certificate, HeadAttestation, ObliviousProtocolTransport, StorageProvider } from '@membership-card-protocol/app-sdk';
import { registrationField, type LoginRouterRegistration } from './loginRouterHook.js';
import { reviewOpenOffer, type OfferRejection } from './offerVerification.js';
import type { ClaimReceiptWire } from './openOfferClaim.js';
import { ensureSubCardAfterClaim, runClaim, type DeviceSubCardOutcome, type OpenOfferAcceptanceInputs } from './openOfferAcceptanceShared.js';

/**
 * `open_offer_acceptance_existing_wallet.md` end-to-end: an existing holder adds a card to their wallet. No wallet setup and no passkey: `decryptionKey` is
 * a required parameter the caller got from its own unlock, never derived here.
 *
 * Failure of the claim step throws `OpenOfferClaimFailedError` (its `failure` says the step and the code, and carries the signed claim when there is
 * one). The card's secrets are in the keyring by then (unless the step was `persist`), so calling again with the same offer claims the same card.
 */
export interface AcceptOpenOfferForExistingWalletOptions extends OpenOfferAcceptanceInputs {
  /** Register with the login router after acceptance (card_login.md section Router Registration). */
  loginRouter?: LoginRouterRegistration;
  transport: ObliviousProtocolTransport;
  storageProvider: StorageProvider;
  /** The wallet's current `decryption_key`: caller-supplied, never derived here. */
  decryptionKey: Uint8Array;
  storageKey?: string;
  /** The wallet's `wallet_id`; the keyring update to the wallet service is signed by its account key. */
  walletId: string;
  /** A session of an active device of this wallet (`withUnlockedWallet`, `passkeyLogin`): the keyring update needs it. */
  sessionToken: string;
}

export interface AcceptedOpenOfferForExistingWallet {
  approved: true;
  /** Present when `loginRouter` was supplied and the wallet is not yet registered: navigate here instead of the redirect. */
  routerRegistrationUrl?: string;
  /** The new card's id (`cardIdFromScid(scid)`). */
  card: string;
  scid: string;
  certificate: Certificate;
  attestation: HeadAttestation;
  receipt?: ClaimReceiptWire;
  redirectUrl?: string;
  claim: unknown;
  deviceSubCard?: DeviceSubCardOutcome;
}

export type AcceptOpenOfferForExistingWalletResult = AcceptedOpenOfferForExistingWallet | OfferRejection;

export async function acceptOpenOfferForExistingWallet(
  options: AcceptOpenOfferForExistingWalletOptions
): Promise<AcceptOpenOfferForExistingWalletResult> {
  const review = await reviewOpenOffer(options.offer, options.verification);
  if (!review.approved) return review;
  const r = await runClaim(options, review, {
    transport: options.transport, storageProvider: options.storageProvider, decryptionKey: options.decryptionKey,
    ...(options.storageKey ? { storageKey: options.storageKey } : {}), walletId: options.walletId, sessionToken: options.sessionToken,
  });
  const deviceSubCard = await ensureSubCardAfterClaim(options, options.storageProvider, r.card);
  return {
    approved: true, ...registrationField(options.loginRouter),
    card: r.card, scid: r.scid, certificate: r.certificate, attestation: r.attestation,
    ...(r.receipt ? { receipt: r.receipt } : {}), ...(r.redirectUrl ? { redirectUrl: r.redirectUrl } : {}), claim: r.claim,
    ...(deviceSubCard ? { deviceSubCard } : {}),
  };
}

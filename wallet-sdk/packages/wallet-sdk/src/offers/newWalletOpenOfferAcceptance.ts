import { registrationField, type LoginRouterRegistration } from './loginRouterHook.js';
import { setupWallet, type WalletSetupOptions, type WalletSetupResult } from '../wallet/setupWallet.js';
import { reviewOpenOffer, type OfferRejection } from './offerVerification.js';
import { OpenOfferClaimFailedError, type OpenOfferClaimResult } from './claimOpenOffer.js';
import { submitOpenOfferClaim, type ClaimReceiptWire, type SubmitOpenOfferClaimResult } from './openOfferClaim.js';
import { ensureSubCardAfterClaim, runClaim, type DeviceSubCardOutcome, type OpenOfferAcceptanceInputs } from './openOfferAcceptanceShared.js';
import type { Certificate, HeadAttestation, ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

/**
 * `open_offer_acceptance_new_wallet.md` end-to-end: a first-time recipient with no wallet claims an open offer, creating the wallet in the same flow.
 *
 * Phase 1 (review through the card-verifier), Phase 2 (`setupWallet`: a random `wallet_id` and an account key, no primary card) and Phase 3 (the card is made,
 * its secrets stored with the wallet service, then the claim is signed and posted to the offer's press) are chained; Phase 3 runs in `setupWallet`'s
 * `postSetupHook` so the keyring's `decryption_key` never leaves the function scope `setupWallet` gives it. A rejected offer creates no wallet.
 */
/**
 * Options: everything `setupWallet` takes (except `postSetupHook`, which the flow owns) and the offer inputs.
 * `offer` is `fetchOpenOffer`'s answer; `verification` carries the card-verifier port and the governance presses; `kit` is press-core's `openOfferHolderKit`.
 */
export interface AcceptOpenOfferForNewWalletOptions extends Omit<WalletSetupOptions<void>, 'postSetupHook'>, OpenOfferAcceptanceInputs {
  /** Register with the login router after acceptance (card_login.md section Router Registration). */
  loginRouter?: LoginRouterRegistration;
}

/** The wallet exists and holds the card, and the press has certified it. */
export interface AcceptedOpenOfferForNewWallet {
  approved: true;
  /** Present when `loginRouter` was supplied and the wallet is not yet registered: navigate here instead of the redirect. */
  routerRegistrationUrl?: string;
  walletSetup: Omit<WalletSetupResult<unknown>, 'postSetupHookResult'>;
  /** The new card's id (`cardIdFromScid(scid)`). */
  card: string;
  scid: string;
  certificate: Certificate;
  attestation: HeadAttestation;
  receipt?: ClaimReceiptWire;
  /** The offer's `redirect_url`, if it has one. */
  redirectUrl?: string;
  /** The signed claim the press accepted. */
  claim: unknown;
  /** Present when `deviceSubCard` options were given. */
  deviceSubCard?: DeviceSubCardOutcome;
}

export type AcceptOpenOfferForNewWalletResult = AcceptedOpenOfferForNewWallet | OfferRejection;

type ClaimOk = Extract<OpenOfferClaimResult, { ok: true }>;

/**
 * The wallet was created, but adding the card failed.
 *
 * Thrown only once `setupWallet` has created the account (the wallet service holds it): a second `acceptOpenOfferForNewWallet` would create a second wallet.
 * `failure` says where it stopped (`step`, `code`). Two cases, told apart by `claim`:
 *  - `claim` absent: nothing was signed (the wallet service did not confirm the keyring with the card's secrets, or the card could not be built). Unlock the
 *    wallet `walletId` names and call `acceptOpenOfferForExistingWallet` with the same offer: it reuses the card this attempt stored, if it got that far.
 *  - `claim` present: the keyring is stored and the claim signed, but the press refused or did not answer. {@link resubmitClaim} sends the identical claim
 *    (valid for 5 minutes); after that `acceptOpenOfferForExistingWallet` rebuilds it for the same card.
 */
export class WalletCreatedClaimFailedError extends Error {
  readonly walletId: string;
  readonly cause: unknown;
  /** The structured failure, when the claim step ran. */
  readonly failure?: Extract<OpenOfferClaimResult, { ok: false }>;
  /** The signed claim, when signing happened (public data). */
  readonly claim?: unknown;
  /** The card's id, once its secrets were stored. */
  readonly card?: string;
  /** The press the claim goes to. */
  readonly pressBaseUrl: string;
  constructor(walletId: string, cause: unknown, pressBaseUrl: string, failure?: Extract<OpenOfferClaimResult, { ok: false }>) {
    super(
      `The wallet ${walletId} was created, but accepting the card failed${failure?.claim ? ' after the claim was signed (resubmit it)' : ' before any claim was signed'}: ${cause instanceof Error ? cause.message : String(cause)}`
    );
    this.name = 'WalletCreatedClaimFailedError';
    this.walletId = walletId;
    this.cause = cause;
    this.pressBaseUrl = pressBaseUrl;
    if (failure) {
      this.failure = failure;
      if (failure.claim !== undefined) this.claim = failure.claim;
      if (failure.card !== undefined) this.card = failure.card;
    }
  }

  /** Submits the identical signed claim again to the offer's press. Throws if no claim was signed. */
  async resubmitClaim(transport: ObliviousProtocolTransport): Promise<SubmitOpenOfferClaimResult> {
    if (this.claim === undefined) {
      throw new Error('WalletCreatedClaimFailedError.resubmitClaim: no claim was signed; accept the offer with acceptOpenOfferForExistingWallet instead.');
    }
    return submitOpenOfferClaim(transport, { baseUrl: this.pressBaseUrl }, this.claim as never);
  }
}

export async function acceptOpenOfferForNewWallet(
  options: AcceptOpenOfferForNewWalletOptions
): Promise<AcceptOpenOfferForNewWalletResult> {
  const review = await reviewOpenOffer(options.offer, options.verification);
  if (!review.approved) return review;

  const pressBaseUrl = review.link.pressOrigin;
  let createdWalletId: string | undefined;
  let failure: Extract<OpenOfferClaimResult, { ok: false }> | undefined;
  let walletSetup: WalletSetupResult<ClaimOk>;
  try {
    walletSetup = await setupWallet<ClaimOk>({
      ...options,
      postSetupHook: async (decryptionKey, wallet) => {
        createdWalletId = wallet.walletId;
        // The keyring setupWallet just stored holds the account key only. The card's secrets are added and the whole keyring stored by the wallet service
        // (claimOpenOffer waits for its confirmation) before the claim is signed or sent.
        try {
          return await runClaim(options, review, {
            transport: options.transport, storageProvider: options.storageProvider, decryptionKey,
            ...(options.storageKey ? { storageKey: options.storageKey } : {}), walletId: wallet.walletId, sessionToken: wallet.sessionToken,
          });
        } catch (e) {
          if (e instanceof OpenOfferClaimFailedError) failure = e.failure;
          throw e;
        }
      },
    });
  } catch (err) {
    // The wallet exists (setup finished before the hook ran): a retry must not set up a second wallet.
    if (createdWalletId !== undefined) throw new WalletCreatedClaimFailedError(createdWalletId, err, pressBaseUrl, failure);
    throw err;
  }

  const { postSetupHookResult: r, ...walletSetupWithoutHookResult } = walletSetup;
  const deviceSubCard = await ensureSubCardAfterClaim(options, options.storageProvider, r.card);
  return {
    approved: true,
    ...registrationField(options.loginRouter),
    walletSetup: walletSetupWithoutHookResult,
    card: r.card, scid: r.scid, certificate: r.certificate, attestation: r.attestation,
    ...(r.receipt ? { receipt: r.receipt } : {}), ...(r.redirectUrl ? { redirectUrl: r.redirectUrl } : {}), claim: r.claim,
    ...(deviceSubCard ? { deviceSubCard } : {}),
  };
}

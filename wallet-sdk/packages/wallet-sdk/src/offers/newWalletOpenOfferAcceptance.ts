import { registrationField, type LoginRouterRegistration } from './loginRouterHook.js';
import { setupWallet, type WalletSetupOptions, type WalletSetupResult } from '../wallet/setupWallet.js';
import { reviewOpenOffer, type OfferChainVerificationOptions, type OfferRejection } from './offerVerification.js';
import { acceptOpenOfferAndCountersign, type OpenOfferClaimSubmission } from './countersign.js';
import { submitOpenOfferClaim, type SubmitOpenOfferClaimResult } from './openOfferClaim.js';
import type { SignedOpenCardOffer, Scip, ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';

/**
 * `open_offer_acceptance_new_wallet.md` end-to-end — a first-time recipient
 * with no existing wallet claims an open offer, creating a wallet as part
 * of the same guided flow (`§Phase 2`'s framing: "the recipient must
 * complete [wallet setup] before countersigning").
 *
 * Phases 1 (offer review), 2 (wallet setup), and 3 (countersign + claim
 * submission) are chained here. Phase 2 is "invoked inline" via
 * `setupWallet`'s `postSetupHook` (see that option's doc) rather than by
 * calling `setupWallet` as an opaque black box and separately re-deriving
 * `decryption_key` afterward — `setupWallet` never exposes it, by design,
 * and this flow doesn't need a new way to re-derive it: the hook runs the
 * claim countersigning while it's still valid, in the same
 * function-scoped lifetime `setupWallet` itself already establishes.
 *
 * If Phase 1 rejects the offer, wallet setup is never attempted — a
 * rejected offer must not create a device/service side effect.
 */
/**
 * Options for accepting an open offer as part of initial wallet setup.
 *
 * Extends all `WalletSetupOptions` fields (providers, passkey credential, etc.)
 * except `postSetupHook`, which is managed internally to chain the claim
 * countersigning within the primary-key's scoped lifetime.
 *
 * @property offer - The signed open-card offer to review and accept.
 * @property chainVerification - Chain/press verification inputs for the review gate.
 * @property pressBaseUrl - The offer's named press URL — claim submission destination.
 */
export interface AcceptOpenOfferForNewWalletOptions extends Omit<WalletSetupOptions<void>, 'postSetupHook'> {
  /** Register with the login router after acceptance (card_login.md §Router Registration). */
  loginRouter?: LoginRouterRegistration;
  offer: SignedOpenCardOffer;
  chainVerification: OfferChainVerificationOptions;
  pressBaseUrl: string;
}

/**
 * Result of successfully accepting an open offer during initial wallet setup.
 *
 * @property approved - Always `true` — rejection cases return `OfferRejection` instead.
 * @property walletSetup - The newly-created wallet state (primary key, keyring, backups, device sub-card).
 * @property cardCid - IPFS CID of the newly-issued card from the press.
 * @property scip - Short-circuit-issuance proof from the press.
 * @property newCardPublicKey - The newly-generated public key for the accepted card.
 */
export interface AcceptedOpenOfferForNewWallet {
  approved: true;
  /** Present when `loginRouter` was supplied and the wallet is not yet registered: navigate here instead of the redirect. */
  routerRegistrationUrl?: string;
  walletSetup: Omit<WalletSetupResult<unknown>, 'postSetupHookResult'>;
  cardCid: string;
  scip: Scip;
  newCardPublicKey: Uint8Array;
}

export type AcceptOpenOfferForNewWalletResult = AcceptedOpenOfferForNewWallet | OfferRejection;

interface ClaimHookResult {
  newCardPublicKey: Uint8Array;
  cardCid: string;
  scip: Scip;
}

/**
 * The wallet was created, but adding the card failed.
 *
 * Precondition: thrown only once `setupWallet` has created the account (the
 * wallet service holds it and this device is registered, so `postSetupHook`
 * started). Anything that fails before that (offer review, passkey, account
 * creation, backups) is thrown as is and leaves no wallet behind; then calling
 * `acceptOpenOfferForNewWallet` again is right. After this error it is not: it
 * would create a second wallet.
 *
 * Two cases, told apart by `claimSubmission`:
 *
 *  - `claimSubmission` absent: the wallet service did not confirm the keyring
 *    with the new card key, so nothing was signed or submitted. Unlock the
 *    wallet `cardHash` names and call `acceptOpenOfferForExistingWallet` with
 *    the same offer: it reuses the card key this attempt staged on this device
 *    for that offer.
 *  - `claimSubmission` present: the keyring with the new card key is stored by
 *    the wallet service and the claim was signed, but submitting it failed (or
 *    the step after it did). Resubmit the identical claim, the same key and the
 *    same signature, with {@link WalletCreatedClaimFailedError.resubmitClaim}
 *    (or `submitOpenOfferClaim` with `pressBaseUrl` and `claimSubmission`). It
 *    holds public data only: the offer, the card's public key and the
 *    signature. `acceptOpenOfferForExistingWallet` with the same offer on this
 *    device also signs with the same card key, never a new one.
 */
export class WalletCreatedClaimFailedError extends Error {
  readonly cardHash: string;
  readonly cause: unknown;
  /** The signed claim, when signing happened (public data). */
  readonly claimSubmission?: OpenOfferClaimSubmission;
  /** The new card's public key, when signing happened. */
  readonly newCardPublicKey?: Uint8Array;
  /** The press the claim goes to. */
  readonly pressBaseUrl: string;
  constructor(
    cardHash: string,
    cause: unknown,
    pressBaseUrl: string,
    signed?: { claimSubmission: OpenOfferClaimSubmission; newCardPublicKey: Uint8Array }
  ) {
    super(
      `The wallet ${cardHash} was created, but accepting the card failed${signed ? ' after the claim was signed (resubmit it)' : ' before any claim was signed'}: ${cause instanceof Error ? cause.message : String(cause)}`
    );
    this.name = 'WalletCreatedClaimFailedError';
    this.cardHash = cardHash;
    this.cause = cause;
    this.pressBaseUrl = pressBaseUrl;
    if (signed) {
      this.claimSubmission = signed.claimSubmission;
      this.newCardPublicKey = signed.newCardPublicKey;
    }
  }

  /**
   * Submits the identical signed claim again to the offer's press. Throws if
   * no claim was signed (`claimSubmission` absent: see the class doc).
   */
  async resubmitClaim(transport: ObliviousProtocolTransport): Promise<SubmitOpenOfferClaimResult> {
    if (!this.claimSubmission) {
      throw new Error('WalletCreatedClaimFailedError.resubmitClaim: no claim was signed; accept the offer with acceptOpenOfferForExistingWallet instead.');
    }
    return submitOpenOfferClaim(transport, { baseUrl: this.pressBaseUrl }, this.claimSubmission);
  }
}

export async function acceptOpenOfferForNewWallet(
  options: AcceptOpenOfferForNewWalletOptions
): Promise<AcceptOpenOfferForNewWalletResult> {
  const review = await reviewOpenOffer(options.offer, options.chainVerification);
  if (!review.approved) {
    return review;
  }

  let createdCardHash: string | undefined;
  let signed: { claimSubmission: OpenOfferClaimSubmission; newCardPublicKey: Uint8Array } | undefined;
  let walletSetup: WalletSetupResult<ClaimHookResult>;
  try {
    walletSetup = await setupWallet<ClaimHookResult>({
      ...options,
      postSetupHook: async (decryptionKey, wallet) => {
        createdCardHash = wallet.cardHash;
        // The keyring setupWallet just uploaded holds the primary key only: the
        // new card key is added and the whole keyring stored by the wallet
        // service (Phase 3 step 11; error table: no claim until the keyring blob
        // is stored and replicated) before the claim is signed or submitted.
        const { claimSubmission, newCardPublicKey } = await acceptOpenOfferAndCountersign(review, {
          transport: options.transport,
          cardHash: wallet.cardHash,
          sessionToken: wallet.sessionToken,
          storageProvider: options.storageProvider,
          decryptionKey,
          ...(options.storageKey ? { storageKey: options.storageKey } : {}),
        });
        signed = { claimSubmission, newCardPublicKey };
        const { cardCid, scip } = await submitOpenOfferClaim(
          options.transport,
          { baseUrl: options.pressBaseUrl },
          claimSubmission
        );
        return { newCardPublicKey, cardCid, scip };
      },
    });
  } catch (err) {
    // The wallet exists (setup finished before the hook ran): a retry must
    // not set up a second wallet. It resubmits the signed claim, or goes
    // through the existing-wallet flow, which reuses this attempt's card key.
    if (createdCardHash !== undefined) throw new WalletCreatedClaimFailedError(createdCardHash, err, options.pressBaseUrl, signed);
    throw err;
  }

  const { postSetupHookResult, ...walletSetupWithoutHookResult } = walletSetup;

  return {
    approved: true,
    ...registrationField(options.loginRouter),
    walletSetup: walletSetupWithoutHookResult,
    cardCid: postSetupHookResult.cardCid,
    scip: postSetupHookResult.scip,
    newCardPublicKey: postSetupHookResult.newCardPublicKey,
  };
}

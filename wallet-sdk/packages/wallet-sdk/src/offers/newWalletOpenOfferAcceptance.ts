import { registrationField, type LoginRouterRegistration } from './loginRouterHook.js';
import { setupWallet, type WalletSetupOptions, type WalletSetupResult } from '../wallet/setupWallet.js';
import { reviewOpenOffer, type OfferChainVerificationOptions, type OfferRejection } from './offerVerification.js';
import { acceptOpenOfferAndCountersign } from './countersign.js';
import { submitOpenOfferClaim } from './openOfferClaim.js';
import type { SignedOpenCardOffer, Scip } from '@membership-card-protocol/app-sdk';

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
 * The wallet was created, but adding the card failed: the keyring with the
 * new card key was not stored by the wallet service (no claim was signed or
 * submitted), or the claim itself failed. Do not call
 * `acceptOpenOfferForNewWallet` again (it would create a second wallet):
 * unlock the wallet `cardHash` names and retry with
 * `acceptOpenOfferForExistingWallet`, which reuses the card key this attempt
 * staged on this device.
 */
export class WalletCreatedClaimFailedError extends Error {
  readonly cardHash: string;
  readonly cause: unknown;
  constructor(cardHash: string, cause: unknown) {
    super(`The wallet ${cardHash} was created, but accepting the card failed: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = 'WalletCreatedClaimFailedError';
    this.cardHash = cardHash;
    this.cause = cause;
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
    // not set up a second wallet. It goes through the existing-wallet flow,
    // which reuses the card key staged by this attempt.
    if (createdCardHash !== undefined) throw new WalletCreatedClaimFailedError(createdCardHash, err);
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

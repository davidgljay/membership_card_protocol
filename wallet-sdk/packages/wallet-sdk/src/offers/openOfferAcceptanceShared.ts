import type { ObliviousProtocolTransport, StorageProvider } from '@membership-card-protocol/app-sdk';
import { ensureDeviceSubCard, type EnsureDeviceSubCardOptions, type EnsureDeviceSubCardResult } from '../wallet/deviceSubCard.js';
import { claimOpenOffer, OpenOfferClaimFailedError, type OpenOfferKit, type OpenOfferClaimResult } from './claimOpenOffer.js';
import { keyringOfferCardStore, type RecoverySecrets } from './offerCardStore.js';
import type { ApprovedOpenOffer, OpenOfferReviewOptions } from './offerVerification.js';
import type { FetchedOpenOffer } from './fetchOpenOffer.js';

/** What the two acceptance flows need besides the wallet itself: the offer as fetched, how to verify it, and how to build the card and its claim. */
export interface OpenOfferAcceptanceInputs {
  /** From `fetchOpenOffer` (the link's press, its governance id and the encrypted package). */
  offer: FetchedOpenOffer;
  /** The card-verifier port and the governance presses (`reviewOpenOffer`). */
  verification: OpenOfferReviewOptions;
  /** press-core's `openOfferHolderKit`. */
  kit: OpenOfferKit;
  /** The press's sealing public key, or a function that fetches it just before the card is built. */
  sealingPublicKey: Uint8Array | (() => Promise<Uint8Array>);
  /** The DID host of the new card's log. */
  host: string;
  /** Receives the new card's recovery secret keys (for paper) before the keyring is stored; the keyring does not keep them. See `KeyringOfferCardStoreOptions`. */
  onRecoverySecrets?: (secrets: RecoverySecrets) => Promise<void>;
  /** The DID path (default: random hex under `c`). */
  path?: string[];
  /** ms since the epoch, read per step (default `Date.now`). */
  now?: () => number;
  /**
   * Make this device's sub-card for the new card once it exists (`ensureDeviceSubCard`; first use of the card). Give the provider, the registrar and
   * the capabilities; `cardId` and the storage are the flow's. A refusal or an error does not undo the acceptance: see `deviceSubCard` in the result.
   */
  deviceSubCard?: Omit<EnsureDeviceSubCardOptions, 'cardId' | 'storageProvider'>;
}

export type DeviceSubCardOutcome = EnsureDeviceSubCardResult | { status: 'failed'; cardId: string; code: string };

export async function runClaim(
  i: OpenOfferAcceptanceInputs,
  approved: ApprovedOpenOffer,
  wallet: { transport: ObliviousProtocolTransport; storageProvider: StorageProvider; decryptionKey: Uint8Array; storageKey?: string; walletId: string; sessionToken: string }
): Promise<Extract<OpenOfferClaimResult, { ok: true }>> {
  const store = keyringOfferCardStore(
    { transport: wallet.transport, storageProvider: wallet.storageProvider, decryptionKey: wallet.decryptionKey, walletId: wallet.walletId, sessionToken: wallet.sessionToken, ...(wallet.storageKey ? { storageKey: wallet.storageKey } : {}) },
    i.onRecoverySecrets ? { onRecoverySecrets: i.onRecoverySecrets } : {}
  );
  const res = await claimOpenOffer({
    kit: i.kit, approved, store, transport: wallet.transport, host: i.host, sealingPublicKey: i.sealingPublicKey,
    ...(i.path ? { path: i.path } : {}), ...(i.now ? { now: i.now } : {}),
  });
  if (!res.ok) throw new OpenOfferClaimFailedError(res);
  return res;
}

export async function ensureSubCardAfterClaim(i: OpenOfferAcceptanceInputs, storageProvider: StorageProvider, cardId: string): Promise<DeviceSubCardOutcome | undefined> {
  if (!i.deviceSubCard) return undefined;
  try {
    return await ensureDeviceSubCard({ ...i.deviceSubCard, cardId, storageProvider });
  } catch (e) {
    return { status: 'failed', cardId, code: e && typeof e === 'object' && typeof (e as { code?: unknown }).code === 'string' ? (e as { code: string }).code : 'DEVICE_SUBCARD_FAILED' };
  }
}

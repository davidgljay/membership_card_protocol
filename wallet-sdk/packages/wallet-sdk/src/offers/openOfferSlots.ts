import { canonicalize, keccak256 } from '@membership-card-protocol/app-sdk';
import type { RpcProvider } from '@membership-card-protocol/verifier';

export interface OpenOfferSlots {
  /** `keccak256(canonicalize(offer))`, unprefixed hex (`open_offer_creation.md` step 6). */
  offerId: string;
  /** Claims recorded on-chain so far. */
  used: number;
  /** `max_acceptances`, or null when the offer is unconstrained. */
  max: number | null;
  /** Slots left, or null when unconstrained. Never negative. */
  left: number | null;
  /** True when no slot is left: the press would refuse a claim. */
  full: boolean;
}

/**
 * Reads how many slots an open offer has left, so a claim screen can show
 * "N left" and the "full" state before the holder taps (screen map J1, J3).
 * The press still makes the final check when the claim is submitted.
 */
export async function openOfferSlots(
  offer: Record<string, unknown> & { max_acceptances?: number | null },
  rpc: Pick<RpcProvider, 'getOpenOfferUseCount'>
): Promise<OpenOfferSlots> {
  if (!rpc.getOpenOfferUseCount) {
    throw new Error('openOfferSlots: the RpcProvider has no getOpenOfferUseCount');
  }
  const offerId = keccak256(canonicalize(offer));
  const used = await rpc.getOpenOfferUseCount(offerId);
  const max = typeof offer.max_acceptances === 'number' ? offer.max_acceptances : null;
  const left = max === null ? null : Math.max(0, max - used);
  return { offerId, used, max, left, full: left === 0 };
}

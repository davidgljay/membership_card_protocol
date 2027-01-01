import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import type { Certificate, HeadAttestation, ObliviousProtocolTransport } from '@membership-card-protocol/app-sdk';
import type { ApprovedOpenOffer, OpenOfferCore, OpenOfferDetails } from './offerVerification.js';
import { offerFetchToken } from './fetchOpenOffer.js';
import type { OfferCardStore } from './offerCardStore.js';
import { submitOpenOfferClaim, type ClaimReceiptWire } from './openOfferClaim.js';

/**
 * The holder's builders for a claim, passed in by the host (press-core's `openOfferHolderKit`): this package has no dependency on press-core and
 * implements no format, as for `HolderCardKit` of the targeted flow. `S` is the card's secrets (all its keys and the content key).
 */
export interface OpenOfferKit<S = unknown> {
  newCardSecrets(): S;
  /** A JSON-safe form of the secrets, for the keyring. */
  cardSecretsToJson(secrets: S): unknown;
  cardSecretsFromJson(json: unknown): S;
  /** The card's ML-DSA-44 signing secret key (kept as the keyring entry's key). */
  cardSigningKey(secrets: S): Uint8Array;
  /** Step 1: the DID log of the new card. Signs nothing but the log itself. */
  draftOfferCard(input: { secrets: S; host: string; path: string[]; now: number }): { scid: string; card: string; did_log: unknown; holder_key_ref: string };
  /** Step 2: the version 0 card in the `offer` form and the claim request signed by the card key. Throws an error with a `code` (press-core `FormatError`). */
  buildOfferClaim(input: {
    offer: { core: OpenOfferCore; details: OpenOfferDetails; bundle: ApprovedOpenOffer['bundle'] };
    obj: string; fetchToken: string; epoch: number; secrets: S;
    draft: { scid: string; card: string; did_log: unknown; holder_key_ref: string };
    sealTo: { card: string; kem_public_key: string }[]; issuerRecoveryReceivingKey: string | null; sealingPublicKey: Uint8Array; now: number;
  }): { request: unknown; scid: string; card: string; version: 0; claimDigest: string };
}

export interface ClaimOpenOfferOptions<S = unknown> {
  kit: OpenOfferKit<S>;
  approved: ApprovedOpenOffer;
  /** Where the card's secrets go before anything is signed (the keyring: `keyringOfferCardStore`). */
  store: OfferCardStore;
  /** Carries the claim to the offer's press (the link's press). */
  transport: ObliviousProtocolTransport;
  /** The DID host of the new card's log. */
  host: string;
  /** The DID path. Default: `['c', <16 random bytes as hex>]`, never a name (card-verifier refuses a path with one). */
  path?: string[];
  /**
   * The press's current sealing public key (press-core `sealingPublicKeyFrom` over `GET /v1/press/sealing-keys`), or a function that fetches it: the
   * flow may run for minutes after the offer was reviewed, and the key is read just before the card is built.
   */
  sealingPublicKey: Uint8Array | (() => Promise<Uint8Array>);
  /** ms since the epoch; read again at each step (a claim is valid for minutes). Default `Date.now`. */
  now?: () => number;
}

export type OpenOfferClaimResult =
  | {
      ok: true; card: string; scid: string; certificate: Certificate; attestation: HeadAttestation; receipt?: ClaimReceiptWire; revalidated?: boolean;
      /** The signed claim that was accepted (public data; a retry of it is answered from the press's stored answer). */
      claim: unknown;
      /** The offer's `redirect_url`, if it has one. */
      redirectUrl?: string;
    }
  | {
      ok: false; step: 'sealing' | 'draft' | 'persist' | 'build' | 'submit'; code: string;
      /** Present when the claim was signed: the identical request can be sent again with `submitOpenOfferClaim` while it is valid (5 minutes). */
      claim?: unknown;
      /** The card's id, once its secrets were stored. */
      card?: string;
    };

const codeOf = (e: unknown, fallback: string): string => (e && typeof e === 'object' && typeof (e as { code?: unknown }).code === 'string' ? (e as { code: string }).code : fallback);

/**
 * Makes the card of an accepted open offer and claims it (`open_offer_acceptance_new_wallet.md` Phase 3, design 2.7 steps 9 to 15), in this order:
 *   1. the press's sealing key (nothing is made if there is none);
 *   2. the card an earlier attempt made for this offer, if the store has one (same identifier, DID log and keys), else fresh keys and the DID log;
 *   3. **the secrets are stored, and stored means confirmed by the wallet service**, before anything is signed with them;
 *   4. the claim is built (the holder signs the terms, the card key signs the claim) and submitted to the offer's press through the transport.
 * Results are values and codes, never wording. A claim the press refused or did not answer is returned with the signed request.
 */
export async function claimOpenOffer<S>(o: ClaimOpenOfferOptions<S>): Promise<OpenOfferClaimResult> {
  const { kit, approved, store } = o;
  const clock = o.now ?? (() => Date.now());
  let sealingPublicKey: Uint8Array;
  try {
    sealingPublicKey = typeof o.sealingPublicKey === 'function' ? await o.sealingPublicKey() : o.sealingPublicKey;
  } catch {
    return { ok: false, step: 'sealing', code: 'SEALING_KEY_UNAVAILABLE' };
  }

  let secrets: S;
  let draft: { scid: string; card: string; did_log: unknown; holder_key_ref: string };
  let staged = null as Awaited<ReturnType<OfferCardStore['find']>>;
  try {
    staged = await store.find(approved.obj);
  } catch {
    return { ok: false, step: 'persist', code: 'SECRETS_NOT_STORED' };
  }
  if (staged) {
    try {
      secrets = kit.cardSecretsFromJson(staged.secrets);
    } catch (e) {
      return { ok: false, step: 'draft', code: codeOf(e, 'SECRETS_MALFORMED') };
    }
    draft = { scid: staged.scid, card: staged.card, did_log: staged.did_log, holder_key_ref: staged.holder_key_ref };
  } else {
    secrets = kit.newCardSecrets();
    const path = o.path ?? ['c', bytesToHex(randomBytes(16))];
    try {
      draft = kit.draftOfferCard({ secrets, host: o.host, path, now: clock() });
    } catch (e) {
      return { ok: false, step: 'draft', code: codeOf(e, 'CARD_BUILD_FAILED') };
    }
    try {
      await store.persist({ offer: approved.obj, scid: draft.scid, card: draft.card, did_log: draft.did_log, holder_key_ref: draft.holder_key_ref, secrets: kit.cardSecretsToJson(secrets) });
    } catch {
      return { ok: false, step: 'persist', code: 'SECRETS_NOT_STORED' };
    }
  }

  let built: ReturnType<OpenOfferKit<S>['buildOfferClaim']>;
  try {
    built = kit.buildOfferClaim({
      offer: { core: approved.core, details: approved.details, bundle: approved.bundle }, obj: approved.obj,
      fetchToken: offerFetchToken(approved.link.k, approved.obj, approved.pressId), epoch: approved.epoch, secrets, draft,
      sealTo: approved.recipients.sealTo, issuerRecoveryReceivingKey: approved.recipients.issuerRecoveryReceivingKey, sealingPublicKey, now: clock(),
    });
  } catch (e) {
    return { ok: false, step: 'build', code: codeOf(e, 'CARD_BUILD_FAILED'), card: draft.card };
  }
  const res = await submitOpenOfferClaim(o.transport, { baseUrl: approved.link.pressOrigin }, built.request);
  if (!res.ok) return { ok: false, step: 'submit', code: res.code, claim: built.request, card: built.card };
  return {
    ok: true, card: built.card, scid: built.scid, certificate: res.certificate, attestation: res.attestation,
    ...(res.receipt ? { receipt: res.receipt } : {}), ...(res.revalidated ? { revalidated: true } : {}), claim: built.request,
    ...(approved.details.redirect_url ? { redirectUrl: approved.details.redirect_url } : {}),
  };
}

/** Thrown by the acceptance flows when {@link claimOpenOffer} did not succeed: the structured failure (and the signed claim, if there is one). */
export class OpenOfferClaimFailedError extends Error {
  readonly failure: Extract<OpenOfferClaimResult, { ok: false }>;
  constructor(failure: Extract<OpenOfferClaimResult, { ok: false }>) {
    super(`Claiming the open offer failed at step ${failure.step}: ${failure.code}`);
    this.name = 'OpenOfferClaimFailedError';
    this.failure = failure;
  }
}

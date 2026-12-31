import { cardIdFromScid, submitCardCreation } from '@membership-card-protocol/app-sdk';
import type {
  CardCheck, CardDraftWire, CardKeyResolver, CardVerifierPort, ObliviousProtocolTransport, PressWriteResult, TargetedCardOffer,
} from '@membership-card-protocol/app-sdk';

/**
 * Card creation from a targeted offer, holder side (private card format 4.8 `direct` form; design 2.13; review-4 finding 19). The issuer's half is App
 * SDK's `assembleTargetedCardOffer` and `approveCardDraft`; the exchange:
 *   1. issuer: a signed proposal.
 *   2. {@link reviewTargetedCardOffer} checks it; {@link createCardFromTargetedOffer} makes fresh keys, a DID log and the terms to approve.
 *   3. issuer: checks the draft against the offer, spends the offer, signs the terms.
 *   4. {@link createCardFromTargetedOffer} countersigns, builds version 0 and submits `POST /v1/update` through the oblivious transport; the press answers
 *      with the certificate.
 *
 * Custody: the card's secrets are handed to `secretStore.persist` and that call is awaited before the draft leaves this function, so before the issuer is
 * asked to sign anything and before the holder signs anything: a card whose keys were lost between signing and receipt cannot exist. The store is the host's
 * (the wallet keyring); this module never holds a key past the call.
 *
 * The pure builders are press-core's (`card-create.ts`), passed in as a {@link HolderCardKit}: this package has no dependency on press-core and implements
 * no format. Results are values and codes, never wording; no Node API.
 */

export interface HolderCardKit<S = unknown> {
  checkTargetedOffer(offer: TargetedCardOffer): void;
  checkOfferTime(offer: TargetedCardOffer, now: number): void;
  verifyTargetedOffer(offer: TargetedCardOffer, issuerPublicKey: Uint8Array): boolean;
  newCardSecrets(): S;
  cardSecretsToJson(secrets: S): unknown;
  draftCard(input: { offer: TargetedCardOffer; secrets: S; host: string; path: string[]; now: number }): CardDraftWire;
  buildCardCreation(input: {
    offer: TargetedCardOffer; draft: CardDraftWire; secrets: S; issuerSignature: { key_ref: string; sig: string }; issuerPublicKey: Uint8Array; sealingPublicKey: Uint8Array; now: number;
  }): { request: unknown; scid: string; card: string; version: number; entryDigest: string; proofBlobHash: string; proofNonce: Uint8Array };
}

export type CardOfferRejectionCode =
  | 'offer_malformed' | 'offer_expired' | 'issuer_binding_mismatch' | 'issuer_signature_invalid' | 'issuer_chain_not_trusted' | 'issuer_card_not_currently_valid'
  | 'press_not_authorized' | 'verification_error';
export interface CardOfferRejection { approved: false; code: CardOfferRejectionCode; reason: string }
export interface ApprovedTargetedCardOffer { approved: true; offer: TargetedCardOffer; issuerPublicKey: Uint8Array; issuerVerification: CardCheck }
export interface ReviewTargetedCardOfferOptions {
  kit: Pick<HolderCardKit, 'checkTargetedOffer' | 'checkOfferTime' | 'verifyTargetedOffer'>;
  /** the verifier's reader of the issuer's signing key from its DID log (read through a press) */
  keys: CardKeyResolver;
  /** checks the issuer card's chain, revocation and policy (the card-verifier's `verifyCard`) */
  cardVerifier: CardVerifierPort;
  /** ms since the epoch */
  now: number;
}

const reject = (code: CardOfferRejectionCode, reason: string): CardOfferRejection => ({ approved: false, code, reason });

/**
 * The gate before a targeted offer is shown or accepted: well formed and not expired; `bundle.issuer_chain[0]` names the issuer; the issuer's signature
 * verifies under the key its DID log gives (never a key the offer carries); the issuer's card checks `valid` through the verifier. The `reason` strings
 * are for developers.
 */
export async function reviewTargetedCardOffer(offer: TargetedCardOffer, o: ReviewTargetedCardOfferOptions): Promise<ApprovedTargetedCardOffer | CardOfferRejection> {
  try { o.kit.checkTargetedOffer(offer); } catch { return reject('offer_malformed', 'the offer does not have the shape of a targeted offer.'); }
  try { o.kit.checkOfferTime(offer, o.now); } catch { return reject('offer_expired', 'the offer has expired.'); }
  const first = offer.bundle.issuer_chain[0];
  if (!first || first.scid !== offer.issuer.scid) return reject('issuer_binding_mismatch', 'bundle.issuer_chain[0] does not name the issuer.');
  let issuerCard: string;
  try { issuerCard = cardIdFromScid(offer.issuer.scid); } catch { return reject('issuer_binding_mismatch', 'the issuer is named with an invalid DID identifier.'); }
  let key: Uint8Array | null;
  try { key = await o.keys.signingKey(issuerCard, offer.issuer.key_ref, { scid: offer.issuer.scid }); } catch (e) { return reject('verification_error', `issuer key lookup failed: ${e instanceof Error ? e.message : String(e)}`); }
  if (!key) return reject('issuer_binding_mismatch', 'the issuer has no signing key under the key reference the offer names.');
  if (!o.kit.verifyTargetedOffer(offer, key)) return reject('issuer_signature_invalid', "the offer's signature does not verify against the issuer's signing key.");
  let check: CardCheck;
  try { check = await o.cardVerifier.verifyCard(issuerCard); } catch (e) { return reject('verification_error', `issuer card verification failed: ${e instanceof Error ? e.message : String(e)}`); }
  if (check.result === 'revoked') return reject('issuer_card_not_currently_valid', `issuer card result: ${check.result}`);
  if (check.result !== 'valid') return reject('issuer_chain_not_trusted', `issuer card result: ${check.result}${check.reason ? ` (${check.reason})` : ''}`);
  return { approved: true, offer, issuerPublicKey: key, issuerVerification: check };
}

/** Where the card's secrets go before anything is signed. `secrets` is the kit's JSON form; `card` is the card id. Resolve only once the secrets are durable (the keyring is stored and confirmed). */
export interface CardSecretStore { persist(card: string, secrets: unknown): Promise<void> }
export type IssuerApproval = { approved: true; issuerSignature: { key_ref: string; sig: string } } | { approved: false; code: string };

export interface CreateCardFromTargetedOfferOptions<S = unknown> {
  kit: HolderCardKit<S>; approved: ApprovedTargetedCardOffer; secretStore: CardSecretStore;
  /** carries the draft to the issuer and brings the approval back (App SDK's `approveCardDraft` on the other side); the channel is the host's */
  requestIssuerApproval(draft: CardDraftWire): Promise<IssuerApproval>;
  /** the press's current sealing public key (press-core `sealingPublicKeyFrom` over `GET /v1/press/sealing-keys`) */
  sealingPublicKey: Uint8Array;
  transport: ObliviousProtocolTransport; pressBaseUrl: string;
  /** the DID host and path of the new card's log */
  host: string; path: string[];
  /** ms since the epoch */
  now: number;
}
export type CreateCardResult =
  | { ok: true; card: string; scid: string; version: 0; entryDigest: string; proofBlobHash: string; proofNonce: Uint8Array; certificate: Extract<PressWriteResult, { ok: true }>['certificate']; attestation: Extract<PressWriteResult, { ok: true }>['attestation'] }
  | { ok: false; step: 'draft' | 'persist' | 'issuer-approval' | 'build' | 'submit'; code: string };

export async function createCardFromTargetedOffer<S>(o: CreateCardFromTargetedOfferOptions<S>): Promise<CreateCardResult> {
  const { kit, approved: { offer } } = o;
  const secrets = kit.newCardSecrets();
  let draft: CardDraftWire;
  try { draft = kit.draftCard({ offer, secrets, host: o.host, path: o.path, now: o.now }); } catch (e) { return { ok: false, step: 'draft', code: codeOf(e) }; }
  try { await o.secretStore.persist(draft.card, kit.cardSecretsToJson(secrets)); } catch { return { ok: false, step: 'persist', code: 'SECRETS_NOT_STORED' }; }
  let approval: IssuerApproval;
  try { approval = await o.requestIssuerApproval(draft); } catch { return { ok: false, step: 'issuer-approval', code: 'ISSUER_UNREACHABLE' }; }
  if (!approval.approved) return { ok: false, step: 'issuer-approval', code: approval.code };
  let built: ReturnType<HolderCardKit<S>['buildCardCreation']>;
  try {
    built = kit.buildCardCreation({ offer, draft, secrets, issuerSignature: approval.issuerSignature, issuerPublicKey: o.approved.issuerPublicKey, sealingPublicKey: o.sealingPublicKey, now: o.now });
  } catch (e) { return { ok: false, step: 'build', code: codeOf(e) }; }
  const res = await submitCardCreation(built.request, { transport: o.transport, pressBaseUrl: o.pressBaseUrl });
  if (!res.ok) return { ok: false, step: 'submit', code: res.code };
  return { ok: true, card: built.card, scid: built.scid, version: 0, entryDigest: built.entryDigest, proofBlobHash: built.proofBlobHash, proofNonce: built.proofNonce, certificate: res.certificate, attestation: res.attestation };
}
const codeOf = (e: unknown): string => (e && typeof e === 'object' && typeof (e as { code?: unknown }).code === 'string' ? (e as { code: string }).code : 'CARD_BUILD_FAILED');

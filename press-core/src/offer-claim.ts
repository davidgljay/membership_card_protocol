// SPDX-License-Identifier: Apache-2.0
// The holder's side of an open-offer claim (design document 2.7 steps 9 to 12, 2.12; PCF 4.8 `offer` form). Pure builders, runtime-neutral: no Node API, no
// Buffer. Nothing here reads the network or the clock: the caller passes `now`, the opened offer, the press's sealing key and the fetch token.
//
// Two steps, because the holder's secrets must be stored before anything is signed with them (design 2.7 step 9):
//   1. `draftOfferCard`   fresh keys' DID log: the card's identifier exists from here on. No signature but the log's own.
//   2. `buildOfferClaim`  the version 0 card in the `offer` form (the holder signs the terms, which carry the offer id; the issuer signed only the core
//                         and is not present), sealed to the readers, and the `ClaimRequest` signed by the new card's key.
// The issuer does not take part. Who the card is sealed to (the issuer, the policy's key recipients and auditors, the issuer's recovery receiving key) is
// the caller's list: it comes from the offer's bundle and the policy (card-verifier `openOfferClaimRecipients`); the press refuses a header that lacks one.
import { FormatError, b64u, hex, randomBytes, unb64u, unhex } from './bytes.js';
import { CTX, cardIdHex } from './hash.js';
import { allowEntry, allowListHash, fetchKeyFor, fetchPubHash, signUpdateHeader as signHeader } from './requests.js';
import { signObject } from './sig.js';
import { sealEnvelope, type Envelope } from './envelope.js';
import { createDidLog } from './did-build.js';
import type { DidLog } from './did.js';
import { buildVersion, ZERO_PREV, type Ancestor, type IssuanceBlock, type ProofBody, type Terms } from './version.js';
import { cardContentCommit, cardSecretsFromJson, cardSecretsToJson, newCardSecrets, type CardCreationRequest, type CardSecrets, type SealTo } from './card-create.js';
import { checkOfferCore, checkOfferTimes, detailsHash, offerId, offerObj, signClaim, claimDigest, type ClaimRequest, type OfferBundle, type OfferCore, type OfferDetails } from './offer.js';

const isoSec = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');
/** A claim is valid for 5 minutes (the press accepts up to 12). */
export const CLAIM_LIFETIME_MS = 300_000;

export interface OfferCardDraft { scid: string; card: string; did_log: DidLog; holder_key_ref: string }
/** Step 1: the DID log of the new card, from the holder's fresh keys. The caller stores `secrets` (and this draft's identifier) before step 2. */
export function draftOfferCard(i: { secrets: CardSecrets; host: string; path: string[]; now: number }): OfferCardDraft {
  const r = createDidLog({ host: i.host, path: i.path, keys: i.secrets.keys, nextDaily: i.secrets.nextDaily, recovery: i.secrets.recovery, versionTime: i.now });
  return { scid: r.scid, card: cardIdHex(r.scid), did_log: r.log, holder_key_ref: r.log[r.log.length - 1]!.versionId };
}

export interface OfferClaimInput {
  /** the offer as `verifyOfferPackage` opened it */
  offer: { core: OfferCore; details: OfferDetails; bundle: OfferBundle };
  /** the offer object id (the link's `o`), which must be the one the core gives */
  obj: string;
  /** `fetchToken(k, obj, pressId)` for the press the claim goes to */
  fetchToken: string;
  /** the epoch of the offer's registry entry */
  epoch: number;
  secrets: CardSecrets;
  draft: OfferCardDraft;
  /** the readers' key recipients: the issuer, the policy's `key_recipients` and the auditors, each with its X-Wing public key */
  sealTo: SealTo[];
  /** the issuer's recovery receiving key (public), from the issuer's proof part; null when the issuer has none */
  issuerRecoveryReceivingKey: string | null;
  /** the press's current sealing public key (X-Wing) */
  sealingPublicKey: Uint8Array;
  now: number;
}
export interface OfferClaim {
  request: ClaimRequest & { card: CardCreationRequest };
  scid: string; card: string; version: 0; entryDigest: string; proofBlobHash: string; proofNonce: Uint8Array;
  /** the idempotency key of the claim at the press: a retry of this exact request gets the stored answer */
  claimDigest: string;
}

/**
 * Step 2: builds the claim. Refuses (FormatError): OFFER_MALFORMED, OFFER_EXPIRED, OFFER_ID_MISMATCH (`obj` is not the offer's), OFFER_DETAILS_MISMATCH,
 * BUNDLE_ISSUER_MISSING, BUNDLE_POLICY_MISSING. The issuer's signature on the core is the caller's to have checked (card-verifier `verifyOfferPackage`).
 */
export function buildOfferClaim(i: OfferClaimInput): OfferClaim {
  const { core, details, bundle } = i.offer, s = i.secrets, d = i.draft;
  checkOfferCore(core); checkOfferTimes(core, i.now);
  const id = offerId(core);
  if (offerObj(id) !== i.obj) throw new FormatError('OFFER_ID_MISMATCH');
  if (detailsHash(details) !== core.details_hash) throw new FormatError('OFFER_DETAILS_MISMATCH');
  const first = bundle.issuer_chain[0];
  if (!first || first.scid !== core.issuer.scid) throw new FormatError('BUNDLE_ISSUER_MISSING');
  if (!bundle.policy_chain.some((a) => a.scid === core.policy.scid && a.version === core.policy.version)) throw new FormatError('BUNDLE_POLICY_MISSING');

  const card = d.card, log = d.did_log, keyRef = d.holder_key_ref, net = core.net;
  const fields = details.proposed_fields, salt = b64u(randomBytes(16));
  const authors = Object.fromEntries(Object.keys(fields).map((k) => [k, card]));
  const terms: Terms = {
    net, scid: d.scid, policy: core.policy, issuer: { scid: core.issuer.scid }, subcard_epoch: 0, content_commit: cardContentCommit(net, d.scid, fields, salt, card), offer_id: id,
  };
  const block: IssuanceBlock = {
    form: 'offer', terms, offer_core: core as never,
    holder_signature: { key_ref: keyRef, sig: b64u(signObject(CTX.holderApprove, terms, s.keys.card.secretKey)) },
  };
  const ancestors: Ancestor[] = [...bundle.issuer_chain, ...bundle.policy_chain].map((a) => ({ card: cardIdHex(a.scid), ...a }));
  const body: Omit<ProofBody, 'content_commit'> = {
    v: 1, net, scid: d.scid, version: 0, prev: ZERO_PREV, policy: core.policy, issuer: { scid: core.issuer.scid },
    valid_until: null, revoked: false, revoked_at: null, revoked_at_original: null, revocation_code: null, subcard_epoch: 0,
    recovery_commitment: (log[log.length - 1]!.parameters.nextKeyHashes as string[])[0]!, recovery_receiving_key: b64u(s.recovery.receivingPublicKey),
    rotation_kind: 'routine', compromised_since: null, successor: null, replaces: null, update_code: 300, key_possession: [], ancestors,
    issuance_block: block, updater_ref: { card, key_ref: keyRef, signer: 'current' },
  };
  const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, n) => x === b[n]);
  const recKeys: Uint8Array[] = [...i.sealTo.map((x) => unb64u(x.kem_public_key)), s.keys.kemPublicKey];
  for (const k of [s.recovery.receivingPublicKey, ...(i.issuerRecoveryReceivingKey ? [unb64u(i.issuerRecoveryReceivingKey)] : [])]) if (!recKeys.some((x) => same(x, k))) recKeys.push(k);
  const content = { salt, fields, authors, notes: [] };
  const built = buildVersion({ K: s.K, body, content, recipients: recKeys, updaterSk: s.keys.card.secretKey }, keyRef);
  if (built.proof.content_commit !== terms.content_commit) throw new FormatError('DRAFT_TERMS_MISMATCH', 'the built content does not match the committed terms');

  const fetchPk = fetchKeyFor(s.K).publicKey, allowNonce = randomBytes(16);
  const allowCards = [...new Set([cardIdHex(core.issuer.scid), ...i.sealTo.map((x) => x.card)])].sort();
  const entries = allowCards.map((x) => allowEntry(allowNonce, unhex(x, 32)));
  const { header, signature } = signHeader({
    v: 1, net, kind: 'update', entry_digest: hex(built.entryDigestBytes), updater: card, key_ref: keyRef, signer: 'current', update_kind: 500,
    expires_at: isoSec(i.now + CLAIM_LIFETIME_MS), fetch_pub_hash: hex(fetchPubHash(fetchPk)), allow_list_hash: hex(allowListHash(allowNonce, entries)),
  }, s.keys.card.secretKey);
  const nonce = built.proofBlob.header.nonce;
  const sealed = sealEnvelope(s.K, i.sealingPublicKey, { net, card: unhex(card, 32), version: 0, nonce }, 'random');
  const enc = (x: Envelope) => ({ tag: b64u(x.tag), sealed: b64u(x.sealed) });
  const cardRequest: CardCreationRequest = {
    entry: built.entry, header, header_signature: signature,
    proof_blob: { header: b64u(built.proofBlob.headerBytes), ciphertext: b64u(built.proofBlob.ciphertext), envelopes: built.proofBlob.envelopes.map(enc) },
    content_blob: { header: b64u(built.contentBlob.headerBytes), ciphertext: b64u(built.contentBlob.ciphertext) },
    did_log: log, fetch_public_key: b64u(fetchPk), allow_list: { nonce: b64u(allowNonce), entries: entries.map((x) => b64u(x)) }, sealed_key: enc(sealed),
  };
  const request = signClaim({
    v: 1, kind: 'offer-claim', net, expires_at: isoSec(i.now + CLAIM_LIFETIME_MS), offer: { obj: i.obj, epoch: i.epoch, fetch_token: i.fetchToken }, card: cardRequest,
  }, s.keys.card.secretKey) as OfferClaim['request'];
  return { request, scid: d.scid, card, version: 0, entryDigest: hex(built.entryDigestBytes), proofBlobHash: hex(built.proofBlob.hash), proofNonce: nonce, claimDigest: claimDigest(request) };
}

/**
 * The holder's builders together, the shape the wallet SDK's `OpenOfferKit` takes (`wallet-sdk/src/offers/claimOpenOffer.ts`): the SDK has no dependency
 * on this package, so the wallet app passes this object in.
 */
export const openOfferHolderKit = {
  newCardSecrets, cardSecretsToJson, cardSecretsFromJson,
  /** the card's ML-DSA-44 signing secret key: what the keyring keeps as the entry's key */
  cardSigningKey: (secrets: CardSecrets): Uint8Array => secrets.keys.card.secretKey,
  draftOfferCard, buildOfferClaim,
};
